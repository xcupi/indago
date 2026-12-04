package web

import (
	"bufio"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/indago/indago/internal/domain"
	"github.com/indago/indago/internal/queue"
	"github.com/indago/indago/internal/scan"
	"github.com/indago/indago/internal/store/memory"
)

const eventsTestToken = "indago-test-token-9f2c7d41a8e6b305c1d9e2f7a4b8c6d0"

// fastEvents shrinks the stream's tick for the duration of one test.
func fastEvents(t *testing.T) {
	t.Helper()
	oldDef, oldMin := eventsDefaultInterval, eventsMinInterval
	eventsDefaultInterval, eventsMinInterval = 20*time.Millisecond, 10*time.Millisecond
	t.Cleanup(func() { eventsDefaultInterval, eventsMinInterval = oldDef, oldMin })
}

func newEventsServer(t *testing.T, token string) (*Server, *memory.Store) {
	t.Helper()
	st := memory.New()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	ctrl := scan.NewController(st, queue.NewMemory(), log, "test", scan.Options{})
	t.Cleanup(ctrl.Shutdown)
	s := NewServer(st, ctrl, "test", log, nil, "")
	if token != "" {
		if err := s.SetAPIToken(token); err != nil {
			t.Fatal(err)
		}
	}
	return s, st
}

// sseFrame is one parsed "event:"/"data:" block.
type sseFrame struct{ event, data string }

// readFrames parses the stream into frames (comments skipped) until EOF.
func readFrames(r io.Reader, out chan<- sseFrame) {
	defer close(out)
	sc := bufio.NewScanner(r)
	var cur sseFrame
	for sc.Scan() {
		line := sc.Text()
		switch {
		case line == "":
			if cur.event != "" || cur.data != "" {
				out <- cur
			}
			cur = sseFrame{}
		case strings.HasPrefix(line, ":"):
		case strings.HasPrefix(line, "event: "):
			cur.event = strings.TrimPrefix(line, "event: ")
		case strings.HasPrefix(line, "data: "):
			cur.data = strings.TrimPrefix(line, "data: ")
		}
	}
}

func nextFrame(t *testing.T, ch <-chan sseFrame, within time.Duration) sseFrame {
	t.Helper()
	select {
	case f, ok := <-ch:
		if !ok {
			t.Fatal("stream ended before the expected frame")
		}
		return f
	case <-time.After(within):
		t.Fatalf("no SSE frame within %s", within)
	}
	return sseFrame{}
}

func TestEventsRequiresAPIToken(t *testing.T) {
	s, _ := newEventsServer(t, eventsTestToken)
	h := s.Handler()

	for name, hdr := range map[string]string{"none": "", "wrong": "Bearer nope-nope-nope-nope-nope-nope-nope-nope"} {
		req := httptest.NewRequest(http.MethodGet, "/api/events", nil)
		if hdr != "" {
			req.Header.Set("Authorization", hdr)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s token: status %d, want 401", name, rec.Code)
		}
		if ct := rec.Header().Get("Content-Type"); strings.HasPrefix(ct, "text/event-stream") {
			t.Fatalf("%s token: unauthenticated request got a stream", name)
		}
	}
}

func TestEventsReadyAndUnknownScan(t *testing.T) {
	fastEvents(t)
	s, _ := newEventsServer(t, eventsTestToken)
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()

	// Unknown scan is a plain 404, not a silent stream.
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/events?scan_id=missing", nil)
	req.Header.Set("Authorization", "Bearer "+eventsTestToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown scan_id: status %d, want 404", resp.StatusCode)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req, _ = http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/api/events", nil)
	req.Header.Set("Authorization", "Bearer "+eventsTestToken)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d, want 200", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "text/event-stream" {
		t.Fatalf("Content-Type %q, want text/event-stream", ct)
	}
	if cc := resp.Header.Get("Cache-Control"); cc != "no-cache" {
		t.Fatalf("Cache-Control %q, want no-cache", cc)
	}
	if xb := resp.Header.Get("X-Accel-Buffering"); xb != "no" {
		t.Fatalf("X-Accel-Buffering %q, want no", xb)
	}
	frames := make(chan sseFrame, 8)
	go readFrames(resp.Body, frames)
	f := nextFrame(t, frames, 2*time.Second)
	if f.event != "ready" || !strings.Contains(f.data, `"fingerprint"`) {
		t.Fatalf("first frame = %+v, want ready with a fingerprint", f)
	}
}

func TestEventsUpdateOnScanChangeAndCleanShutdown(t *testing.T) {
	fastEvents(t)
	s, st := newEventsServer(t, "")

	handlerDone := make(chan struct{}, 4)
	inner := s.Handler()
	wrapped := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		inner.ServeHTTP(w, r)
		if r.URL.Path == "/api/events" {
			handlerDone <- struct{}{}
		}
	})
	srv := httptest.NewServer(wrapped)
	defer srv.Close()

	open := func(ctx context.Context, query string) <-chan sseFrame {
		t.Helper()
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/api/events"+query, nil)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { resp.Body.Close() })
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status %d", resp.StatusCode)
		}
		frames := make(chan sseFrame, 16)
		go readFrames(resp.Body, frames)
		if f := nextFrame(t, frames, 2*time.Second); f.event != "ready" {
			t.Fatalf("first frame %+v, want ready", f)
		}
		return frames
	}

	// Global stream: creating a scan is an update.
	ctxAll, cancelAll := context.WithCancel(context.Background())
	all := open(ctxAll, "")

	now := time.Now()
	sc := &domain.Scan{ID: domain.NewID(), ProjectID: domain.NewID(), TargetID: domain.NewID(),
		Name: "s", State: domain.ScanCreated, CreatedAt: now, UpdatedAt: now}
	if err := st.Scans().Create(context.Background(), sc); err != nil {
		t.Fatal(err)
	}
	if f := nextFrame(t, all, 2*time.Second); f.event != "update" {
		t.Fatalf("after create: frame %+v, want update", f)
	}

	// Per-scan stream: updating that scan is an update.
	ctxOne, cancelOne := context.WithCancel(context.Background())
	one := open(ctxOne, "?scan_id="+string(sc.ID)+"&interval_ms=1")
	sc.State = domain.ScanRunning
	sc.Stats.EndpointsDiscovered = 3
	sc.UpdatedAt = time.Now().Add(time.Millisecond)
	if err := st.Scans().Update(context.Background(), sc); err != nil {
		t.Fatal(err)
	}
	f := nextFrame(t, one, 2*time.Second)
	if f.event != "update" || !strings.Contains(f.data, string(sc.ID)) {
		t.Fatalf("after update: frame %+v, want update naming the scan", f)
	}
	// The global stream sees the same change.
	if f := nextFrame(t, all, 2*time.Second); f.event != "update" {
		t.Fatalf("global after update: frame %+v, want update", f)
	}

	// Closing the client context must end both handlers promptly.
	cancelOne()
	cancelAll()
	for i := 0; i < 2; i++ {
		select {
		case <-handlerDone:
		case <-time.After(2 * time.Second):
			t.Fatalf("handler %d did not return after the client went away", i+1)
		}
	}
}

func TestEventsIntervalValidation(t *testing.T) {
	s, _ := newEventsServer(t, "")
	req := httptest.NewRequest(http.MethodGet, "/api/events?interval_ms=abc", nil)
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("interval_ms=abc: status %d, want 400", rec.Code)
	}
	if got := clampDuration(time.Millisecond, 500*time.Millisecond, 10*time.Second); got != 500*time.Millisecond {
		t.Fatalf("clamp low = %s", got)
	}
	if got := clampDuration(time.Minute, 500*time.Millisecond, 10*time.Second); got != 10*time.Second {
		t.Fatalf("clamp high = %s", got)
	}
}
