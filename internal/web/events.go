package web

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/indago/indago/internal/domain"
	"github.com/indago/indago/internal/store"
)

// Live-update stream tuning. These are package variables (not constants) so
// tests can shrink the tick without waiting seconds per assertion; production
// code never changes them.
var (
	// eventsDefaultInterval is the poll tick when ?interval_ms is absent.
	eventsDefaultInterval = 2 * time.Second
	// eventsMinInterval / eventsMaxInterval clamp ?interval_ms, so a client
	// can neither hammer the store nor make the stream useless.
	eventsMinInterval = 500 * time.Millisecond
	eventsMaxInterval = 10 * time.Second
	// eventsKeepalive is how long the stream may stay silent before a comment
	// line is written, so proxies and browsers do not treat it as dead.
	eventsKeepalive = 15 * time.Second
)

// eventPayload is the data of every "ready"/"update" frame. It carries only a
// change token, never scan content: clients re-fetch through the ordinary
// endpoints, so the stream cannot become a second, divergent read API.
type eventPayload struct {
	ScanID      string `json:"scan_id,omitempty"`
	Fingerprint string `json:"fingerprint"`
	Time        string `json:"time"`
}

// handleEvents serves GET /api/events: a Server-Sent Events stream that
// emits "update" whenever a cheap fingerprint of scan state changes. With
// ?scan_id it watches one scan (its state, stats and queue counters);
// without, it watches the scan list as a whole. It is a pure read of the
// store — authentication, rate limiting and the Host guard are applied by the
// shared middleware exactly as for every other /api/ route.
func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}

	q := r.URL.Query()
	scanID := domain.ID(strings.TrimSpace(q.Get("scan_id")))
	interval := eventsDefaultInterval
	if raw := strings.TrimSpace(q.Get("interval_ms")); raw != "" {
		ms, err := strconv.Atoi(raw)
		if err != nil {
			writeError(w, http.StatusBadRequest, "interval_ms must be an integer")
			return
		}
		interval = clampDuration(time.Duration(ms)*time.Millisecond, eventsMinInterval, eventsMaxInterval)
	}

	// Validate the scan before committing to a stream, so a typo gets a
	// normal 404 instead of an event stream that never says anything useful.
	fp, err := s.eventsFingerprint(r.Context(), scanID)
	if err != nil {
		s.writeLookupError(w, err)
		return
	}

	// A long-lived stream must not be cut off by a server-wide WriteTimeout.
	// ErrNotSupported (e.g. a test recorder) is harmless and ignored.
	_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})

	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-cache")
	h.Set("Connection", "keep-alive")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	if err := writeEvent(w, "ready", scanID, fp); err != nil {
		return
	}
	flusher.Flush()

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	lastWrite := time.Now()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-ticker.C:
		}
		next, err := s.eventsFingerprint(r.Context(), scanID)
		if err != nil {
			if r.Context().Err() != nil {
				return
			}
			if errors.Is(err, store.ErrNotFound) {
				// The watched scan was deleted: that is a change too.
				next = "deleted"
			} else {
				// Transient store trouble: keep the stream, try next tick.
				s.log.Debug("events fingerprint failed", "err", err)
				continue
			}
		}
		if next != fp {
			fp = next
			if err := writeEvent(w, "update", scanID, fp); err != nil {
				return
			}
			flusher.Flush()
			lastWrite = time.Now()
			continue
		}
		if time.Since(lastWrite) >= eventsKeepalive {
			if _, err := io.WriteString(w, ": keepalive\n\n"); err != nil {
				return
			}
			flusher.Flush()
			lastWrite = time.Now()
		}
	}
}

func writeEvent(w io.Writer, name string, scanID domain.ID, fp string) error {
	b, err := json.Marshal(eventPayload{
		ScanID:      string(scanID),
		Fingerprint: fp,
		Time:        time.Now().UTC().Format(time.RFC3339Nano),
	})
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", name, b)
	return err
}

// eventsFingerprint returns an opaque digest of the state a UI view cares
// about. It is only ever compared for equality.
func (s *Server) eventsFingerprint(ctx context.Context, scanID domain.ID) (string, error) {
	hsh := sha256.New()
	if scanID != "" {
		sc, err := s.store.Scans().Get(ctx, scanID)
		if err != nil {
			return "", err
		}
		stats, _ := json.Marshal(sc.Stats)
		fmt.Fprintf(hsh, "%s|%s|%d|%s|%s", sc.ID, sc.State, sc.UpdatedAt.UnixNano(), sc.Error, stats)
		if s.ctrl != nil {
			// Queue counters move between scan-row writes; include them so
			// progress views refresh while jobs drain.
			if qs, err := s.ctrl.Stats(ctx, scanID); err == nil {
				b, _ := json.Marshal(qs)
				hsh.Write(b)
			}
		}
	} else {
		scans, err := s.store.Scans().List(ctx)
		if err != nil {
			return "", err
		}
		rows := make([]string, 0, len(scans))
		var maxUpdated time.Time
		for _, sc := range scans {
			if sc.UpdatedAt.After(maxUpdated) {
				maxUpdated = sc.UpdatedAt
			}
			rows = append(rows, fmt.Sprintf("%s|%s|%d", sc.ID, sc.State, sc.UpdatedAt.UnixNano()))
		}
		sort.Strings(rows)
		fmt.Fprintf(hsh, "n=%d|max=%d\n%s", len(scans), maxUpdated.UnixNano(), strings.Join(rows, "\n"))
	}
	return hex.EncodeToString(hsh.Sum(nil))[:16], nil
}

func clampDuration(d, lo, hi time.Duration) time.Duration {
	if d < lo {
		return lo
	}
	if d > hi {
		return hi
	}
	return d
}
