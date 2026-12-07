package scan

// Completion-time finalization of Pending findings.
//
// A reflected candidate is created Pending and only browser verification may
// settle it. When verification for an injection point is suppressed because a
// sibling candidate there was confirmed, or when it is canceled/never runs, the
// leftover Finding used to stay Pending forever — a completed scan reporting a
// verdict that is not final (seen live on Mutillidae II). These tests pin the
// fix: entering ScanCompleted settles every remaining Pending Finding as
// VerdictInconclusive with an explicit reason, while running/paused scans and
// already-settled verdicts are left strictly alone.

import (
	"context"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/indago/indago/internal/domain"
	"github.com/indago/indago/internal/queue"
	"github.com/indago/indago/internal/store/memory"
)

func pendingFinalizeLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// seedPendingFinalizeFinding stores one finding for the given scan. Times sit
// in the past so a finalize can be proven to have touched UpdatedAt.
func seedPendingFinalizeFinding(t *testing.T, st *memory.Store, scanID, projectID domain.ID, verdict domain.Verdict, summary string) *domain.Finding {
	t.Helper()
	old := time.Now().Add(-time.Hour)
	f := &domain.Finding{
		ID:         domain.NewID(),
		ScanID:     scanID,
		ProjectID:  projectID,
		VulnClass:  domain.VulnReflectedXSS,
		Verdict:    verdict,
		Severity:   domain.SeverityHigh,
		Confidence: domain.ConfidenceLow,
		Title:      "Reflected XSS",
		Summary:    summary,
		Provenance: domain.Provenance{Engine: "reflected-xss"},
		CreatedAt:  old,
		UpdatedAt:  old,
	}
	if err := st.Findings().Create(context.Background(), f); err != nil {
		t.Fatalf("create finding: %v", err)
	}
	return f
}

func getPendingFinalizeFinding(t *testing.T, st *memory.Store, id domain.ID) *domain.Finding {
	t.Helper()
	f, err := st.Findings().Get(context.Background(), id)
	if err != nil {
		t.Fatalf("get finding: %v", err)
	}
	return f
}

// TestPendingFindingsFinalizedOnComplete covers the helper directly: only
// Pending rows of THIS scan are settled, the reason is appended once (even on
// a second run), and Confirmed/Rejected/Inconclusive rows keep their verdict,
// summary and UpdatedAt byte for byte.
func TestPendingFindingsFinalizedOnComplete(t *testing.T) {
	ctx := context.Background()
	st := memory.New()
	scanID := domain.NewID()
	projectID := domain.NewID()

	pending := seedPendingFinalizeFinding(t, st, scanID, projectID, domain.VerdictPending,
		"marker reflected in html_text context")
	pendingNoSummary := seedPendingFinalizeFinding(t, st, scanID, projectID, domain.VerdictPending, "")
	confirmed := seedPendingFinalizeFinding(t, st, scanID, projectID, domain.VerdictConfirmed,
		"browser reported the marker expression")
	rejected := seedPendingFinalizeFinding(t, st, scanID, projectID, domain.VerdictRejected,
		"reflection only, no execution signal")
	inconclusive := seedPendingFinalizeFinding(t, st, scanID, projectID, domain.VerdictInconclusive,
		"marker could not be re-observed")
	otherScan := seedPendingFinalizeFinding(t, st, domain.NewID(), projectID, domain.VerdictPending,
		"belongs to another scan")

	finalizePendingFindingsOnComplete(ctx, st, scanID, pendingFinalizeLogger())

	got := getPendingFinalizeFinding(t, st, pending.ID)
	if got.Verdict != domain.VerdictInconclusive {
		t.Fatalf("pending verdict = %s, want inconclusive", got.Verdict)
	}
	wantSummary := "marker reflected in html_text context; " + pendingVerificationFinalNote
	if got.Summary != wantSummary {
		t.Fatalf("summary = %q, want %q", got.Summary, wantSummary)
	}
	if !got.UpdatedAt.After(pending.UpdatedAt) {
		t.Fatalf("updated_at = %s, want it refreshed past %s", got.UpdatedAt, pending.UpdatedAt)
	}
	if !strings.Contains(got.Summary, "browser verification did not complete") {
		t.Fatalf("summary does not explain the missing verification: %q", got.Summary)
	}

	gotBlank := getPendingFinalizeFinding(t, st, pendingNoSummary.ID)
	if gotBlank.Verdict != domain.VerdictInconclusive || gotBlank.Summary != pendingVerificationFinalNote {
		t.Fatalf("empty-summary finding = %s %q, want inconclusive with the note alone", gotBlank.Verdict, gotBlank.Summary)
	}

	for _, tc := range []struct {
		name string
		f    *domain.Finding
		want domain.Verdict
	}{
		{"confirmed", confirmed, domain.VerdictConfirmed},
		{"rejected", rejected, domain.VerdictRejected},
		{"inconclusive", inconclusive, domain.VerdictInconclusive},
	} {
		got := getPendingFinalizeFinding(t, st, tc.f.ID)
		if got.Verdict != tc.want {
			t.Fatalf("%s verdict = %s, want %s (finalization must not rewrite settled findings)", tc.name, got.Verdict, tc.want)
		}
		if got.Summary != tc.f.Summary {
			t.Fatalf("%s summary = %q, want untouched %q", tc.name, got.Summary, tc.f.Summary)
		}
		if !got.UpdatedAt.Equal(tc.f.UpdatedAt) {
			t.Fatalf("%s updated_at = %s, want untouched %s", tc.name, got.UpdatedAt, tc.f.UpdatedAt)
		}
	}

	other := getPendingFinalizeFinding(t, st, otherScan.ID)
	if other.Verdict != domain.VerdictPending {
		t.Fatalf("another scan's finding = %s, want pending (finalization is scan-scoped)", other.Verdict)
	}

	// A retried completion write must not duplicate the note.
	finalizePendingFindingsOnComplete(ctx, st, scanID, pendingFinalizeLogger())
	again := getPendingFinalizeFinding(t, st, pending.ID)
	if n := strings.Count(again.Summary, pendingVerificationFinalNote); n != 1 {
		t.Fatalf("note appears %d times after a second finalize, want 1: %q", n, again.Summary)
	}
	if again.Verdict != domain.VerdictInconclusive {
		t.Fatalf("verdict after a second finalize = %s, want inconclusive", again.Verdict)
	}
}

// pendingFinalizeEnv is an inert scan — every engine and one-time pass is off,
// discovery is pre-marked complete — so Start reaches ScanCompleted without a
// single network request (the same shape completion_persistence_test.go uses).
type pendingFinalizeEnv struct {
	ctrl *Controller
	st   *memory.Store
	scan domain.ID
	proj domain.ID
}

func newPendingFinalizeEnv(t *testing.T) *pendingFinalizeEnv {
	t.Helper()
	ctx := context.Background()

	st := memory.New()
	ctrl := NewController(st, queue.NewMemory(), pendingFinalizeLogger(), "test", Options{
		PollInterval: 20 * time.Millisecond,
		IdlePoll:     5 * time.Millisecond,
	})
	t.Cleanup(ctrl.Shutdown)

	proj := &domain.Project{ID: domain.NewID(), Name: "pending-finalize"}
	if err := st.Projects().Create(ctx, proj); err != nil {
		t.Fatalf("create project: %v", err)
	}
	tgt := &domain.Target{ID: domain.NewID(), ProjectID: proj.ID, Name: "t", BaseURL: "https://example.com/"}
	if err := st.Targets().Create(ctx, tgt); err != nil {
		t.Fatalf("create target: %v", err)
	}
	if err := st.Scopes().Create(ctx, &domain.Scope{ID: domain.NewID(), ProjectID: proj.ID, IncludeHosts: []string{"example.com"}}); err != nil {
		t.Fatalf("create scope: %v", err)
	}

	cfg := domain.ScanConfig{
		SkipReflectedXSS:   true,
		SkipDOMXSS:         true,
		SkipAccessControl:  true,
		SkipIDOR:           true,
		SkipInfoDisclosure: true,
		SkipSSRF:           true,
		SkipPathTraversal:  true,
		SkipCORS:           true,
		SkipOpenRedirect:   true,
		SkipGraphQL:        true,
	}
	sc, err := ctrl.CreateScan(ctx, CreateScanParams{
		ProjectID: proj.ID,
		TargetID:  tgt.ID,
		Name:      "pending-finalize",
		Profile:   domain.ProfileCustom,
		Config:    &cfg,
		Stop:      domain.StopPolicy{Mode: domain.StopContinueAll},
		AuthMode:  domain.AuthAnonymous,
	})
	if err != nil {
		t.Fatalf("create scan: %v", err)
	}
	cur, err := st.Scans().Get(ctx, sc.ID)
	if err != nil {
		t.Fatalf("get scan: %v", err)
	}
	cur.Discovery = domain.DiscoveryComplete
	if err := st.Scans().Update(ctx, cur); err != nil {
		t.Fatalf("mark discovery complete: %v", err)
	}
	return &pendingFinalizeEnv{ctrl: ctrl, st: st, scan: sc.ID, proj: proj.ID}
}

func waitPendingFinalize(t *testing.T, timeout time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("condition not met within " + timeout.String())
}

func (e *pendingFinalizeEnv) scanState(t *testing.T) *domain.Scan {
	t.Helper()
	return pendingScanState(t, e.st, e.scan)
}

func pendingScanState(t *testing.T, st *memory.Store, id domain.ID) *domain.Scan {
	t.Helper()
	sc, err := st.Scans().Get(context.Background(), id)
	if err != nil {
		t.Fatalf("get scan: %v", err)
	}
	return sc
}

// TestPendingFindingsFinalizedWhenScanCompletes is the end-to-end regression:
// a real Start→complete transition must settle the leftover Pending finding
// and persist a rollup that counts it as inconclusive.
func TestPendingFindingsFinalizedWhenScanCompletes(t *testing.T) {
	ctx := context.Background()
	env := newPendingFinalizeEnv(t)

	pending := seedPendingFinalizeFinding(t, env.st, env.scan, env.proj, domain.VerdictPending,
		"reflected in url context; a sibling candidate confirmed first")
	confirmed := seedPendingFinalizeFinding(t, env.st, env.scan, env.proj, domain.VerdictConfirmed, "verified")
	rejected := seedPendingFinalizeFinding(t, env.st, env.scan, env.proj, domain.VerdictRejected, "not executable")
	inconclusive := seedPendingFinalizeFinding(t, env.st, env.scan, env.proj, domain.VerdictInconclusive, "unobservable")

	if err := env.ctrl.Start(ctx, env.scan); err != nil {
		t.Fatalf("start: %v", err)
	}
	waitPendingFinalize(t, 5*time.Second, func() bool {
		sc, err := env.st.Scans().Get(ctx, env.scan)
		return err == nil && sc.State == domain.ScanCompleted
	})

	sc := env.scanState(t)
	if sc.Stats.FindingsConfirmed != 1 || sc.Stats.FindingsRejected != 1 || sc.Stats.FindingsInconclusive != 2 {
		t.Fatalf("stats = confirmed %d / rejected %d / inconclusive %d, want 1/1/2 (the finalized pending finding must be counted): %+v",
			sc.Stats.FindingsConfirmed, sc.Stats.FindingsRejected, sc.Stats.FindingsInconclusive, sc.Stats)
	}

	got := getPendingFinalizeFinding(t, env.st, pending.ID)
	if got.Verdict != domain.VerdictInconclusive {
		t.Fatalf("pending finding verdict = %s after completion, want inconclusive", got.Verdict)
	}
	if !strings.Contains(got.Summary, pendingVerificationFinalNote) {
		t.Fatalf("summary = %q, want the finalization note", got.Summary)
	}
	for _, tc := range []struct {
		name string
		id   domain.ID
		want domain.Verdict
	}{
		{"confirmed", confirmed.ID, domain.VerdictConfirmed},
		{"rejected", rejected.ID, domain.VerdictRejected},
		{"inconclusive", inconclusive.ID, domain.VerdictInconclusive},
	} {
		if v := getPendingFinalizeFinding(t, env.st, tc.id).Verdict; v != tc.want {
			t.Fatalf("%s verdict = %s after completion, want %s untouched", tc.name, v, tc.want)
		}
	}

	all, err := env.st.Findings().ListByScan(ctx, env.scan)
	if err != nil {
		t.Fatalf("list findings: %v", err)
	}
	for _, f := range all {
		if f.Verdict == domain.VerdictPending {
			t.Fatalf("finding %s still pending after the scan completed", f.ID)
		}
	}
}

// TestPendingFindingsNotFinalizedBeforeCompletion proves the guard: a
// production stats write while the scan is running, and the pause transition
// itself, must both leave Pending findings exactly where they are — only the
// transition into ScanCompleted finalizes them.
func TestPendingFindingsNotFinalizedBeforeCompletion(t *testing.T) {
	ctx := context.Background()
	st := memory.New()
	ctrl := NewController(st, queue.NewMemory(), pendingFinalizeLogger(), "test", Options{
		PollInterval: 20 * time.Millisecond,
		IdlePoll:     5 * time.Millisecond,
	})
	t.Cleanup(ctrl.Shutdown)

	now := time.Now()
	scanID := domain.NewID()
	projID := domain.NewID()
	sc := &domain.Scan{
		ID:        scanID,
		ProjectID: projID,
		State:     domain.ScanRunning,
		Discovery: domain.DiscoveryRunning,
		// A stale rollup so the monitor's refreshStats write is a REAL write,
		// not the errSkipWrite shortcut.
		Stats:     domain.ScanStats{EndpointsDiscovered: 99},
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := st.Scans().Create(ctx, sc); err != nil {
		t.Fatalf("create scan: %v", err)
	}
	pending := seedPendingFinalizeFinding(t, st, scanID, projID, domain.VerdictPending, "waiting for verification")

	// The monitor's per-tick rollup write (execution.go refreshStats) while the
	// scan is still running.
	ctrl.refreshStats(ctx, scanID)
	if got := getPendingFinalizeFinding(t, st, pending.ID); got.Verdict != domain.VerdictPending {
		t.Fatalf("running scan finalized a pending finding (%s)", got.Verdict)
	}
	if got := pendingScanState(t, st, scanID); got.Stats.FindingsInconclusive != 0 {
		t.Fatalf("running scan counted %d inconclusive findings, want 0", got.Stats.FindingsInconclusive)
	}

	// Pause goes through the same serialized mutate path as Controller.Pause.
	if _, err := ctrl.mutate(ctx, scanID, func(s *domain.Scan) error {
		return transition(s, domain.ScanPaused)
	}); err != nil {
		t.Fatalf("pause transition: %v", err)
	}
	if got := getPendingFinalizeFinding(t, st, pending.ID); got.Verdict != domain.VerdictPending {
		t.Fatalf("paused scan finalized a pending finding (%s)", got.Verdict)
	}
	if got := pendingScanState(t, st, scanID); got.Stats.FindingsInconclusive != 0 {
		t.Fatalf("paused scan counted %d inconclusive findings, want 0", got.Stats.FindingsInconclusive)
	}

	// Resume (paused -> running) must keep it Pending too: a later verification
	// pass can still settle it.
	if _, err := ctrl.mutate(ctx, scanID, func(s *domain.Scan) error {
		return transition(s, domain.ScanRunning)
	}); err != nil {
		t.Fatalf("resume transition: %v", err)
	}
	if got := getPendingFinalizeFinding(t, st, pending.ID); got.Verdict != domain.VerdictPending {
		t.Fatalf("resumed scan finalized a pending finding (%s)", got.Verdict)
	}

	// Only completion finalizes.
	if _, err := ctrl.mutate(ctx, scanID, func(s *domain.Scan) error {
		return transition(s, domain.ScanCompleted)
	}); err != nil {
		t.Fatalf("complete transition: %v", err)
	}
	got := getPendingFinalizeFinding(t, st, pending.ID)
	if got.Verdict != domain.VerdictInconclusive || !strings.Contains(got.Summary, pendingVerificationFinalNote) {
		t.Fatalf("completed scan left the finding at %s / %q, want inconclusive with the note", got.Verdict, got.Summary)
	}
	if sc := pendingScanState(t, st, scanID); sc.Stats.FindingsInconclusive != 1 {
		t.Fatalf("completed scan stats inconclusive = %d, want 1", sc.Stats.FindingsInconclusive)
	}
}
