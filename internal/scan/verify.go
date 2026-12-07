package scan

// This file is the browser-verification half of Reflected XSS: it turns a
// candidate that reflected into a Finding, and runs the JobVerify job that
// confirms or rejects it using a real, authenticated browser (via
// verification.Verifier) instead of ever trusting an HTTP-only result.
//
// Boundaries (preserved here, see AGENTS.md §2):
//   - A reflected candidate is Pending, nothing more, until browser verification
//     runs. The verdict itself is decided by verification (deterministic Go
//     code), never by this file and never by an LLM.
//   - Scope is enforced for every verification request via the same
//     domain.Scope the HTTP engine uses, passed straight through to the browser's
//     AllowRequest gate.
//   - Browser document replay supports GET/HEAD, POST/PUT/PATCH form, and
//     bounded POST/PUT/PATCH/DELETE JSON; other body-carrying methods stay
//     unsupported and Pending.
//   - No LLM, no new payloads: the candidate's Value is replayed unchanged.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/indago/indago/internal/detection"
	"github.com/indago/indago/internal/domain"
	"github.com/indago/indago/internal/evidence"
	"github.com/indago/indago/internal/httpengine"
	"github.com/indago/indago/internal/queue"
	"github.com/indago/indago/internal/ratelimit"
	"github.com/indago/indago/internal/store"
	"github.com/indago/indago/internal/verification"
	"github.com/indago/indago/internal/worker"
)

// verifyJob is the queue payload for a JobVerify job: which candidate to
// verify, its probe marker, the Finding it will correlate into, and the
// candidate's own TestCase (for request/response evidence linkage — see
// finding.go's correlateVerification).
type verifyJob struct {
	Candidate           detection.Candidate `json:"candidate"`
	Marker              string              `json:"marker"`
	FindingID           domain.ID           `json:"finding_id"`
	CandidateTestCaseID domain.ID           `json:"candidate_test_case_id,omitempty"`
}

func parseVerifyJob(job *domain.TestJob) (verifyJob, error) {
	var vj verifyJob
	if len(job.Payload) == 0 {
		return vj, errors.New("verify job has no payload")
	}
	if err := json.Unmarshal(job.Payload, &vj); err != nil {
		return vj, fmt.Errorf("decode verify job payload: %w", err)
	}
	if vj.Candidate.Value == "" || vj.Marker == "" || vj.FindingID.Empty() {
		return vj, errors.New("verify job payload incomplete")
	}
	return vj, nil
}

// enqueueVerification correlates a candidate that reflected into a Finding
// (creating one at VerdictPending, or absorbing this candidate into an
// existing finding at the same site — see upsertPendingFinding) and, only when
// the method/location can be replayed as a browser document, enqueues the
// JobVerify job that will confirm or reject it.
//
// The Finding is created UNCONDITIONALLY: a POST/body-carrying reflection is
// just as real a candidate as a GET one, and the operator should see it even
// when its method/body representation is not supported for browser replay —
// that finding simply stays Pending. The verify-job enqueue is gated on the
// method/location capability, with POST/JSON replay available only under the
// same state-changing opt-in as candidate execution.
//
// Best-effort throughout: failures are logged, not fatal — the candidate's own
// TestCase result (already persisted) is unaffected either way.
func (e *executor) enqueueVerification(ctx context.Context, job *domain.TestJob, ep *domain.Endpoint, cand detection.Candidate, focus *domain.Parameter, candTestCaseID domain.ID) {
	if e.store == nil {
		return
	}
	// A reflection site in a response the browser does not parse as markup
	// (JSON, plain text, binary) cannot execute a breakout — see
	// detection.ContextAnalysis.NonMarkupResponse. The planner no longer plans
	// candidates for such a site, but a candidate job queued by an earlier scan
	// can still reach here after an upgrade, so the finding gate enforces the
	// same rule: a Pending finding would only feed a verification that must end
	// as an inert reflection, or as a misleading Inconclusive whenever the
	// replay does not reproduce the echo.
	if cand.NonMarkupResponse() {
		e.log.Info("enqueue verification: candidate response is not markup; no finding created",
			"job", job.ID, "candidate", cand.DedupKey, "context_sub", cand.ContextSub)
		return
	}
	// A finding is only ever created from a PLANNED breakout, which always
	// embeds this injection point's unique marker. A value without it — an
	// ordinary baseline value such as the observed "hello" — is not a candidate
	// and must never become one, however it got here. A COMBINED candidate's
	// marker lives in ValueB (the "breakout" half) rather than Value (the
	// "closer" half, which deliberately carries no executable reference) —
	// see internal/detection/combined.go.
	marker := detection.NewProbe(job.ScanID, job.Target.InjectionPointID).Token
	embedsMarker := strings.Contains(cand.Value, marker) || (cand.Combined && strings.Contains(cand.ValueB, marker))
	if !embedsMarker {
		e.log.Warn("enqueue verification: candidate does not embed the injection point's marker; no finding created",
			"job", job.ID, "candidate", cand.DedupKey)
		return
	}
	// Serialized: two candidates correlating to the same site can run on
	// different HTTP workers at the same time, and the correlation lookup
	// (ListByScan + match by dedup key) is not atomic at the store layer.
	e.findingsMu.Lock()
	f, err := upsertPendingFinding(ctx, e.store, job.ScanID, ep, job.Target.InjectionPointID, focus, cand, candTestCaseID)
	e.findingsMu.Unlock()
	if err != nil {
		e.log.Warn("enqueue verification: upsert finding", "job", job.ID, "err", err)
		return
	}
	if e.queue == nil || !canBrowserVerify(ep.Method, focus.Location) {
		return
	}

	now := time.Now()
	payload, err := json.Marshal(verifyJob{
		Candidate: cand, Marker: marker,
		FindingID: f.ID, CandidateTestCaseID: candTestCaseID,
	})
	if err != nil {
		e.log.Warn("marshal verify job", "job", job.ID, "err", err)
		return
	}
	child := &domain.TestJob{
		ID: domain.NewID(), ScanID: job.ScanID, Type: domain.JobVerify, State: domain.JobQueued,
		Priority: cand.Priority, Target: job.Target, Payload: payload, MaxAttempts: job.MaxAttempts,
		AvailableAt: now, CreatedAt: now, UpdatedAt: now,
	}
	if err := e.queue.Enqueue(ctx, child); err != nil {
		e.log.Warn("enqueue verify job", "job", job.ID, "candidate", cand.DedupKey, "err", err)
	}
}

// recordBlockFinding is enqueueVerification's counterpart for a result that
// looks blocked rather than reflected (see result.blockSuspected /
// possibleBlockNote): it records, or bumps the occurrence count of, the
// diagnostic Finding described in upsertBlockFinding (finding.go). There is
// no verify-job enqueue here — a block diagnostic is never browser-verified,
// only recorded, same best-effort-logged-not-fatal contract as
// enqueueVerification: a failure here never affects the already-persisted
// TestCase result.
func (e *executor) recordBlockFinding(ctx context.Context, job *domain.TestJob, ep *domain.Endpoint, focus *domain.Parameter, baselineStatus, mutatedStatus int, testCaseID domain.ID) {
	if e.store == nil {
		return
	}
	e.findingsMu.Lock()
	_, err := upsertBlockFinding(ctx, e.store, job.ScanID, ep, job.Target.InjectionPointID, focus, baselineStatus, mutatedStatus, testCaseID)
	e.findingsMu.Unlock()
	if err != nil {
		e.log.Warn("record block finding", "job", job.ID, "err", err)
	}
}

// recordCaptchaFinding is recordBlockFinding's counterpart for a result
// where detection.CaptchaSuspected found a CAPTCHA/bot-challenge page newly
// appearing for the mutated/candidate request (see result.captchaSuspected).
// Detect-only, same as the status-code block signal: this never attempts to
// solve or bypass the challenge (AGENTS.md §2.2), it only records the
// diagnostic Finding described in upsertCaptchaFinding.
func (e *executor) recordCaptchaFinding(ctx context.Context, job *domain.TestJob, ep *domain.Endpoint, focus *domain.Parameter, label string, testCaseID domain.ID) {
	if e.store == nil {
		return
	}
	e.findingsMu.Lock()
	_, err := upsertCaptchaFinding(ctx, e.store, job.ScanID, ep, job.Target.InjectionPointID, focus, label, testCaseID)
	e.findingsMu.Unlock()
	if err != nil {
		e.log.Warn("record captcha finding", "job", job.ID, "err", err)
	}
}

// ---------------------------------------------------------------------------
// verify executor: runs JobVerify jobs
// ---------------------------------------------------------------------------

// verifyExecutor runs JobVerify jobs: it resolves the job's target, replays the
// EXACT candidate into its injection point through a real browser, and persists
// the outcome, evidence, and the resulting Finding verdict.
type verifyExecutor struct {
	store    store.Store
	engine   httpengine.Engine // scope-enforcing; used only to refresh a dynamic anti-CSRF token right before replaying the candidate — see refreshDynamicParams
	verifier verification.Verifier
	evidence evidence.Store // nil: outcomes are recorded without evidence blobs
	// queue lets a settled parameter drop its queued siblings (see
	// suppressQueued). nil in unit tests: suppression is then a no-op.
	queue queue.Queue
	scope domain.Scope
	cfg   ExecutorConfig // reuses AllowStateChanging + RequestTimeout semantics
	log   *slog.Logger
	// findingsMu — see newExecutor's doc comment. MUST be the same mutex given
	// to this scan's executor for correlation to be race-free.
	findingsMu *sync.Mutex
	// tokenMu — see executor's doc comment and withDynamicTokenLock in
	// dynamic_params.go. MUST be the same mutex given to this scan's
	// executor, for the same reason findingsMu must be.
	tokenMu *sync.Mutex
	// proxyPool is this scan's operator-supplied proxy list (domain.ScanConfig.
	// ProxyPool); empty means every verification browser context is a direct
	// connection. proxyNext round-robins through it across concurrent verify
	// jobs — see nextProxy.
	proxyPool []string
	// limiter is the scan's shared request-rate limiter; every browser
	// navigation this executor drives is paced with it (verification.Input.Limiter).
	limiter   *ratelimit.Limiter
	userAgent string
	proxyNext atomic.Uint64
	// ignoreHTTPSErrors mirrors the scan's explicit AllowInsecureTLS opt-in
	// (domain.ScanConfig.AllowInsecureTLS): the verifying browser context then
	// accepts a self-signed or hostname-mismatched certificate. false is the
	// strict default for every production scan.
	ignoreHTTPSErrors bool
}

func newVerifyExecutor(st store.Store, eng httpengine.Engine, v verification.Verifier, ev evidence.Store, q queue.Queue, scope domain.Scope, cfg ExecutorConfig, log *slog.Logger, findingsMu *sync.Mutex, tokenMu *sync.Mutex, proxyPool []string, limiter *ratelimit.Limiter) *verifyExecutor {
	if v == nil {
		v = verification.Stub{}
	}
	if findingsMu == nil {
		findingsMu = &sync.Mutex{}
	}
	if tokenMu == nil {
		tokenMu = &sync.Mutex{}
	}
	return &verifyExecutor{store: st, engine: eng, verifier: v, evidence: ev, queue: q, scope: scope, cfg: cfg.withDefaults(), log: log, findingsMu: findingsMu, tokenMu: tokenMu, proxyPool: proxyPool, limiter: limiter}
}

// nextProxy round-robins through proxyPool ("" when empty: direct connection,
// the overwhelmingly common case that must stay free of any extra state).
func (e *verifyExecutor) nextProxy() string {
	if len(e.proxyPool) == 0 {
		return ""
	}
	i := e.proxyNext.Add(1) - 1
	return e.proxyPool[i%uint64(len(e.proxyPool))]
}

var _ worker.Handler = (*verifyExecutor)(nil)

// Handle implements worker.Handler, mirroring executor.Handle's outcome→job
// state mapping exactly (see its doc comment).
func (e *verifyExecutor) Handle(ctx context.Context, job *domain.TestJob) error {
	started := time.Now()
	tc := &domain.TestCase{
		ID:               domain.NewID(),
		ScanID:           job.ScanID,
		JobID:            job.ID,
		Attempt:          job.Attempts,
		InjectionPointID: job.Target.InjectionPointID,
		VulnClass:        domain.VulnReflectedXSS,
		Status:           domain.TestCaseRunning,
		URL:              job.Target.URL,
		StartedAt:        &started,
		CreatedAt:        started,
		UpdatedAt:        started,
	}
	if err := e.store.TestCases().Create(ctx, tc); err != nil {
		return fmt.Errorf("persist verify test case: %w", err)
	}

	res := e.run(ctx, job, tc)

	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	e.finish(wctx, job, tc, res)

	switch {
	case res.skipped, res.outcome == domain.OutcomeSuccess:
		return nil
	case res.outcome == domain.OutcomeCancelled:
		if err := ctx.Err(); err != nil {
			return err
		}
		return context.Canceled
	case res.permanent:
		return fmt.Errorf("%w: %w", worker.ErrPermanent, res.err)
	default:
		return res.err
	}
}

// verifyResult is the outcome of one verification attempt.
type verifyResult struct {
	outcome   domain.TestOutcome
	skipped   bool
	permanent bool
	err       error
	note      string
	result    *verification.Result
}

func (e *verifyExecutor) run(ctx context.Context, job *domain.TestJob, tc *domain.TestCase) verifyResult {
	vj, err := parseVerifyJob(job)
	if err != nil {
		return verifyResult{outcome: domain.OutcomeError, permanent: true, err: err}
	}

	ep, params, focus, err := resolveJobTarget(ctx, e.store, job)
	if err != nil {
		return verifyResult{outcome: domain.OutcomeError, permanent: true, err: err}
	}
	if focus == nil {
		return verifyResult{outcome: domain.OutcomeError, permanent: true, err: errors.New("verify job has no injection point")}
	}
	tc.Method, tc.URL = string(ep.Method), ep.URL

	// One proven payload is enough. Verification runs after a fan-out of
	// candidates for the same parameter, so the verdict often lands while this
	// job is already queued — checking only in the candidate job would let every
	// already-enqueued payload launch a browser anyway.
	if parameterConfirmed(ctx, e.store, job.ScanID, focus.ID) {
		return verifyResult{skipped: true, note: fmt.Sprintf("browser verification skipped: parameter %s (%s) already has a confirmed XSS finding", focus.Name, focus.Location)}
	}

	note := fmt.Sprintf("browser verification; candidate %s/%s; parameter %s (%s)", vj.Candidate.Source, vj.Candidate.Category, focus.Name, focus.Location)
	if vj.Candidate.Combined {
		note = fmt.Sprintf("browser verification; combined candidate %s/%s; parameters %s (%s) + %s (%s)", vj.Candidate.Source, vj.Candidate.Category, focus.Name, focus.Location, vj.Candidate.ParameterB, vj.Candidate.LocationB)
	}
	if e.cfg.SkipWriteEndpoints && isWriteLikeEndpoint(ep, params) {
		return verifyResult{skipped: true, note: fmt.Sprintf("%s skipped: write-like endpoint %s %s is disabled by skip_write_endpoints", note, ep.Method, endpointLabel(ep.URL))}
	}
	if e.cfg.SkipDownloadEndpoints && isDownloadLikeEndpoint(ep) {
		return verifyResult{skipped: true, note: fmt.Sprintf("%s skipped: export/download endpoint %s %s is disabled by skip_download_endpoints", note, ep.Method, endpointLabel(ep.URL))}
	}
	if !e.cfg.AllowStateChanging && !isSafeMethod(ep.Method) {
		return verifyResult{skipped: true, note: fmt.Sprintf("%s skipped: %s is state-changing and AllowStateChanging is off", note, ep.Method)}
	}

	// A combined candidate's SECOND parameter, resolved from the
	// already-loaded endpoint parameter list — see candidate.go's
	// runCandidate, which resolves it the same way.
	var focusB *domain.Parameter
	if vj.Candidate.Combined {
		focusB = findParamByNameLocation(params, vj.Candidate.ParameterB, vj.Candidate.LocationB)
	}

	// The whole refresh→build→verify sequence runs inside
	// withDynamicTokenLock so it is atomic with respect to every other such
	// sequence in the scan (the reflection step, candidate testing) when a
	// dynamic/single-use token parameter is involved — see
	// dynamic_params.go. The browser navigation inside Verify is what
	// actually spends the token, so the lock must cover it too, not just the
	// request build.
	var req *httpengine.Request
	var vres *verification.Result
	var verifyErr error
	withDynamicTokenLock(e.tokenMu, params, focus, func() {
		inj := &injection{param: focus, value: vj.Candidate.Value, extraQuery: vj.Candidate.ExtraQuery}
		if focusB != nil {
			inj.paramB, inj.valueB = focusB, vj.Candidate.ValueB
		}
		req, err = buildRequest(ep, refreshDynamicParams(ctx, e.engine, e.cfg.RequestTimeout, ep, params, focus), inj)
		if err != nil {
			return
		}
		tc.URL = req.URL
		if !canBrowserVerify(ep.Method, focus.Location) {
			return
		}

		var statePath string
		if sess, serr := e.store.Sessions().GetByScan(ctx, job.ScanID); serr == nil && sess != nil {
			statePath = sess.StatePath
		}

		in := verification.Input{
			ScanID: job.ScanID, VulnClass: domain.VulnReflectedXSS,
			InjectionPoint:   domain.InjectionPoint{ID: job.Target.InjectionPointID, ScanID: job.ScanID, EndpointID: job.Target.EndpointID},
			Candidate:        vj.Candidate,
			Marker:           vj.Marker,
			Method:           req.Method,
			URL:              req.URL,
			Location:         focus.Location,
			Scope:            e.scope,
			SessionStatePath: statePath,
			ProxyServer:      e.nextProxy(),
			// The browser gate's method policy follows the scan's own opt-in:
			// off by default, so a reflected GET candidate is verified in a
			// non-mutating browser; on only when the operator allowed
			// state-changing requests (POST candidates need it to replay).
			AllowStateChanging: e.cfg.AllowStateChanging,
			// Lab/staging TLS opt-in: the same explicit flag the scan's raw
			// HTTP engine uses, threaded into the verifying browser context.
			IgnoreHTTPSErrors: e.ignoreHTTPSErrors,
		}
		if (req.Method == "POST" || req.Method == "PUT" || req.Method == "PATCH") && focus.Location == domain.LocationForm {
			if vals, perr := url.ParseQuery(string(req.Body)); perr == nil {
				fv := make(map[string]string, len(vals))
				for k, v := range vals {
					if len(v) > 0 {
						fv[k] = v[0]
					}
				}
				in.FormValues = fv
			}
			if req.ContentType != "" {
				in.ContentType = req.ContentType
			}
		}
		if (req.Method == "POST" || req.Method == "PUT" || req.Method == "PATCH" || req.Method == "DELETE") && focus.Location == domain.LocationJSON {
			in.JSONBody = append([]byte(nil), req.Body...)
			in.ContentType = req.ContentType
			for name, value := range req.Headers {
				if strings.EqualFold(name, "Content-Type") {
					in.ContentType = value
					break
				}
			}
		}
		// Header/Cookie candidates don't show up in req.URL or req.Body —
		// the override must be carried separately so the verifying browser
		// context applies it BEFORE navigation (see verification.Input and
		// BrowserVerifier.Verify). A combined candidate's SECOND parameter
		// gets the identical treatment, independently of the first (either
		// half, or both, can be Header/Cookie).
		if reason := wireValueSkipReason(focus.Location, vj.Candidate.Value); reason != "" {
			return
		}
		if focusB != nil {
			if reason := wireValueSkipReason(focusB.Location, vj.Candidate.ValueB); reason != "" {
				return
			}
		}
		if e.userAgent != "" {
			in.ExtraHeaders = map[string]string{"User-Agent": e.userAgent}
		}
		switch focus.Location {
		case domain.LocationHeader:
			if in.ExtraHeaders == nil {
				in.ExtraHeaders = map[string]string{}
			}
			in.ExtraHeaders[focus.Name] = vj.Candidate.Value
		case domain.LocationCookie:
			in.ExtraCookies = []*http.Cookie{{Name: focus.Name, Value: vj.Candidate.Value}}
		}
		if focusB != nil {
			switch focusB.Location {
			case domain.LocationHeader:
				if in.ExtraHeaders == nil {
					in.ExtraHeaders = map[string]string{}
				}
				in.ExtraHeaders[focusB.Name] = vj.Candidate.ValueB
			case domain.LocationCookie:
				in.ExtraCookies = append(in.ExtraCookies, &http.Cookie{Name: focusB.Name, Value: vj.Candidate.ValueB})
			}
		}

		in.Limiter = e.limiter
		vres, verifyErr = e.verifier.Verify(ctx, in)
	})
	if err != nil {
		return verifyResult{outcome: domain.OutcomeError, permanent: true, err: err, note: note}
	}
	if !canBrowserVerify(ep.Method, focus.Location) {
		return verifyResult{skipped: true, note: note + ": browser verification supports GET/HEAD, POST/PUT/PATCH form, or bounded POST/PUT/PATCH/DELETE JSON document replay only in this phase"}
	}
	if reason := wireValueSkipReason(focus.Location, vj.Candidate.Value); reason != "" {
		return verifyResult{skipped: true, note: note + ": " + reason}
	}
	if focusB != nil {
		if reason := wireValueSkipReason(focusB.Location, vj.Candidate.ValueB); reason != "" {
			return verifyResult{skipped: true, note: note + ": " + reason}
		}
	}
	if verifyErr != nil {
		switch {
		case errors.Is(verifyErr, verification.ErrNotImplemented):
			return verifyResult{skipped: true, note: note + ": browser verification unavailable (no browser configured for this scan)"}
		case errors.Is(verifyErr, verification.ErrUnsupportedMethod):
			return verifyResult{skipped: true, note: note + ": request method or body representation is not supported for browser document replay"}
		case ctx.Err() != nil:
			return verifyResult{outcome: domain.OutcomeCancelled, err: ctx.Err(), note: note}
		case errors.Is(verifyErr, context.DeadlineExceeded) || isNetTimeout(verifyErr):
			return verifyResult{outcome: domain.OutcomeTimeout, err: verifyErr, note: note + " (timed out)"}
		default:
			return verifyResult{outcome: domain.OutcomeError, err: verifyErr, note: note + ": verification failed"}
		}
	}

	switch vres.Verdict {
	case domain.VerdictConfirmed:
		note += ": execution verified (" + string(vres.Report.Signal) + ")"
	case domain.VerdictRejected:
		note += ": reflection only (no execution signal observed)"
	default:
		note += ": verification inconclusive"
	}
	return verifyResult{outcome: domain.OutcomeSuccess, note: note, result: vres}
}

// suppressQueued cancels the still-queued XSS work for an injection point whose
// verdict is settled (a Confirmed finding): the remaining candidate payloads do
// not need to be sent and the remaining verifications do not need a browser.
//
// Only QUEUED jobs are touched — a leased/running job belongs to a worker that
// will finish on its own (its own pre-flight check makes it a no-op). JobVerify
// is XSS-only by construction; a JobTest is only cancelled when its payload is a
// non-combined candidate for this injection point, so IDOR, access-control,
// disclosure and DOM-XSS work is never collateral. Returns the number cancelled.
//
// A cancelled JobVerify deliberately leaves its Finding at VerdictPending: this
// point is already settled by the Confirmed candidate, but a different context
// at the same point could still be verified by an in-flight job, so the final
// verdict is not this function's call. When the scan itself completes without
// that happening, finalizePendingFindingsOnComplete (controller.go) records
// those leftovers as VerdictInconclusive — see its doc comment.
func (e *verifyExecutor) suppressQueued(ctx context.Context, scanID, paramID domain.ID) int {
	if e.queue == nil || paramID.Empty() {
		return 0
	}
	jobs, err := e.queue.Jobs(ctx, scanID)
	if err != nil {
		e.log.Warn("xss early stop: list jobs", "scan", scanID, "err", err)
		return 0
	}
	cancelled := 0
	for _, j := range jobs {
		if j.State != domain.JobQueued || j.Target.InjectionPointID != paramID {
			continue
		}
		switch j.Type {
		case domain.JobVerify:
		case domain.JobTest:
			cand, ok, perr := parseCandidateJob(j)
			if perr != nil || !ok || cand.Combined {
				continue
			}
		default:
			continue
		}
		if err := e.queue.Cancel(ctx, j.ID); err != nil {
			e.log.Warn("xss early stop: cancel queued job", "job", j.ID, "err", err)
			continue
		}
		cancelled++
	}
	if cancelled > 0 {
		e.log.Info("xss early stop: cancelled queued work for a confirmed parameter",
			"scan", scanID, "injection_point", paramID, "jobs", cancelled)
	}
	return cancelled
}

func isNetTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// finish persists the attempt's result: the TestCase, its evidence, and the
// Finding's promotion/rejection.
func (e *verifyExecutor) finish(ctx context.Context, job *domain.TestJob, tc *domain.TestCase, r verifyResult) {
	now := time.Now()
	tc.FinishedAt, tc.UpdatedAt = &now, now
	tc.Note = r.note

	vj, _ := parseVerifyJob(job) // already parsed successfully in run() for any non-permanent-parse-error path

	switch {
	case r.skipped:
		tc.Status = domain.TestCaseSkipped
	default:
		tc.Outcome = r.outcome
		switch r.outcome {
		case domain.OutcomeSuccess:
			tc.Status = domain.TestCaseCompleted
		case domain.OutcomeCancelled:
			tc.Status = domain.TestCaseCancelled
		default:
			tc.Status = domain.TestCaseFailed
		}
		if r.err != nil {
			tc.Error = truncate(r.err.Error(), 1024)
		}
	}

	var evidenceIDs []domain.ID
	if r.result != nil {
		// The report's DOMExcerpt and SignalText are page-derived free text
		// (a window of the rendered DOM and the browser's own error text). For
		// an authenticated or unknown-auth scan they are omitted from the
		// persisted report even when no evidence store is configured — the
		// verdict, the Signal enum and the finding correlation keep working
		// from the untouched in-memory Result. See evidence_privacy.go.
		report := r.result.Report
		if withhold, reason := scanUsesAuthenticatedSession(ctx, e.store, tc.ScanID); withhold {
			var redacted bool
			report, redacted = verificationReportForPersistence(report, withhold)
			if redacted {
				tc.Note += fmt.Sprintf(browserReportWithheldNote, reason,
					r.result.Report.DOMExcerpt != "", r.result.Report.SignalText != "")
			}
		}
		if detail, err := json.Marshal(report); err == nil {
			tc.Detail = detail
		} else {
			e.log.Warn("marshal verification report", "job", tc.JobID, "err", err)
		}
		if e.evidence != nil {
			var withheldNote string
			evidenceIDs, withheldNote = e.persistVerificationEvidence(ctx, tc.ScanID, tc.ID, r.result.Evidence)
			// The verdict, report and correlation above are unaffected; this
			// only records that the page-derived artifacts were withheld for
			// an authenticated scan (see evidence_privacy.go).
			tc.Note += withheldNote
		}
	}
	tc.EvidenceIDs = evidenceIDs

	if err := e.store.TestCases().Update(ctx, tc); err != nil {
		e.log.Error("persist verify test case result", "test_case", tc.ID, "job", tc.JobID, "err", err)
	}

	if !vj.FindingID.Empty() && r.result != nil {
		e.correlateVerification(ctx, vj.FindingID, vj.Candidate, vj.CandidateTestCaseID, r.result, tc.ID, evidenceIDs, tc.URL)
	}
	if r.result != nil && r.result.Verdict == domain.VerdictConfirmed {
		// The parameter's verdict is settled: nothing queued for this injection
		// point can change it, and every remaining verification would cost a
		// browser launch. Drop that work now instead of letting it start.
		e.suppressQueued(ctx, job.ScanID, job.Target.InjectionPointID)
	}
}

// persistVerificationEvidence stores the screenshot, rendered DOM, and browser
// log as evidence blobs, returning the IDs of whichever were captured. For an
// authenticated scan the raw artifacts are withheld and only a non-sensitive
// summary is stored — see evidence_privacy.go; the second return value is the
// TestCase note suffix describing that decision (empty for anonymous scans).
func (e *verifyExecutor) persistVerificationEvidence(ctx context.Context, scanID, tcID domain.ID, ev verification.ResultEvidence) ([]domain.ID, string) {
	return persistBrowserArtifacts(ctx, e.store, e.evidence, e.log, scanID, tcID,
		browserArtifacts{Screenshot: ev.Screenshot, DOMHTML: ev.DOMHTML, BrowserLog: ev.BrowserLog}, "")
}

func joinLines(lines []string) string {
	out := ""
	for _, l := range lines {
		out += l + "\n"
	}
	return out
}
