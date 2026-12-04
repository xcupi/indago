package scan

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/indago/indago/internal/detection"
	"github.com/indago/indago/internal/discovery"
	"github.com/indago/indago/internal/domain"
	"github.com/indago/indago/internal/evidence"
	"github.com/indago/indago/internal/httpengine"
	"github.com/indago/indago/internal/idor"
	"github.com/indago/indago/internal/queue"
	"github.com/indago/indago/internal/store"
	"github.com/indago/indago/internal/worker"
)

// ExecutorConfig tunes the test-job executor.
type ExecutorConfig struct {
	// RequestTimeout bounds one request (default 20s). Exceeding it is a TIMEOUT.
	RequestTimeout time.Duration
	// AllowStateChanging permits executing methods other than GET/HEAD/OPTIONS
	// (POST, PUT, PATCH, DELETE). Off by default: replaying discovered forms
	// against a live target can change its state, so it is an explicit opt-in.
	// Jobs for such endpoints are recorded as SKIPPED, not failed. The same flag
	// gates the GraphQL POST probes and the access-control POST/TRACE bypass
	// probes: without it those engines run their GET checks and record the
	// non-GET probes as skipped.
	AllowStateChanging bool
	// SkipWriteEndpoints keeps payload-bearing jobs away from endpoints that
	// look like writes even when AllowStateChanging is on. Set from
	// ScanConfig.SkipWriteEndpoints; off preserves legacy behavior.
	SkipWriteEndpoints bool
	// SkipDownloadEndpoints omits export/download routes from payload jobs:
	// they tend to stream a large file or stall a worker.
	SkipDownloadEndpoints bool
	// AllowPrivateOAST lets the SSRF engine use an OAST collaborator whose host
	// is a literal RFC 1918/ULA address — a local lab listener such as
	// 192.168.103.1:8751 for a target at 192.168.103.20. Off by default: a
	// canary there asks the target to request the operator's own LAN, which is
	// only acceptable when the operator says that LAN IS the lab. It never
	// relaxes anything else: loopback (127.0.0.0/8, ::1), link-local/instance
	// metadata (169.254.0.0/16), unspecified, multicast and CGNAT
	// (100.64.0.0/10) collaborator hosts stay refused, and the collaborator
	// poll URL rules are unchanged (see ssrfForbiddenCanaryHost).
	AllowPrivateOAST bool
	// OnBlock is called once when a request reports 429/503 backpressure or a
	// newly appearing CAPTCHA. The controller uses it to pause the scan rather
	// than continuing to spend requests into a block. A 403/406 filter
	// rejection is deliberately NOT reported here: that is the evidence the
	// bounded evasion pass is allowed to act on.
	OnBlock func(scanID domain.ID, reason string)
	// Authenticated marks a scan whose engine carries saved session cookies.
	// When such a request lands on a login page, OnAuthLost is called once so
	// the controller can stop the scan instead of testing anonymously.
	Authenticated bool
	// OnAuthLost is called once when an authenticated request is redirected to
	// a login page. A nil callback keeps the legacy behavior.
	OnAuthLost func(scanID domain.ID, reason string)
}

func (c ExecutorConfig) withDefaults() ExecutorConfig {
	if c.RequestTimeout <= 0 {
		c.RequestTimeout = 20 * time.Second
	}
	return c
}

// executor runs JobTest jobs: it resolves the job's endpoint, parameters, and
// injection point, executes the BASELINE request through the HTTP engine, and
// persists the result and request/response evidence.
//
// Boundaries:
//   - The engine it is given MUST enforce scope (the controller passes the
//     scan's scopedEngine). The executor never talks to the network any other way.
//   - It sends each parameter at its observed value. It performs no mutation, no
//     payload generation, and no vulnerability detection; a later phase attaches
//     those by deciding which parameter value to substitute.
type executor struct {
	store     store.Store
	engine    httpengine.Engine
	evidence  evidence.Store // nil: outcomes are recorded without evidence blobs
	queue     queue.Queue    // nil: candidate children are not enqueued (unit tests)
	cfg       ExecutorConfig
	log       *slog.Logger
	baselines *baselineCache // reuses a baseline across an endpoint's injection points
	blockOnce sync.Once      // reports the first backpressure/CAPTCHA to OnBlock
	authOnce  sync.Once      // reports the first lost session to OnAuthLost
	// findingsMu serializes Finding correlation (upsertPendingFinding) against
	// both other candidates in this executor AND verifyExecutor's
	// correlateVerification for the same scan — see newExecutor's doc. Never
	// nil (the constructor defaults it).
	findingsMu *sync.Mutex
	// tokenMu — see withDynamicTokenLock in dynamic_params.go. MUST be the
	// same mutex given to this scan's verifyExecutor (see defaultHandlers):
	// a dynamic (rotating/single-use) token is tied to the whole session, not
	// to this executor alone, so a candidate request here and a verification
	// navigation in verifyExecutor can race for the same token slot without
	// a lock shared across both. Never nil (the constructor defaults it).
	tokenMu *sync.Mutex
}

// newExecutor builds a test-job executor. findingsMu and tokenMu, when
// non-nil, MUST be the SAME mutexes given to this scan's verifyExecutor (see
// defaultHandlers): both enqueueVerification (here) and
// correlateVerification read-then-write Finding rows keyed by a correlation
// lookup, not a store-level unique constraint, so without a shared
// findingsMu, two candidates (or a candidate and a verification) racing on
// the same site can create a duplicate Finding or lose an update; without a
// shared tokenMu, a candidate request here and a verification navigation
// there can race for the same single-use session token (see
// dynamic_params.go). nil defaults to a fresh mutex for each, which is
// correct whenever a caller (e.g. a test exercising only this executor)
// never shares a scan with a separately-constructed verifyExecutor.
func newExecutor(st store.Store, eng httpengine.Engine, ev evidence.Store, q queue.Queue, cfg ExecutorConfig, log *slog.Logger, findingsMu *sync.Mutex, tokenMu *sync.Mutex) *executor {
	if findingsMu == nil {
		findingsMu = &sync.Mutex{}
	}
	if tokenMu == nil {
		tokenMu = &sync.Mutex{}
	}
	return &executor{store: st, engine: eng, evidence: ev, queue: q, cfg: cfg.withDefaults(), log: log, baselines: newBaselineCache(), findingsMu: findingsMu, tokenMu: tokenMu}
}

var _ worker.Handler = (*executor)(nil)

// Handle implements worker.Handler.
//
// Return value → job state: SUCCESS and SKIPPED return nil (job succeeds);
// CANCELLED returns the context error; TIMEOUT and transport ERROR return a
// retryable error (the queue retries with backoff up to MaxAttempts); permanent
// errors (out of scope, invalid request, unresolvable job) wrap
// worker.ErrPermanent so they are not retried.
func (e *executor) Handle(ctx context.Context, job *domain.TestJob) error {
	started := time.Now()
	tc := &domain.TestCase{
		ID:               domain.NewID(),
		ScanID:           job.ScanID,
		JobID:            job.ID,
		Attempt:          job.Attempts,
		InjectionPointID: job.Target.InjectionPointID,
		Status:           domain.TestCaseRunning,
		URL:              job.Target.URL, // refined to the exact URL sent once built
		StartedAt:        &started,
		CreatedAt:        started,
		UpdatedAt:        started,
	}
	if err := e.store.TestCases().Create(ctx, tc); err != nil {
		// Without a record we would send an unaccounted-for request. Retry later.
		return fmt.Errorf("persist test case: %w", err)
	}

	res := e.run(ctx, job, tc)
	if e.cfg.Authenticated {
		e.reportAuthLost(job.ScanID, tc.URL, res.resp)
	}
	if res.outcome == domain.OutcomeError && isOutOfScopeRedirectError(res.err) {
		res.skipped = true
		res.err = nil
		res.note = "request skipped: redirect target is outside the scan scope"
	}
	if res.outcome == domain.OutcomeError && isTLSRedirectMismatch(res.err) {
		res.skipped = true
		res.err = nil
		res.note = "request skipped: HTTP/HTTPS redirect points at a service that does not speak TLS on this port"
	}

	// The job context may already be canceled (that is the CANCELLED case), so the
	// final writes use a detached context with its own bound.
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	e.finish(wctx, tc, res)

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
		return res.err // TIMEOUT / transport ERROR: retry with backoff
	}
}

// result is the outcome of one execution attempt.
type result struct {
	outcome   domain.TestOutcome
	skipped   bool
	permanent bool
	err       error
	note      string
	req       *httpengine.CapturedRequest
	resp      *httpengine.Response
	duration  time.Duration

	// Reflection/detection extras (nil/empty for a plain baseline).
	vulnClass      domain.VulnClass
	detail         []byte      // engine-specific result (JSON) for TestCase.Detail
	sharedEvidence []domain.ID // already-persisted evidence to reference (e.g. baseline)

	// reflection is finalized in finish(), once the evidence IDs it must reference
	// exist; it is then marshaled into TestCase.Detail.
	reflection   *detection.ReflectionReport
	baselineReq  domain.ID
	baselineResp domain.ID

	// blockSuspected/blockBaselineStatus/blockMutatedStatus: see
	// possibleBlockNote. Set on a "not reflected" result whose status code
	// looks like a WAF/rate-limit/maintenance block rather than a clean
	// negative, so run() can record the diagnostic Finding described in
	// upsertBlockFinding (finding.go) — this is the ONLY consumer; the note
	// text alone (always set regardless) stays on the TestCase either way.
	blockSuspected      bool
	blockBaselineStatus int
	blockMutatedStatus  int

	// captchaSuspected/captchaLabel: see detection.CaptchaSuspected. Set when
	// a CAPTCHA/bot-challenge page newly appears for the mutated/candidate
	// request (not present on the baseline) — detect-only, never attempted
	// to solve or bypass (AGENTS.md §2.2). run() calls recordCaptchaFinding
	// (verify.go) for this, same pattern as blockSuspected above; the two
	// are independent signals and can both be set on the same result.
	captchaSuspected bool
	captchaLabel     string
}

func (e *executor) run(ctx context.Context, job *domain.TestJob, tc *domain.TestCase) result {
	ep, params, focus, err := e.resolve(ctx, job)
	if err != nil {
		return result{outcome: domain.OutcomeError, permanent: true, err: err}
	}
	tc.Method, tc.URL = string(ep.Method), ep.URL

	cand, hasCand, err := parseCandidateJob(job)
	if err != nil {
		return result{outcome: domain.OutcomeError, permanent: true, err: err, vulnClass: domain.VulnReflectedXSS}
	}

	kind := "baseline"
	switch {
	case hasCand:
		kind = fmt.Sprintf("candidate %s/%s; parameter %s (%s)", cand.Source, cand.Category, focus.Name, focus.Location)
	case focus != nil:
		kind = fmt.Sprintf("reflection; parameter %s (%s)", focus.Name, focus.Location)
	}
	// Write-endpoint safeguard applies BEFORE the broader state-changing
	// opt-in: even with AllowStateChanging on (needed for role-write/IDOR
	// probes), a reflected-XSS payload must not mutate a record just because
	// the crawler found a store/update form. Explicit scan opt-out only.
	if e.cfg.SkipWriteEndpoints && isWriteLikeEndpoint(ep, params) {
		return result{skipped: true, note: fmt.Sprintf("%s skipped: write-like endpoint %s %s is disabled by skip_write_endpoints", kind, ep.Method, endpointLabel(ep.URL))}
	}
	if e.cfg.SkipDownloadEndpoints && isDownloadLikeEndpoint(ep) {
		return result{skipped: true, note: fmt.Sprintf("%s skipped: export/download endpoint %s %s is disabled by skip_download_endpoints", kind, ep.Method, endpointLabel(ep.URL))}
	}
	// State-changing safeguard applies to baseline, reflection, AND candidate jobs:
	// a candidate breakout is never sent to a state-changing endpoint unless the
	// operator opted in.
	if !e.cfg.AllowStateChanging && !isSafeMethod(ep.Method) {
		return result{skipped: true, note: fmt.Sprintf("%s skipped: %s is state-changing and AllowStateChanging is off", kind, ep.Method)}
	}
	// The raw-query append probe is ONE extra request per endpoint, and in AUTO
	// mode it exists only for pages that need their own query before they
	// reflect anything. Once a canonical parameter at this endpoint has
	// reflected, the probe has nothing left to find, so do not spend it.
	if note, covered := e.rawQueryAppendCovered(ctx, job, ep, focus); covered {
		return result{skipped: true, note: kind + " skipped: " + note}
	}

	switch {
	case hasCand:
		// A candidate job needs its injection point to resolve a focus parameter.
		if focus == nil {
			return result{outcome: domain.OutcomeError, permanent: true, err: errors.New("candidate job has no injection point"), vulnClass: domain.VulnReflectedXSS}
		}
		// One confirmed payload is enough: a parameter that already carries a
		// Confirmed XSS finding does not need its remaining candidates sent.
		// Verification runs after the candidate, so this stops the rest of the
		// plan as soon as the browser proof lands - no request is spent looking
		// for a second way into the same parameter.
		if e.parameterConfirmed(ctx, job.ScanID, focus.ID) {
			return result{skipped: true, note: kind + " skipped: this parameter already has a confirmed XSS finding"}
		}
		res := e.runCandidate(ctx, tc, ep, params, focus, cand)
		// A candidate that reflected is always correlated into a PENDING finding
		// — confirmed or rejected only by real browser verification, never by
		// this HTTP-only result. enqueueVerification itself decides whether a
		// browser-verify job can even be enqueued (browser navigation carries no
		// request body, so a POST/body-carrying candidate's finding stays
		// Pending — see docs/scan-orchestration.md).
		if res.reflection != nil && res.reflection.Reflected && !res.blockSuspected && !res.captchaSuspected {
			e.enqueueVerification(ctx, job, ep, cand, focus, tc.ID)
		}
		// Independent of reflection: a throttle/maintenance page can echo the
		// marker, and the escalation gate still needs the recorded signal.
		if res.blockSuspected {
			e.recordBlockFinding(ctx, job, ep, focus, res.blockBaselineStatus, res.blockMutatedStatus, tc.ID)
			if throttleSignal(res.blockBaselineStatus, res.blockMutatedStatus) {
				e.reportBlock(job.ScanID, fmt.Sprintf("target answered HTTP %d/%d during candidate testing; scan paused instead of spending more requests", res.blockBaselineStatus, res.blockMutatedStatus))
			}
		}
		if res.captchaSuspected {
			e.recordCaptchaFinding(ctx, job, ep, focus, res.captchaLabel, tc.ID)
			e.reportBlock(job.ScanID, formatCaptchaPauseReason(res.captchaLabel))
		}
		return res
	case focus != nil:
		res := e.runReflection(ctx, tc, ep, params, focus)
		// Enqueue one child test job per planned candidate, before this (parent)
		// job completes, so scan completion waits for them. Candidate jobs do not
		// re-plan, so this does not recurse.
		if res.reflection != nil && res.reflection.Plan != nil && !res.blockSuspected && !res.captchaSuspected {
			e.enqueueCandidates(ctx, job, res.reflection.Plan)
		}
		if res.blockSuspected {
			e.recordBlockFinding(ctx, job, ep, focus, res.blockBaselineStatus, res.blockMutatedStatus, tc.ID)
			if throttleSignal(res.blockBaselineStatus, res.blockMutatedStatus) {
				e.reportBlock(job.ScanID, fmt.Sprintf("target answered HTTP %d/%d during candidate testing; scan paused instead of spending more requests", res.blockBaselineStatus, res.blockMutatedStatus))
			}
		}
		if res.captchaSuspected {
			e.recordCaptchaFinding(ctx, job, ep, focus, res.captchaLabel, tc.ID)
			e.reportBlock(job.ScanID, formatCaptchaPauseReason(res.captchaLabel))
		}
		return res
	default:
		return e.runBaselineOnly(ctx, tc, ep, params)
	}
}

// formatCaptchaPauseReason builds the pause reason for a CAPTCHA signal without
// doubling the word when the detector's label already says "challenge"
// (e.g. "Cloudflare challenge" must not become "... challenge challenge").
func formatCaptchaPauseReason(label string) string {
	label = strings.TrimSpace(label)
	switch {
	case label == "":
		return "CAPTCHA challenge appeared during candidate testing; scan paused"
	case strings.Contains(strings.ToLower(label), "challenge"):
		return fmt.Sprintf("%s appeared during candidate testing; scan paused", label)
	default:
		return fmt.Sprintf("%s challenge appeared during candidate testing; scan paused", label)
	}
}

// reportBlock asks the controller to pause the scan on the first live
// backpressure/CAPTCHA signal. It is one-shot per executor; repeated findings
// are still recorded, but they must not cause repeated pause attempts.
func (e *executor) reportBlock(scanID domain.ID, reason string) {
	if e.cfg.OnBlock == nil {
		return
	}
	e.blockOnce.Do(func() { e.cfg.OnBlock(scanID, reason) })
}

// reportAuthLost recognizes an authenticated request that ended on the
// target's login page. A password form is the signal; a redirect chain alone
// can be a normal public navigation, so the body is checked as well.
//
// probeURL is the URL this probe itself requested, NOT resp.Request: the
// scope-enforcing engine follows redirects hop by hop, so resp.Request (and
// resp.FinalURL) describe the LAST hop. Using the last hop here would treat
// every "protected page redirects to /login" — the exact signal this detector
// exists for — as a probe that deliberately targeted the login endpoint, and
// silently suppress it.
func (e *executor) reportAuthLost(scanID domain.ID, probeURL string, resp *httpengine.Response) {
	if e.cfg.OnAuthLost == nil || resp == nil {
		return
	}
	// If the probe itself targeted a login endpoint (e.g. testing GET/POST
	// /login), receiving the login page is expected, not session expiration.
	if isLoginPath(probeURL) {
		return
	}
	if !looksLikeLoginResponse(resp) {
		return
	}
	e.authOnce.Do(func() {
		e.cfg.OnAuthLost(scanID, "authenticated request landed on the target login page; session appears expired")
	})
}

func isLoginPath(rawURL string) bool {
	if rawURL == "" {
		return false
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	p := strings.ToLower(strings.TrimSuffix(u.Path, "/"))
	return p == "/login" || p == "/signin" || p == "/sign-in" || strings.HasSuffix(p, "/login") || strings.HasSuffix(p, "/signin")
}

func looksLikeLoginResponse(resp *httpengine.Response) bool {
	if resp == nil || resp.FinalURL == "" {
		return false
	}
	if !isLoginPath(resp.FinalURL) {
		return false
	}
	return idor.LooksLikeLoginPage(resp.Body)
}

// rawQueryAppendCovered reports whether this job is the AUTO-mode raw-query
// APPEND probe and the endpoint already has a CONFIRMED reflected-XSS finding.
// In that case the probe is skipped before any request is built: the endpoint is
// already solved, so another blob probe cannot add a finding.
//
// The gate is deliberately about the OUTCOME, not about reflection. A canonical
// probe that merely reflected proves nothing: it can still end Rejected when the
// browser sees no execution signal, and the append shape reaches a different
// sink (a canonical link href, a 404/error page echoing the whole query) with
// different characters. Skipping on "a parameter reflected" would throw away
// exactly the case this shape exists for — measured on the canonical-link lab,
// where the search term does reflect while the raw-query shape is what lands in
// the href. In bug-bounty terms the trade is clear: one extra GET per endpoint
// is noise next to the 8-16 candidate requests one injection point already
// costs, while a lost finding is the whole point of the scan.
//
// Scope: only the append shape, only in AUTO mode. An explicit
// -raw-query=always scan keeps sending it (the operator asked for the blob
// probe), and the no-query shapes (bare/named) are the only injection point a
// parameter-less endpoint has.
//
// The gate fails open (sends) on any store error, which is the safe direction
// for coverage.
func (e *executor) rawQueryAppendCovered(ctx context.Context, job *domain.TestJob, ep *domain.Endpoint, focus *domain.Parameter) (string, bool) {
	if focus == nil || focus.Location != domain.LocationRawQuery || !discovery.RawQueryAppendsToExisting(focus.Name) {
		return "", false
	}
	sc, err := e.store.Scans().Get(ctx, job.ScanID)
	if err != nil {
		return "", false
	}
	mode, err := discovery.ParseRawQueryMode(sc.Config.RawQueryInjection)
	if err != nil || mode != discovery.RawQueryAuto {
		return "", false
	}
	findings, err := e.store.Findings().ListByScan(ctx, job.ScanID)
	if err != nil {
		return "", false
	}
	for _, f := range findings {
		if f == nil || f.EndpointID != ep.ID || f.VulnClass != domain.VulnReflectedXSS {
			continue
		}
		if f.Verdict != domain.VerdictConfirmed {
			continue
		}
		return "this endpoint already has a confirmed reflected-XSS finding, so the append probe cannot add one", true
	}
	return "", false
}

// runBaselineOnly executes an endpoint-level job: a single baseline request with
// every parameter at its observed value (no marker, no detection).
func (e *executor) runBaselineOnly(ctx context.Context, tc *domain.TestCase, ep *domain.Endpoint, params []*domain.Parameter) result {
	req, err := buildRequest(ep, params, nil)
	if err != nil {
		return result{outcome: domain.OutcomeError, permanent: true, err: err, note: "baseline"}
	}
	tc.URL = req.URL
	resp, outcome, err, dur := e.send(ctx, req)
	return result{
		outcome:   outcome,
		permanent: outcome == domain.OutcomeError && isPermanentRequestError(err),
		err:       err,
		note:      "baseline",
		req:       capturedFrom(req, resp),
		resp:      resp,
		duration:  dur,
	}
}

// send executes one request with the per-request timeout and classifies the
// execution outcome. It never classifies reflection; that is the caller's job.
func (e *executor) send(ctx context.Context, req *httpengine.Request) (*httpengine.Response, domain.TestOutcome, error, time.Duration) {
	if err := ctx.Err(); err != nil {
		return nil, domain.OutcomeCancelled, err, 0 // already canceled: send nothing
	}
	// The timeout travels WITH the request (applied inside Do): the engine may
	// hold this request for a rate-limit permit first, and that wait is not
	// network time and must not be reported as a TIMEOUT.
	timed := *req
	timed.Timeout = e.cfg.RequestTimeout
	t0 := time.Now()
	resp, err := e.engine.Do(ctx, &timed)
	dur := time.Since(t0)
	switch {
	case err == nil:
		return resp, domain.OutcomeSuccess, nil, resp.Duration
	case ctx.Err() != nil:
		// The JOB's context ended (scan cancel / shutdown), not our own timeout.
		return nil, domain.OutcomeCancelled, ctx.Err(), dur
	case isTimeout(err):
		return nil, domain.OutcomeTimeout, err, dur
	default:
		return nil, domain.OutcomeError, err, dur
	}
}

// resolve loads the job's endpoint, the endpoint's parameters, and (for an
// injection-point job) the focused parameter. It verifies everything belongs to
// the job's scan. Shared with the verify-job handler (verify.go).
func (e *executor) resolve(ctx context.Context, job *domain.TestJob) (*domain.Endpoint, []*domain.Parameter, *domain.Parameter, error) {
	return resolveJobTarget(ctx, e.store, job)
}

// resolveJobTarget is the free-function form of resolve, shared by the test-job
// executor and the browser-verify handler so both resolve a job's target
// identically.
func resolveJobTarget(ctx context.Context, st store.Store, job *domain.TestJob) (*domain.Endpoint, []*domain.Parameter, *domain.Parameter, error) {
	endpointID := job.Target.EndpointID
	var focus *domain.Parameter

	if ipID := job.Target.InjectionPointID; !ipID.Empty() {
		ip, err := st.InjectionPoints().Get(ctx, ipID)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("resolve injection point %s: %w", ipID, err)
		}
		if ip.ScanID != job.ScanID {
			return nil, nil, nil, fmt.Errorf("injection point %s belongs to another scan", ipID)
		}
		if endpointID.Empty() {
			endpointID = ip.EndpointID
		} else if endpointID != ip.EndpointID {
			return nil, nil, nil, fmt.Errorf("injection point %s does not belong to endpoint %s", ipID, endpointID)
		}
		if focus, err = st.Parameters().Get(ctx, ip.ParameterID); err != nil {
			return nil, nil, nil, fmt.Errorf("resolve parameter %s: %w", ip.ParameterID, err)
		}
	}
	if endpointID.Empty() {
		return nil, nil, nil, errors.New("job has neither an endpoint nor an injection point")
	}

	ep, err := st.Endpoints().Get(ctx, endpointID)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("resolve endpoint %s: %w", endpointID, err)
	}
	if ep.ScanID != job.ScanID {
		return nil, nil, nil, fmt.Errorf("endpoint %s belongs to another scan", endpointID)
	}
	params, err := st.Parameters().ListByEndpoint(ctx, endpointID)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("list parameters: %w", err)
	}
	return ep, paramsForFocus(params, focus), focus, nil
}

// paramsForFocus narrows an endpoint's parameters to the ones a request aimed
// at focus may carry.
//
// A page can hold several <form> elements posting to the SAME action — bWAPP's
// /commandi.php has three, one per tool on the page — so an endpoint's
// parameters are not one interchangeable pool. Discovery records which form
// each field came from (domain.Parameter.FormGroup), and one form submission
// can only ever carry one form's fields: sending another form's fields, its
// submit button in particular, makes the target run the WRONG handler (the
// three bWAPP submits together always select the first form and answer with a
// redirect), which silently masks the behaviour of the form actually under
// test.
//
// So a parameter with a form group only travels with its own group. Parameters
// without a group (query string, JSON body, header, cookie, path) belong to
// the endpoint as a whole and are always kept; a focus without a group (every
// non-form parameter) keeps the full list, exactly as before.
func paramsForFocus(params []*domain.Parameter, focus *domain.Parameter) []*domain.Parameter {
	if focus == nil || focus.FormGroup == "" {
		return params
	}
	out := make([]*domain.Parameter, 0, len(params))
	for _, p := range params {
		if p == nil {
			continue
		}
		if p.FormGroup != "" && p.FormGroup != focus.FormGroup {
			continue
		}
		out = append(out, p)
	}
	return out
}

// finish persists the attempt's result and its request/response evidence.
// isOutOfScopeRedirectError recognizes a redirect hop that left scope. The
// initial request for an out-of-scope endpoint is still a hard error (existing
// callers and tests rely on that); only a redirect from an in-scope request is
// a coverage boundary.
func isOutOfScopeRedirectError(err error) bool {
	return err != nil && errors.Is(err, ErrOutOfScopeRedirect)
}

// isTLSRedirectMismatch recognizes a real-world redirect that lands on an
// HTTPS URL where the service is still speaking plain HTTP (or vice versa).
// The target is not vulnerable to the tested class in that state; retrying the
// same request only burns attempts and turns a coverage gap into a dead job.
func isTLSRedirectMismatch(err error) bool {
	if err == nil {
		return false
	}
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "http response to https client") ||
		strings.Contains(s, "server gave http response to https client") ||
		(strings.Contains(s, "tls") && strings.Contains(s, "handshake"))
}

func (e *executor) finish(ctx context.Context, tc *domain.TestCase, r result) {
	now := time.Now()
	tc.FinishedAt, tc.UpdatedAt = &now, now
	tc.Note = r.note
	tc.DurationMS = r.duration.Milliseconds()
	if r.resp != nil {
		tc.HTTPStatus = r.resp.Status
	}

	switch {
	case r.skipped:
		tc.Status = domain.TestCaseSkipped
		tc.DurationMS = 0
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

	if r.vulnClass != "" {
		tc.VulnClass = r.vulnClass
	}
	tc.Detail = r.detail

	ids := append([]domain.ID(nil), r.sharedEvidence...) // e.g. shared baseline evidence
	var own []domain.ID                                  // this attempt's request[, response]
	if !r.skipped && e.evidence != nil && r.req != nil {
		var err error
		own, err = e.persistEvidence(ctx, tc, r)
		ids = append(ids, own...)
		if err != nil {
			// The request already happened; keep its outcome but flag the gap so
			// the record is not mistaken for complete evidence.
			tc.Note = strings.TrimSpace(tc.Note + " | evidence incomplete: " + truncate(err.Error(), 200))
			e.log.Warn("persist evidence", "job", tc.JobID, "err", err)
		}
	}
	tc.EvidenceIDs = ids

	if r.reflection != nil {
		e.finalizeReflection(tc, r, own)
	}

	if err := e.store.TestCases().Update(ctx, tc); err != nil {
		e.log.Error("persist test case result", "test_case", tc.ID, "job", tc.JobID, "err", err)
	}
}

// persistEvidence stores the request (always) and response (when received) as
// evidence blobs and rows, returning their IDs.
func (e *executor) persistEvidence(ctx context.Context, tc *domain.TestCase, r result) ([]domain.ID, error) {
	var ids []domain.ID
	id, err := e.putEvidence(ctx, tc.ScanID, domain.EvidenceRequest, dumpRequest(r.req), "test_case="+string(tc.ID)+" request")
	if err != nil {
		return ids, err
	}
	ids = append(ids, id)
	if r.resp != nil {
		note := "test_case=" + string(tc.ID) + " response"
		if r.resp.Truncated {
			note += " (body truncated at the engine's size cap)"
		}
		id, err := e.putEvidence(ctx, tc.ScanID, domain.EvidenceResponse, dumpResponse(r.resp), note)
		if err != nil {
			return ids, err
		}
		ids = append(ids, id)
	}
	return ids, nil
}

// putEvidence writes one HTTP-message evidence blob + row and returns its ID.
func (e *executor) putEvidence(ctx context.Context, scanID domain.ID, kind domain.EvidenceKind, data []byte, note string) (domain.ID, error) {
	return putEvidenceBlob(ctx, e.store, e.evidence, scanID, kind, ".http", "message/http", data, note)
}

// putEvidenceBlob writes one evidence blob + row and returns its ID. Shared by
// the test-job executor (HTTP message evidence) and the browser-verify handler
// (screenshot/DOM/browser-log evidence), which differ only in extension/media
// type.
func putEvidenceBlob(ctx context.Context, st store.Store, ev evidence.Store, scanID domain.ID, kind domain.EvidenceKind, ext, mediaType string, data []byte, note string) (domain.ID, error) {
	ref, err := ev.Put(scanID, kind, ext, data)
	if err != nil {
		return "", err
	}
	row := &domain.Evidence{
		ID: domain.NewID(), ScanID: scanID, Kind: kind, MediaType: mediaType,
		BlobPath: ref.BlobPath, Size: ref.Size, SHA256: ref.SHA256,
		Note: note, CreatedAt: time.Now(),
	}
	if err := st.Evidence().Create(ctx, row); err != nil {
		return "", err
	}
	return row.ID, nil
}

// persistHTTPExchange stores one request/response pair as evidence for a probe
// that has no TestCase of its own yet, redacting cookie values the way the
// test-job executor does. It is the shared form of the per-engine
// "persistEvidence" helpers: a response without a captured request is skipped,
// because the request half is what makes the pair reproducible.
func persistHTTPExchange(ctx context.Context, st store.Store, ev evidence.Store, scanID domain.ID, resp *httpengine.Response, role string) ([]domain.ID, error) {
	if ev == nil || resp == nil || resp.Request == nil {
		return nil, nil
	}
	var ids []domain.ID
	captured := *resp.Request
	captured.Headers = resp.Request.Headers.Clone()
	if redactRequestCookieValues(captured.Headers) {
		role += " (cookie values redacted)"
	}
	reqID, err := putEvidenceBlob(ctx, st, ev, scanID, domain.EvidenceRequest, ".http", "message/http", dumpRequest(&captured), role+" request")
	if err != nil {
		return ids, err
	}
	ids = append(ids, reqID)
	recorded := *resp
	recorded.Headers = resp.Headers.Clone()
	note := role + " response"
	if redactSetCookieValues(recorded.Headers) {
		note += " (cookie values redacted)"
	}
	respID, err := putEvidenceBlob(ctx, st, ev, scanID, domain.EvidenceResponse, ".http", "message/http", dumpResponse(&recorded), note)
	if err != nil {
		return ids, err
	}
	ids = append(ids, respID)
	return ids, nil
}

// ---------------------------------------------------------------------------
// request construction
// ---------------------------------------------------------------------------

// observedJSONContentType preserves an observed JSON media type only when it is
// valid JSON (application/json or a +json subtype); otherwise it uses the
// standard application/json fallback.
func observedJSONContentType(raw string) string {
	mediaType, _, err := mime.ParseMediaType(raw)
	if err != nil {
		return "application/json"
	}
	mediaType = strings.ToLower(mediaType)
	if mediaType == "application/json" || strings.HasSuffix(mediaType, "+json") {
		return raw
	}
	return "application/json"
}

// buildRequest builds the baseline request for an endpoint: its URL with every
// known query parameter present at its observed value, and — for body-carrying
// methods — a form or JSON body of the known form/JSON parameters at their
// observed values. Parameters are ordered deterministically so the same job
// always produces the same bytes.
func buildRequest(ep *domain.Endpoint, params []*domain.Parameter, inj *injection) (*httpengine.Request, error) {
	u, err := url.Parse(ep.URL)
	if err != nil {
		return nil, fmt.Errorf("endpoint URL %q: %w", ep.URL, err)
	}

	sorted := append([]*domain.Parameter(nil), params...)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].Name != sorted[j].Name {
			return sorted[i].Name < sorted[j].Name
		}
		return sorted[i].Location < sorted[j].Location
	})

	q := u.Query()
	form := url.Values{}
	jsonBody := map[string]json.RawMessage{}
	jsonVars := map[string]json.RawMessage{}
	var headerOverride map[string]string
	var cookieOverride []*http.Cookie
	// rawQuery/hasRawQuery carry a raw query-string injection (LocationRawQuery):
	// the ENTIRE query string is replaced by the pseudo-parameter's shape plus
	// its encoded payload, instead of q carrying name=value pairs. It is applied
	// after the loop so a raw-query injection deterministically wins over any
	// named parameter, regardless of iteration order.
	var rawQuery string
	var hasRawQuery bool
	for _, p := range sorted {
		val := p.Example
		injectedA := inj != nil && inj.param != nil && p.ID == inj.param.ID
		injectedB := inj != nil && inj.paramB != nil && p.ID == inj.paramB.ID
		injected := injectedA || injectedB
		switch {
		case injectedA:
			val = inj.value // the marker goes ONLY into the selected injection point
		case injectedB:
			val = inj.valueB // the SECOND override, for a combined (multi-parameter) candidate
		}
		switch p.Location {
		case domain.LocationQuery:
			switch {
			case injected:
				q.Set(p.Name, val) // override the observed value with the marker
			case isDynamicTokenName(p.Name) && val != "":
				// A rotating anti-CSRF value. refreshDynamicParams put the
				// server's CURRENT token in Example, so it must replace a stale
				// copy the endpoint URL still carries; keeping the URL's copy
				// sends a rejected token and the request never reaches the code
				// under test. If the refresh failed, Example is the discovery-time
				// value, exactly as stale as the URL's, so nothing is lost. An empty
				// value (a hidden field a script fills in later) never erases a
				// token the URL already carries.
				q.Set(p.Name, val)
			case !q.Has(p.Name): // a value already in the URL is the observed one
				q.Set(p.Name, val)
			}
		case domain.LocationForm:
			form.Set(p.Name, val)
		case domain.LocationJSON:
			var raw json.RawMessage
			if !injected && (p.Source == domain.SourceBrowserNetwork || strings.HasPrefix(p.FormGroup, "gql:")) && json.Valid([]byte(p.Example)) {
				// Network discovery and GraphQL introspection store typed JSON
				// literals in Example so non-focused fields keep their original type/shape.
				raw = json.RawMessage(p.Example)
			} else {
				var err error
				raw, err = json.Marshal(val)
				if err != nil {
					return nil, err
				}
			}
			if varName, ok := strings.CutPrefix(p.Name, "variables."); ok && varName != "" {
				jsonVars[varName] = raw
			} else {
				jsonBody[p.Name] = raw
			}
		case domain.LocationHeader:
			// Only the mutated/candidate request overrides a header — the
			// baseline must never disturb any header the scan relies on
			// (auth headers, the session cookie header, the engine's own
			// default User-Agent), so a non-injected Header parameter is a
			// no-op here.
			if injected {
				if headerOverride == nil {
					headerOverride = make(map[string]string, 1)
				}
				headerOverride[p.Name] = val
			}
		case domain.LocationCookie:
			// Same principle as Header: the scan's own session cookies are
			// already carried by scopedEngine.WithSessionCookies on every
			// request, so only the injected cookie needs an explicit
			// override here — appended as its own Cookie, never replacing
			// or removing any other cookie the request carries.
			if injected {
				cookieOverride = append(cookieOverride, &http.Cookie{Name: p.Name, Value: val})
			}
		case domain.LocationPath:
			// The baseline path segment is already correct in ep.URL; only
			// the injected candidate rewrites that ONE segment.
			if injected {
				if idx, ok := discovery.ParsePathSegmentParamName(p.Name); ok {
					segs := discovery.PathSegments(u.Path)
					if idx >= 0 && idx < len(segs) {
						segs[idx] = val
						u.Path = discovery.JoinPathSegments(segs)
						u.RawPath = "" // let url.URL re-derive the encoded form
					}
				}
			}
		case domain.LocationRawQuery:
			// The whole query string is the injection point. The reserved
			// pseudo-parameter name selects the shape (bare "?<payload>" or
			// named "?x=<payload>"); the payload is encoded exactly like a
			// named value, so the server sees the same bytes. A non-injected
			// raw-query parameter is a no-op, which keeps every baseline and
			// every named-parameter request byte-identical.
			if injected {
				// The endpoint's own query string is the base for the append
				// shape; captured here, before any override replaces it.
				if rs, ok := discovery.RawQueryQueryString(p.Name, val, u.RawQuery); ok {
					rawQuery, hasRawQuery = rs, true
				}
			}
		}
	}
	if hasRawQuery {
		u.RawQuery = rawQuery
	} else {
		if inj != nil && inj.extraQuery != "" {
			// A surface that is not a discovered parameter (the CSP
			// report-uri's own query): appended AFTER q.Encode() so its bytes
			// reach the server exactly as the candidate recorded them, without
			// being re-encoded.
			if base := q.Encode(); base != "" {
				u.RawQuery = base + "&" + inj.extraQuery
			} else {
				u.RawQuery = inj.extraQuery
			}
		} else {
			u.RawQuery = q.Encode()
		}
	}

	req := &httpengine.Request{Method: string(ep.Method), URL: u.String()}
	if len(headerOverride) > 0 {
		req.Headers = headerOverride
	}
	if len(cookieOverride) > 0 {
		req.Cookies = cookieOverride
	}
	if !hasBody(ep.Method) {
		return req, nil
	}
	switch {
	case len(form) > 0:
		req.Body = []byte(form.Encode())
		req.ContentType = "application/x-www-form-urlencoded"
	case len(jsonBody) > 0 || len(jsonVars) > 0:
		if len(jsonVars) > 0 {
			rawVars, err := json.Marshal(jsonVars)
			if err != nil {
				return nil, err
			}
			jsonBody["variables"] = rawVars
		}
		b, err := json.Marshal(jsonBody) // map keys are marshaled sorted
		if err != nil {
			return nil, err
		}
		req.Body = b
		req.ContentType = observedJSONContentType(ep.ContentType)
	}
	return req, nil
}

// isDownloadLikeEndpoint identifies export/download routes that commonly
// stream a large body or hold the connection open. They are not injection
// points for reflected/DOM XSS and can stall a worker until its timeout.
func isDownloadLikeEndpoint(ep *domain.Endpoint) bool {
	if ep == nil {
		return false
	}
	u, err := url.Parse(ep.URL)
	if err != nil {
		return false
	}
	path := strings.ToLower(strings.TrimSuffix(u.Path, "/"))
	for _, seg := range strings.Split(strings.Trim(path, "/"), "/") {
		if seg == "export" || seg == "download" || strings.HasPrefix(seg, "export_") || strings.HasPrefix(seg, "download_") {
			return true
		}
	}
	switch strings.ToLower(filepath.Ext(path)) {
	case ".csv", ".xls", ".xlsx", ".pdf", ".zip", ".doc", ".docx":
		return true
	}
	q := strings.ToLower(u.RawQuery)
	return strings.Contains(q, "download=") || strings.Contains(q, "export=")
}

// isWriteLikeEndpoint conservatively identifies endpoints that can change
// server state even when the HTTP method looks safe. Laravel-style forms often
// spoof PUT/PATCH/DELETE through a `_method` field, and some applications
// expose state changes as GET routes (`store_x`, `update_x`, `delete_x`).
// This is deliberately broader than isSafeMethod: it protects a scan from
// creating records while still allowing ordinary GET/query pages through.
func isWriteLikeEndpoint(ep *domain.Endpoint, params []*domain.Parameter) bool {
	if ep == nil {
		return false
	}
	switch ep.Method {
	case domain.MethodPOST, domain.MethodPUT, domain.MethodPATCH, domain.MethodDELETE:
		return true
	}
	for _, p := range params {
		if p != nil && strings.EqualFold(strings.TrimSpace(p.Name), "_method") {
			return true
		}
	}
	u, err := url.Parse(ep.URL)
	if err != nil {
		return true // unparseable target: fail closed for a payload-bearing job
	}
	for _, seg := range strings.Split(strings.ToLower(strings.Trim(u.Path, "/")), "/") {
		for _, verb := range []string{"store", "update", "delete", "create", "upload", "remove", "save", "submit", "approve", "reject", "insert", "process", "transfer", "checkout", "register", "password", "role"} {
			if strings.HasPrefix(seg, verb) {
				return true
			}
		}
	}
	return false
}

func isSafeMethod(m domain.HTTPMethod) bool {
	switch m {
	case domain.MethodGET, domain.MethodHEAD, domain.MethodOPTIONS, "":
		return true
	default:
		return false
	}
}

// canBrowserVerify reports whether method+location has an in-scope browser
// document replay: ordinary GET/HEAD, POST/PUT/PATCH form-urlencoded, or bounded
// POST/PUT/PATCH/DELETE JSON.
func canBrowserVerify(method domain.HTTPMethod, loc domain.ParamLocation) bool {
	switch method {
	case domain.MethodGET, domain.MethodHEAD, "":
		return true
	case domain.MethodPOST, domain.MethodPUT, domain.MethodPATCH:
		return loc == domain.LocationForm || loc == domain.LocationJSON
	case domain.MethodDELETE:
		return loc == domain.LocationJSON
	default:
		return false
	}
}

func hasBody(m domain.HTTPMethod) bool {
	switch m {
	case domain.MethodPOST, domain.MethodPUT, domain.MethodPATCH, domain.MethodDELETE:
		return true
	default:
		return false
	}
}

// possibleBlockNote flags a status-code signal between the baseline (unmodified)
// request and a mutated/candidate request. Two different facts produce a note:
//
//   - 429/503 on EITHER request. The target asked for less traffic at this
//     point — backpressure or downtime, not a judgement on the payload — so the
//     automatic fallback must skip it. This is checked first, independently of
//     reflection (a throttle page can echo the probe) and independently of
//     which side throttled: a throttled baseline hides whatever the mutation
//     would have shown, and a 429 after a 404 baseline is the same request to
//     slow down. AGENTS.md §2.2 says "any point where the target answered
//     429/503".
//   - 403 after a healthy baseline. That is a filter rejecting the payload —
//     exactly what the bounded fallback exists for — so it stays eligible and
//     only gets a diagnostic note.
//
// This signal itself is diagnostic only: it sends no retry and never attempts
// to solve/bypass a CAPTCHA. The bool return tells the caller whether to record
// a diagnostic Finding (see result.blockSuspected / upsertBlockFinding in
// finding.go); without it the signal only reached a raw TestCase note,
// invisible on every report surface. Returns "" when nothing looks anomalous.
func possibleBlockNote(baselineStatus, mutatedStatus int) (string, bool) {
	if throttleSignal(baselineStatus, mutatedStatus) {
		return fmt.Sprintf(" (possible throttle/unavailability: status changed %d -> %d from baseline; "+
			"the target asked for less traffic at this point, so the bounded bypass fallback is not "+
			"escalated here and no CAPTCHA is ever bypassed — see AGENTS.md §2.2)",
			baselineStatus, mutatedStatus), true
	}
	baselineOK := baselineStatus >= 200 && baselineStatus < 400
	if baselineOK && mutatedStatus == 403 && mutatedStatus != baselineStatus {
		return fmt.Sprintf(" (possible block/filter: status changed %d -> %d from baseline; "+
			"this may not be a clean negative; the response itself is recorded once as a diagnostic, "+
			"while any later bounded fallback is separately gated — see AGENTS.md §2.2)",
			baselineStatus, mutatedStatus), true
	}
	return "", false
}

// throttleSignal reports a 429 (rate limit) or 503 (unavailable/maintenance) on
// either side of the request pair. That is backpressure or downtime, not a
// verdict on the payload, so the automatic evasion fallback must skip the point
// (see findingDetail.Throttled).
//
// It is deliberately independent of reflection and of which side answered:
// reflection only records what the body contained (it makes no verdict), a
// throttle page can echo the probe, and a throttled baseline is just as much a
// request to slow down as a throttled mutation.
func throttleSignal(baselineStatus, mutatedStatus int) bool {
	return isThrottleStatus(baselineStatus) || isThrottleStatus(mutatedStatus)
}

func isThrottleStatus(status int) bool {
	return status == 429 || status == 503
}

// ---------------------------------------------------------------------------
// error classification
// ---------------------------------------------------------------------------

// isTimeout reports whether err is a deadline/timeout (our request timeout, the
// engine's own, or a network-level timeout).
func isTimeout(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// isPermanentRequestError reports errors that retrying cannot fix.
func isPermanentRequestError(err error) bool {
	return errors.Is(err, ErrOutOfScope) ||
		errors.Is(err, httpengine.ErrInvalidRequest) ||
		errors.Is(err, httpengine.ErrNotImplemented) ||
		errors.Is(err, httpengine.ErrTooManyRedirects)
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// markerToken returns a short, unguessable, template-safe ASCII token. Engines
// that need a marker to travel through a parser or a template expression append
// it to the probe so the string they expect back cannot be produced by echoing
// the payload, by a numeric dashboard that already renders the bare result, or
// by a cached page.
func markerToken(prefix string) string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return prefix + fmt.Sprintf("%x", time.Now().UnixNano())
	}
	return prefix + hex.EncodeToString(b[:])
}

// ---------------------------------------------------------------------------
// evidence rendering (HTTP/1.1 message text; binary-safe)
// ---------------------------------------------------------------------------

// capturedFrom returns what was sent: the engine's capture when a response was
// received, otherwise a reconstruction from the request itself.
func capturedFrom(req *httpengine.Request, resp *httpengine.Response) *httpengine.CapturedRequest {
	if resp != nil && resp.Request != nil {
		return resp.Request
	}
	h := http.Header{}
	for k, v := range req.Headers {
		h.Set(k, v)
	}
	if req.ContentType != "" && h.Get("Content-Type") == "" {
		h.Set("Content-Type", req.ContentType)
	}
	method := req.Method
	if method == "" {
		method = http.MethodGet
	}
	return &httpengine.CapturedRequest{Method: method, URL: req.URL, Headers: h, Body: req.Body}
}

// dumpRequest renders the request as an HTTP/1.1 message.
//
// Authorization is redacted unconditionally. The scanner now carries SPA
// bearer tokens at the HTTP layer, and evidence is persisted, exported and
// attached to reports: a request dump must never turn the evidence store into
// a credential store. The header name is kept so the flow stays reproducible.
func dumpRequest(c *httpengine.CapturedRequest) []byte {
	var b bytes.Buffer
	headers := c.Headers.Clone()
	redactAuthorizationHeader(headers)
	redactRequestCookieValues(headers)
	target := c.URL
	host := ""
	if u, err := url.Parse(c.URL); err == nil {
		target = u.RequestURI()
		host = u.Host
	}
	fmt.Fprintf(&b, "%s %s HTTP/1.1\r\n", c.Method, target)
	if host != "" {
		fmt.Fprintf(&b, "Host: %s\r\n", host)
	}
	writeHeaders(&b, headers)
	b.WriteString("\r\n")
	b.Write(c.Body)
	return b.Bytes()
}

// dumpResponse renders the response as an HTTP/1.1 message.
func redactAuthorizationHeader(h http.Header) {
	for _, name := range []string{"Authorization", "Proxy-Authorization"} {
		values := h.Values(name)
		if len(values) == 0 {
			continue
		}
		h.Del(name)
		for range values {
			h.Add(name, "<redacted>")
		}
	}
}

func dumpResponse(r *httpengine.Response) []byte {
	var b bytes.Buffer
	proto := r.Proto
	if proto == "" {
		proto = "HTTP/1.1"
	}
	statusText := strings.TrimSpace(strings.TrimPrefix(r.StatusText, fmt.Sprint(r.Status)))
	fmt.Fprintf(&b, "%s %d %s\r\n", proto, r.Status, statusText)
	headers := r.Headers.Clone()
	redactSetCookieValues(headers)
	writeHeaders(&b, headers)
	b.WriteString("\r\n")
	b.Write(r.Body)
	return b.Bytes()
}

func writeHeaders(b *bytes.Buffer, h http.Header) {
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		for _, v := range h[k] {
			fmt.Fprintf(b, "%s: %s\r\n", k, v)
		}
	}
}
