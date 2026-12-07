package scan

// NoSQL query-operator injection engine (CWE-943).
//
// One JobNoSQLi is enqueued per eligible injection point. By default (when
// AllowStateChanging is false), only GET-style, non-state-changing endpoints
// are tested through their QUERY parameters. When AllowStateChanging is enabled
// (and SkipWriteEndpoints is off), body-carrying JSON endpoints (POST/PUT/PATCH
// with JSON parameters and JSON or unspecified content-type) are also tested
// via JSON body operator injection. Nothing here is an exploit:
//
//   - no update/delete operator ($set, $unset, $inc, $push, $rename, ...) is
//     ever sent, and no JavaScript execution operator ($where, $function,
//     mapReduce) is ever sent;
//   - the only operators used are SELECTION operators ($ne, $gt, and $regex for
//     JSON bodies), which can only make the server's existing query match more
//     or fewer documents;
//   - the array shapes ("param[]=value" in query, `["value"]` / `[]` in JSON)
//     only change the parameter's TYPE, which is what a framework such as
//     Express/Mongoose hands to the driver;
//   - query-parameter checks remain strictly GET-only and non-write-like even
//     when AllowStateChanging is set.
//
// Two deterministic signals are used, and a verdict is CONFIRMED only with two
// independent signals (exactly like the SQL engine):
//
//  1. Error-based. A bracket-shaped or operator-shaped request returns a
//     recognized document-database error message (MongoDB/Mongoose casting,
//     Mongo operator parsing, Elasticsearch query parsing) that the BASELINE
//     and the BENIGN CONTROL (the same parameter with an ordinary nonexistent
//     string value) did not contain. The control suppression is what keeps a
//     plain value-validation bug — an endpoint that throws a cast error for
//     any unknown id — from being counted as operator injection.
//
//  2. Differential. The benign plain control ("param=indago_absent_...") must
//     return a DIFFERENT page from the baseline, proving that a value which
//     matches nothing is distinguishable. Then an operator probe
//     ("param[$ne]=indago_absent_...", "param[$gt]=") must reproduce the
//     BASELINE page while the array control ("param[]=indago_absent_..."),
//     which carries the same value and the same bracket family, does NOT. The
//     only remaining difference is the operator itself, so the server's query
//     predicate — not merely the value — was changed by the caller.
//
//     A keyed-bracket control ("param[$eq]=indago_absent_...") guards that
//     differential. It has exactly the param[key] key shape an operator uses,
//     but $eq against a value no document carries is a strict NON-match on a
//     real document database, so it MUST diverge from the baseline. A
//     framework that binds "param[]" but silently ignores "param[anything]"
//     — Spring MVC binds "destId" and strips a trailing "[]", yet treats
//     "destId[$ne]" and "destId[$eq]" as unrelated, unknown request
//     parameters — instead reproduces the baseline, and no operator
//     differential may be counted there: the "match" came from the ignored
//     key, not from query-operator semantics. The same guard applies to JSON
//     bodies ({"param":{"$eq":"<absent>"}}): a server that drops an
//     object-shaped field value and answers the unfiltered default page is
//     rejected rather than confirmed.
//
// Transport errors, throttling and ordinary pages are never promoted to a
// finding. A single signal is INCONCLUSIVE, never Confirmed.

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/indago/indago/internal/domain"
	"github.com/indago/indago/internal/evidence"
	"github.com/indago/indago/internal/httpengine"
	"github.com/indago/indago/internal/store"
	"github.com/indago/indago/internal/worker"
)

const (
	nosqliEngine = "nosqli"

	// nosqliPriority runs the NoSQL pass just after the SQL engine. Neither
	// depends on the other; the ordering only keeps the queue deterministic.
	nosqliPriority = 48

	// maxNoSQLiProbes bounds target requests per injection point: one baseline
	// plus at most seven probes (plain control, keyed-bracket control, two
	// array shapes, and up to three operator shapes for a JSON body). The
	// engine stops as soon as two signals are confirmed, so a vulnerable point
	// usually costs fewer.
	maxNoSQLiProbes = 8
)

// The differential compares response SHAPE, not bytes: a page may carry a
// timestamp or a CSRF token that changes on every request, and a byte diff
// would then call every probe a divergence and invent findings. These reuse
// the SQL engine's size-ratio thresholds on purpose — the underlying question
// ("is this the same page?") is identical.
const nosqliDifferentThreshold = sqlDifferentThreshold

// nosqliMatchesBaseline reports whether resp looks like the same page the
// baseline returned: same status and essentially the same size.
func nosqliMatchesBaseline(base, resp *httpengine.Response) bool {
	return sqlMatchesBaseline(base, resp)
}

// nosqliDivergesFromBaseline reports whether resp is clearly a different page
// from the baseline: a different status, or a size well outside the baseline's.
func nosqliDivergesFromBaseline(base, resp *httpengine.Response) bool {
	return sqlDivergesFromBaseline(base, resp)
}

// nosqliRicherThan reports whether a is clearly a larger response than b with
// the same status. Some endpoints answer a match with the whole collection
// rather than the one row the baseline showed, so "reproduced the baseline" is
// not the only way operator semantics reveal themselves; a response that is
// unambiguously larger than the shape control (same value, same bracket
// family, no operator) is the other.
func nosqliRicherThan(a, b *httpengine.Response) bool {
	if a == nil || b == nil || a.Status != b.Status || len(a.Body) <= len(b.Body) {
		return false
	}
	return sqlBodyRatio(a.Body, b.Body) < nosqliDifferentThreshold
}

type nosqliExecutor struct {
	*commandInjectionExecutor
}

// NewNoSQLiExecutorForTest exposes the executor to tests without exporting the
// production constructor.
func NewNoSQLiExecutorForTest(st store.Store, eng httpengine.Engine, ev evidence.Store, cfg ExecutorConfig, log *slog.Logger, findingsMu *sync.Mutex) *nosqliExecutor {
	return newNoSQLiExecutor(st, eng, ev, cfg, log, findingsMu)
}

func newNoSQLiExecutor(st store.Store, eng httpengine.Engine, ev evidence.Store, cfg ExecutorConfig, log *slog.Logger, findingsMu *sync.Mutex) *nosqliExecutor {
	return &nosqliExecutor{commandInjectionExecutor: newCommandInjectionExecutor(st, eng, ev, cfg, log, findingsMu)}
}

var _ worker.Handler = (*nosqliExecutor)(nil)

type nosqliAttempt struct {
	Payload string `json:"payload"`
	// Kind is control, control-keyed, array, array-empty, operator-ne,
	// operator-gt or operator-regex.
	Kind string `json:"kind,omitempty"`
	Key  string `json:"key,omitempty"`
	// Role is control for the benign plain and keyed-bracket controls and
	// probe for every shape or operator that carries bracket/operator syntax.
	Role              string `json:"role,omitempty"`
	Status            int    `json:"status,omitempty"`
	BodyLength        int    `json:"body_length,omitempty"`
	ErrorSignature    string `json:"error_signature,omitempty"`
	Product           string `json:"product,omitempty"`
	MatchesBaseline   bool   `json:"matches_baseline,omitempty"`
	DivergesBaseline  bool   `json:"diverges_baseline,omitempty"`
	DivergesFromShape bool   `json:"diverges_from_array_control,omitempty"`
}

// nosqliPoC is the exact request shape that produced a confirmed signal,
// recorded so a triager can reproduce it without reconstructing the parameter
// set.
type nosqliPoC struct {
	Method  string `json:"method"`
	URL     string `json:"url"`
	Payload string `json:"payload"`
	Key     string `json:"key"`
	Body    string `json:"body,omitempty"`
}

type nosqliDetail struct {
	Engine         string               `json:"engine"`
	Parameter      string               `json:"parameter"`
	Location       domain.ParamLocation `json:"location"`
	BaselineStatus int                  `json:"baseline_status,omitempty"`
	BaselineLength int                  `json:"baseline_length,omitempty"`
	// ControlJudgeable records that the benign plain control returned a
	// different page from the baseline, which is what makes the operator
	// differential meaningful at all.
	ControlJudgeable bool `json:"control_judgeable"`
	// KeyedControlIgnored records that the keyed bracket control (the same
	// param[key] shape an operator uses, keyed to $eq with the absent marker)
	// reproduced the baseline. A real document database cannot answer a match
	// to $eq on a value no document carries, so that response identifies a
	// framework that silently ignores unknown bracket keys (Spring MVC reads
	// destId[$ne] / destId[$gt] / destId[$eq] as unrelated parameter names).
	// Operator results at such a point are meaningless and no differential is
	// counted.
	KeyedControlIgnored bool            `json:"keyed_control_ignored,omitempty"`
	Attempts            []nosqliAttempt `json:"attempts,omitempty"`
	// ErrorSignals counts distinct probes that produced a recognized database
	// error signature neither the baseline NOR the benign control carried.
	// DifferentialSignals counts operator probes that reproduced the baseline
	// (or a clearly larger result) while the controls behaved as a no-match.
	ErrorSignals        int            `json:"error_signals"`
	DifferentialSignals int            `json:"differential_signals"`
	ConfirmedCount      int            `json:"confirmed_count"`
	IdentifiedProduct   string         `json:"identified_product,omitempty"`
	PoC                 *nosqliPoC     `json:"poc,omitempty"`
	Throttled           bool           `json:"throttled,omitempty"`
	Verdict             domain.Verdict `json:"verdict"`
	ConfirmMethod       string         `json:"confirm_method,omitempty"` // error, error_differential or differential
	Reason              string         `json:"reason,omitempty"`
	EvidenceIDs         []domain.ID    `json:"evidence_ids,omitempty"`
}

// nosqlErrorSignature is one recognized document-database error message.
type nosqlErrorSignature struct {
	product string
	label   string
	pattern *regexp.Regexp
}

func nosqlSignature(product, label, expr string) nosqlErrorSignature {
	return nosqlErrorSignature{product: product, label: label, pattern: regexp.MustCompile("(?i)" + expr)}
}

// nosqlErrorSignatures is the bounded recognition table. Every entry is a
// message a document database or its driver emits when a query value cannot be
// interpreted; a generic page that merely mentions MongoDB never matches.
var nosqlErrorSignatures = []nosqlErrorSignature{
	// MongoDB server and the BSON layer.
	nosqlSignature("MongoDB", "MongoServerError", `MongoServerError`),
	nosqlSignature("MongoDB", "MongoError", `MongoError`),
	nosqlSignature("MongoDB", "BSONError", `BSONError`),
	nosqlSignature("MongoDB", "BSONTypeError", `BSONTypeError`),
	nosqlSignature("MongoDB", "MongoParseError", `MongoParseError`),
	nosqlSignature("MongoDB", "unknown top level operator", `unknown top level operator`),
	nosqlSignature("MongoDB", "unknown operator", `unknown operator:?\s*\$`),

	// Mongoose casting — the most common Node/Mongo stack. A plain string id
	// that fails to cast is suppressed by the benign control; a bracket shape
	// that fails to cast is not.
	nosqlSignature("Mongoose", "Cast to string failed", `Cast to string failed`),
	nosqlSignature("Mongoose", "Cast to ObjectId failed", `Cast to ObjectId failed`),
	nosqlSignature("Mongoose", "CastError", `CastError`),

	// Elasticsearch query parser.
	nosqlSignature("Elasticsearch", "search_phase_execution_exception", `search_phase_execution_exception`),
	nosqlSignature("Elasticsearch", "query_shard_exception", `query_shard_exception`),
}

// nosqlErrorSignaturesIn returns the labels of every recognized signature
// present in body.
func nosqlErrorSignaturesIn(body []byte) map[string]bool {
	found := map[string]bool{}
	for _, sig := range nosqlErrorSignatures {
		if sig.pattern.Match(body) {
			found[sig.label] = true
		}
	}
	return found
}

// nosqlNewErrorSignature returns the first recognized signature present in
// body that none of the suppressed signatures covers.
func nosqlNewErrorSignature(body []byte, suppressed map[string]bool) (nosqlErrorSignature, bool) {
	for _, sig := range nosqlErrorSignatures {
		if suppressed[sig.label] {
			continue
		}
		if sig.pattern.Match(body) {
			return sig, true
		}
	}
	return nosqlErrorSignature{}, false
}

// nosqliProbe is one request shape for one parameter. For query parameters,
// Key is the query-string key written to the wire (brackets are percent-encoded
// by the request builder) and Value is its value. For JSON body parameters,
// JSONBody carries the raw JSON value replacing the focused field.
type nosqliProbe struct {
	Name     string
	Key      string
	Value    string
	JSONBody json.RawMessage
	Kind     string
	Operator bool
}

// nosqliOperatorProbes is the bounded read-only operator set for query
// parameters. Both operators only SELECT: $ne matches documents whose field
// differs from the value, $gt matches documents whose field sorts after the
// empty string. Neither can modify a document.
func nosqliOperatorProbes(paramName, absent string) []nosqliProbe {
	return []nosqliProbe{
		{Name: "operator-ne", Key: paramName + "[$ne]", Value: absent, Kind: "operator-ne", Operator: true},
		{Name: "operator-gt", Key: paramName + "[$gt]", Value: "", Kind: "operator-gt", Operator: true},
	}
}

// nosqliJSONOperatorProbes is the bounded read-only selection operator set
// for JSON body parameters. All operators only SELECT ($ne, $gt, $regex) and
// never modify documents or execute server-side JavaScript.
func nosqliJSONOperatorProbes(paramName string) []nosqliProbe {
	return []nosqliProbe{
		{Name: "json-operator-ne", Key: paramName, Value: `{"$ne":""}`, JSONBody: json.RawMessage(`{"$ne":""}`), Kind: "operator-ne", Operator: true},
		{Name: "json-operator-gt", Key: paramName, Value: `{"$gt":""}`, JSONBody: json.RawMessage(`{"$gt":""}`), Kind: "operator-gt", Operator: true},
		{Name: "json-operator-regex", Key: paramName, Value: `{"$regex":".*"}`, JSONBody: json.RawMessage(`{"$regex":".*"}`), Kind: "operator-regex", Operator: true},
	}
}

// nosqliArrayProbes is the bounded array-shape set. An empty array and an
// array carrying a nonexistent value are the two shapes a framework hands to
// a document driver as a non-string query value.
func nosqliArrayProbes(paramName, absent string) []nosqliProbe {
	return []nosqliProbe{
		{Name: "array-absent", Key: paramName + "[]", Value: absent, Kind: "array"},
		{Name: "array-empty", Key: paramName + "[]", Value: "", Kind: "array-empty"},
	}
}

// nosqliJSONArrayProbes is the bounded array-shape set for JSON body
// parameters, changing the focused field's type from scalar to JSON array.
func nosqliJSONArrayProbes(paramName, absent string) []nosqliProbe {
	rawAbsent, _ := json.Marshal([]string{absent})
	return []nosqliProbe{
		{Name: "json-array-absent", Key: paramName, Value: string(rawAbsent), JSONBody: rawAbsent, Kind: "array"},
		{Name: "json-array-empty", Key: paramName, Value: "[]", JSONBody: json.RawMessage("[]"), Kind: "array-empty"},
	}
}

// nosqliKeyedControlProbe is the keyed-bracket negative control for query
// parameters: the exact param[key] key shape an operator uses, keyed to $eq
// with the absent marker. $eq is strict equality, and no document carries that
// marker, so a real document database MUST answer a no-match. A framework that
// ignores unknown bracket keys (Spring MVC binds "param" and "param[]" but
// reads "param[$eq]" as an unrelated, undeclared request parameter) answers
// its default baseline instead — which is precisely the false positive this
// control suppresses.
//
// $eq is stronger than an arbitrary non-operator key such as
// "param[indago_noop]" for two reasons: it is in the SAME $-prefixed key
// family as the probes it guards, so it detects exactly the "unknown
// $-operator key ignored" mechanism, and it is semantically the exact
// opposite of $ne/$gt (strict non-match instead of a broad match), so a real
// engine cannot reproduce the baseline by accident.
func nosqliKeyedControlProbe(paramName, absent string) nosqliProbe {
	return nosqliProbe{Name: "keyed-control", Key: paramName + "[$eq]", Value: absent, Kind: "control-keyed"}
}

// nosqliJSONKeyedControlProbe is the JSON-body keyed control: an object value
// carrying $eq against the absent marker. A real document database evaluates
// it as a strict non-match; a server that silently drops object-shaped field
// values and answers its unfiltered default page reproduces the baseline,
// which suppresses every object-operator differential at that point.
func nosqliJSONKeyedControlProbe(paramName, absent string) nosqliProbe {
	raw, _ := json.Marshal(map[string]string{"$eq": absent})
	return nosqliProbe{Name: "json-keyed-control", Key: paramName, Value: string(raw), JSONBody: raw, Kind: "control-keyed"}
}

// nosqliShapeJSONRequest rewrites ONE JSON body parameter of base into rawValue,
// preserving all other JSON fields and headers.
func nosqliShapeJSONRequest(base *httpengine.Request, paramName string, rawValue json.RawMessage) (*httpengine.Request, error) {
	if base == nil {
		return nil, fmt.Errorf("nil base request")
	}
	if !json.Valid(rawValue) {
		return nil, fmt.Errorf("invalid JSON probe value for %q", paramName)
	}
	bodyMap := map[string]json.RawMessage{}
	if len(base.Body) > 0 {
		if err := json.Unmarshal(base.Body, &bodyMap); err != nil {
			return nil, fmt.Errorf("unmarshal base JSON body: %w", err)
		}
	}
	if varName, ok := strings.CutPrefix(paramName, "variables."); ok && varName != "" {
		varsMap := map[string]json.RawMessage{}
		if rawVars, exists := bodyMap["variables"]; exists && len(rawVars) > 0 {
			if err := json.Unmarshal(rawVars, &varsMap); err != nil {
				return nil, fmt.Errorf("unmarshal base JSON variables: %w", err)
			}
		}
		varsMap[varName] = rawValue
		encodedVars, err := json.Marshal(varsMap)
		if err != nil {
			return nil, err
		}
		bodyMap["variables"] = encodedVars
	} else {
		bodyMap[paramName] = rawValue
	}
	encoded, err := json.Marshal(bodyMap)
	if err != nil {
		return nil, err
	}
	req := *base
	req.Body = encoded
	if req.ContentType == "" {
		req.ContentType = "application/json"
	}
	return &req, nil
}

// nosqliShapeRequest rewrites ONE query parameter of base into an explicit
// shape (key=value), leaving every other query parameter at its observed
// value. key and value are percent-encoded, so "param[]" and "param[$ne]"
// reach the server exactly as a browser's URLSearchParams would send them and
// are decoded back to the same key by the framework.
func nosqliShapeRequest(base *httpengine.Request, paramName, key, value string) (*httpengine.Request, error) {
	if base == nil {
		return nil, fmt.Errorf("nil base request")
	}
	u, err := url.Parse(base.URL)
	if err != nil {
		return nil, fmt.Errorf("endpoint URL %q: %w", base.URL, err)
	}
	q := u.Query()
	// Remove every shape of the focused parameter: the plain value the
	// baseline carried and any bracket form an earlier probe left behind.
	q.Del(paramName)
	for _, suffix := range []string{"[]", "[$ne]", "[$gt]", "[$eq]"} {
		q.Del(paramName + suffix)
	}
	encoded := q.Encode()
	pair := url.QueryEscape(key) + "=" + url.QueryEscape(value)
	if encoded != "" {
		encoded += "&"
	}
	u.RawQuery = encoded + pair
	req := *base
	req.URL = u.String()
	return &req, nil
}

// nosqliIsJSONBodyMethod reports whether m is a body-carrying method supported
// for JSON body operator injection.
func nosqliIsJSONBodyMethod(m domain.HTTPMethod) bool {
	switch m {
	case domain.MethodPOST, domain.MethodPUT, domain.MethodPATCH:
		return true
	default:
		return false
	}
}

// nosqliHasJSONContentType reports whether the endpoint's content-type is JSON
// or unspecified (buildRequest defaults unspecified JSON-param requests to
// application/json).
func nosqliHasJSONContentType(ep *domain.Endpoint) bool {
	if ep == nil || strings.TrimSpace(ep.ContentType) == "" {
		return true
	}
	return strings.Contains(strings.ToLower(ep.ContentType), "json")
}

// nosqliTargetEligible reports whether an endpoint + parameter location pair is
// eligible for NoSQL operator injection under the current state-changing policy.
//
//   - LocationQuery: strictly GET-only and non-write-like, even when
//     AllowStateChanging is enabled.
//   - LocationJSON: requires POST/PUT/PATCH with JSON (or unspecified)
//     content-type, AllowStateChanging enabled, and SkipWriteEndpoints disabled.
func nosqliTargetEligible(ep *domain.Endpoint, params []*domain.Parameter, loc domain.ParamLocation, allowStateChanging, skipWriteEndpoints bool) (bool, string) {
	if ep == nil {
		return false, "missing endpoint"
	}
	switch loc {
	case domain.LocationQuery:
		switch ep.Method {
		case domain.MethodGET, "":
		default:
			return false, "state-changing endpoint skipped by policy"
		}
		if isWriteLikeEndpoint(ep, params) {
			return false, "state-changing endpoint skipped by policy"
		}
		return true, ""
	case domain.LocationJSON:
		if !nosqliIsJSONBodyMethod(ep.Method) {
			return false, "parameter location is not a GET query parameter"
		}
		if !nosqliHasJSONContentType(ep) {
			return false, "endpoint content-type is not JSON"
		}
		if !allowStateChanging {
			return false, "state-changing endpoint skipped by policy (AllowStateChanging is off)"
		}
		if skipWriteEndpoints {
			return false, "write-like endpoint skipped by policy"
		}
		return true, ""
	default:
		return false, "parameter location is not eligible for NoSQL injection"
	}
}

func (e *nosqliExecutor) Handle(ctx context.Context, job *domain.TestJob) error {
	started := time.Now()
	ep, params, focus, err := resolveJobTarget(ctx, e.store, job)
	if err != nil {
		return fmt.Errorf("resolve nosqli target: %w", err)
	}
	if focus == nil {
		return e.finishNoSQLiUnavailable(ctx, job, started, ep, "no focused parameter")
	}
	if isDynamicTokenName(focus.Name) {
		return e.finishNoSQLiUnavailable(ctx, job, started, ep, "dynamic token parameter skipped")
	}
	if ok, reason := nosqliTargetEligible(ep, params, focus.Location, e.cfg.AllowStateChanging, e.cfg.SkipWriteEndpoints); !ok {
		return e.finishNoSQLiUnavailable(ctx, job, started, ep, reason)
	}
	if e.cfg.SkipDownloadEndpoints && isDownloadLikeEndpoint(ep) {
		return e.finishNoSQLiUnavailable(ctx, job, started, ep, "download endpoint skipped by policy")
	}

	params = fillEmptyCommandParams(e.refreshParams(ctx, ep, params, focus), focus)
	base, err := buildRequest(ep, params, nil)
	if err != nil {
		return fmt.Errorf("build nosqli baseline: %w", err)
	}
	baseResp, outcome, reqErr := e.do(ctx, base)
	if outcome != domain.OutcomeSuccess || baseResp == nil {
		return e.finishNoSQLiError(ctx, job, started, ep, focus, outcome, reqErr)
	}

	d := nosqliDetail{Engine: nosqliEngine, Parameter: focus.Name, Location: focus.Location,
		BaselineStatus: baseResp.Status, BaselineLength: len(baseResp.Body)}
	baseEvidence, _ := e.persistEvidence(ctx, job.ScanID, baseResp, "nosqli baseline")
	d.EvidenceIDs = append(d.EvidenceIDs, baseEvidence...)

	// 429/503 is backpressure or downtime, not a judgement on the query. No
	// probe is sent: every result would describe the throttle, not the sink.
	if isThrottleStatus(baseResp.Status) {
		d.Throttled = true
		d.Verdict = domain.VerdictInconclusive
		d.Reason = fmt.Sprintf("the target answered HTTP %d to the unmutated baseline, so no operator was sent", baseResp.Status)
		e.persistNoSQLiCase(ctx, job, ep, focus, d, domain.TestCaseCompleted, domain.OutcomeSuccess,
			"nosqli skipped: target throttled the baseline request")
		return nil
	}
	// A gate status means the parameter was never evaluated. Sending operator
	// syntax anyway would spend requests against the gate and record a
	// negative-looking result for a sink that was never reached.
	if gate, gated := commandInjectionGateFor(baseResp.Status); gated {
		d.Verdict = domain.VerdictInconclusive
		d.Reason = gate.Reason
		e.persistNoSQLiCase(ctx, job, ep, focus, d, domain.TestCaseSkipped, domain.OutcomeSuccess,
			fmt.Sprintf("nosqli skipped: %s (HTTP %d): %s; no operator was sent", gate.Note, baseResp.Status, gate.Reason))
		return nil
	}

	absent := nosqliAbsentMarker(job, focus)
	p := &nosqliProber{
		e: e, job: job, ep: ep, focus: focus, params: params, base: baseResp,
		baseErrors: nosqlErrorSignaturesIn(baseResp.Body), d: &d,
	}

	// Phase 1: benign plain control. It answers two questions at once — does a
	// nonexistent value look different (so a differential is judgeable), and
	// which error signatures belong to ordinary value validation (so they are
	// never attributed to operator syntax).
	d.ControlJudgeable = p.runPlainControl(ctx, absent)

	// Phase 2: array shapes. These are the error-based signal and, together
	// with the plain control, the reference that keeps an operator match from
	// being explained by bracket syntax or by the value alone.
	shapeControl := p.runArrayProbes(ctx, absent)

	// Phase 3: keyed-bracket negative control. It shares the exact param[key]
	// key shape of an operator probe but is keyed to $eq against the absent
	// marker, which a real engine can only answer with a no-match. If it
	// instead reproduces the baseline, the server ignores unknown bracket keys
	// entirely (Spring MVC) and every operator "match" would be an artifact of
	// the ignored key, so no differential may be counted.
	keyedControl := p.runKeyedControl(ctx, absent, shapeControl)

	// Phase 4: read-only selection operators. Only meaningful when the plain
	// control diverged (a nonexistent VALUE is distinguishable), the array
	// control did not already reproduce the baseline (brackets ALONE are not
	// the cause), and the keyed control diverged (an operator-shaped KEY that
	// must not match was actually evaluated).
	p.runOperators(ctx, absent, shapeControl, keyedControl)

	d.ConfirmedCount = d.ErrorSignals + d.DifferentialSignals
	switch {
	case d.ErrorSignals >= 2:
		d.Verdict = domain.VerdictConfirmed
		d.ConfirmMethod = "error"
		d.Reason = "two independent bracket/operator shapes produced a document-database error signature neither the baseline nor a benign control value contained"
	case d.ErrorSignals >= 1 && d.DifferentialSignals >= 1:
		d.Verdict = domain.VerdictConfirmed
		d.ConfirmMethod = "error_differential"
		d.Reason = "a new document-database error signature and an independent operator differential agree"
	case d.DifferentialSignals >= 2:
		d.Verdict = domain.VerdictConfirmed
		d.ConfirmMethod = "differential"
		d.Reason = "two read-only selection operators reproduced the baseline while the plain and array controls behaved as a no-match"
	case d.ErrorSignals == 1:
		d.Verdict = domain.VerdictInconclusive
		d.Reason = "one new document-database error signature was observed; a second independent signal is required"
	case d.DifferentialSignals == 1:
		d.Verdict = domain.VerdictInconclusive
		d.Reason = "one operator differential was observed; a second independent operator is required"
	case d.KeyedControlIgnored:
		d.Verdict = domain.VerdictRejected
		d.Reason = "a keyed bracket control (the same param[key] shape as an operator, keyed to $eq with the absent value) reproduced the baseline, so the server ignores unknown bracket keys and operator results cannot be attributed to query-operator semantics"
	case !d.ControlJudgeable:
		d.Verdict = domain.VerdictRejected
		d.Reason = "a benign nonexistent value returned the baseline page, so an operator differential cannot be distinguished from ordinary empty-result handling"
	default:
		d.Verdict = domain.VerdictRejected
	}
	if d.Throttled && d.Verdict != domain.VerdictConfirmed {
		// The pass did not finish: say so instead of pretending the sink was
		// clean.
		d.Verdict = domain.VerdictInconclusive
		d.Reason = "the target throttled a probe (HTTP 429/503), so the operator set was not completed"
	}

	note := "no NoSQL query-operator signal observed"
	if d.Verdict == domain.VerdictConfirmed {
		note = "confirmed NoSQL injection: " + d.Reason
		e.persistNoSQLiCase(ctx, job, ep, focus, d, domain.TestCaseCompleted, domain.OutcomeSuccess, note)
		e.correlateNoSQLi(ctx, job, ep, focus, d)
		return nil
	}
	if d.Verdict == domain.VerdictInconclusive {
		note = d.Reason
	}
	e.persistNoSQLiCase(ctx, job, ep, focus, d, domain.TestCaseCompleted, domain.OutcomeSuccess, note)
	return nil
}

// nosqliAbsentMarker is a deterministic, unique value that no real document is
// expected to carry. It is derived from the job and the parameter so a re-run
// of the same job sends the same bytes (reproducibility) while two different
// injection points never share a marker.
func nosqliAbsentMarker(job *domain.TestJob, focus *domain.Parameter) string {
	id := string(job.ID)
	if len(id) > 12 {
		id = id[:12]
	}
	name := strings.NewReplacer("[", "", "]", "", "$", "").Replace(focus.Name)
	if len(name) > 24 {
		name = name[:24]
	}
	return "indago_absent_" + strings.ToLower(name) + "_" + strings.ToLower(id)
}

// nosqliProber carries one job's probe state so every phase shares the same
// request construction, evidence persistence and refreshed-parameter handling.
type nosqliProber struct {
	e           *nosqliExecutor
	job         *domain.TestJob
	ep          *domain.Endpoint
	focus       *domain.Parameter
	params      []*domain.Parameter
	base        *httpengine.Response
	baseErrors  map[string]bool
	controlErrs map[string]bool
	d           *nosqliDetail
	sent        int
	throttled   bool
	poc         *nosqliPoC
}

// budgetLeft reports whether another target request still fits inside
// maxNoSQLiProbes.
func (p *nosqliProber) budgetLeft() bool { return p.sent < maxNoSQLiProbes }

// sendPlain sends the focused parameter at an ordinary string value, exactly
// like every other GET probe in the scanner.
func (p *nosqliProber) sendPlain(ctx context.Context, value, role string) (*httpengine.Response, domain.TestOutcome) {
	p.sent++
	p.params = fillEmptyCommandParams(p.e.refreshParams(ctx, p.ep, p.params, p.focus), p.focus)
	req, err := buildRequest(p.ep, p.params, &injection{param: p.focus, value: value})
	if err != nil {
		return nil, domain.OutcomeError
	}
	resp, outcome, _ := p.e.do(ctx, req)
	if outcome == domain.OutcomeSuccess && resp != nil {
		ids, _ := p.e.persistEvidence(ctx, p.job.ScanID, resp, role)
		p.d.EvidenceIDs = append(p.d.EvidenceIDs, ids...)
	}
	return resp, outcome
}

// sendShape sends the focused parameter in an explicit bracket/operator shape
// (query-string for LocationQuery, or JSON value replacement for LocationJSON).
func (p *nosqliProber) sendShape(ctx context.Context, probe nosqliProbe, role string) (*httpengine.Response, domain.TestOutcome) {
	p.sent++
	p.params = fillEmptyCommandParams(p.e.refreshParams(ctx, p.ep, p.params, p.focus), p.focus)
	baseReq, err := buildRequest(p.ep, p.params, nil)
	if err != nil {
		return nil, domain.OutcomeError
	}
	var req *httpengine.Request
	if len(probe.JSONBody) > 0 {
		req, err = nosqliShapeJSONRequest(baseReq, p.focus.Name, probe.JSONBody)
	} else {
		req, err = nosqliShapeRequest(baseReq, p.focus.Name, probe.Key, probe.Value)
	}
	if err != nil {
		return nil, domain.OutcomeError
	}
	resp, outcome, _ := p.e.do(ctx, req)
	if outcome == domain.OutcomeSuccess && resp != nil {
		ids, _ := p.e.persistEvidence(ctx, p.job.ScanID, resp, role)
		p.d.EvidenceIDs = append(p.d.EvidenceIDs, ids...)
	}
	return resp, outcome
}

// throttledNow records a 429/503 answer and reports whether probing must stop.
func (p *nosqliProber) throttledNow(resp *httpengine.Response, outcome domain.TestOutcome) bool {
	if outcome == domain.OutcomeSuccess && resp != nil && isThrottleStatus(resp.Status) {
		p.throttled = true
		p.d.Throttled = true
		return true
	}
	return false
}

// runPlainControl sends the benign control value as a plain string. It returns
// true when the control clearly differs from the baseline, which is the
// precondition for any differential; it also records the control's error
// signatures so an ordinary "unknown id" cast error can never be counted as
// operator injection.
func (p *nosqliProber) runPlainControl(ctx context.Context, absent string) bool {
	attempt := nosqliAttempt{Payload: absent, Kind: "control", Role: "control", Key: p.focus.Name}
	resp, outcome := p.sendPlain(ctx, absent, "nosqli benign control")
	if resp != nil {
		attempt.Status = resp.Status
		attempt.BodyLength = len(resp.Body)
	}
	if p.throttledNow(resp, outcome) || outcome != domain.OutcomeSuccess || resp == nil {
		p.d.Attempts = append(p.d.Attempts, attempt)
		return false
	}
	attempt.DivergesBaseline = nosqliDivergesFromBaseline(p.base, resp)
	attempt.MatchesBaseline = nosqliMatchesBaseline(p.base, resp)
	p.d.Attempts = append(p.d.Attempts, attempt)
	p.controlErrs = nosqlErrorSignaturesIn(resp.Body)
	// The control is a benign value, never a probe: an error here is a
	// value-validation artifact, not an operator signal.
	return attempt.DivergesBaseline
}

// runArrayProbes sends the two array shapes and returns the array control
// response (the nonexistent value in array form). The empty-array shape is the
// second independent error probe; the array control is the reference that
// keeps bracket/type syntax from being mistaken for an operator effect.
func (p *nosqliProber) runArrayProbes(ctx context.Context, absent string) *httpengine.Response {
	probes := nosqliArrayProbes(p.focus.Name, absent)
	if p.focus.Location == domain.LocationJSON {
		probes = nosqliJSONArrayProbes(p.focus.Name, absent)
	}
	var shapeControl *httpengine.Response
	for _, probe := range probes {
		if !p.budgetLeft() {
			break
		}
		attempt := nosqliAttempt{Payload: probe.Value, Kind: probe.Kind, Role: "probe", Key: probe.Key}
		resp, outcome := p.sendShape(ctx, probe, "nosqli array probe "+probe.Name)
		if resp != nil {
			attempt.Status = resp.Status
			attempt.BodyLength = len(resp.Body)
		}
		if p.throttledNow(resp, outcome) {
			p.d.Attempts = append(p.d.Attempts, attempt)
			break
		}
		if outcome == domain.OutcomeSuccess && resp != nil {
			attempt.MatchesBaseline = nosqliMatchesBaseline(p.base, resp)
			attempt.DivergesBaseline = nosqliDivergesFromBaseline(p.base, resp)
			p.countErrorSignal(resp, &attempt)
		}
		p.d.Attempts = append(p.d.Attempts, attempt)
		if probe.Kind == "array" {
			shapeControl = resp
		}
		if p.d.ErrorSignals >= 2 {
			break
		}
	}
	return shapeControl
}

// runKeyedControl sends the keyed-bracket negative control: the same
// param[key] key shape an operator probe uses, but keyed to $eq with the
// absent marker. $eq is strict equality, so a real document database cannot
// match any document (none carries the marker) and the response MUST diverge
// from the baseline. When it instead reproduces the baseline, the server is
// ignoring unknown bracket keys altogether — Spring MVC binds "destId" and
// strips a trailing "[]", yet reads "destId[$ne]", "destId[$gt]" and
// "destId[$eq]" as unrelated, undeclared request parameters — and an operator
// "match" would be an artifact of the ignored key, not of query semantics.
//
// It returns true only when the control clearly diverged (the key was actually
// evaluated and answered a no-match), which is the precondition for counting
// operator differentials. Its error signatures are suppressed like the plain
// control's: a control is never evidence.
func (p *nosqliProber) runKeyedControl(ctx context.Context, absent string, shapeControl *httpengine.Response) bool {
	if p.throttled || !p.d.ControlJudgeable || p.d.ErrorSignals >= 2 {
		return false
	}
	if shapeControl != nil && nosqliMatchesBaseline(p.base, shapeControl) {
		// Bracket syntax alone already reproduces the baseline, so no operator
		// result could attribute anything to operator semantics; the control
		// request would be wasted.
		return false
	}
	probe := nosqliKeyedControlProbe(p.focus.Name, absent)
	if p.focus.Location == domain.LocationJSON {
		probe = nosqliJSONKeyedControlProbe(p.focus.Name, absent)
	}
	if !p.budgetLeft() {
		return false
	}
	attempt := nosqliAttempt{Payload: probe.Value, Kind: probe.Kind, Role: "control", Key: probe.Key}
	resp, outcome := p.sendShape(ctx, probe, "nosqli keyed-bracket control")
	if resp != nil {
		attempt.Status = resp.Status
		attempt.BodyLength = len(resp.Body)
	}
	if p.throttledNow(resp, outcome) {
		p.d.Attempts = append(p.d.Attempts, attempt)
		return false
	}
	if outcome != domain.OutcomeSuccess || resp == nil {
		p.d.Attempts = append(p.d.Attempts, attempt)
		return false
	}
	attempt.MatchesBaseline = nosqliMatchesBaseline(p.base, resp)
	attempt.DivergesBaseline = nosqliDivergesFromBaseline(p.base, resp)
	p.d.Attempts = append(p.d.Attempts, attempt)
	// A signature the keyed shape alone provokes is a shape artifact, not
	// operator evidence: suppress it for every later probe.
	if p.controlErrs == nil {
		p.controlErrs = map[string]bool{}
	}
	for label := range nosqlErrorSignaturesIn(resp.Body) {
		p.controlErrs[label] = true
	}
	if attempt.MatchesBaseline {
		p.d.KeyedControlIgnored = true
		return false
	}
	return attempt.DivergesBaseline
}

// runOperators sends the read-only selection operators. A probe counts as a
// differential only when:
//
//   - the plain benign control diverged from the baseline (a nonexistent VALUE
//     is distinguishable at all),
//   - the array control did NOT reproduce the baseline (bracket syntax alone
//     is not the cause),
//   - the keyed-bracket control diverged (an operator-shaped KEY that must be
//     a strict non-match was actually evaluated, rather than silently ignored
//     as an unknown parameter), and
//   - the operator reproduced the baseline, or returned a clearly larger
//     result than the array control with the same status.
func (p *nosqliProber) runOperators(ctx context.Context, absent string, shapeControl *httpengine.Response, keyedControl bool) {
	if p.throttled || !p.d.ControlJudgeable || p.d.ErrorSignals >= 2 {
		return
	}
	if shapeControl != nil && nosqliMatchesBaseline(p.base, shapeControl) {
		// Brackets alone already return the baseline page, so an operator
		// match would prove nothing about operator semantics.
		return
	}
	if !keyedControl {
		// The keyed control either reproduced the baseline (unknown bracket
		// keys are ignored) or was inconclusive; either way an operator
		// "match" could not be attributed to query semantics.
		return
	}
	probes := nosqliOperatorProbes(p.focus.Name, absent)
	if p.focus.Location == domain.LocationJSON {
		probes = nosqliJSONOperatorProbes(p.focus.Name)
	}
	for _, probe := range probes {
		if !p.budgetLeft() || p.d.DifferentialSignals >= 2 {
			return
		}
		attempt := nosqliAttempt{Payload: probe.Value, Kind: probe.Kind, Role: "probe", Key: probe.Key}
		resp, outcome := p.sendShape(ctx, probe, "nosqli operator probe "+probe.Name)
		if resp != nil {
			attempt.Status = resp.Status
			attempt.BodyLength = len(resp.Body)
		}
		if p.throttledNow(resp, outcome) {
			p.d.Attempts = append(p.d.Attempts, attempt)
			return
		}
		if outcome != domain.OutcomeSuccess || resp == nil {
			p.d.Attempts = append(p.d.Attempts, attempt)
			continue
		}
		attempt.MatchesBaseline = nosqliMatchesBaseline(p.base, resp)
		attempt.DivergesBaseline = nosqliDivergesFromBaseline(p.base, resp)
		if shapeControl != nil {
			attempt.DivergesFromShape = nosqliDivergesFromBaseline(shapeControl, resp)
			attempt.DivergesFromShape = attempt.DivergesFromShape || nosqliRicherThan(resp, shapeControl)
		}
		// An error signature is evidence in its own right; it is not also a
		// differential (an error page is not a reproduced baseline).
		if p.countErrorSignal(resp, &attempt) {
			p.d.Attempts = append(p.d.Attempts, attempt)
			continue
		}
		if attempt.MatchesBaseline || nosqliRicherThan(resp, shapeControl) {
			p.d.DifferentialSignals++
			if p.poc == nil {
				p.capturePoC(resp, probe)
			}
		}
		p.d.Attempts = append(p.d.Attempts, attempt)
	}
}

// countErrorSignal records a new recognized signature for one probe and
// reports whether one was found.
func (p *nosqliProber) countErrorSignal(resp *httpengine.Response, attempt *nosqliAttempt) bool {
	suppressed := map[string]bool{}
	for label := range p.baseErrors {
		suppressed[label] = true
	}
	for label := range p.controlErrs {
		suppressed[label] = true
	}
	sig, ok := nosqlNewErrorSignature(resp.Body, suppressed)
	if !ok {
		return false
	}
	attempt.ErrorSignature = sig.label
	attempt.Product = sig.product
	p.d.IdentifiedProduct = sig.product
	p.d.ErrorSignals++
	if p.poc == nil {
		p.capturePoC(resp, nosqliProbe{Key: attempt.Key, Value: attempt.Payload})
	}
	return true
}

// capturePoC records the exact request that produced the first signal.
func (p *nosqliProber) capturePoC(resp *httpengine.Response, probe nosqliProbe) {
	poc := &nosqliPoC{Method: "GET", Payload: probe.Value, Key: probe.Key}
	if resp != nil && resp.Request != nil {
		if resp.Request.Method != "" {
			poc.Method = resp.Request.Method
		}
		poc.URL = resp.Request.URL
		if len(resp.Request.Body) > 0 {
			poc.Body = string(resp.Request.Body)
		}
	}
	if poc.URL == "" {
		poc.URL = p.ep.URL
	}
	p.poc = poc
	p.d.PoC = poc
}

func (e *nosqliExecutor) persistNoSQLiCase(ctx context.Context, job *domain.TestJob, ep *domain.Endpoint, focus *domain.Parameter, d nosqliDetail, status domain.TestCaseStatus, outcome domain.TestOutcome, note string) {
	now := time.Now()
	detail, _ := json.Marshal(d)
	tc := &domain.TestCase{
		ID: domain.NewID(), ScanID: job.ScanID, JobID: job.ID, Attempt: job.Attempts,
		InjectionPointID: job.Target.InjectionPointID, VulnClass: domain.VulnNoSQLi,
		Status: status, Outcome: outcome, Method: string(ep.Method), URL: job.Target.URL,
		Note: note, EvidenceIDs: d.EvidenceIDs, Detail: detail, StartedAt: &now, FinishedAt: &now,
		CreatedAt: now, UpdatedAt: now,
	}
	if err := e.store.TestCases().Create(ctx, tc); err != nil {
		e.log.Warn("nosqli: persist test case", "scan", job.ScanID, "err", err)
	}
}

func (e *nosqliExecutor) finishNoSQLiUnavailable(ctx context.Context, job *domain.TestJob, started time.Time, ep *domain.Endpoint, reason string) error {
	now := time.Now()
	tc := &domain.TestCase{ID: domain.NewID(), ScanID: job.ScanID, JobID: job.ID, Attempt: job.Attempts,
		VulnClass: domain.VulnNoSQLi, Status: domain.TestCaseSkipped, Outcome: domain.OutcomeSuccess,
		Method: string(ep.Method), URL: job.Target.URL, Note: "nosqli skipped: " + reason,
		StartedAt: &started, FinishedAt: &now, CreatedAt: started, UpdatedAt: now}
	if err := e.store.TestCases().Create(ctx, tc); err != nil {
		return fmt.Errorf("persist skipped nosqli case: %w", err)
	}
	return nil
}

func (e *nosqliExecutor) finishNoSQLiError(ctx context.Context, job *domain.TestJob, started time.Time, ep *domain.Endpoint, focus *domain.Parameter, outcome domain.TestOutcome, reqErr error) error {
	if isOutOfScopeRedirectError(reqErr) {
		return e.finishNoSQLiUnavailable(ctx, job, started, ep, "redirect target is outside the scan scope")
	}
	if isTLSRedirectMismatch(reqErr) {
		return e.finishNoSQLiUnavailable(ctx, job, started, ep, "HTTP/HTTPS redirect points at a service that does not speak TLS on this port")
	}
	now := time.Now()
	msg := "request failed"
	if reqErr != nil {
		msg = truncate(reqErr.Error(), 200)
	}
	tc := &domain.TestCase{ID: domain.NewID(), ScanID: job.ScanID, JobID: job.ID, Attempt: job.Attempts,
		VulnClass: domain.VulnNoSQLi, Status: domain.TestCaseFailed, Outcome: outcome,
		Method: string(ep.Method), URL: job.Target.URL, Error: msg, Note: "nosqli baseline failed: " + msg,
		StartedAt: &started, FinishedAt: &now, CreatedAt: started, UpdatedAt: now}
	_ = e.store.TestCases().Create(ctx, tc)
	if outcome == domain.OutcomeCancelled {
		return context.Canceled
	}
	return fmt.Errorf("nosqli baseline failed: %s", msg)
}

func nosqliFindingSummary(d nosqliDetail) string {
	switch d.ConfirmMethod {
	case "error_differential":
		return "A new document-database error signature and an independent operator differential both confirm NoSQL query-operator injection."
	case "differential":
		return "Two read-only selection operators reproduced the baseline response while a benign plain control and an array control behaved as a no-match; NoSQL query-operator injection is confirmed."
	default:
		return "Two independent bracket/operator shapes produced a document-database error signature neither the baseline nor a benign control value contained."
	}
}

func (e *nosqliExecutor) correlateNoSQLi(ctx context.Context, job *domain.TestJob, ep *domain.Endpoint, focus *domain.Parameter, d nosqliDetail) {
	scan, err := e.store.Scans().Get(ctx, job.ScanID)
	if err != nil {
		return
	}
	now := time.Now()
	detail, _ := json.Marshal(d)
	f := &domain.Finding{
		ID: domain.NewID(), ScanID: job.ScanID, ProjectID: scan.ProjectID,
		VulnClass: domain.VulnNoSQLi, Verdict: domain.VerdictConfirmed,
		Severity: domain.SeverityHigh, Confidence: domain.ConfidenceHigh,
		Title:      "NoSQL injection in parameter " + fmt.Sprintf("%q", focus.Name),
		Summary:    nosqliFindingSummary(d),
		EndpointID: ep.ID, InjectionPointID: job.Target.InjectionPointID, ParameterID: focus.ID, Location: focus.Location,
		EvidenceIDs: d.EvidenceIDs, Detail: detail,
		Provenance: domain.Provenance{Engine: nosqliEngine, DiscoverySource: ep.Source, DetectedAt: now},
		CreatedAt:  now, UpdatedAt: now,
	}
	e.findingsMu.Lock()
	defer e.findingsMu.Unlock()
	if err := e.store.Findings().Create(ctx, f); err != nil {
		e.log.Warn("nosqli: persist finding", "scan", job.ScanID, "err", err)
	}
}

// enqueueNoSQLiProbes queues one bounded job per eligible injection point.
// By default (AllowStateChanging false), only GET query-parameter injection
// points on non-write-like endpoints are queued. When AllowStateChanging is
// enabled (and SkipWriteEndpoints is off), POST/PUT/PATCH JSON body
// parameters are also queued.
func (c *Controller) enqueueNoSQLiProbes(ctx context.Context, scanID domain.ID) {
	sc, err := c.store.Scans().Get(ctx, scanID)
	if err != nil || !sc.Config.EnableNoSQLi {
		return
	}
	ips, err := c.store.InjectionPoints().ListByScan(ctx, scanID)
	if err != nil {
		return
	}
	allowStateChanging := c.opts.Executor.AllowStateChanging
	queued := 0
	for _, ip := range ips {
		if ip == nil {
			continue
		}
		ep, err := c.store.Endpoints().Get(ctx, ip.EndpointID)
		if err != nil || ep == nil {
			continue
		}
		params, err := c.store.Parameters().ListByEndpoint(ctx, ep.ID)
		if err != nil {
			continue
		}
		if ok, _ := nosqliTargetEligible(ep, params, ip.Location, allowStateChanging, sc.Config.SkipWriteEndpoints); !ok {
			continue
		}
		if sc.Config.SkipDownloadEndpoints && isDownloadLikeEndpoint(ep) {
			continue
		}
		var focus *domain.Parameter
		for _, p := range params {
			if p.ID == ip.ParameterID {
				focus = p
				break
			}
		}
		if focus == nil || isDynamicTokenName(focus.Name) {
			continue
		}
		payload, _ := json.Marshal(map[string]string{"endpoint_id": string(ep.ID), "parameter_id": string(focus.ID)})
		now := time.Now()
		job := &domain.TestJob{ID: domain.NewID(), ScanID: scanID, Type: domain.JobNoSQLi,
			State: domain.JobQueued, Priority: nosqliPriority, Target: domain.JobTarget{EndpointID: ep.ID, InjectionPointID: ip.ID, URL: ep.URL},
			Payload: payload, MaxAttempts: 2, AvailableAt: now, CreatedAt: now, UpdatedAt: now}
		if err := c.queue.Enqueue(ctx, job); err != nil {
			c.log.Warn("nosqli: enqueue", "scan", scanID, "err", err)
			continue
		}
		queued++
	}
	if queued > 0 {
		c.log.Info("nosql probes: enqueued", "scan", scanID, "jobs", queued)
	}
}
