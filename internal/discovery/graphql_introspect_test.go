package discovery

import (
	"context"
	"encoding/json"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/indago/indago/internal/domain"
	"github.com/indago/indago/internal/httpengine"
)

func TestParseGraphQLIntrospectionOps(t *testing.T) {
	raw := []byte(`{
		"data": {
			"__schema": {
				"queryType": {"name": "Query"},
				"mutationType": {"name": "Mutations"},
				"types": [
					{
						"kind": "OBJECT",
						"name": "Query",
						"fields": [
							{
								"name": "systemDiagnostics",
								"args": [
									{"name": "username", "type": {"kind": "SCALAR", "name": "String"}},
									{"name": "cmd", "type": {"kind": "SCALAR", "name": "String"}}
								],
								"type": {"kind": "SCALAR", "name": "String"}
							},
							{
								"name": "paste",
								"args": [
									{"name": "id", "type": {"kind": "SCALAR", "name": "Int"}},
									{"name": "title", "type": {"kind": "SCALAR", "name": "String"}}
								],
								"type": {"kind": "OBJECT", "name": "PasteObject"}
							},
							{
								"name": "pastes",
								"args": [],
								"type": {"kind": "LIST", "ofType": {"kind": "OBJECT", "name": "PasteObject"}}
							}
						]
					},
					{
						"kind": "OBJECT",
						"name": "Mutations",
						"fields": [
							{
								"name": "createPaste",
								"args": [
									{"name": "title", "type": {"kind": "NON_NULL", "ofType": {"kind": "SCALAR", "name": "String"}}},
									{"name": "public", "type": {"kind": "SCALAR", "name": "Boolean"}}
								],
								"type": {"kind": "OBJECT", "name": "PasteObject"}
							}
						]
					},
					{
						"kind": "OBJECT",
						"name": "PasteObject",
						"fields": [
							{"name": "id", "args": [], "type": {"kind": "SCALAR", "name": "Int"}},
							{"name": "title", "args": [], "type": {"kind": "SCALAR", "name": "String"}}
						]
					}
				]
			}
		}
	}`)

	ops := parseGraphQLIntrospectionOps(raw)
	if len(ops) != 3 {
		t.Fatalf("expected 3 ops, got %d: %+v", len(ops), ops)
	}
	if ops[0].Group != "gql:query:systemDiagnostics" {
		t.Fatalf("unexpected first op group: %s", ops[0].Group)
	}
	if ops[0].Kind != "query" {
		t.Fatalf("first op kind = %q, want query", ops[0].Kind)
	}
	if ops[0].Vars["cmd"] != "indago" {
		t.Fatalf("expected String default 'indago', got %q", ops[0].Vars["cmd"])
	}
	if ops[1].Group != "gql:query:paste" || ops[1].Vars["id"] != "1" {
		t.Fatalf("unexpected second op: %+v", ops[1])
	}
	if ops[2].Group != "gql:mutation:createPaste" || ops[2].Vars["public"] != "true" {
		t.Fatalf("unexpected third op: %+v", ops[2])
	}
	if ops[2].Kind != "mutation" {
		t.Fatalf("third op kind = %q, want mutation", ops[2].Kind)
	}
}

// gqlRecordedProbe is one request the fake engine received.
type gqlRecordedProbe struct {
	method      string
	url         string
	contentType string
	body        string
}

// gqlProbeEngine answers every request with the same introspection document and
// records exactly what it was asked to send. It never touches the network.
type gqlProbeEngine struct {
	mu     sync.Mutex
	probes []gqlRecordedProbe
	body   []byte
	status int
}

func (e *gqlProbeEngine) Do(_ context.Context, req *httpengine.Request) (*httpengine.Response, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.probes = append(e.probes, gqlRecordedProbe{
		method:      req.Method,
		url:         req.URL,
		contentType: req.ContentType,
		body:        string(req.Body),
	})
	status := e.status
	if status == 0 {
		status = 200
	}
	return &httpengine.Response{Status: status, Body: e.body}, nil
}

func (e *gqlProbeEngine) recorded() []gqlRecordedProbe {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]gqlRecordedProbe, len(e.probes))
	copy(out, e.probes)
	return out
}

// graphQLReadOnlySink models the read-only policy the introspection fallback
// exists for: POST is refused, GET is allowed.
type graphQLReadOnlySink struct {
	recordingSink
}

func (s *graphQLReadOnlySink) AllowFetch(_ string, _ domain.DiscoverySource, method domain.HTTPMethod) bool {
	return method == domain.MethodGET
}

const gqlIntrospectionFixture = `{
	"data": {"__schema": {
		"queryType": {"name": "Query"},
		"mutationType": {"name": "Mutation"},
		"types": [
			{
				"kind": "OBJECT",
				"name": "Query",
				"fields": [
					{
						"name": "user",
						"args": [{"name": "id", "type": {"kind": "SCALAR", "name": "ID"}}],
						"type": {"kind": "OBJECT", "name": "User"}
					}
				]
			},
			{
				"kind": "OBJECT",
				"name": "Mutation",
				"fields": [
					{
						"name": "deleteUser",
						"args": [{"name": "id", "type": {"kind": "SCALAR", "name": "ID"}}],
						"type": {"kind": "SCALAR", "name": "Boolean"}
					}
				]
			},
			{
				"kind": "OBJECT",
				"name": "User",
				"fields": [
					{"name": "name", "args": [], "type": {"kind": "SCALAR", "name": "String"}}
				]
			}
		]
	}}
}`

// When the sink refuses POST, schema discovery must not disappear: the same
// read-only introspection document goes out as a single GET, and only Query
// operations become parameters. A Mutation must never be registered as a
// read-only GET target.
func TestGraphQLIntrospectionFallsBackToGETWhenPOSTRefused(t *testing.T) {
	eng := &gqlProbeEngine{body: []byte(gqlIntrospectionFixture)}
	sink := &graphQLReadOnlySink{}
	src := &wellKnownSource{engine: eng, cfg: DefaultConfig()}
	in := Input{
		Scope:    domain.Scope{IncludeHosts: []string{"example.test"}},
		SeedURLs: []string{"http://example.test/graphql"},
	}
	if err := src.introspectGraphQLEndpoints(context.Background(), in, sink, map[string]bool{}); err != nil {
		t.Fatal(err)
	}

	probes := eng.recorded()
	if len(probes) != 1 {
		t.Fatalf("probes = %+v, want exactly 1", probes)
	}
	probe := probes[0]
	if probe.method != "GET" {
		t.Fatalf("probe method = %q, want GET (zero POST allowed)", probe.method)
	}
	if probe.body != "" || probe.contentType != "" {
		t.Fatalf("GET probe carried a body/content type: %+v", probe)
	}
	parsed, err := url.Parse(probe.url)
	if err != nil {
		t.Fatal(err)
	}
	if got := parsed.Query().Get("query"); got != graphQLIntrospectionQuery {
		t.Fatalf("query param = %q, want the introspection document", got)
	}
	if len(parsed.Query()["query"]) != 1 {
		t.Fatalf("query param repeated: %v", parsed.Query()["query"])
	}

	if len(sink.endpoints) != 1 {
		t.Fatalf("endpoints = %+v, want 1", sink.endpoints)
	}
	ep := sink.endpoints[0]
	if ep.Method != domain.MethodGET || ep.ContentType != "" {
		t.Fatalf("endpoint = %+v, want a bodyless GET", ep)
	}
	if len(sink.params) != 1 {
		t.Fatalf("params = %+v, want only the Query operation", sink.params)
	}
	p := sink.params[0]
	if p.EndpointMethod != domain.MethodGET || p.Location != domain.LocationQuery || p.Name != "query" {
		t.Fatalf("param = %+v, want a GET query parameter", p)
	}
	if p.FormGroup != "gql:query:user" {
		t.Fatalf("form group = %q, want gql:query:user", p.FormGroup)
	}
	if !strings.HasPrefix(strings.ToLower(p.Example), "query") {
		t.Fatalf("example is not a Query document: %q", p.Example)
	}
	for _, param := range sink.params {
		if strings.HasPrefix(param.FormGroup, "gql:mutation:") {
			t.Fatalf("mutation operation registered on the GET fallback: %+v", param)
		}
	}
}

// A schema whose only operations are mutations must produce nothing at all on
// the GET fallback: there is no read-only GET target to register.
func TestGraphQLIntrospectionGETFallbackNeverRegistersMutations(t *testing.T) {
	raw := []byte(`{
		"data": {"__schema": {
			"queryType": {"name": "Query"},
			"mutationType": {"name": "Mutation"},
			"types": [
				{"kind": "OBJECT", "name": "Query", "fields": []},
				{
					"kind": "OBJECT",
					"name": "Mutation",
					"fields": [
						{
							"name": "deleteUser",
							"args": [{"name": "id", "type": {"kind": "SCALAR", "name": "ID"}}],
							"type": {"kind": "SCALAR", "name": "Boolean"}
						}
					]
				}
			]
		}}
	}`)
	eng := &gqlProbeEngine{body: raw}
	sink := &graphQLReadOnlySink{}
	src := &wellKnownSource{engine: eng, cfg: DefaultConfig()}
	in := Input{
		Scope:    domain.Scope{IncludeHosts: []string{"example.test"}},
		SeedURLs: []string{"http://example.test/graphql"},
	}
	if err := src.introspectGraphQLEndpoints(context.Background(), in, sink, map[string]bool{}); err != nil {
		t.Fatal(err)
	}
	probes := eng.recorded()
	if len(probes) != 1 || probes[0].method != "GET" {
		t.Fatalf("probes = %+v, want one GET", probes)
	}
	if len(sink.endpoints) != 0 || len(sink.params) != 0 {
		t.Fatalf("mutation-only schema registered %+v / %+v", sink.endpoints, sink.params)
	}
}

// A sink that permits POST keeps the original behaviour exactly: one JSON POST
// and both Query and Mutation operations registered as JSON parameters.
func TestGraphQLIntrospectionPOSTPathUnchanged(t *testing.T) {
	eng := &gqlProbeEngine{body: []byte(gqlIntrospectionFixture)}
	sink := &recordingSink{}
	src := &wellKnownSource{engine: eng, cfg: DefaultConfig()}
	in := Input{
		Scope:    domain.Scope{IncludeHosts: []string{"example.test"}},
		SeedURLs: []string{"http://example.test/graphql"},
	}
	if err := src.introspectGraphQLEndpoints(context.Background(), in, sink, map[string]bool{}); err != nil {
		t.Fatal(err)
	}

	probes := eng.recorded()
	if len(probes) != 1 || probes[0].method != "POST" {
		t.Fatalf("probes = %+v, want one POST", probes)
	}
	if probes[0].contentType != "application/json" {
		t.Fatalf("content type = %q", probes[0].contentType)
	}
	var payload map[string]string
	if err := json.Unmarshal([]byte(probes[0].body), &payload); err != nil {
		t.Fatalf("POST body is not JSON: %v", err)
	}
	if payload["query"] != graphQLIntrospectionQuery {
		t.Fatalf("POST body query = %q", payload["query"])
	}

	if len(sink.endpoints) != 1 || sink.endpoints[0].Method != domain.MethodPOST {
		t.Fatalf("endpoints = %+v, want one POST endpoint", sink.endpoints)
	}
	if sink.endpoints[0].ContentType != "application/json" {
		t.Fatalf("endpoint content type = %q", sink.endpoints[0].ContentType)
	}
	groups := map[string]int{}
	for _, p := range sink.params {
		if p.EndpointMethod != domain.MethodPOST || p.Location != domain.LocationJSON {
			t.Fatalf("param lost its POST/JSON shape: %+v", p)
		}
		groups[p.FormGroup]++
	}
	if groups["gql:query:user"] != 2 || groups["gql:mutation:deleteUser"] != 2 {
		t.Fatalf("param groups = %+v, want query+mutation operations with variables", groups)
	}
}
