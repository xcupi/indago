package scan

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/indago/indago/internal/domain"
)

func TestFormatCaptchaPauseReason(t *testing.T) {
	cases := []struct {
		label, want string
	}{
		{"Cloudflare challenge", "Cloudflare challenge appeared during candidate testing; scan paused"},
		{"  Cloudflare Challenge  ", "Cloudflare Challenge appeared during candidate testing; scan paused"},
		{"reCAPTCHA", "reCAPTCHA challenge appeared during candidate testing; scan paused"},
		{"", "CAPTCHA challenge appeared during candidate testing; scan paused"},
		{"   ", "CAPTCHA challenge appeared during candidate testing; scan paused"},
	}
	for _, c := range cases {
		got := formatCaptchaPauseReason(c.label)
		if got != c.want {
			t.Errorf("formatCaptchaPauseReason(%q) = %q, want %q", c.label, got, c.want)
		}
		if strings.Contains(strings.ToLower(got), "challenge challenge") {
			t.Errorf("formatCaptchaPauseReason(%q) duplicates 'challenge': %q", c.label, got)
		}
	}
}

type blockPoint struct {
	ep    *domain.Endpoint
	param *domain.Parameter
	ip    *domain.InjectionPoint
}

func makeBlockPoints(env *scanEnv, n int) []blockPoint {
	pts := make([]blockPoint, n)
	for i := range pts {
		ep := env.endpoint(fmt.Sprintf("https://target.example/p%d?q=hello", i), domain.MethodGET)
		param := env.param(ep, "q", domain.LocationQuery, "hello")
		pts[i] = blockPoint{ep: ep, param: param, ip: env.injection(ep, param)}
	}
	return pts
}

// blockRows splits a scan's findings into individual block rows (keyed by
// injection point) and the rollup row, if any.
func blockRows(t *testing.T, env *scanEnv) (map[domain.ID]*domain.Finding, *domain.Finding) {
	t.Helper()
	all, err := env.st.Findings().ListByScan(context.Background(), env.scanID)
	if err != nil {
		t.Fatal(err)
	}
	individual := map[domain.ID]*domain.Finding{}
	var rollup *domain.Finding
	for _, f := range all {
		d := decodeFindingDetail(f.Detail)
		if !d.BlockSuspected {
			continue
		}
		if d.DedupKey == blockRollupDedupKey(env.scanID) {
			if rollup != nil {
				t.Fatal("more than one rollup row")
			}
			rollup = f
			continue
		}
		individual[f.InjectionPointID] = f
	}
	return individual, rollup
}

func TestUpsertBlockFindingUnderCapCreatesIndividualRows(t *testing.T) {
	env := newScanEnv(t)
	ctx := context.Background()
	pts := makeBlockPoints(env, maxDistinctBlockFindingsPerScan)
	for i, p := range pts {
		f, err := upsertBlockFinding(ctx, env.st, env.scanID, p.ep, p.ip.ID, p.param, 200, 403, domain.ID(fmt.Sprintf("tc-%d", i)))
		if err != nil {
			t.Fatal(err)
		}
		if f.InjectionPointID != p.ip.ID || !strings.HasPrefix(f.Title, "Possible block/filter") {
			t.Fatalf("point %d not recorded individually: %+v", i, f)
		}
	}
	individual, rollup := blockRows(t, env)
	if len(individual) != maxDistinctBlockFindingsPerScan || rollup != nil {
		t.Fatalf("individual=%d rollup=%v, want %d and none", len(individual), rollup != nil, maxDistinctBlockFindingsPerScan)
	}
}

func TestUpsertBlockFindingOverCapCollapsesIntoRollup(t *testing.T) {
	env := newScanEnv(t)
	ctx := context.Background()
	const total = 25
	pts := makeBlockPoints(env, total)
	for i, p := range pts {
		status := 403
		if i == 20 { // one collapsed point answers 429
			status = 429
		}
		if _, err := upsertBlockFinding(ctx, env.st, env.scanID, p.ep, p.ip.ID, p.param, 200, status, domain.ID(fmt.Sprintf("tc-%d", i))); err != nil {
			t.Fatal(err)
		}
	}

	individual, rollup := blockRows(t, env)
	if len(individual) != maxDistinctBlockFindingsPerScan {
		t.Fatalf("individual rows = %d, want %d", len(individual), maxDistinctBlockFindingsPerScan)
	}
	for i := 0; i < maxDistinctBlockFindingsPerScan; i++ {
		if individual[pts[i].ip.ID] == nil {
			t.Fatalf("first %d points must keep individual rows; missing %d", maxDistinctBlockFindingsPerScan, i)
		}
	}
	if rollup == nil {
		t.Fatal("no rollup row after exceeding the cap")
	}
	if rollup.VulnClass != domain.VulnReflectedXSS || rollup.Verdict != domain.VerdictInconclusive ||
		rollup.Severity != domain.SeverityInfo || rollup.Confidence != domain.ConfidenceMedium {
		t.Fatalf("rollup classification wrong: %+v", rollup)
	}
	d := decodeFindingDetail(rollup.Detail)
	if d.Occurrences != total-maxDistinctBlockFindingsPerScan {
		t.Fatalf("rollup occurrences = %d, want %d", d.Occurrences, total-maxDistinctBlockFindingsPerScan)
	}
	if len(d.TestCaseIDs) != 10 || len(d.CollapsedInjectionPointIDs) != 10 {
		t.Fatalf("rollup lost evidence: tcs=%v points=%v", d.TestCaseIDs, d.CollapsedInjectionPointIDs)
	}
	if !d.BlockSuspected || !d.Throttled {
		t.Fatalf("rollup must be block-suspected and sticky-throttled: %+v", d)
	}
	if len(d.ThrottledInjectionPointIDs) != 1 || d.ThrottledInjectionPointIDs[0] != pts[20].ip.ID {
		t.Fatalf("throttled point not tracked per point: %v", d.ThrottledInjectionPointIDs)
	}
	if !strings.Contains(d.BlockDetail, "200 -> 403") {
		t.Fatalf("block detail not refreshed to latest: %q", d.BlockDetail)
	}
	if !strings.Contains(rollup.Title, "collapsed (10 more points") || !strings.Contains(rollup.Title, "/p24") {
		t.Fatalf("rollup title wrong: %q", rollup.Title)
	}
	if !strings.Contains(rollup.Summary, "backpressure") {
		t.Fatalf("rollup summary dropped sticky backpressure: %q", rollup.Summary)
	}

	// A repeat hit on an already-recorded individual point still updates
	// that row, not the rollup.
	p0 := pts[0]
	f, err := upsertBlockFinding(ctx, env.st, env.scanID, p0.ep, p0.ip.ID, p0.param, 200, 429, "tc-repeat")
	if err != nil {
		t.Fatal(err)
	}
	if f.InjectionPointID != p0.ip.ID {
		t.Fatalf("repeat hit went to the wrong row: %+v", f)
	}
	individual, rollup2 := blockRows(t, env)
	d0 := decodeFindingDetail(individual[p0.ip.ID].Detail)
	if d0.Occurrences != 2 || !d0.Throttled {
		t.Fatalf("individual row not updated: %+v", d0)
	}
	if decodeFindingDetail(rollup2.Detail).Occurrences != 10 {
		t.Fatal("repeat hit on an individual point must not touch the rollup")
	}

	// A repeat hit on a collapsed point bumps the rollup but not its point count.
	p24 := pts[24]
	if _, err := upsertBlockFinding(ctx, env.st, env.scanID, p24.ep, p24.ip.ID, p24.param, 200, 403, "tc-repeat-24"); err != nil {
		t.Fatal(err)
	}
	_, rollup3 := blockRows(t, env)
	d3 := decodeFindingDetail(rollup3.Detail)
	if d3.Occurrences != 11 || len(d3.CollapsedInjectionPointIDs) != 10 || !d3.Throttled {
		t.Fatalf("rollup repeat wrong: %+v", d3)
	}
	if len(individual) != maxDistinctBlockFindingsPerScan {
		t.Fatalf("individual rows grew past cap: %d", len(individual))
	}
}
