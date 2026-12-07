package main

import (
	"errors"
	"fmt"

	"github.com/indago/indago/internal/browser"
)

const (
	// defaultServeBrowserPool is the pool size `serve` uses when -browser is
	// enabled without an explicit -browser-pool. 2 matches
	// scan.ProfileBalanced.BrowserConcurrency: enough to keep the
	// browser-backed queues (dom_xss, prototype_pollution, verify) from
	// serializing onto one Chromium instance, without the RAM cost of a larger
	// pool.
	defaultServeBrowserPool = 2
	// maxServeBrowserPool bounds the pool. Each instance is a full Chromium
	// process, so an unbounded value is an operator-footgun disguised as a
	// tuning knob.
	maxServeBrowserPool = 8
)

// browserConfigFromFlags builds the browser configuration for `serve`.
//
// Chromium's process sandbox stays ON unless the operator passes
// -browser-no-sandbox. That opt-out is refused without -browser so it can never
// look accepted while doing nothing. The same applies to -browser-pool: an
// explicit value without -browser is a refusal, not a silent no-op.
//
// A zero poolSize with -browser selects defaultServeBrowserPool; browser.Config
// would otherwise fall back to 1 and serialize every browser-backed job.
func browserConfigFromFlags(useBrowser, noSandbox bool, chromium string, poolSize int) (browser.Config, error) {
	if !useBrowser {
		if noSandbox {
			return browser.Config{}, errors.New("-browser-no-sandbox only applies together with -browser")
		}
		if poolSize != 0 {
			return browser.Config{}, errors.New("-browser-pool only applies together with -browser")
		}
		return browser.Config{Headless: true, ExecutablePath: chromium}, nil
	}
	if poolSize < 0 || poolSize > maxServeBrowserPool {
		return browser.Config{}, fmt.Errorf("-browser-pool must be between 1 and %d (got %d)", maxServeBrowserPool, poolSize)
	}
	if poolSize == 0 {
		poolSize = defaultServeBrowserPool
	}
	return browser.Config{
		Headless:           true,
		PoolSize:           poolSize,
		ExecutablePath:     chromium,
		DisableSandbox:     noSandbox,
		EnforceScopeEgress: true,
	}, nil
}
