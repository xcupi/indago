package main

import (
	"strings"
	"testing"
)

func TestBrowserConfigKeepsSandboxOnByDefault(t *testing.T) {
	cfg, err := browserConfigFromFlags(true, false, "/usr/bin/chromium", 0)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DisableSandbox {
		t.Fatal("the Chromium process sandbox must stay ON unless explicitly disabled")
	}
	if !cfg.EnforceScopeEgress {
		t.Fatal("-browser must enforce scope at the connection boundary")
	}
	if !cfg.Headless || cfg.ExecutablePath != "/usr/bin/chromium" {
		t.Fatalf("unrelated settings must be preserved: %+v", cfg)
	}
}

func TestBrowserConfigExplicitOptOutDisablesSandbox(t *testing.T) {
	cfg, err := browserConfigFromFlags(true, true, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.DisableSandbox {
		t.Fatal("-browser-no-sandbox must disable the sandbox")
	}
}

// A sandbox opt-out without a browser would silently do nothing; refuse it so
// an operator never believes a setting took effect when it did not.
func TestBrowserConfigRefusesNoSandboxWithoutBrowser(t *testing.T) {
	_, err := browserConfigFromFlags(false, true, "", 0)
	if err == nil {
		t.Fatal("-browser-no-sandbox without -browser must be rejected")
	}
	if !strings.Contains(err.Error(), "-browser") {
		t.Fatalf("error should name the missing -browser flag: %v", err)
	}
}

// browser.Config treats a zero PoolSize as 1, which serialized every
// browser-backed job (dom_xss, prototype_pollution, verify) onto a single
// Chromium instance. The serve default must therefore be explicit, and match
// ProfileBalanced.BrowserConcurrency so the pool and the worker count agree.
func TestBrowserConfigDefaultsPoolSize(t *testing.T) {
	cfg, err := browserConfigFromFlags(true, false, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.PoolSize != defaultServeBrowserPool {
		t.Fatalf("PoolSize = %d, want the %d default", cfg.PoolSize, defaultServeBrowserPool)
	}
	if defaultServeBrowserPool != 2 {
		t.Fatalf("defaultServeBrowserPool = %d, want 2", defaultServeBrowserPool)
	}
}

func TestBrowserConfigHonoursExplicitPoolSize(t *testing.T) {
	cfg, err := browserConfigFromFlags(true, false, "", 4)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.PoolSize != 4 {
		t.Fatalf("PoolSize = %d, want 4", cfg.PoolSize)
	}

	// The documented ceiling is accepted; the pool is bounded on purpose
	// (each instance is a full Chromium process).
	cfg, err = browserConfigFromFlags(true, false, "", maxServeBrowserPool)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.PoolSize != maxServeBrowserPool {
		t.Fatalf("PoolSize = %d, want the %d maximum", cfg.PoolSize, maxServeBrowserPool)
	}
}

// -browser-pool without -browser would silently do nothing (no manager is
// created), exactly like -browser-no-sandbox; refuse it instead.
func TestBrowserConfigRefusesPoolWithoutBrowser(t *testing.T) {
	_, err := browserConfigFromFlags(false, false, "", 4)
	if err == nil {
		t.Fatal("-browser-pool without -browser must be rejected")
	}
	if !strings.Contains(err.Error(), "-browser-pool") || !strings.Contains(err.Error(), "-browser") {
		t.Fatalf("error should name both flags: %v", err)
	}
}

func TestBrowserConfigRejectsOutOfRangePoolSize(t *testing.T) {
	for _, pool := range []int{-1, maxServeBrowserPool + 1} {
		_, err := browserConfigFromFlags(true, false, "", pool)
		if err == nil {
			t.Fatalf("-browser-pool %d must be rejected", pool)
		}
		if !strings.Contains(err.Error(), "-browser-pool") {
			t.Fatalf("-browser-pool %d: error should name the flag: %v", pool, err)
		}
	}
}
