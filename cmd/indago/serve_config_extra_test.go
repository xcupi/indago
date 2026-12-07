package main

import (
	"bytes"
	"github.com/indago/indago/internal/config"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestServeFirstTemplateExcludesRuntimeOverrides(t *testing.T) {
	t.Setenv(apiTokenEnv, "dummy-startup-token-at-least-32-characters")
	dir := t.TempDir()
	cert, key := writeTestTLSPair(t, t.TempDir(), "runtime")
	if err := cmdServe([]string{"-data", dir, "-addr", occupiedServeAddr(t), "-api-rate", "0", "-api-burst", "3", "-tls-cert", cert, "-tls-key", key}); err == nil {
		t.Fatal("expected bind failure")
	}
	cfg, err := config.Load(cfgPath(dir))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server != config.Default().Server {
		t.Fatalf("template retained runtime overrides: %+v", cfg.Server)
	}
	b, err := os.ReadFile(cfgPath(dir))
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{cert, key, os.Getenv(apiTokenEnv)} {
		if bytes.Contains(b, []byte(secret)) {
			t.Fatal("runtime TLS/token persisted")
		}
	}
}

func TestServeInvalidFlagsDoNotModifyConfig(t *testing.T) {
	t.Setenv(apiTokenEnv, "")
	for _, flags := range [][]string{{"-api-rate", "-1"}, {"-api-burst", "0"}, {"-tls-cert", "missing"}, {"-addr", "0.0.0.0:9999"}} {
		t.Run(flags[0]+flags[1], func(t *testing.T) {
			dir := t.TempDir()
			original := []byte(`{"server":{"addr":"127.0.0.1:9876"}}`)
			if err := os.WriteFile(cfgPath(dir), original, 0600); err != nil {
				t.Fatal(err)
			}
			if err := cmdServe(append([]string{"-data", dir}, flags...)); err == nil {
				t.Fatal("invalid flags accepted")
			}
			b, err := os.ReadFile(cfgPath(dir))
			if err != nil || !bytes.Equal(b, original) {
				t.Fatal("invalid startup modified config", err)
			}
		})
	}
}

func TestServeRejectsTargetWritesBeforeOpeningWorkspace(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "unopened")
	err := cmdServe([]string{"-data", dir, "-allow-state-changing"})
	if err == nil || !strings.Contains(err.Error(), "read-only") {
		t.Fatalf("expected read-only policy error, got %v", err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("invalid launch touched data directory: %v", err)
	}
}

// -read-only-targets narrows what the server may do; it must never widen the
// non-destructive policy, so the state-changing opt-in stays refused there too.
func TestServeRejectsTargetWritesInReadOnlyMode(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "unopened")
	err := cmdServe([]string{"-data", dir, "-read-only-targets", "-allow-state-changing"})
	if err == nil || !strings.Contains(err.Error(), "read-only") {
		t.Fatalf("expected read-only policy error, got %v", err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("invalid launch touched data directory: %v", err)
	}
}

// A browser/OAST flag combination that can never be honoured must be refused
// before the data directory is opened — and therefore before it is created.
// Otherwise a typo leaves a half-initialized workspace behind and the operator
// only learns about it on the next start.
func TestServeInvalidEngineFlagsDoNotOpenWorkspace(t *testing.T) {
	t.Setenv(apiTokenEnv, "")
	cases := []struct {
		name  string
		flags []string
		want  string
	}{
		{"oast address without a port", []string{"-oast-addr", "127.0.0.1"}, "host:port"},
		{"oast public URL without a listener", []string{"-oast-public-url", "https://abc.example-tunnel.net"}, "-oast-addr"},
		{"sandbox opt-out without a browser", []string{"-browser-no-sandbox"}, "-browser"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "unopened")
			err := cmdServe(append([]string{"-data", dir}, c.flags...))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("cmdServe(%v) = %v, want an error mentioning %q", c.flags, err, c.want)
			}
			if _, serr := os.Stat(dir); !os.IsNotExist(serr) {
				t.Fatalf("invalid flags touched data directory: %v", serr)
			}
		})
	}
}
