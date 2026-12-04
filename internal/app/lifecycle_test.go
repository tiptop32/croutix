package app

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tiptop32/twarp/internal/sysexec"
)

const fullTUNConfig = `{"inbounds":[{"type":"tun","address":["172.19.0.1/30"]}]}`

var (
	startRouteOutput = []byte("   route to: 1.1.1.1\ndestination: default\n  interface: en0\n")
	startPrintCall   = sysexec.Call{Name: "launchctl", Args: []string{"print", "system/dev.twarp.singbox"}}
)

type startFileInfo struct{}

func (startFileInfo) Name() string       { return "dev.twarp.singbox.plist" }
func (startFileInfo) Size() int64        { return 100 }
func (startFileInfo) Mode() fs.FileMode  { return 0o600 }
func (startFileInfo) ModTime() time.Time { return time.Time{} }
func (startFileInfo) IsDir() bool        { return false }
func (startFileInfo) Sys() any           { return nil }

type startFakeFS struct {
	installed []byte
}

func (startFakeFS) MkdirAll(string, fs.FileMode) error { return nil }
func (startFakeFS) Chown(string, int, int) error       { return nil }
func (startFakeFS) WriteFile(string, []byte, fs.FileMode) error {
	return nil
}
func (startFakeFS) WriteFileOwned(string, []byte, fs.FileMode, int, int) error {
	return nil
}
func (startFakeFS) WriteFileCandidate(string, []byte, fs.FileMode) (string, error) {
	return "", nil
}
func (startFakeFS) PromoteFile(string, string) error { return nil }
func (filesystem startFakeFS) ReadFile(string) ([]byte, error) {
	if filesystem.installed == nil {
		return nil, os.ErrNotExist
	}
	return filesystem.installed, nil
}
func (startFakeFS) Remove(string) error              { return nil }
func (startFakeFS) Stat(string) (os.FileInfo, error) { return startFileInfo{}, nil }

func TestStartFailsOnUnexpectedPrintError(t *testing.T) {
	printErr := errors.New("launchctl print: connect failed: Broken pipe")
	runner := &sysexec.Fake{Expect: []sysexec.ExpectedCall{
		{Call: sysexec.Call{Name: "route", Args: []string{"-n", "get", "1.1.1.1"}}, Response: sysexec.Response{Output: startRouteOutput}},
		{Call: startPrintCall, Response: sysexec.Response{Err: printErr}},
	}}
	service, _ := newTestService(t, 0)
	service.deps.Runner, service.deps.FS = runner, startFakeFS{installed: []byte(fullTUNConfig)}

	_, err := service.Start(context.Background())
	if err == nil || !strings.Contains(err.Error(), "inspect sing-box service") {
		t.Fatalf("Start() error = %v, want inspect sing-box service failure", err)
	}
	if !errors.Is(err, printErr) {
		t.Fatalf("Start() error = %v, want it to wrap %v", err, printErr)
	}
	if err := runner.Verify(); err != nil {
		t.Fatal(err)
	}
}

func TestStartTreatsKnownAbsenceAsUnload(t *testing.T) {
	for name, printResponse := range map[string]struct {
		response sysexec.Response
		call     sysexec.Call
	}{
		"service absent": {
			response: sysexec.Response{Err: errors.New("launchctl print: exit status 113: Could not find service")},
			call:     sysexec.Call{Name: "launchctl", Args: []string{"bootstrap", "system", "/Library/LaunchDaemons/dev.twarp.singbox.plist"}},
		},
		"service stopped": {
			response: sysexec.Response{Output: []byte("dev.twarp.singbox => {\n\tstate = not running\n}\n")},
			call:     sysexec.Call{Name: "launchctl", Args: []string{"kickstart", "-k", "system/dev.twarp.singbox"}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			runner := &sysexec.Fake{Expect: []sysexec.ExpectedCall{
				{Call: sysexec.Call{Name: "route", Args: []string{"-n", "get", "1.1.1.1"}}, Response: sysexec.Response{Output: startRouteOutput}},
				{Call: startPrintCall, Response: printResponse.response},
				{Call: sysexec.Call{Name: "launchctl", Args: []string{"enable", "system/dev.twarp.singbox"}}},
				{Call: printResponse.call},
			}}
			service, _ := newTestService(t, 0)
			service.deps.Runner, service.deps.FS = runner, startFakeFS{installed: []byte(fullTUNConfig)}

			summary, err := service.Start(context.Background())
			if err != nil || summary != "started; check: twarp status" {
				t.Fatalf("Start() = (%q, %v), want started summary", summary, err)
			}
			if err := runner.Verify(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestStartGatewayOnlyCoexistsWithForeignDefault(t *testing.T) {
	for _, tt := range []struct {
		name    string
		address string
		state   sysexec.Response
		start   bool
		summary string
	}{
		{
			name: "foreign tunnel and unloaded service", address: "172.19.0.1",
			state: sysexec.Response{Err: errors.New("Could not find service")},
			start: true, summary: "started; check: twarp status",
		},
		{
			name: "foreign tunnel and running service", address: "172.19.0.1",
			state:   sysexec.Response{Output: []byte("state = running\n")},
			summary: "sing-box is running but does not hold gateway routes yet; check: twarp status",
		},
		{
			name: "selective tunnel and running service", address: "172.20.0.1",
			state:   sysexec.Response{Output: []byte("state = running\n")},
			summary: "already running on utun4",
		},
		{
			name: "stale selective tunnel", address: "172.20.0.1",
			state: sysexec.Response{Err: errors.New("Could not find service")},
			start: true, summary: "started; check: twarp status",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			service, base := newTestService(t, 0)
			path := filepath.Join(base, "home", "twarp.yaml")
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			data = append(data, []byte("gateway_only: true\nvpn:\n  enabled: false\n")...)
			if err := os.WriteFile(path, data, 0o600); err != nil {
				t.Fatal(err)
			}
			expect := []sysexec.ExpectedCall{
				{Call: sysexec.Call{Name: "route", Args: []string{"-n", "get", "172.20.0.2"}}, Response: sysexec.Response{Output: []byte("route to: 172.20.0.2\ninterface: utun4\n")}},
				{Call: sysexec.Call{Name: "ifconfig", Args: []string{"utun4"}}, Response: sysexec.Response{Output: []byte("utun4: flags=8051\n\tinet " + tt.address + " --> " + tt.address + " netmask 0xfffffffc\n")}},
				{Call: startPrintCall, Response: tt.state},
				{Call: sysexec.Call{Name: "launchctl", Args: []string{"enable", "system/dev.twarp.singbox"}}},
			}
			if tt.start {
				expect = append(expect, sysexec.ExpectedCall{Call: sysexec.Call{Name: "launchctl", Args: []string{"bootstrap", "system", "/Library/LaunchDaemons/dev.twarp.singbox.plist"}}})
			}
			runner := &sysexec.Fake{Expect: expect}
			service.deps.Runner, service.deps.FS = runner, startFakeFS{
				installed: []byte(`{"inbounds":[{"type":"tun","address":["172.20.0.1/30","fdfe:dcba:9877::1/126"]}]}`),
			}
			summary, err := service.Start(t.Context())
			if err != nil || summary != tt.summary {
				t.Fatalf("Start() = (%q, %v), want %q", summary, err, tt.summary)
			}
			if err := runner.Verify(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestStartValidatesConfigBeforeInspectingRoutes(t *testing.T) {
	service, base := newTestService(t, 0)
	path := filepath.Join(base, "home", "twarp.yaml")
	if err := os.WriteFile(path, []byte("gateway_only: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runner := &sysexec.Fake{}
	service.deps.Runner, service.deps.FS = runner, startFakeFS{}
	if _, err := service.Start(t.Context()); err == nil || !strings.Contains(err.Error(), "validate config") {
		t.Fatalf("Start() error = %v, want invalid config", err)
	}
	if err := runner.Verify(); err != nil {
		t.Fatal(err)
	}
}

func TestStartRefusesUnappliedTunnelModeBeforeStartingOrUpdatingDNS(t *testing.T) {
	for _, tt := range []struct {
		name        string
		gatewayOnly bool
		installed   []byte
		wantError   string
	}{
		{
			name: "gateway-only requested with installed full tunnel", gatewayOnly: true,
			installed: []byte(`{"inbounds":[{"type":"tun","address":["172.19.0.1/30","fdfe:dcba:9876::1/126"]}]}`),
			wantError: "tunnel mode differs",
		},
		{
			name:      "full tunnel requested with installed gateway-only",
			installed: []byte(`{"inbounds":[{"type":"tun","address":["172.20.0.1/30","fdfe:dcba:9877::1/126"]}]}`),
			wantError: "tunnel mode differs",
		},
		{name: "full tunnel without installed config", wantError: "read installed sing-box config"},
		{name: "no TUN inbound", installed: []byte(`{"inbounds":[]}`), wantError: "no installed TUN inbound"},
		{
			name: "gateway-only requested without installed config", gatewayOnly: true,
			wantError: "read installed sing-box config",
		},
		{
			name: "gateway-only requested with unreadable JSON", gatewayOnly: true,
			installed: []byte("{"), wantError: "decode installed sing-box config",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			service, base := newTestService(t, 0)
			if tt.gatewayOnly {
				path := filepath.Join(base, "home", "twarp.yaml")
				data, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, append(data, []byte("gateway_only: true\nvpn:\n  enabled: false\n")...), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			dir := t.TempDir()
			resolverPath := filepath.Join(dir, "intra.example")
			resolver := []byte("# Managed by twarp; do not edit. Removed by: sudo twarp stop / uninstall\nnameserver 172.19.0.2\n")
			if err := os.WriteFile(resolverPath, resolver, 0o600); err != nil {
				t.Fatal(err)
			}
			runner := &sysexec.Fake{}
			service.deps.Runner, service.deps.FS = runner, startFakeFS{installed: tt.installed}
			service.deps.ResolverDir = dir
			hint := "run: twarp apply"
			if tt.wantError == "tunnel mode differs" {
				hint = "run: sudo twarp install"
			}
			if _, err := service.Start(t.Context()); err == nil || !strings.Contains(err.Error(), tt.wantError) || !strings.Contains(err.Error(), hint) {
				t.Fatalf("Start() error = %v, want %q and apply guidance", err, tt.wantError)
			}
			got, err := os.ReadFile(resolverPath)
			if err != nil || string(got) != string(resolver) {
				t.Fatalf("resolver changed before applying mode: %q, %v", got, err)
			}
			if err := runner.Verify(); err != nil {
				t.Fatal(err)
			}
		})
	}
}
