package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tiptop32/twarp/internal/launchd"
	"github.com/tiptop32/twarp/internal/sysexec"
)

func launchdFixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "internal", "launchd", "testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

var (
	routeCall     = sysexec.Call{Name: "route", Args: []string{"-n", "get", "1.1.1.1"}}
	printCall     = sysexec.Call{Name: "launchctl", Args: []string{"print", "system/dev.twarp.singbox"}}
	bootoutCall   = sysexec.Call{Name: "launchctl", Args: []string{"bootout", "system/dev.twarp.singbox"}}
	disableCall   = sysexec.Call{Name: "launchctl", Args: []string{"disable", "system/dev.twarp.singbox"}}
	enableCall    = sysexec.Call{Name: "launchctl", Args: []string{"enable", "system/dev.twarp.singbox"}}
	kickstartCall = sysexec.Call{Name: "launchctl", Args: []string{"kickstart", "-k", "system/dev.twarp.singbox"}}
	bootstrapCall = sysexec.Call{Name: "launchctl", Args: []string{"bootstrap", "system", launchd.SingBoxPlistPath}}
)

func TestRunStartAndStopWithoutRootGoThroughDaemon(t *testing.T) {
	for command, op := range map[string]string{"start": "up", "stop": "down"} {
		fixture := newCLIRenderFixture(t, 0)
		fixture.deps.Sys = cliTestSys{euid: 501, env: map[string]string{}}
		runner := &sysexec.Fake{}
		fixture.deps.Runner = runner
		fixture.deps.FS = &cliFakeFS{}
		daemon := &fakeDaemon{summary: command + " done"}
		fixture.deps.IPC = daemon.call
		stdout, stderr, code := runCLIForTest([]string{command}, fixture.deps)
		if code != 0 || stdout != command+" done\n" || stderr != "" || daemon.ops() != op {
			t.Fatalf("%s as user = (%d, %q, %q), ops %q; want %s through twarpd", command, code, stdout, stderr, daemon.ops(), op)
		}
		if len(runner.Calls) != 0 {
			t.Fatalf("%s as user ran commands directly: %v", command, runner.Calls)
		}
	}
}

func TestRunStartRequiresInstall(t *testing.T) {
	fixture := newCLIRenderFixture(t, 0)
	fixture.deps.Runner = &sysexec.Fake{}
	fixture.deps.FS = &cliFakeFS{stats: map[string]error{launchd.SingBoxPlistPath: os.ErrNotExist}}
	_, stderr, code := runCLIForTest([]string{"start"}, fixture.deps)
	if code != 1 || !strings.Contains(stderr, "sudo twarp install") {
		t.Fatalf("start without install = (%d, %q), want install hint", code, stderr)
	}
}

func installedStartFixture(t *testing.T) cliRenderFixture {
	t.Helper()
	fixture := newCLIRenderFixture(t, 0)
	if err := os.WriteFile(filepath.Join(fixture.out, "config.json"), []byte(`{"inbounds":[{"type":"tun","address":["172.19.0.1/30"]}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	return fixture
}

func TestRunStartRefusesWhileAnotherVPNHoldsRoute(t *testing.T) {
	fixture := installedStartFixture(t)
	runner := &sysexec.Fake{Expect: []sysexec.ExpectedCall{
		{Call: routeCall, Response: sysexec.Response{Output: launchdFixture(t, "route-utun-outline.txt")}},
		{Call: sysexec.Call{Name: "ifconfig", Args: []string{"utun7"}}, Response: sysexec.Response{Output: launchdFixture(t, "ifconfig-utun-outline.txt")}},
	}}
	fixture.deps.Runner = runner
	fixture.deps.FS = &cliFakeFS{}
	_, stderr, code := runCLIForTest([]string{"start"}, fixture.deps)
	if code != 1 || !strings.Contains(stderr, "another VPN holds the default route") {
		t.Fatalf("start with foreign VPN = (%d, %q), want refusal", code, stderr)
	}
	if err := runner.Verify(); err != nil {
		t.Fatal(err)
	}
}

func TestRunStartLoadsUnloadedService(t *testing.T) {
	fixture := installedStartFixture(t)
	runner := &sysexec.Fake{Expect: []sysexec.ExpectedCall{
		{Call: routeCall, Response: sysexec.Response{Output: launchdFixture(t, "route-en0.txt")}},
		{Call: printCall, Response: sysexec.Response{Err: errors.New("Could not find service")}},
		{Call: enableCall},
		{Call: bootstrapCall},
	}}
	fixture.deps.Runner = runner
	fixture.deps.FS = &cliFakeFS{}
	stdout, stderr, code := runCLIForTest([]string{"start"}, fixture.deps)
	if code != 0 || !strings.Contains(stdout, "started") {
		t.Fatalf("start = (%d, %q, %q), want started", code, stdout, stderr)
	}
	if err := runner.Verify(); err != nil {
		t.Fatal(err)
	}
}

func TestRunStartRestartsLoadedButInactiveService(t *testing.T) {
	fixture := installedStartFixture(t)
	runner := &sysexec.Fake{Expect: []sysexec.ExpectedCall{
		{Call: routeCall, Response: sysexec.Response{Output: launchdFixture(t, "route-en0.txt")}},
		{Call: printCall, Response: sysexec.Response{Output: []byte("state = not running\n")}},
		{Call: enableCall},
		{Call: kickstartCall},
	}}
	fixture.deps.Runner = runner
	fixture.deps.FS = &cliFakeFS{}
	stdout, stderr, code := runCLIForTest([]string{"start"}, fixture.deps)
	if code != 0 || !strings.Contains(stdout, "started") {
		t.Fatalf("start = (%d, %q, %q), want started", code, stdout, stderr)
	}
	if err := runner.Verify(); err != nil {
		t.Fatal(err)
	}
}

func TestRunStartEnablesActiveTunnel(t *testing.T) {
	fixture := installedStartFixture(t)
	runner := &sysexec.Fake{Expect: []sysexec.ExpectedCall{
		{Call: routeCall, Response: sysexec.Response{Output: launchdFixture(t, "route-utun-own.txt")}},
		{Call: sysexec.Call{Name: "ifconfig", Args: []string{"utun9"}}, Response: sysexec.Response{Output: launchdFixture(t, "ifconfig-utun-own.txt")}},
		{Call: printCall, Response: sysexec.Response{Output: []byte("state = running\n")}},
		{Call: enableCall},
	}}
	fixture.deps.Runner = runner
	fixture.deps.FS = &cliFakeFS{}
	stdout, _, code := runCLIForTest([]string{"start"}, fixture.deps)
	if code != 0 || !strings.Contains(stdout, "already running") {
		t.Fatalf("start = (%d, %q), want already running", code, stdout)
	}
	if err := runner.Verify(); err != nil {
		t.Fatal(err)
	}
}

func TestRunStartEnablesRunningServiceWithoutRoute(t *testing.T) {
	fixture := installedStartFixture(t)
	runner := &sysexec.Fake{Expect: []sysexec.ExpectedCall{
		{Call: routeCall, Response: sysexec.Response{Output: launchdFixture(t, "route-en0.txt")}},
		{Call: printCall, Response: sysexec.Response{Output: []byte("state = running\n")}},
		{Call: enableCall},
	}}
	fixture.deps.Runner = runner
	fixture.deps.FS = &cliFakeFS{}
	stdout, stderr, code := runCLIForTest([]string{"start"}, fixture.deps)
	if code != 0 || stderr != "" || !strings.Contains(stdout, "does not hold the default route yet") {
		t.Fatalf("start = (%d, %q, %q), want running status", code, stdout, stderr)
	}
	if err := runner.Verify(); err != nil {
		t.Fatal(err)
	}
}

// An unrecognized launchctl print failure must abort start before any state
// change: only known absence markers may classify the service as unloaded.
func TestRunStartFailsOnUnexpectedPrintError(t *testing.T) {
	fixture := installedStartFixture(t)
	runner := &sysexec.Fake{Expect: []sysexec.ExpectedCall{
		{Call: routeCall, Response: sysexec.Response{Output: launchdFixture(t, "route-en0.txt")}},
		{Call: printCall, Response: sysexec.Response{Err: errors.New("launchctl print: connect failed: Broken pipe")}},
	}}
	fixture.deps.Runner = runner
	fixture.deps.FS = &cliFakeFS{}
	_, stderr, code := runCLIForTest([]string{"start"}, fixture.deps)
	if code != 1 || !strings.Contains(stderr, "inspect sing-box service") {
		t.Fatalf("start = (%d, %q), want inspect failure", code, stderr)
	}
	if err := runner.Verify(); err != nil {
		t.Fatal(err)
	}
}

// stop must persist a disabled flag: bootout alone lets launchd relaunch the
// KeepAlive/RunAtLoad daemon after reboot.
func TestRunStopPersistsDisabledStateIdempotently(t *testing.T) {
	for _, response := range []sysexec.Response{{}, {Err: errors.New("Boot-out failed: 3: No such process")}} {
		fixture := newCLIRenderFixture(t, 0)
		expect := []sysexec.ExpectedCall{{Call: bootoutCall, Response: response}}
		if response.Err == nil {
			expect = append(expect, sysexec.ExpectedCall{Call: printCall, Response: sysexec.Response{Err: errors.New("Could not find service")}})
		}
		runner := &sysexec.Fake{Expect: append(expect, sysexec.ExpectedCall{Call: disableCall})}
		fixture.deps.Runner = runner
		fixture.deps.FS = &cliFakeFS{}
		stdout, stderr, code := runCLIForTest([]string{"stop"}, fixture.deps)
		if code != 0 || !strings.Contains(stdout, "stopped") {
			t.Fatalf("stop = (%d, %q, %q), want stopped", code, stdout, stderr)
		}
		if err := runner.Verify(); err != nil {
			t.Fatal(err)
		}
	}
}

// start after stop must clear the persisted disabled flag before kickstart or
// bootstrap, otherwise launchd keeps the service off.
func TestRunStartReenablesAfterStop(t *testing.T) {
	for _, scenario := range []struct {
		name      string
		printResp sysexec.Response
		then      sysexec.Call
	}{
		{name: "booted out", printResp: sysexec.Response{Err: errors.New("Could not find service")}, then: bootstrapCall},
		{name: "loaded but inactive", printResp: sysexec.Response{Output: []byte("state = exited\n")}, then: kickstartCall},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			fixture := installedStartFixture(t)
			runner := &sysexec.Fake{Expect: []sysexec.ExpectedCall{
				{Call: routeCall, Response: sysexec.Response{Output: launchdFixture(t, "route-en0.txt")}},
				{Call: printCall, Response: scenario.printResp},
				{Call: enableCall},
				{Call: scenario.then},
			}}
			fixture.deps.Runner = runner
			fixture.deps.FS = &cliFakeFS{}
			stdout, stderr, code := runCLIForTest([]string{"start"}, fixture.deps)
			if code != 0 || !strings.Contains(stdout, "started") {
				t.Fatalf("start = (%d, %q, %q), want started", code, stdout, stderr)
			}
			if err := runner.Verify(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// After stop the own utun can keep holding the default route for a while.
// start must not report "already running" from the route alone: launchd is
// the authority, and an unloaded service gets bootstrap while a loaded but
// inactive one gets kickstart.
func TestRunStartRecoversFromStaleOwnTunAfterStop(t *testing.T) {
	for _, scenario := range []struct {
		name      string
		printResp sysexec.Response
		then      sysexec.Call
	}{
		{name: "booted out", printResp: sysexec.Response{Err: errors.New("Could not find service")}, then: bootstrapCall},
		{name: "loaded but inactive", printResp: sysexec.Response{Output: []byte("state = exited\n")}, then: kickstartCall},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			fixture := installedStartFixture(t)
			runner := &sysexec.Fake{Expect: []sysexec.ExpectedCall{
				{Call: routeCall, Response: sysexec.Response{Output: launchdFixture(t, "route-utun-own.txt")}},
				{Call: sysexec.Call{Name: "ifconfig", Args: []string{"utun9"}}, Response: sysexec.Response{Output: launchdFixture(t, "ifconfig-utun-own.txt")}},
				{Call: printCall, Response: scenario.printResp},
				{Call: enableCall},
				{Call: scenario.then},
			}}
			fixture.deps.Runner = runner
			fixture.deps.FS = &cliFakeFS{}
			stdout, stderr, code := runCLIForTest([]string{"start"}, fixture.deps)
			if code != 0 || !strings.Contains(stdout, "started") {
				t.Fatalf("start = (%d, %q, %q), want started", code, stdout, stderr)
			}
			if err := runner.Verify(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// Gateway domains need a resolver file while the tunnel runs: otherwise a DNS
// server on the local subnet answers outside the TUN. start and apply write
// the files, stop removes them, and a foreign file is never touched.
func TestResolverFilesFollowTunnelLifecycle(t *testing.T) {
	fixture := installedStartFixture(t)
	resolverDir := filepath.Join(t.TempDir(), "resolver")
	fixture.deps.ResolverDir = resolverDir
	fixture.deps.FS = &cliFakeFS{}
	if err := os.MkdirAll(resolverDir, 0o755); err != nil {
		t.Fatal(err)
	}
	foreignPath := filepath.Join(resolverDir, "other.example")
	if err := os.WriteFile(foreignPath, []byte("nameserver 192.0.2.1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	flushCall := sysexec.Call{Name: "killall", Args: []string{"-HUP", "mDNSResponder"}}
	managedPath := filepath.Join(resolverDir, "intra.example")

	runner := &sysexec.Fake{Expect: []sysexec.ExpectedCall{
		{Call: routeCall, Response: sysexec.Response{Output: launchdFixture(t, "route-en0.txt")}},
		{Call: printCall, Response: sysexec.Response{Output: []byte("state = not running\n")}},
		{Call: enableCall},
		{Call: kickstartCall},
		{Call: flushCall},
	}}
	fixture.deps.Runner = runner
	stdout, stderr, code := runCLIForTest([]string{"start"}, fixture.deps)
	if code != 0 || !strings.Contains(stdout, "started") {
		t.Fatalf("start = (%d, %q, %q), want started", code, stdout, stderr)
	}
	if err := runner.Verify(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(managedPath)
	if err != nil || !strings.Contains(string(data), "nameserver 172.19.0.2\n") {
		t.Fatalf("resolver file = (%q, %v), want TUN DNS nameserver", data, err)
	}

	// The file is current, so a running apply changes nothing and skips the flush.
	runner = &sysexec.Fake{Expect: []sysexec.ExpectedCall{
		{Call: sysexec.Call{Name: "/test/sing-box", Args: []string{"check", "-c", filepath.Join(fixture.out, "config.json")}}},
		{Call: printCall, Response: sysexec.Response{Output: []byte("state = running\n")}},
		{Call: sysexec.Call{Name: "launchctl", Args: []string{"kill", "SIGHUP", "system/dev.twarp.singbox"}}},
	}}
	fixture.deps.Runner = &applyCandidateRunner{Fake: runner, configPath: filepath.Join(fixture.out, "config.json")}
	stdout, stderr, code = runCLIForTest([]string{"apply"}, fixture.deps)
	if code != 0 || !strings.Contains(stdout, "applied and reloaded") {
		t.Fatalf("apply = (%d, %q, %q), want reload success", code, stdout, stderr)
	}
	if err := runner.Verify(); err != nil {
		t.Fatal(err)
	}

	runner = &sysexec.Fake{Expect: []sysexec.ExpectedCall{
		{Call: bootoutCall},
		{Call: printCall, Response: sysexec.Response{Err: errors.New("Could not find service")}},
		{Call: disableCall},
		{Call: flushCall},
	}}
	fixture.deps.Runner = runner
	stdout, stderr, code = runCLIForTest([]string{"stop"}, fixture.deps)
	if code != 0 || !strings.Contains(stdout, "stopped") {
		t.Fatalf("stop = (%d, %q, %q), want stopped", code, stdout, stderr)
	}
	if err := runner.Verify(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(managedPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("managed resolver file after stop: %v, want removed", err)
	}
	if data, err := os.ReadFile(foreignPath); err != nil || string(data) != "nameserver 192.0.2.1\n" {
		t.Fatalf("foreign resolver file = (%q, %v), want unchanged", data, err)
	}
}

func TestApplyReportsForeignResolverFile(t *testing.T) {
	fixture := newCLIRenderFixture(t, 0)
	resolverDir := t.TempDir()
	fixture.deps.ResolverDir = resolverDir
	fixture.deps.FS = &cliFakeFS{}
	if err := os.WriteFile(filepath.Join(resolverDir, "intra.example"), []byte("nameserver 192.0.2.1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runner := &sysexec.Fake{Expect: []sysexec.ExpectedCall{
		{Call: sysexec.Call{Name: "/test/sing-box", Args: []string{"check", "-c", filepath.Join(fixture.out, "config.json")}}},
		{Call: printCall, Response: sysexec.Response{Output: []byte("state = exited\n")}},
		{Call: kickstartCall},
	}}
	fixture.deps.Runner = &applyCandidateRunner{Fake: runner, configPath: filepath.Join(fixture.out, "config.json")}
	stdout, stderr, code := runCLIForTest([]string{"apply"}, fixture.deps)
	if code != 0 || !strings.Contains(stdout, "not managed by twarp, left as is in "+resolverDir+": intra.example") {
		t.Fatalf("apply = (%d, %q, %q), want foreign resolver note", code, stdout, stderr)
	}
	if err := runner.Verify(); err != nil {
		t.Fatal(err)
	}
}
