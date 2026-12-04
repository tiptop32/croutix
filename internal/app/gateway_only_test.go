package app

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tiptop32/twarp/internal/config"
	"github.com/tiptop32/twarp/internal/ipc"
	"github.com/tiptop32/twarp/internal/state"
)

func TestGatewayOnlyCIDREditsRefreshRoutesOutsideStateLock(t *testing.T) {
	service, base := newTestService(t, 501)
	service.deps.Clash = func(config.Config, config.Secrets) func() bool {
		return func() bool { return true }
	}
	home := filepath.Join(base, "home")
	path := filepath.Join(home, "twarp.yaml")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(data, []byte("gateway_only: true\nvpn:\n  enabled: false\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(base, "out", "rules"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Keep the socket below the macOS Unix-domain path limit.
	dir, err := os.MkdirTemp("/tmp", "twarp-routes-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "ipc.sock")
	system := service.deps.Sys.(testSys)
	system.env["TWARP_SOCKET"] = socket
	observed := make(chan []netip.Prefix, 3)
	server, err := ipc.Listen(socket, []int{os.Getuid()}, func(_ context.Context, request ipc.Request) ipc.Response {
		if request.Op != ipc.OpApply {
			return ipc.Response{Error: "only apply may refresh routes"}
		}
		// The real Apply acquires this same shared lock. Calling it while
		// Store.Add/Remove holds LOCK_EX would deadlock.
		prefixes, err := state.ReadPrefixes(filepath.Join(home, "gateway-ips.json"), filepath.Join(home, "gateway-ips.lock"))
		if err != nil {
			return ipc.Response{Error: err.Error()}
		}
		observed <- prefixes
		if len(prefixes) > 0 && prefixes[0].Addr() == netip.MustParseAddr("100.64.21.1") {
			return ipc.Response{Error: "apply failed"}
		}
		return ipc.Response{OK: true}
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = server.Serve(ctx); close(done) }()
	t.Cleanup(func() { cancel(); _ = server.Close(); <-done })
	ctx, timeout := context.WithTimeout(ctx, 2*time.Second)
	defer timeout()
	if added, err := service.AddGatewayCIDR(ctx, AddGatewayRequest{CIDR: "100.64.20.1"}); err != nil || !added.SingBoxRunning {
		t.Fatalf("adding a route without secrets must observe the running gateway: %+v, %v", added, err)
	}
	if got := <-observed; len(got) != 1 || got[0].String() != "100.64.20.1/32" {
		t.Fatalf("apply did not see the added route: %v", got)
	}
	if _, err := service.RemoveGatewayCIDR(ctx, "100.64.20.1"); err != nil {
		t.Fatal(err)
	}
	if got := <-observed; len(got) != 0 {
		t.Fatalf("apply retained a removed route: %v", got)
	}
	if _, err := service.AddGatewayCIDR(ctx, AddGatewayRequest{CIDR: "100.64.21.1"}); err == nil || !strings.Contains(err.Error(), "state saved but gateway routes were not refreshed") {
		t.Fatalf("failed refresh must report the persisted state: %v", err)
	}
	<-observed
	entries, err := service.ListGatewayCIDRs(ctx)
	if err != nil || len(entries) != 1 || entries[0].CIDR.String() != "100.64.21.1/32" {
		t.Fatalf("refresh failure lost saved state: %v, %v", entries, err)
	}
}
