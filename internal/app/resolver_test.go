package app

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/tiptop32/twarp/internal/config"
	"github.com/tiptop32/twarp/internal/sysexec"
)

func TestSyncResolversSwitchesDNSWithTunnelMode(t *testing.T) {
	dir := t.TempDir()
	flush := sysexec.ExpectedCall{Call: sysexec.Call{Name: "killall", Args: []string{"-HUP", "mDNSResponder"}}}
	runner := &sysexec.Fake{Expect: []sysexec.ExpectedCall{flush, flush, flush}}
	service := New(Deps{ResolverDir: dir, Runner: runner}, ActorCLI)
	cfg := config.Config{Gateway: config.GatewayConfig{Domains: []string{"gateway.example"}}}
	for _, tt := range []struct {
		gatewayOnly bool
		nameserver  string
	}{
		{gatewayOnly: false, nameserver: "172.19.0.2"},
		{gatewayOnly: true, nameserver: "172.20.0.2"},
		{gatewayOnly: false, nameserver: "172.19.0.2"},
	} {
		cfg.GatewayOnly = tt.gatewayOnly
		if _, err := service.SyncResolvers(t.Context(), cfg); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(filepath.Join(dir, "gateway.example"))
		want := "# Managed by twarp; do not edit. Removed by: sudo twarp stop / uninstall\nnameserver " + tt.nameserver + "\n"
		if err != nil || string(data) != want {
			t.Fatalf("gateway resolver in gateway-only mode %t = %q, %v; want %q", tt.gatewayOnly, data, err, want)
		}
	}
	if err := runner.Verify(); err != nil {
		t.Fatal(err)
	}
}
