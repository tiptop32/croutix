package launchd

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/tiptop32/twarp/internal/render"
	"github.com/tiptop32/twarp/internal/sysexec"
)

const conflictingVPNHint = "another VPN holds the default route; quit it first"

// Conflict describes the interface routing the inspected destination. Addr
// is set only for utun interfaces, and Hint only for a conflicting default route.
type Conflict struct {
	Interface string
	Addr      string
	Hint      string
	OwnTUN    bool
}

// DetectConflict inspects the default route, or the selective TUN DNS route in
// gateway-only mode, where another VPN may keep the default route.
func DetectConflict(ctx context.Context, runner sysexec.Runner, gatewayOnly bool) (Conflict, error) {
	destination, routeName, ownAddress := "1.1.1.1", "default route", "172.19.0.1"
	if gatewayOnly {
		destination, routeName, ownAddress = render.GatewayOnlyTUNDNS, "gateway DNS route", "172.20.0.1"
	}
	output, err := runner.Run(ctx, "route", "-n", "get", destination)
	if err != nil {
		return Conflict{}, fmt.Errorf("inspect %s: %w", routeName, err)
	}

	interfaceName := fieldValue(string(output), "interface:")
	if interfaceName == "" {
		return Conflict{}, fmt.Errorf("inspect %s: interface is missing", routeName)
	}
	if !strings.HasPrefix(interfaceName, "utun") {
		return Conflict{Interface: interfaceName}, nil
	}

	output, err = runner.Run(ctx, "ifconfig", interfaceName)
	if err != nil {
		return Conflict{}, fmt.Errorf("inspect tunnel %s: %w", interfaceName, err)
	}
	address := fieldValue(string(output), "inet")
	if address == "" {
		return Conflict{}, fmt.Errorf("inspect tunnel %s: IPv4 address is missing", interfaceName)
	}
	if address == ownAddress {
		return Conflict{Interface: interfaceName, Addr: address, OwnTUN: true}, nil
	}
	conflict := Conflict{Interface: interfaceName, Addr: address}
	if !gatewayOnly {
		conflict.Hint = conflictingVPNHint
	}
	return conflict, nil
}

// CheckBrewService rejects a sing-box instance loaded by brew services.
func CheckBrewService(ctx context.Context, runner sysexec.Runner, uid int) error {
	targets := []string{
		"system/homebrew.mxcl.sing-box",
		sysexec.GUIDomain(uid) + "/homebrew.mxcl.sing-box",
	}
	for _, target := range targets {
		if _, err := runner.Run(ctx, "launchctl", "print", target); err == nil {
			return errors.New("brew services sing-box is loaded; run: brew services stop sing-box")
		}
	}
	return nil
}

func fieldValue(output, key string) string {
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == key {
			return fields[1]
		}
	}
	return ""
}
