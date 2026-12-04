package app

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"time"

	"github.com/tiptop32/twarp/internal/config"
	"github.com/tiptop32/twarp/internal/ipc"
	"github.com/tiptop32/twarp/internal/render"
	"github.com/tiptop32/twarp/internal/state"
)

// GatewayEntry is one gateway CIDR with its provenance.
type GatewayEntry = state.Entry

// AddResult reports the outcome of AddGatewayCIDR.
type AddResult = state.AddResult

// RemoveResult reports the outcome of RemoveGatewayCIDR.
type RemoveResult = state.RemoveResult

// AddGatewayRequest is one gateway CIDR addition.
type AddGatewayRequest struct {
	CIDR    string
	Comment string
	// Force skips the allowed_ranges check. Only the CLI offers it.
	Force bool
}

// NotInstalledWarning explains why a successful change did not reach sing-box yet.
const NotInstalledWarning = "twarp is not installed yet: saved to gateway-ips.json; sudo twarp install will write the rule-set"

// Gateway manages the user-owned gateway CIDR list for one actor.
type Gateway struct {
	store         *state.Store
	actor         string
	allowedRanges []netip.Prefix
	rulesDir      string
	refreshRoutes func(context.Context) error
}

// NewGateway wraps an existing store. Service.Gateway builds one from config.
func NewGateway(store *state.Store, actor string, allowedRanges []netip.Prefix, rulesDir string) *Gateway {
	return &Gateway{store: store, actor: actor, allowedRanges: append([]netip.Prefix(nil), allowedRanges...), rulesDir: rulesDir}
}

// Gateway loads config and returns the gateway list manager. It refuses root:
// the state, lock and audit files must stay owned by the user.
func (s *Service) Gateway() (*Gateway, error) {
	if s.isRoot() {
		return nil, ErrRootForbidden
	}
	paths, err := config.Resolve(s.deps.Sys)
	if err != nil {
		return nil, err
	}
	cfg, err := config.Load(paths.ConfigFile())
	if err != nil {
		return nil, err
	}
	// the address keeps CIDRs that contain the SOCKS host out of the list
	socks, err := s.GatewaySOCKS(context.Background(), cfg)
	if err != nil {
		return nil, err
	}
	gatewaySocks := socks.Addr()

	var running func() bool
	secrets, err := config.LoadSecrets(paths.SecretsFile())
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if s.deps.Clash != nil && (err == nil || cfg.GatewayOnly) {
		running = s.deps.Clash(cfg, secrets)
	}
	store := state.New(state.Options{
		File:          paths.GatewayIPsFile(),
		LockFile:      paths.LockFile(),
		AuditFile:     paths.AuditFile(),
		AllowedRanges: cfg.Gateway.AllowedRanges,
		GatewaySocks:  gatewaySocks,
		OnChange:      render.OnChangeWriter(paths.RulesDir()),
		Running:       running,
	})
	gateway := NewGateway(store, s.actor, cfg.Gateway.AllowedRanges, paths.RulesDir())
	if cfg.GatewayOnly {
		gateway.refreshRoutes = func(ctx context.Context) error {
			ctx, cancel := context.WithTimeout(ctx, time.Minute)
			defer cancel()
			actor := ipc.ActorCLI
			if s.actor == ActorTUI {
				actor = ipc.ActorTUI
			}
			_, err := ipc.Call(ctx, ipc.SocketPath(s.deps.Sys.Getenv), ipc.Request{Op: ipc.OpApply, Actor: actor})
			if err != nil {
				return fmt.Errorf("state saved but gateway routes were not refreshed: %w; run: twarp apply", err)
			}
			return nil
		}
	}
	return gateway, nil
}

// ListGatewayCIDRs loads the current config and lists the gateway CIDRs. Like
// the other Service gateway methods it rereads twarp.yaml on every call, so a
// long-running front end picks up allowed_ranges edits.
func (s *Service) ListGatewayCIDRs(ctx context.Context) ([]GatewayEntry, error) {
	gateway, err := s.Gateway()
	if err != nil {
		return nil, err
	}
	return gateway.ListGatewayCIDRs(ctx)
}

// AddGatewayCIDR loads the current config and adds a gateway CIDR.
func (s *Service) AddGatewayCIDR(ctx context.Context, request AddGatewayRequest) (AddResult, error) {
	gateway, err := s.Gateway()
	if err != nil {
		return AddResult{}, err
	}
	return gateway.AddGatewayCIDR(ctx, request)
}

// RemoveGatewayCIDR loads the current config and removes a gateway CIDR.
func (s *Service) RemoveGatewayCIDR(ctx context.Context, cidr string) (RemoveResult, error) {
	gateway, err := s.Gateway()
	if err != nil {
		return RemoveResult{}, err
	}
	return gateway.RemoveGatewayCIDR(ctx, cidr)
}

// Installed reports whether install created the rule-set that sing-box reads.
func (s *Service) Installed() bool {
	paths, err := config.Resolve(s.deps.Sys)
	return err == nil && render.Installed(paths.RulesDir())
}

// ListGatewayCIDRs returns the gateway CIDRs sorted by address.
func (g *Gateway) ListGatewayCIDRs(context.Context) ([]GatewayEntry, error) {
	return g.store.List()
}

// AddGatewayCIDR validates and adds a CIDR. Before install the change is
// only saved; check Installed to tell the user.
func (g *Gateway) AddGatewayCIDR(ctx context.Context, request AddGatewayRequest) (AddResult, error) {
	result, err := g.store.Add(ctx, g.actor, request.CIDR, request.Comment, request.Force)
	if err == nil && result.Status == state.AddStatusAdded && g.refreshRoutes != nil && g.Installed() {
		err = g.refreshRoutes(ctx)
	}
	return result, err
}

// RemoveGatewayCIDR removes the exact normalized CIDR if present.
func (g *Gateway) RemoveGatewayCIDR(ctx context.Context, cidr string) (RemoveResult, error) {
	result, err := g.store.Remove(ctx, g.actor, cidr)
	if err == nil && result.Status == state.RemoveStatusRemoved && g.refreshRoutes != nil && g.Installed() {
		err = g.refreshRoutes(ctx)
	}
	return result, err
}

// AllowedRanges returns gateway.allowed_ranges from twarp.yaml.
func (g *Gateway) AllowedRanges() []netip.Prefix {
	return append([]netip.Prefix(nil), g.allowedRanges...)
}

// Installed reports whether install created the rule-set that sing-box reads.
func (g *Gateway) Installed() bool {
	return render.Installed(g.rulesDir)
}

// AddResultText is the one-line summary of an add shared by front ends.
func AddResultText(result AddResult) string {
	switch result.Status {
	case state.AddStatusAlreadyPresent:
		return fmt.Sprintf("already present: %s", result.CIDR)
	case state.AddStatusCoveredBy:
		return fmt.Sprintf("covered by %s: %s", result.CoveredBy, result.CIDR)
	default:
		return fmt.Sprintf("added %s", result.CIDR)
	}
}

// RemoveResultText is the one-line summary of a remove shared by front ends.
func RemoveResultText(result RemoveResult) string {
	if result.Status == state.RemoveStatusRemoved {
		return fmt.Sprintf("removed %s", result.CIDR)
	}
	return fmt.Sprintf("not found: %s", result.CIDR)
}
