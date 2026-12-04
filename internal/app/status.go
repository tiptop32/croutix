package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/tiptop32/twarp/internal/config"
	"github.com/tiptop32/twarp/internal/geo"
	"github.com/tiptop32/twarp/internal/launchd"
	"github.com/tiptop32/twarp/internal/singbox"
	"github.com/tiptop32/twarp/internal/socksprobe"
	"github.com/tiptop32/twarp/internal/state"
	"github.com/tiptop32/twarp/internal/sysexec"
	"github.com/tiptop32/twarp/internal/uri"
	"github.com/tiptop32/twarp/internal/xray"
)

const (
	statusProbeTimeout = 2 * time.Second
	egressProbeTimeout = 5 * time.Second
	geoWarningAge      = 7 * 24 * time.Hour
)

// Level is the outcome of one status check.
type Level string

// Check levels.
const (
	LevelOK   Level = "OK"
	LevelWarn Level = "WARN"
	LevelFail Level = "FAIL"
)

// Check is one status check result.
type Check struct {
	Level  Level
	Name   string
	Detail string
}

// StatusOptions selects optional, slower checks.
type StatusOptions struct {
	// Network also compares the public egress address with the primary VPN server
	// and sends one CONNECT through the gateway to gateway.dns.
	Network bool
}

// Status is the result of every status check, plus the facts behind them for
// front ends that render a dashboard instead of a list.
type Status struct {
	Checks []Check

	SingBoxVersion string
	SingBoxRunning bool

	TunnelActive    bool
	TunnelInterface string
	TunnelAddr      string

	// GatewaySocks is gateway.socks as configured; GatewayLive is the
	// address sing-box runs on, when known.
	GatewaySocks     string
	GatewayLive      string
	GatewayReachable bool
	GatewayCIDRs     int

	// GeoUpdated is the oldest geo rule-set mtime; zero when one is missing.
	GeoUpdated time.Time

	// EgressIP is set when StatusOptions.Network ran and found the address.
	EgressIP string
}

// Failed reports whether any check failed.
func (status Status) Failed() bool {
	for _, check := range status.Checks {
		if check.Level == LevelFail {
			return true
		}
	}
	return false
}

func (status *Status) add(level Level, name, detail string) {
	status.Checks = append(status.Checks, Check{Level: level, Name: name, Detail: detail})
}

// Status runs every status check. Only a missing or invalid config stops it
// early: status is what people use while the setup is incomplete.
func (s *Service) Status(ctx context.Context, options StatusOptions) Status {
	var status Status
	paths, err := config.Resolve(s.deps.Sys)
	if err != nil {
		status.add(LevelFail, "config", err.Error())
		return status
	}
	cfg, err := config.Load(paths.ConfigFile())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			status.add(LevelFail, "config", "create ~/.config/twarp/twarp.yaml (see README)")
		} else {
			status.add(LevelFail, "config", err.Error())
		}
		return status
	}
	secrets, err := config.LoadSecrets(paths.SecretsFile())
	switch {
	case errors.Is(err, os.ErrNotExist):
		if !cfg.GatewayOnly {
			status.add(LevelFail, "secrets", "run twarp import < key.txt")
		}
	case err != nil:
		status.add(LevelFail, "secrets", err.Error())
	}

	s.checkSingBox(ctx, &status, cfg, secrets)
	live := s.liveGateway(ctx, paths)
	s.checkGateway(ctx, &status, cfg, live, gatewayCredentials(secrets), options.Network)
	checkLive(&status, live)
	s.checkTunnel(ctx, &status, cfg)
	checkGatewayCIDRs(&status, paths)
	if !cfg.GatewayOnly {
		checkGeo(&status, paths.GeoDir(), s.now(), cfg.VPN.ForceProviderDomains)
	}
	if options.Network && cfg.VPNEnabled() {
		if secrets.VPNURI == "" {
			status.add(LevelFail, "egress", "no vpn URI: run twarp import < key.txt")
		} else {
			s.checkEgress(ctx, &status, secrets.VPNURI)
		}
	}
	if err == nil && len(cfg.ActiveTunnels()) != 0 {
		s.checkAdditionalVPNs(ctx, &status, cfg, secrets, options.Network)
	}
	return status
}

func (s *Service) checkAdditionalVPNs(ctx context.Context, status *Status, cfg config.Config, secrets config.Secrets, network bool) {
	budget := statusProbeTimeout
	if network {
		budget += egressProbeTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	for _, tunnel := range cfg.ActiveTunnels() {
		info := describeTunnel(tunnel, secrets.VPNURIs[tunnel.Name])
		switch {
		case info.Problem != "":
			status.add(LevelFail, info.Tag, info.Problem)
		case tunnel.Xray == nil:
			status.add(LevelOK, info.Tag, info.Protocol+" credentials valid; no connectivity probe")
		case ctx.Err() != nil:
			status.add(LevelWarn, info.Tag, "Xray status probe budget exhausted")
		default:
			s.checkXray(ctx, status, cfg, secrets, tunnel, network)
		}
	}
}

func (s *Service) checkXray(ctx context.Context, status *Status, cfg config.Config, secrets config.Secrets, tunnel config.Tunnel, network bool) {
	tag := tunnel.Tag()
	if s.isRoot() || s.deps.Runner == nil {
		status.add(LevelWarn, tag, "Xray listener can only be checked from the owner’s login session")
		return
	}
	target := sysexec.GUIDomain(s.deps.Sys.Geteuid()) + "/" + xray.AgentLabel(tunnel.Name)
	probe, cancel := context.WithTimeout(ctx, statusProbeTimeout)
	owned := xray.OwnsPort(probe, s.deps.Runner, target, tunnel.Xray.Listen)
	cancel()
	if ctx.Err() != nil {
		status.add(LevelWarn, tag, "Xray status probe budget exhausted")
		return
	}
	if !owned {
		status.add(LevelFail, tag, "Xray login agent does not own the configured loopback port; run twarp xray install "+tunnel.Name)
		return
	}
	if !network {
		status.add(LevelOK, tag, "Xray is listening; upstream not probed")
		return
	}
	probe, cancel = context.WithTimeout(ctx, egressProbeTimeout)
	defer cancel()
	clash := singbox.Clash{Addr: cfg.ClashAPI, Secret: secrets.ClashSecret, Client: s.deps.HTTPClient}
	err := clash.ProbeXray(probe, tag)
	if ctx.Err() != nil {
		status.add(LevelWarn, tag, "Xray status probe budget exhausted")
		return
	}
	if err != nil {
		status.add(LevelFail, tag, "Xray is listening, but HTTPS probe failed: "+err.Error())
		return
	}
	status.add(LevelOK, tag, "HTTPS probe through Xray succeeded")
}

func (s *Service) checkSingBox(ctx context.Context, status *Status, cfg config.Config, secrets config.Secrets) {
	ctx, cancel := context.WithTimeout(ctx, statusProbeTimeout)
	defer cancel()
	version, err := (singbox.Clash{Addr: cfg.ClashAPI, Secret: secrets.ClashSecret, Client: s.deps.HTTPClient}).Version(ctx)
	switch {
	case err == nil:
		status.SingBoxRunning, status.SingBoxVersion = true, version
		status.add(LevelOK, "sing-box", "sing-box "+version)
	case errors.Is(err, singbox.ErrUnauthorized):
		status.SingBoxRunning = true
		status.add(LevelWarn, "sing-box", "running, but clash secret mismatch")
	default:
		status.add(LevelFail, "sing-box", fmt.Sprintf("not reachable at %s (is the service installed? sudo twarp install)", cfg.ClashAPI))
	}
}

// gatewayCredentials returns the gateway SOCKS credentials, nil without auth.
func gatewayCredentials(secrets config.Secrets) *socksprobe.Credentials {
	if !secrets.HasGatewayAuth() {
		return nil
	}
	return &socksprobe.Credentials{User: secrets.GatewaySocksUser, Password: secrets.GatewaySocksPassword}
}

// liveState is what status knows about the running config.
type liveState struct {
	gateway      netip.AddrPort // valid when the running gateway is known
	stale        bool
	resolveError string
}

// liveGateway asks twarpd, else reads config.json (root only, 0600), else
// only compares mtimes, which stat allows without read permission.
func (s *Service) liveGateway(ctx context.Context, paths config.Paths) liveState {
	if s.deps.Daemon != nil {
		daemonCtx, cancel := context.WithTimeout(ctx, statusProbeTimeout)
		live, err := s.deps.Daemon(daemonCtx)
		cancel()
		if err == nil && live != nil {
			state := liveState{stale: live.Stale, resolveError: live.LastResolveError}
			if addr, err := netip.ParseAddrPort(live.GatewayLive); err == nil {
				state.gateway = addr
			}
			return state
		}
	}
	var state liveState
	appliedAt, err := AppliedAt(paths.OutConfig())
	if err != nil {
		return state // not installed
	}
	if running, err := ReadLiveConfig(paths.OutConfig()); err == nil {
		state.gateway = running.Gateway
	}
	state.stale, _ = ConfigStale(paths, appliedAt)
	return state
}

func checkLive(status *Status, live liveState) {
	if live.resolveError != "" {
		detail := live.resolveError
		if live.gateway.IsValid() {
			detail += "; running on " + live.gateway.String()
		}
		status.add(LevelWarn, "gateway", detail)
	}
	if live.stale {
		status.add(LevelWarn, "config", "twarp.yaml or secrets.yaml changed after the last apply; run: twarp apply")
	}
}

// checkGateway dials the SOCKS gateway sing-box actually uses (the live
// address when known, else gateway.socks) and runs the SOCKS5 handshake, so
// an unrelated service on the port does not pass. A gateway.socks literal
// that differs from the live address is a warning, not OK: the running
// config is out of date. With network it also CONNECTs through the gateway
// to gateway.dns:53: a gateway that is up while its own upstream (the VPN on
// the proxy host) is down answers "network unreachable". The periodic probe
// stays at the handshake: the gateway logs every CONNECT.
func (s *Service) checkGateway(ctx context.Context, status *Status, cfg config.Config, live liveState, creds *socksprobe.Credentials, network bool) {
	status.GatewaySocks = cfg.Gateway.Socks
	address := cfg.Gateway.Socks
	reachable := address + " is reachable"
	okLevel := LevelOK
	if live.gateway.IsValid() {
		address = live.gateway.String()
		status.GatewayLive = address
		configured, err := netip.ParseAddrPort(cfg.Gateway.Socks)
		switch {
		case err == nil && configured != live.gateway:
			okLevel = LevelWarn
			reachable = fmt.Sprintf("sing-box runs on %s, but twarp.yaml has %s; run: twarp apply", address, cfg.Gateway.Socks)
		case err != nil:
			reachable = fmt.Sprintf("configured %s → live %s is reachable", cfg.Gateway.Socks, address)
		}
	}
	if s.deps.Dial == nil {
		status.add(LevelFail, "gateway", "TCP dialer is unavailable")
		return
	}
	probeCtx, cancel := context.WithTimeout(ctx, statusProbeTimeout)
	defer cancel()
	connection, err := s.deps.Dial(probeCtx, "tcp", address)
	if err != nil {
		status.add(LevelFail, "gateway", fmt.Sprintf("%s is not reachable: %v", address, err))
		return
	}
	defer func() { _ = connection.Close() }()
	if err := socksprobe.Handshake(probeCtx, connection, creds); err != nil {
		status.add(LevelFail, "gateway", fmt.Sprintf("%s: %v", address, err))
		return
	}
	status.GatewayReachable = true
	if !network {
		status.add(okLevel, "gateway", reachable)
		return
	}
	dns, err := netip.ParseAddr(cfg.Gateway.DNS)
	if err != nil {
		status.add(LevelFail, "gateway", fmt.Sprintf("gateway.dns %q is not an IP address", cfg.Gateway.DNS))
		return
	}
	target := netip.AddrPortFrom(dns, 53)
	connectCtx, cancelConnect := context.WithTimeout(ctx, egressProbeTimeout)
	defer cancelConnect()
	switch err := socksprobe.Connect(connectCtx, connection, target); {
	case err == nil:
		status.add(okLevel, "gateway", fmt.Sprintf("%s; connects to %s", reachable, target))
	case errors.Is(err, socksprobe.ErrUpstreamDown):
		status.add(LevelFail, "gateway", address+": upstream VPN is down")
	default:
		status.add(LevelFail, "gateway", fmt.Sprintf("%s is reachable, but CONNECT to %s failed: %v", address, target, err))
	}
}

func (s *Service) checkTunnel(ctx context.Context, status *Status, cfg config.Config) {
	if s.deps.Runner == nil {
		status.add(LevelFail, "tunnel", "system command runner is unavailable")
		return
	}
	conflict, err := launchd.DetectConflict(ctx, s.deps.Runner, cfg.GatewayOnly)
	if err != nil {
		status.add(LevelFail, "tunnel", err.Error())
		return
	}
	status.TunnelInterface, status.TunnelAddr = conflict.Interface, conflict.Addr
	routes := "the default route"
	if cfg.GatewayOnly {
		routes = "gateway routes"
	}
	switch {
	case conflict.OwnTUN:
		// A stale own utun can outlive the service after `twarp stop`
		// (launchd bootout removes the service, not the route), so the
		// route alone does not prove the tunnel is active.
		state, err := singBoxServiceState(ctx, s.deps.Runner)
		if err != nil {
			status.add(LevelFail, "tunnel", err.Error())
			return
		}
		if state != sysexec.ServiceRunning {
			status.add(LevelFail, "tunnel", fmt.Sprintf("stale route: %s %s holds %s, but the sing-box service is not running; run: twarp up", conflict.Interface, conflict.Addr, routes))
			return
		}
		status.TunnelActive = true
		status.add(LevelOK, "tunnel", fmt.Sprintf("%s %s holds %s", conflict.Interface, conflict.Addr, routes))
	case conflict.Hint != "":
		status.add(LevelFail, "tunnel", fmt.Sprintf("%s %s: %s", conflict.Interface, conflict.Addr, conflict.Hint))
	default:
		if cfg.GatewayOnly {
			status.add(LevelWarn, "tunnel", fmt.Sprintf("gateway DNS route via %s: twarp gateway routes are not active", conflict.Interface))
			return
		}
		status.add(LevelWarn, "tunnel", fmt.Sprintf("default route via %s: twarp tunnel is not active", conflict.Interface))
	}
}

// singBoxServiceState classifies the launchd sing-box service state. An
// unrecognized print failure surfaces as an error: the inspection failed, so
// the tunnel state cannot be judged.
func singBoxServiceState(ctx context.Context, runner sysexec.Runner) (sysexec.ServiceState, error) {
	output, err := runner.Run(ctx, "launchctl", "print", sysexec.SystemTarget())
	state := sysexec.PrintState(output, err)
	if state == sysexec.ServiceUnknown {
		return state, fmt.Errorf("inspect sing-box service: %w", err)
	}
	return state, nil
}

func checkGatewayCIDRs(status *Status, paths config.Paths) {
	prefixes, err := state.ReadPrefixes(paths.GatewayIPsFile(), paths.LockFile())
	if err != nil {
		status.add(LevelFail, "gateway CIDRs", err.Error())
		return
	}
	status.GatewayCIDRs = len(prefixes)
	if len(prefixes) == 0 {
		status.add(LevelWarn, "gateway CIDRs", "0 CIDRs")
		return
	}
	status.add(LevelOK, "gateway CIDRs", fmt.Sprintf("%d CIDRs", len(prefixes)))
}

func checkGeo(status *Status, directory string, now time.Time, forceProviders bool) {
	var oldest time.Time
	missing := false
	for _, source := range geo.RequiredSources(forceProviders) {
		info, err := os.Stat(filepath.Join(directory, source.Name))
		if err != nil {
			missing = true
			status.add(LevelFail, "geo", fmt.Sprintf("%s is missing: twarp geo update", source.Name))
			continue
		}
		if oldest.IsZero() || info.ModTime().Before(oldest) {
			oldest = info.ModTime()
		}
		age := max(now.Sub(info.ModTime()), 0)
		days := int(age / (24 * time.Hour))
		detail := fmt.Sprintf("%s is %d days old", source.Name, days)
		if age > geoWarningAge {
			status.add(LevelWarn, "geo", detail+": twarp geo update")
		} else {
			status.add(LevelOK, "geo", detail)
		}
	}
	if !missing {
		status.GeoUpdated = oldest
	}
}

func (s *Service) checkEgress(ctx context.Context, status *Status, vpnURI string) {
	client, lookupIP := s.deps.HTTPClient, s.deps.LookupIP
	if client == nil || lookupIP == nil {
		status.add(LevelFail, "egress", "network dependencies are unavailable")
		return
	}
	ctx, cancel := context.WithTimeout(ctx, egressProbeTimeout)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://ifconfig.me/ip", nil)
	if err != nil {
		status.add(LevelFail, "egress", err.Error())
		return
	}
	response, err := client.Do(request)
	if err != nil {
		status.add(LevelFail, "egress", fmt.Sprintf("get external IP: %v", err))
		return
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		status.add(LevelFail, "egress", fmt.Sprintf("get external IP: unexpected status %s", response.Status))
		return
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 128))
	if err != nil {
		status.add(LevelFail, "egress", fmt.Sprintf("read external IP: %v", err))
		return
	}
	externalIP, err := netip.ParseAddr(strings.TrimSpace(string(body)))
	if err != nil {
		status.add(LevelFail, "egress", fmt.Sprintf("invalid external IP: %v", err))
		return
	}
	status.EgressIP = externalIP.String()
	outbound, err := uri.Parse(vpnURI)
	if err != nil {
		status.add(LevelFail, "egress", err.Error())
		return
	}
	serverIPs, err := lookupIP(ctx, "ip", outbound.Server)
	if err != nil || len(serverIPs) == 0 {
		if err == nil {
			err = errors.New("no addresses returned")
		}
		status.add(LevelFail, "egress", fmt.Sprintf("resolve vpn server %s: %v", outbound.Server, err))
		return
	}
	for _, serverIP := range serverIPs {
		if serverIP.Equal(net.IP(externalIP.AsSlice())) {
			status.add(LevelOK, "egress", "egress IP matches primary vpn server: "+externalIP.String())
			return
		}
	}
	status.add(LevelWarn, "egress", fmt.Sprintf("egress %s differs from primary vpn server %s (the probe may use another route)", externalIP, serverIPs[0]))
}
