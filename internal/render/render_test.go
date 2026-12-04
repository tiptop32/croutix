package render_test

import (
	"bytes"
	"crypto/ecdh"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/tiptop32/twarp/internal/config"
	"github.com/tiptop32/twarp/internal/render"
	"github.com/tiptop32/twarp/internal/singbox"
)

var update = flag.Bool("update", false, "update golden files")

func TestRenderMatchesGolden(t *testing.T) {
	out := t.TempDir()
	createGeoPlaceholders(t, out)

	got, err := render.Render(testConfig(), testSecrets(t), testPrefixes(), render.Options{
		Paths:   config.Paths{Out: out},
		Inbound: "tun",
	})
	if err != nil {
		t.Fatalf("Render() error = %v", err)
	}
	got = bytes.ReplaceAll(got, []byte(out), []byte("${OUT}"))
	assertGolden(t, filepath.Join("testdata", "golden", "config.json"), got)
}

func TestGatewayOnlyKeepsExternalVPNDefaultAndDNS(t *testing.T) {
	out := t.TempDir()
	cfg := testConfig()
	off := false
	cfg.VPN.Enabled = &off
	cfg.GatewayOnly = true
	cfg.VPN.ForceProviderDomains = true
	opts := render.Options{Paths: config.Paths{Out: out}, Inbound: render.InboundTUN}
	data, err := render.Render(cfg, config.Secrets{}, testPrefixes(), opts)
	if err != nil {
		t.Fatal(err)
	}
	var generated singbox.Config
	if err := json.Unmarshal(data, &generated); err != nil {
		t.Fatal(err)
	}
	tun := generated.Inbounds[0]
	if tun.DNSMode != "disabled" || !reflect.DeepEqual(tun.RouteAddressSet, []string{"gateway-ip"}) {
		t.Fatalf("must leave native DNS alone and capture gateway CIDRs: %+v", tun)
	}
	for _, prefix := range tun.RouteAddress {
		if netip.MustParsePrefix(prefix).Bits() <= 1 {
			t.Fatalf("gateway-only must not install a default route: %s", prefix)
		}
	}
	if !reflect.DeepEqual(tun.RouteExcludeAddress, []string{"192.0.2.10/32"}) {
		t.Fatalf("SOCKS transport must stay outside TUN: %+v", tun)
	}
	for _, address := range tun.Address {
		if netip.MustParsePrefix(address).Contains(netip.MustParseAddr("172.19.0.2")) {
			t.Fatal("gateway-only overlaps external VPN DNS")
		}
	}
	if len(generated.Outbounds) != 2 || generated.Route.Final != "gateway" || len(generated.Route.RuleSets) != 1 {
		t.Fatalf("gateway-only must not retain VPN or geo routing: %+v", generated.Route)
	}
	if generated.DNS.Final != "local" || generated.Experimental.CacheFile == nil || !generated.Experimental.CacheFile.StoreFakeIP {
		t.Fatalf("gateway-only must preserve external DNS and FakeIP mappings: %+v", generated.DNS)
	}
	fake := generated.DNS.Rules[1]
	if fake.Server != "gateway-fakeip" || !reflect.DeepEqual(fake.QueryType, []string{"A", "AAAA"}) {
		t.Fatalf("gateway domain addresses must enter the selective TUN: %+v", fake)
	}
	if err := render.WriteRuleSet(opts.Paths.RulesDir(), testPrefixes()); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(out, "config.json")
	if err := render.WriteConfig(path, data); err != nil {
		t.Fatal(err)
	}
	if output, err := exec.Command(singBox(t), "check", "--config", path).CombinedOutput(); err != nil {
		t.Fatalf("sing-box check: %v\n%s", err, output)
	}
}

func TestGatewayOnlyRejectsUnauthenticatedPublicController(t *testing.T) {
	cfg := testConfig()
	off := false
	cfg.GatewayOnly, cfg.VPN.Enabled = true, &off
	cfg.ClashAPI = "0.0.0.0:9090"
	_, err := render.Render(cfg, config.Secrets{}, nil, render.Options{Paths: config.Paths{Out: t.TempDir()}, Inbound: render.InboundTUN})
	if err == nil || !strings.Contains(err.Error(), "clash_secret") {
		t.Fatalf("public controller without authentication must be rejected: %v", err)
	}
}

func TestRenderRejectsVPNProxyAliasingResolvedGateway(t *testing.T) {
	out := t.TempDir()
	createGeoPlaceholders(t, out)
	cfg := testConfig()
	cfg.Gateway.Socks = "gateway.example:891"
	cfg.VPNProxy = 891
	data, err := render.Render(cfg, testSecrets(t), nil, render.Options{
		Paths: config.Paths{Out: out}, Inbound: render.InboundTUN,
		GatewaySocks: netip.MustParseAddrPort("127.0.0.1:891"),
	})
	if data != nil || err == nil || !strings.Contains(err.Error(), "conflicts with the resolved gateway SOCKS endpoint") {
		t.Fatalf("Render() produced %d bytes and error %v; want gateway collision", len(data), err)
	}
}

func TestRenderConfigContract(t *testing.T) {
	out := t.TempDir()
	createGeoPlaceholders(t, out)
	got := renderFixture(t, out, render.Options{Inbound: render.InboundTUN})

	var configJSON singbox.Config
	if err := json.Unmarshal(got, &configJSON); err != nil {
		t.Fatalf("decode Render() output: %v", err)
	}
	wantInbound := singbox.Inbound{
		Type: "tun", Tag: "tun-in",
		Address:   []string{"172.19.0.1/30", "fdfe:dcba:9876::1/126"},
		AutoRoute: true,
	}
	if len(configJSON.Inbounds) != 1 || !reflect.DeepEqual(configJSON.Inbounds[0], wantInbound) {
		t.Fatalf("inbounds = %#v, want %#v", configJSON.Inbounds, []singbox.Inbound{wantInbound})
	}
	wantRouteRules := []singbox.RouteRule{
		{Action: "sniff"},
		{Protocol: "dns", Action: "hijack-dns"},
		{IPCIDR: []string{"192.0.2.10/32"}, Outbound: "direct"},
		{DomainSuffix: []string{"gateway.example", "internal.example"}, Outbound: "gateway"},
		{RuleSet: []string{"gateway-ip"}, Outbound: "gateway"},
		{IPIsPrivate: true, Outbound: "direct"},
		{DomainSuffix: []string{"home.arpa", "lan"}, Outbound: "direct"},
		{DomainSuffix: []string{"ru", "su", "xn--p1ai"}, Outbound: "direct"},
		{RuleSet: []string{"geoip-ru", "geosite-category-ru"}, Outbound: "direct"},
	}
	if !reflect.DeepEqual(configJSON.Route.Rules, wantRouteRules) {
		t.Fatalf("route rules = %#v, want %#v", configJSON.Route.Rules, wantRouteRules)
	}
	if !configJSON.Route.AutoDetectInterface || configJSON.Route.DefaultDomainResolver != "direct" {
		t.Fatalf("route interface/resolver = %#v", configJSON.Route)
	}
	for _, forbidden := range [][]byte{[]byte(`"cache_file"`), []byte(`"strict_route"`)} {
		if bytes.Contains(got, forbidden) {
			t.Fatalf("Render() contains forbidden field %s", forbidden)
		}
	}

	wantDNSServers := []singbox.DNSServer{
		{Type: "tcp", Tag: "gateway", Server: "100.64.0.53", Detour: "gateway"},
		{Type: "udp", Tag: "direct", Server: "77.88.8.8"},
		{Type: "local", Tag: "local"},
		{Type: "https", Tag: "remote", Server: "1.1.1.1", Path: "/custom-query", Detour: "vpn"},
	}
	wantDNSRules := []singbox.DNSRule{
		{DomainSuffix: []string{"gateway.example", "internal.example"}, Server: "gateway"},
		{DomainSuffix: []string{"home.arpa", "lan"}, Server: "local"},
		{DomainSuffix: []string{"ru", "su", "xn--p1ai"}, Server: "direct"},
		{RuleSet: []string{"geosite-category-ru"}, Server: "direct"},
	}
	if !reflect.DeepEqual(configJSON.DNS.Servers, wantDNSServers) ||
		!reflect.DeepEqual(configJSON.DNS.Rules, wantDNSRules) ||
		configJSON.DNS.Final != "remote" || configJSON.DNS.Strategy != "prefer_ipv4" ||
		!configJSON.DNS.ReverseMapping {
		t.Fatalf("DNS config = %#v", configJSON.DNS)
	}
	if configJSON.DNS.Servers[1].Detour != "" {
		t.Fatalf("direct DNS detour = %q, want empty", configJSON.DNS.Servers[1].Detour)
	}
	vpn := outboundByTag(t, configJSON.Outbounds, "vpn")
	if vpn.DomainResolver != "direct" {
		t.Fatalf("vpn domain_resolver = %q, want direct", vpn.DomainResolver)
	}
	if got := configJSON.Experimental.ClashAPI; got.ExternalController != "127.0.0.1:9090" || got.Secret != "synthetic-clash-secret" {
		t.Fatalf("clash_api = %#v", got)
	}
}

func TestRenderMixedInboundAndOutboundOverrides(t *testing.T) {
	out := t.TempDir()
	createGeoPlaceholders(t, out)
	gatewayOverride := singbox.Outbound{Type: "direct", Tag: "gateway"}
	vpnOverride := singbox.Outbound{Type: "direct", Tag: "vpn"}
	got := renderFixture(t, out, render.Options{
		Inbound:   render.InboundMixed,
		MixedPort: 2080,
		Outbounds: map[string]singbox.Outbound{"gateway": gatewayOverride, "vpn": vpnOverride},
	})
	var configJSON singbox.Config
	if err := json.Unmarshal(got, &configJSON); err != nil {
		t.Fatalf("decode Render() output: %v", err)
	}
	wantInbound := singbox.Inbound{Type: "mixed", Tag: "mixed-in", Listen: "127.0.0.1", ListenPort: 2080}
	if len(configJSON.Inbounds) != 1 || !reflect.DeepEqual(configJSON.Inbounds[0], wantInbound) {
		t.Fatalf("inbounds = %#v, want %#v", configJSON.Inbounds, []singbox.Inbound{wantInbound})
	}
	if got := outboundByTag(t, configJSON.Outbounds, "gateway"); !reflect.DeepEqual(got, gatewayOverride) {
		t.Fatalf("gateway outbound = %#v, want override %#v", got, gatewayOverride)
	}
	if got := outboundByTag(t, configJSON.Outbounds, "vpn"); !reflect.DeepEqual(got, vpnOverride) {
		t.Fatalf("vpn outbound = %#v, want override %#v", got, vpnOverride)
	}
}

func TestRenderRejectsMissingGeoAndInvalidInbound(t *testing.T) {
	_, err := render.Render(testConfig(), testSecrets(t), testPrefixes(), render.Options{
		Paths: config.Paths{Out: t.TempDir()}, Inbound: render.InboundTUN,
	})
	if err == nil || !strings.Contains(err.Error(), "run: sudo twarp geo update") {
		t.Fatalf("Render() missing geo error = %v, want update hint", err)
	}

	out := t.TempDir()
	createGeoPlaceholders(t, out)
	_, err = render.Render(testConfig(), testSecrets(t), testPrefixes(), render.Options{
		Paths: config.Paths{Out: out}, Inbound: "http",
	})
	if err == nil || !strings.Contains(err.Error(), "want tun or mixed") {
		t.Fatalf("Render() invalid inbound error = %v", err)
	}
}

func TestRenderValidatesGatewaySOCKS(t *testing.T) {
	out := t.TempDir()
	createGeoPlaceholders(t, out)
	tests := []struct {
		name    string
		address string
		want    string
	}{
		{name: "hostname", address: "gw.example:1080", want: "must be an IP address"},
		{name: "zero port", address: "192.0.2.10:0", want: "invalid port"},
		{name: "non-numeric port", address: "192.0.2.10:not-a-port", want: "invalid port"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg := testConfig()
			cfg.Gateway.Socks = test.address
			_, err := render.Render(cfg, testSecrets(t), testPrefixes(), render.Options{
				Paths: config.Paths{Out: out}, Inbound: render.InboundTUN,
			})
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("Render() error = %v, want %q", err, test.want)
			}
		})
	}
}

func TestRenderAddsIPv6GatewayHostRoute(t *testing.T) {
	out := t.TempDir()
	createGeoPlaceholders(t, out)
	cfg := testConfig()
	cfg.Gateway.Socks = "[2001:db8::10]:1080"

	data, err := render.Render(cfg, testSecrets(t), testPrefixes(), render.Options{
		Paths: config.Paths{Out: out}, Inbound: render.InboundTUN,
	})
	if err != nil {
		t.Fatalf("Render() error = %v", err)
	}
	var generated singbox.Config
	if err := json.Unmarshal(data, &generated); err != nil {
		t.Fatalf("decode Render() output: %v", err)
	}
	for _, rule := range generated.Route.Rules {
		if reflect.DeepEqual(rule.IPCIDR, []string{"2001:db8::10/128"}) && rule.Outbound == "direct" {
			return
		}
	}
	t.Fatalf("route rules = %#v, want direct IPv6 gateway host route", generated.Route.Rules)
}

func TestRenderRejectsInvalidVPNInputsWithoutLeakingURI(t *testing.T) {
	out := t.TempDir()
	createGeoPlaceholders(t, out)

	t.Run("malformed URI", func(t *testing.T) {
		secrets := testSecrets(t)
		const privateMarker = "synthetic-private-marker"
		secrets.VPNURI = "malformed-" + privateMarker
		_, err := render.Render(testConfig(), secrets, testPrefixes(), render.Options{
			Paths: config.Paths{Out: out}, Inbound: render.InboundTUN,
		})
		if err == nil || !strings.Contains(err.Error(), "parse VPN URI") {
			t.Fatalf("Render() error = %v, want parse VPN URI", err)
		}
		if strings.Contains(err.Error(), privateMarker) {
			t.Fatalf("Render() error leaked VPN URI material: %v", err)
		}
	})

	t.Run("DNS URL without host", func(t *testing.T) {
		cfg := testConfig()
		cfg.VPN.DNS = "https:///dns-query"
		_, err := render.Render(cfg, testSecrets(t), testPrefixes(), render.Options{
			Paths: config.Paths{Out: out}, Inbound: render.InboundTUN,
		})
		if err == nil || !strings.Contains(err.Error(), "parse VPN DNS URL") {
			t.Fatalf("Render() error = %v, want parse VPN DNS URL", err)
		}
	})
}

func TestRenderXHTTPRequiresXrayAndKeepsLocalBridge(t *testing.T) {
	for _, test := range []struct {
		name      string
		primary   bool
		xray      bool
		wantError string
	}{
		{name: "primary", primary: true, wantError: "primary VPN does not support XHTTP"},
		{name: "sing-box tunnel", wantError: "XHTTP requires xray"},
		{name: "Xray tunnel", xray: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			out := t.TempDir()
			createGeoPlaceholders(t, out)
			cfg, secrets := testConfig(), testSecrets(t)
			query := url.Values{"security": {"tls"}, "type": {"xhttp"}, "sni": {"tls.example.com"}, "extra": {`{"noGRPCHeader":true}`}}
			raw := "vless://" + "11111111-1111-4111-8111-111111111111" + "@xhttp.example.com:8443?" + query.Encode()
			if test.primary {
				secrets.VPNURI = raw
			} else {
				tunnel := config.Tunnel{Name: "second", DNS: "https://dns.example.com/dns-query", Domains: []string{"selected.example"}}
				if test.xray {
					tunnel.Xray = &config.XrayPorts{Listen: 19080, Bridge: 19081}
				}
				cfg.VPN.Tunnels = []config.Tunnel{tunnel}
				secrets.VPNURIs = map[string]string{"second": raw}
			}
			data, err := render.Render(cfg, secrets, testPrefixes(), render.Options{Paths: config.Paths{Out: out}, Inbound: render.InboundTUN})
			if test.wantError != "" {
				if err == nil || !strings.Contains(err.Error(), test.wantError) {
					t.Fatalf("Render() error = %v, want %q", err, test.wantError)
				}
				if strings.Contains(err.Error(), raw) || strings.Contains(err.Error(), "11111111-1111-4111-8111-111111111111") {
					t.Fatal("render validation exposed profile credentials")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var got singbox.Config
			if err := json.Unmarshal(data, &got); err != nil {
				t.Fatal(err)
			}
			local := outboundByTag(t, got.Outbounds, "vpn-second")
			if local.Type != "shadowsocks" || local.Server != "127.0.0.1" || local.ServerPort != 19080 || local.Password == "" || local.XHTTP != nil || local.TLS != nil {
				t.Fatal("XHTTP transport leaked into sing-box instead of the authenticated local hop")
			}
			for _, inbound := range got.Inbounds {
				if inbound.Tag == "xray-bridge-second" {
					if inbound.Type != "direct" || inbound.Listen != "127.0.0.1" || inbound.ListenPort != 19081 || inbound.Network != "tcp" || inbound.OverrideAddress != "xhttp.example.com" || inbound.OverridePort != 8443 {
						t.Fatal("XHTTP bridge lost its fixed original upstream destination")
					}
					return
				}
			}
			t.Fatal("XHTTP tunnel is missing its fixed-destination bridge")
		})
	}
}

func TestRenderRuleSetMatchesGolden(t *testing.T) {
	got, err := render.RenderRuleSet(testPrefixes())
	if err != nil {
		t.Fatalf("RenderRuleSet() error = %v", err)
	}
	assertGolden(t, filepath.Join("testdata", "golden", "gateway-ip.json"), got)
}

func TestRenderRejectsInvalidRuleSetPrefix(t *testing.T) {
	out := t.TempDir()
	createGeoPlaceholders(t, out)
	_, err := render.Render(testConfig(), testSecrets(t), []netip.Prefix{{}}, render.Options{
		Paths: config.Paths{Out: out}, Inbound: render.InboundTUN,
	})
	if err == nil || !strings.Contains(err.Error(), "prefix 0 is invalid") {
		t.Fatalf("Render() error = %v, want invalid rule-set prefix", err)
	}
}

func TestRenderRuleSetEmptyAndSingBoxCompile(t *testing.T) {
	tests := []struct {
		name     string
		prefixes []netip.Prefix
		want     string
	}{
		{name: "empty", prefixes: nil, want: "{\n  \"version\": 2,\n  \"rules\": []\n}\n"},
		{name: "populated", prefixes: testPrefixes()},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := render.RenderRuleSet(test.prefixes)
			if err != nil {
				t.Fatalf("RenderRuleSet() error = %v", err)
			}
			if test.want != "" && string(got) != test.want {
				t.Fatalf("RenderRuleSet() = %s, want %s", got, test.want)
			}
			source := filepath.Join(t.TempDir(), "gateway-ip.json")
			if err := os.WriteFile(source, got, 0o600); err != nil {
				t.Fatalf("write source rule-set: %v", err)
			}
			output := filepath.Join(t.TempDir(), "gateway-ip.srs")
			command := exec.Command(singBox(t), "rule-set", "compile", "--output", output, source)
			if commandOutput, err := command.CombinedOutput(); err != nil {
				t.Fatalf("sing-box rule-set compile: %v\n%s", err, commandOutput)
			}
		})
	}
}

func TestRenderedConfigPassesSingBoxCheck(t *testing.T) {
	out := t.TempDir()
	createGeoRuleSets(t, out)
	configJSON := renderFixture(t, out, render.Options{Inbound: render.InboundTUN})
	if err := render.WriteRuleSet(filepath.Join(out, "rules"), testPrefixes()); err != nil {
		t.Fatalf("WriteRuleSet() error = %v", err)
	}
	configPath := filepath.Join(out, "config.json")
	if err := render.WriteConfig(configPath, configJSON); err != nil {
		t.Fatalf("WriteConfig() error = %v", err)
	}
	command := exec.Command(singBox(t), "check", "--config", configPath)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("sing-box check: %v\n%s", err, output)
	}
}

func TestRenderedNamedVLESSAndHTTPSDNSPassSingBoxCheck(t *testing.T) {
	out := t.TempDir()
	createGeoRuleSets(t, out)
	cfg := testConfig()
	cfg.VPN.DNS = "https://dns.example:8443/dns-query"
	cfg.VPN.Tunnels = []config.Tunnel{{Name: "secondary", DNS: "https://dns2.example:8444/dns-query", DNSExplicit: true, Domains: []string{"ai.example"}, ProcessPathRegex: []string{"^/bin/example$"}}}
	secrets := testSecrets(t)
	secrets.VPNURIs = map[string]string{"secondary": secrets.VPNURI}
	opts := render.Options{Paths: config.Paths{Out: out}, Inbound: render.InboundTUN}
	data, err := render.Render(cfg, secrets, testPrefixes(), opts)
	if err != nil {
		t.Fatal(err)
	}
	var generated singbox.Config
	if err := json.Unmarshal(data, &generated); err != nil {
		t.Fatal(err)
	}
	for _, server := range generated.DNS.Servers {
		if server.Tag == "remote" && server.ServerPort != 0 {
			t.Fatal("primary resolver must retain legacy HTTPS port")
		}
	}
	named := generated.DNS.Servers[len(generated.DNS.Servers)-1]
	if named.Tag != "vpn-secondary-dns" || named.Type != "https" || named.ServerPort != 8444 || named.Detour != "vpn-secondary" {
		t.Fatalf("wrong named DNS dial target: %+v", named)
	}
	if err := render.WriteRuleSet(opts.Paths.RulesDir(), testPrefixes()); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(out, "config.json")
	if err := render.WriteConfig(path, data); err != nil {
		t.Fatal(err)
	}
	if output, err := exec.Command(singBox(t), "check", "--config", path).CombinedOutput(); err != nil {
		t.Fatalf("sing-box check: %v\n%s", err, output)
	}
}

func TestRenderedShadowsocksConfigPassesSingBoxCheck(t *testing.T) {
	out := t.TempDir()
	createGeoRuleSets(t, out)
	cfg := testConfig()
	secrets := testSecrets(t)
	secrets.VPNURI = "ss://" + base64.RawURLEncoding.EncodeToString([]byte("2022-blake3-aes-256-gcm:"+base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef")))) + "@ss.example.com:8388#Outline"
	opts := render.Options{Paths: config.Paths{Out: out}, Inbound: render.InboundTUN}
	data, err := render.Render(cfg, secrets, testPrefixes(), opts)
	if err != nil {
		t.Fatal(err)
	}
	var generated singbox.Config
	if err := json.Unmarshal(data, &generated); err != nil {
		t.Fatal(err)
	}
	for _, outbound := range generated.Outbounds {
		if outbound.Tag != "vpn" || outbound.Type != "shadowsocks" {
			continue
		}
		if outbound.Server != "ss.example.com" || outbound.ServerPort != 8388 ||
			outbound.Method != "2022-blake3-aes-256-gcm" {
			t.Fatalf("wrong shadowsocks outbound: %+v", outbound)
		}
		wantPassword := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
		if outbound.Password != wantPassword {
			t.Fatalf("wrong password: got %q", outbound.Password)
		}
	}
	if err := render.WriteRuleSet(opts.Paths.RulesDir(), testPrefixes()); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(out, "config.json")
	if err := render.WriteConfig(path, data); err != nil {
		t.Fatal(err)
	}
	if output, err := exec.Command(singBox(t), "check", "--config", path).CombinedOutput(); err != nil {
		t.Fatalf("sing-box check: %v\n%s", err, output)
	}
}

func TestLegacyPrimaryVPNRulesKeepTheirPlaceBehindNamedTunnels(t *testing.T) {
	out := t.TempDir()
	createGeoPlaceholders(t, out)
	for _, tag := range []string{"geosite-google", "geosite-anthropic"} {
		if err := os.WriteFile(filepath.Join(out, "geo", tag+".srs"), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, named := range []bool{false, true} {
		text := "gateway:\n  socks: 192.0.2.10:1080\n  domains: [gateway.example]\n  dns: 192.0.2.53\ndirect:\n  local_domains: [home.arpa]\nvpn:\n  force_provider_domains: true\n  cidrs: [198.51.100.7/24]\n  process_path_regex: ['^/bin/primary$']\n"
		secrets := testSecrets(t)
		if named {
			text += "  tunnels:\n    - name: secondary\n      domains: [ai.example]\n      process_path_regex: ['^/bin/secondary$']\n"
			secrets.VPNURIs = map[string]string{"secondary": secrets.VPNURI}
		}
		path := filepath.Join(out, "twarp.yaml")
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := config.Load(path)
		if err != nil {
			t.Fatal(err)
		}
		data, err := render.Render(cfg, secrets, nil, render.Options{Paths: config.Paths{Out: out}, Inbound: render.InboundTUN})
		if err != nil {
			t.Fatal(err)
		}
		var rendered singbox.Config
		if err := json.Unmarshal(data, &rendered); err != nil {
			t.Fatal(err)
		}
		var route, dns []string
		for _, rule := range rendered.Route.Rules {
			switch rule.Outbound {
			case "vpn", "vpn-secondary":
				route = append(route, rule.Outbound+":"+strings.Join(append(append(append(append([]string{}, rule.RuleSet...), rule.IPCIDR...), rule.ProcessPathRegex...), rule.DomainSuffix...), ","))
			}
		}
		for _, rule := range rendered.DNS.Rules {
			dns = append(dns, rule.Server)
		}
		wantRoute := "vpn:geosite-google,geosite-anthropic vpn:198.51.100.0/24 vpn:^/bin/primary$"
		wantDNS := "gateway remote local remote direct direct"
		if named {
			wantRoute = "vpn-secondary:^/bin/secondary$ vpn-secondary:ai.example " + wantRoute
			wantDNS = "gateway local vpn-secondary-dns vpn-secondary-dns remote remote direct direct"
		}
		if strings.Join(route, " ") != wantRoute || strings.Join(dns, " ") != wantDNS || len(rendered.Route.RuleSets) != 5 {
			t.Fatalf("named=%t: unexpected primary/secondary rules: route=%v DNS=%v", named, route, dns)
		}
	}
}

// Disabling a direction removes it entirely: the vpn outbound, its DNS
// transport and every rule that targets it. Its selected traffic falls
// through to direct, and the route final follows.
func TestRenderDisabledDirectionsDropOutboundDNSAndRules(t *testing.T) {
	out := t.TempDir()
	createGeoPlaceholders(t, out)
	text := "gateway:\n  socks: 192.0.2.10:1080\n  domains: [gateway.example]\n  dns: 192.0.2.53\ndirect:\n  local_domains: [home.arpa]\nvpn:\n  cidrs: [198.51.100.7/24]\n  tunnels:\n    - name: off\n      enabled: false\n      domains: [ai.example]\n    - name: on\n      domains: [selected.example]\n"
	path := filepath.Join(out, "twarp.yaml")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	secrets := testSecrets(t)
	secrets.VPNURIs = map[string]string{"off": secrets.VPNURI, "on": secrets.VPNURI}
	data, err := render.Render(cfg, secrets, nil, render.Options{Paths: config.Paths{Out: out}, Inbound: render.InboundTUN})
	if err != nil {
		t.Fatal(err)
	}
	var rendered singbox.Config
	if err := json.Unmarshal(data, &rendered); err != nil {
		t.Fatal(err)
	}
	for _, outbound := range rendered.Outbounds {
		if outbound.Tag == "vpn-off" {
			t.Fatal("disabled tunnel kept its outbound")
		}
	}
	for _, server := range rendered.DNS.Servers {
		if server.Tag == "vpn-off-dns" {
			t.Fatal("disabled tunnel kept its DNS transport")
		}
	}
	var final string
	for _, rule := range rendered.Route.Rules {
		if rule.Outbound == "vpn-off" {
			t.Fatal("disabled tunnel kept a route rule")
		}
	}
	final = rendered.Route.Final
	if final != "vpn" {
		t.Fatalf("route final = %q, want vpn with the primary enabled", final)
	}
}

// With the primary VPN disabled nothing targets the vpn outbound: the route
// final becomes direct and the proxy listener must not hand traffic to a
// removed outbound.
func TestRenderDisabledPrimaryVPNFinalDirectAndProxyReject(t *testing.T) {
	out := t.TempDir()
	createGeoPlaceholders(t, out)
	text := "gateway:\n  socks: 192.0.2.10:1080\n  domains: [gateway.example]\n  dns: 192.0.2.53\nvpn:\n  enabled: false\n  cidrs: [198.51.100.7/24]\nvpn_proxy_port: 18991\nclash_api: 127.0.0.1:9090\nlog_level: warn\n"
	path := filepath.Join(out, "twarp.yaml")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	data, err := render.Render(cfg, testSecrets(t), nil, render.Options{Paths: config.Paths{Out: out}, Inbound: render.InboundTUN})
	if err != nil {
		t.Fatal(err)
	}
	var rendered singbox.Config
	if err := json.Unmarshal(data, &rendered); err != nil {
		t.Fatal(err)
	}
	for _, outbound := range rendered.Outbounds {
		if outbound.Tag == "vpn" {
			t.Fatal("disabled primary VPN kept its outbound")
		}
	}
	for _, server := range rendered.DNS.Servers {
		if server.Tag == "remote" {
			t.Fatal("disabled primary VPN kept its DNS transport")
		}
	}
	if rendered.Route.Final != "direct" {
		t.Fatalf("route final = %q, want direct", rendered.Route.Final)
	}
	for _, rule := range rendered.Route.Rules {
		if rule.Outbound == "vpn" {
			t.Fatal("disabled primary VPN kept a route rule")
		}
		if len(rule.Inbound) == 1 && rule.Inbound[0] == singbox.VPNProxyTag && rule.Action != "reject" {
			t.Fatalf("vpn_proxy inbound rule action = %q, want reject", rule.Action)
		}
	}
	if rendered.DNS.Final != "direct" {
		t.Fatalf("dns final = %q, want direct with the primary VPN disabled", rendered.DNS.Final)
	}
}

func TestAtomicWritersModesAndOnChange(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "nested", "config.json")
	if err := render.WriteConfig(configPath, []byte("first\n")); err != nil {
		t.Fatalf("WriteConfig() error = %v", err)
	}
	if err := os.Chmod(configPath, 0o644); err != nil {
		t.Fatalf("relax config permissions before replacement: %v", err)
	}
	if err := render.WriteConfig(configPath, []byte("second\n")); err != nil {
		t.Fatalf("WriteConfig() replacement error = %v", err)
	}
	assertFile(t, configPath, "second\n", 0o600)

	rulesDir := filepath.Join(dir, "rules")
	if err := render.WriteRuleSet(rulesDir, nil); err != nil {
		t.Fatalf("WriteRuleSet() error = %v", err)
	}
	rulesPath := filepath.Join(rulesDir, "gateway-ip.json")
	assertFile(t, rulesPath, "{\n  \"version\": 2,\n  \"rules\": []\n}\n", 0o644)
	if err := render.OnChangeWriter(rulesDir)(testPrefixes()); err != nil {
		t.Fatalf("OnChangeWriter() error = %v", err)
	}
	got, err := os.ReadFile(rulesPath)
	if err != nil {
		t.Fatalf("read callback rule-set: %v", err)
	}
	if !bytes.Contains(got, []byte("100.64.10.182/32")) {
		t.Fatalf("callback rule-set = %s, want updated prefixes", got)
	}
	matches, err := filepath.Glob(filepath.Join(rulesDir, ".gateway-ip.json.tmp-*"))
	if err != nil {
		t.Fatalf("glob temporary rule-set files: %v", err)
	}
	if len(matches) != 0 {
		t.Fatalf("temporary rule-set files remain: %v", matches)
	}
}

func renderFixture(t *testing.T, out string, opts render.Options) []byte {
	t.Helper()
	opts.Paths = config.Paths{Out: out}
	got, err := render.Render(testConfig(), testSecrets(t), testPrefixes(), opts)
	if err != nil {
		t.Fatalf("Render() error = %v", err)
	}
	return got
}

func outboundByTag(t *testing.T, outbounds []singbox.Outbound, tag string) singbox.Outbound {
	t.Helper()
	for _, outbound := range outbounds {
		if outbound.Tag == tag {
			return outbound
		}
	}
	t.Fatalf("outbound %q not found in %#v", tag, outbounds)
	return singbox.Outbound{}
}

func testConfig() config.Config {
	return config.Config{
		Gateway: config.GatewayConfig{
			Socks:   "192.0.2.10:1080",
			Domains: []string{"gateway.example", "internal.example"},
			DNS:     "100.64.0.53",
		},
		Direct: config.DirectConfig{
			DNS:          "77.88.8.8",
			LocalDomains: []string{"home.arpa", "lan"},
		},
		VPN:      config.VPNConfig{DNS: "https://1.1.1.1/custom-query"},
		ClashAPI: "127.0.0.1:9090",
		LogLevel: "warn",
	}
}

func testSecrets(t *testing.T) config.Secrets {
	t.Helper()
	privateBytes := make([]byte, 32)
	for i := range privateBytes {
		privateBytes[i] = byte(i + 1)
	}
	privateKey, err := ecdh.X25519().NewPrivateKey(privateBytes)
	if err != nil {
		t.Fatalf("construct synthetic X25519 key: %v", err)
	}
	publicKey := base64.RawURLEncoding.EncodeToString(privateKey.PublicKey().Bytes())
	uuid := strings.Join([]string{"11111111", "2222", "4333", "8444", "555555555555"}, "-")
	query := url.Values{
		"security":   {"reality"},
		"encryption": {"none"},
		"type":       {"tcp"},
		"flow":       {"xtls-rprx-vision"},
		"sni":        {"example.com"},
		"fp":         {"edge"},
		"pbk":        {publicKey},
		"sid":        {"0123abcd"},
	}
	return config.Secrets{
		VPNURI:      fmt.Sprintf("%s://%s@vpn.example.com:443?%s", "vless", uuid, query.Encode()),
		ClashSecret: "synthetic-clash-secret",
	}
}

func testPrefixes() []netip.Prefix {
	return []netip.Prefix{
		netip.MustParsePrefix("100.64.10.182/32"),
		netip.MustParsePrefix("2001:db8:abcd::/48"),
	}
}

func createGeoRuleSets(t *testing.T, out string) {
	t.Helper()
	binary := singBox(t)
	geoDir := filepath.Join(out, "geo")
	if err := os.MkdirAll(geoDir, 0o755); err != nil {
		t.Fatalf("create geo directory: %v", err)
	}
	sources := map[string]string{
		"geoip-ru":            `{"version":2,"rules":[{"ip_cidr":["198.51.100.0/24"]}]}`,
		"geosite-category-ru": `{"version":2,"rules":[{"domain_suffix":["example.ru"]}]}`,
	}
	for tag, source := range sources {
		sourcePath := filepath.Join(t.TempDir(), tag+".json")
		if err := os.WriteFile(sourcePath, []byte(source), 0o600); err != nil {
			t.Fatalf("write %s source rule-set: %v", tag, err)
		}
		outputPath := filepath.Join(geoDir, tag+".srs")
		command := exec.Command(binary, "rule-set", "compile", "--output", outputPath, sourcePath)
		if output, err := command.CombinedOutput(); err != nil {
			t.Fatalf("compile %s rule-set: %v\n%s", tag, err, output)
		}
	}
}

func createGeoPlaceholders(t *testing.T, out string) {
	t.Helper()
	geoDir := filepath.Join(out, "geo")
	if err := os.MkdirAll(geoDir, 0o755); err != nil {
		t.Fatalf("create geo directory: %v", err)
	}
	for _, name := range []string{"geoip-ru.srs", "geosite-category-ru.srs"} {
		if err := os.WriteFile(filepath.Join(geoDir, name), []byte("placeholder"), 0o600); err != nil {
			t.Fatalf("write %s placeholder: %v", name, err)
		}
	}
}

func singBox(t *testing.T) string {
	t.Helper()
	path, err := exec.LookPath("sing-box")
	if err != nil {
		t.Fatal("install sing-box: brew install sing-box")
	}
	return path
}

func assertGolden(t *testing.T, path string, got []byte) {
	t.Helper()
	if *update {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatalf("create golden directory: %v", err)
		}
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatalf("update golden %q: %v", path, err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read golden %q: %v (run go test ./internal/render -update)", path, err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("output differs from %s; run go test ./internal/render -update", path)
	}
}

func assertFile(t *testing.T, path, wantContent string, wantMode os.FileMode) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %q: %v", path, err)
	}
	if string(got) != wantContent {
		t.Fatalf("%s content = %q, want %q", path, got, wantContent)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %q: %v", path, err)
	}
	if gotMode := info.Mode().Perm(); gotMode != wantMode {
		t.Fatalf("%s mode = %04o, want %04o", path, gotMode, wantMode)
	}
}

// A sing-box rule without conditions matches every connection, so an empty
// list in twarp.yaml must drop the rule instead of routing everything direct.
func TestRenderNeverEmitsUnconditionalRules(t *testing.T) {
	out := t.TempDir()
	createGeoPlaceholders(t, out)
	cfg := testConfig()
	cfg.Direct.LocalDomains = nil

	data, err := render.Render(cfg, testSecrets(t), nil, render.Options{Paths: config.Paths{Out: out}, Inbound: render.InboundTUN})
	if err != nil {
		t.Fatalf("Render() error = %v", err)
	}
	var generated singbox.Config
	if err := json.Unmarshal(data, &generated); err != nil {
		t.Fatalf("decode rendered config: %v", err)
	}
	for i, rule := range generated.Route.Rules {
		if rule.Action != "" {
			continue
		}
		if len(rule.IPCIDR) == 0 && len(rule.DomainSuffix) == 0 && len(rule.RuleSet) == 0 && !rule.IPIsPrivate && rule.Protocol == "" {
			t.Errorf("route.rules[%d] = %#v has no condition and would match all traffic", i, rule)
		}
	}
	for i, rule := range generated.DNS.Rules {
		if len(rule.DomainSuffix) == 0 && len(rule.RuleSet) == 0 {
			t.Errorf("dns.rules[%d] = %#v has no condition and would match all queries", i, rule)
		}
	}
}

// Before `sudo twarp install` the rules directory does not exist and its root-
// owned parent cannot be created by the user; install renders the rule-set.
func TestOnChangeWriterSkipsWhenNotInstalled(t *testing.T) {
	rulesDir := filepath.Join(t.TempDir(), "not-installed", "rules")
	if err := render.OnChangeWriter(rulesDir)(testPrefixes()); err != nil {
		t.Fatalf("OnChangeWriter() error = %v, want nil before install", err)
	}
	if _, err := os.Stat(rulesDir); !os.IsNotExist(err) {
		t.Fatalf("rules dir stat err = %v, want it not to be created", err)
	}
}

func TestRenderGatewayCredentials(t *testing.T) {
	out := t.TempDir()
	createGeoRuleSets(t, out)

	plain := renderFixture(t, out, render.Options{Inbound: render.InboundTUN})
	var withoutAuth singbox.Config
	if err := json.Unmarshal(plain, &withoutAuth); err != nil {
		t.Fatal(err)
	}
	if gateway := outboundByTag(t, withoutAuth.Outbounds, "gateway"); gateway.Username != "" || gateway.Password != "" {
		t.Fatalf("gateway outbound without credentials = %+v", gateway)
	}

	secrets := testSecrets(t)
	secrets.GatewaySocksUser, secrets.GatewaySocksPassword = "proxy", "synthetic-gateway-pass"
	data, err := render.Render(testConfig(), secrets, testPrefixes(), render.Options{Paths: config.Paths{Out: out}, Inbound: render.InboundTUN})
	if err != nil {
		t.Fatalf("Render() error = %v", err)
	}
	var rendered singbox.Config
	if err := json.Unmarshal(data, &rendered); err != nil {
		t.Fatal(err)
	}
	gateway := outboundByTag(t, rendered.Outbounds, "gateway")
	if gateway.Username != "proxy" || gateway.Password != "synthetic-gateway-pass" {
		t.Fatalf("gateway outbound = %+v, want the credentials", gateway)
	}

	if err := render.WriteRuleSet(filepath.Join(out, "rules"), testPrefixes()); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(out, "config.json")
	if err := render.WriteConfig(configPath, data); err != nil {
		t.Fatal(err)
	}
	if output, err := exec.Command(singBox(t), "check", "--config", configPath).CombinedOutput(); err != nil {
		t.Fatalf("sing-box check with gateway credentials: %v\n%s", err, output)
	}
}

// A host name in gateway.socks renders exactly like the IP literal it
// resolved to: the outbound dials the address and the direct /32 rule stays
// third, ahead of the gateway rules.
func TestRenderUsesResolvedGatewayAddress(t *testing.T) {
	out := t.TempDir()
	createGeoPlaceholders(t, out)
	cfg := testConfig()
	cfg.Gateway.Socks = "proxyhost.local:1080"

	got, err := render.Render(cfg, testSecrets(t), testPrefixes(), render.Options{
		Paths: config.Paths{Out: out}, Inbound: render.InboundTUN,
		GatewaySocks: netip.MustParseAddrPort("192.0.2.10:1080"),
	})
	if err != nil {
		t.Fatalf("Render() error = %v", err)
	}
	got = bytes.ReplaceAll(got, []byte(out), []byte("${OUT}"))
	assertGolden(t, filepath.Join("testdata", "golden", "config.json"), got)

	if _, err := render.Render(cfg, testSecrets(t), testPrefixes(), render.Options{Paths: config.Paths{Out: out}, Inbound: render.InboundTUN}); err == nil || !strings.Contains(err.Error(), "resolved first") {
		t.Fatalf("Render(unresolved name) error = %v, want resolve hint", err)
	}

	rules, err := render.RouteRules(cfg, netip.MustParseAddrPort("192.0.2.10:1080"))
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) < 5 || !reflect.DeepEqual(rules[2].IPCIDR, []string{"192.0.2.10/32"}) || rules[2].Outbound != "direct" || rules[3].Outbound != "gateway" || rules[4].Outbound != "gateway" || !rules[5].IPIsPrivate {
		t.Fatalf("route rules = %#v, want direct gateway host, then gateway rules, then ip_is_private", rules)
	}
}
