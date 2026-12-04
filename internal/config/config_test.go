package config_test

import (
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/tiptop32/twarp/internal/config"
)

func TestLoadAppliesDefaultsAndNormalizesDomains(t *testing.T) {
	t.Parallel()

	path := writeFile(t, "twarp.yaml", 0o600, `
gateway:
  socks: 192.168.1.10:1080
  domains: [.INTRA.EXAMPLE, ПРИМЕР.РФ]
  dns: 100.64.0.53
`)

	got, err := config.Load(path)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}

	wantRanges := []netip.Prefix{netip.MustParsePrefix("100.64.0.0/10")}
	if got.Direct.DNS != "77.88.8.8" {
		t.Errorf("Direct.DNS = %q, want %q", got.Direct.DNS, "77.88.8.8")
	}
	if !reflect.DeepEqual(got.Direct.LocalDomains, []string{"home.arpa"}) {
		t.Errorf("Direct.LocalDomains = %#v, want [home.arpa]", got.Direct.LocalDomains)
	}
	if got.VPN.DNS != "https://1.1.1.1/dns-query" {
		t.Errorf("VPN.DNS = %q, want default DoH URL", got.VPN.DNS)
	}
	if got.ClashAPI != "127.0.0.1:9090" {
		t.Errorf("ClashAPI = %q, want default API address", got.ClashAPI)
	}
	if got.LogLevel != "warn" {
		t.Errorf("LogLevel = %q, want warn", got.LogLevel)
	}
	if !reflect.DeepEqual(got.Gateway.AllowedRanges, wantRanges) {
		t.Errorf("Gateway.AllowedRanges = %#v, want %#v", got.Gateway.AllowedRanges, wantRanges)
	}
	if !reflect.DeepEqual(got.Gateway.Domains, []string{"intra.example", "xn--e1afmkfd.xn--p1ai"}) {
		t.Errorf("Gateway.Domains = %#v, want normalized ASCII domains", got.Gateway.Domains)
	}
}

func TestLoadReadsExplicitValuesAndCanonicalizesPrefixes(t *testing.T) {
	t.Parallel()

	path := writeFile(t, "twarp.yaml", 0o600, `
gateway:
  socks: "[2001:db8::10]:1080"
  domains: [Gateway.Example]
  dns: 2001:db8::53
  allowed_ranges: [10.7.9.4/8, 2001:db8:1::1/32]
direct:
  dns: 9.9.9.9
  local_domains: [.LAN]
vpn:
  dns: https://dns.example/dns-query
clash_api: 127.0.0.2:9091
log_level: debug
`)

	got, err := config.Load(path)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}

	wantRanges := []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("2001:db8::/32"),
	}
	if !reflect.DeepEqual(got.Gateway.AllowedRanges, wantRanges) {
		t.Errorf("Gateway.AllowedRanges = %#v, want %#v", got.Gateway.AllowedRanges, wantRanges)
	}
	if !reflect.DeepEqual(got.Direct.LocalDomains, []string{"lan"}) {
		t.Errorf("Direct.LocalDomains = %#v, want [lan]", got.Direct.LocalDomains)
	}
	if got.Direct.DNS != "9.9.9.9" || got.VPN.DNS != "https://dns.example/dns-query" || got.LogLevel != "debug" {
		t.Errorf("explicit values were not preserved: %#v", got)
	}
}

func TestLoadRejectsInvalidConfig(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		yaml      string
		wantError string
	}{
		{name: "unknown field", yaml: validConfig() + "unknown: true\n", wantError: "field unknown not found"},
		{name: "empty domains", yaml: strings.Replace(validConfig(), "domains: [intra.example]", "domains: []", 1), wantError: "gateway.domains is required"},
		{name: "missing socks", yaml: strings.Replace(validConfig(), "  socks: 192.168.1.10:1080\n", "", 1), wantError: "gateway.socks is required"},
		{name: "socks without port", yaml: strings.Replace(validConfig(), "192.168.1.10:1080", "192.168.1.10", 1), wantError: "gateway.socks must be host:port"},
		{name: "socks invalid port", yaml: strings.Replace(validConfig(), "192.168.1.10:1080", "192.168.1.10:70000", 1), wantError: "gateway.socks must be host:port"},
		{name: "socks bad hostname", yaml: strings.Replace(validConfig(), "192.168.1.10:1080", "proxy_host.example:1080", 1), wantError: "gateway.socks host must be an IP address or a host name"},
		{name: "socks with scheme", yaml: strings.Replace(validConfig(), "192.168.1.10:1080", "\"socks5://proxy.example:1080\"", 1), wantError: "gateway.socks"},
		{name: "socks truncated address", yaml: strings.Replace(validConfig(), "192.168.1.10:1080", "192.168.1:1080", 1), wantError: "gateway.socks host must be an IP address or a host name"},
		{name: "socks multicast", yaml: strings.Replace(validConfig(), "192.168.1.10:1080", "224.0.0.251:1080", 1), wantError: "multicast"},
		{name: "socks label with hyphen edge", yaml: strings.Replace(validConfig(), "192.168.1.10:1080", "-proxy.local:1080", 1), wantError: "host name"},
		{name: "missing DNS", yaml: strings.Replace(validConfig(), "  dns: 100.64.0.53\n", "", 1), wantError: "gateway.dns is required"},
		{name: "non-IP DNS", yaml: strings.Replace(validConfig(), "100.64.0.53", "dns.example", 1), wantError: "gateway.dns must be an IP address"},
		{name: "invalid domain", yaml: strings.Replace(validConfig(), "intra.example", "-bad.example", 1), wantError: "gateway.domains"},
		{name: "invalid prefix", yaml: validConfig() + "  allowed_ranges: [not-a-prefix]\n", wantError: "gateway.allowed_ranges"},
		{name: "prefix wider than slash eight", yaml: validConfig() + "  allowed_ranges: [0.0.0.0/0]\n", wantError: "must not be wider than /8"},
		{name: "invalid log level", yaml: validConfig() + "log_level: verbose\n", wantError: "log_level must be one of"},
		{name: "non-IP direct DNS", yaml: validConfig() + "direct:\n  dns: dns.yandex\n", wantError: "direct.dns must be an IP address"},
		{name: "plain-text VPN DNS", yaml: validConfig() + "vpn:\n  dns: 1.1.1.1\n", wantError: "vpn.dns must be an https:// URL"},
		{name: "VPN DNS without host", yaml: validConfig() + "vpn:\n  dns: https:///dns-query\n", wantError: "vpn.dns must be an https:// URL"},
		{name: "clash API without host", yaml: validConfig() + "clash_api: \"9090\"\n", wantError: "clash_api must be host:port"},
		{name: "VPN proxy conflicts with Clash API", yaml: validConfig() + "vpn_proxy_port: 9090\n", wantError: "vpn_proxy_port must differ from the clash_api port"},
		{name: "VPN proxy fractional port", yaml: validConfig() + "vpn_proxy_port: 891.5\n", wantError: "vpn_proxy_port must be an integer"},
		{name: "VPN proxy TLS without key", yaml: validConfig() + "vpn_proxy_port: 891\nvpn_proxy_tls_cert: /etc/twarp/example.pem\n", wantError: "vpn_proxy_tls_cert and vpn_proxy_tls_key must be set together"},
		{name: "gateway only with primary VPN", yaml: validConfig() + "gateway_only: true\n", wantError: "gateway_only requires vpn.enabled: false"},
		{name: "gateway only with named VPN", yaml: validConfig() + "gateway_only: true\nvpn:\n  enabled: false\n  tunnels:\n    - name: second\n      domains: [vpn.example]\n", wantError: "all additional VPN tunnels"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			path := writeFile(t, "twarp.yaml", 0o600, test.yaml)
			_, err := config.Load(path)
			if err == nil {
				t.Fatalf("Load() error = nil, want it to contain %q", test.wantError)
			}
			if !strings.Contains(err.Error(), test.wantError) {
				t.Fatalf("Load() error = %q, want it to contain %q", err, test.wantError)
			}
		})
	}
}

func TestLoadGatewayOnlyWithoutVPN(t *testing.T) {
	cfg, err := config.Load(writeFile(t, "twarp.yaml", 0o600, validConfig()+"gateway_only: true\nvpn:\n  enabled: false\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.GatewayOnly || cfg.VPNEnabled() || len(cfg.ActiveTunnels()) != 0 {
		t.Fatalf("gateway-only traffic must not use a built-in VPN: %+v", cfg)
	}
}

func TestGatewayOnlySOCKSNameCannotResolveToFakeIP(t *testing.T) {
	for _, host := range []string{"intra.example", "Proxy.INTRA.EXAMPLE.", "notintra.example"} {
		text := strings.Replace(validConfig(), "192.168.1.10:1080", host+":1080", 1) + "gateway_only: true\nvpn:\n  enabled: false\n"
		text = strings.Replace(text, "domains: [intra.example]", "domains: [INTRA.EXAMPLE.]", 1)
		_, err := config.Load(writeFile(t, "twarp.yaml", 0o600, text))
		if host == "notintra.example" {
			if err != nil {
				t.Fatal(err)
			}
		} else if err == nil || !strings.Contains(err.Error(), "outside gateway.domains") {
			t.Errorf("gateway.socks=%s: %v", host, err)
		}
	}
}

func TestSecretsRejectLoosePermissionsAndRoundTripAt0600(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	loosePath := filepath.Join(dir, "loose.yaml")
	if err := os.WriteFile(loosePath, []byte("vpn_uri: secret-value\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := config.LoadSecrets(loosePath)
	if err == nil {
		t.Fatal("LoadSecrets() error = nil, want loose-permission error")
	}
	if !strings.Contains(err.Error(), loosePath) || !strings.Contains(err.Error(), "0644") {
		t.Fatalf("LoadSecrets() error = %q, want path and 0644", err)
	}
	if strings.Contains(err.Error(), "secret-value") {
		t.Fatalf("LoadSecrets() error leaks a secret: %q", err)
	}

	want := config.Secrets{VPNURI: "vless://synthetic", ClashSecret: "synthetic-secret", VPNURIs: map[string]string{"second": "vless://synthetic-secondary"}}
	path := filepath.Join(dir, "secrets.yaml")
	if err := config.SaveSecrets(path, want); err != nil {
		t.Fatalf("SaveSecrets() error = %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("saved mode = %04o, want 0600", got)
	}
	got, err := config.LoadSecrets(path)
	if err != nil {
		t.Fatalf("LoadSecrets(saved file) error = %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("LoadSecrets(saved file) = %#v, want %#v", got, want)
	}
}

func validConfig() string {
	return "gateway:\n" +
		"  socks: 192.168.1.10:1080\n" +
		"  domains: [intra.example]\n" +
		"  dns: 100.64.0.53\n"
}

func writeFile(t *testing.T, name string, mode os.FileMode, contents string) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(contents), mode); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestSecretsGatewayAuthMustBeAPair(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := filepath.Join(dir, "secrets.yaml")
	if err := os.WriteFile(path, []byte("vpn_uri: vless://synthetic\ngateway_socks_user: proxy\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := config.LoadSecrets(path); err == nil || !strings.Contains(err.Error(), "must be set together") {
		t.Fatalf("LoadSecrets(user only) error = %v, want pair error", err)
	}

	want := config.Secrets{VPNURI: "vless://synthetic", GatewaySocksUser: "proxy", GatewaySocksPassword: "synthetic gateway pass"}
	if err := config.SaveSecrets(path, want); err != nil {
		t.Fatal(err)
	}
	got, err := config.LoadSecrets(path)
	if err != nil || !reflect.DeepEqual(got, want) || !got.HasGatewayAuth() {
		t.Fatalf("LoadSecrets() = %+v, %v; want %+v", got, err, want)
	}
	if err := config.ValidateGatewayAuth("", ""); err != nil {
		t.Fatalf("no credentials must be valid, got %v", err)
	}
}

func TestLoadAcceptsGatewaySOCKSHostNames(t *testing.T) {
	t.Parallel()

	for _, address := range []string{"proxyhost.local:8080", "proxy.example:1080", "proxyhost:8080", "[2001:db8::10]:1080", "127.0.0.1:1080"} {
		path := writeFile(t, "twarp.yaml", 0o600, strings.Replace(validConfig(), "192.168.1.10:1080", `"`+address+`"`, 1))
		cfg, err := config.Load(path)
		if err != nil || cfg.Gateway.Socks != address {
			t.Fatalf("Load(%s) = (%q, %v), want accepted as is", address, cfg.Gateway.Socks, err)
		}
	}
}

// A disabled tunnel keeps its Xray port reservations in config validation:
// re-enabling later must not collide with an unrelated listener.
func TestLoadKeepsDisabledTunnelXrayPorts(t *testing.T) {
	t.Parallel()
	prefix := "vpn:\n  tunnels:\n"
	first := "    - name: second\n      enabled: false\n      domains: [example.test]\n      xray: {listen_port: 19080, bridge_port: 19081}\n"
	if _, err := config.Load(writeFile(t, "twarp.yaml", 0o600, validConfig()+prefix+first)); err != nil {
		t.Fatal(err)
	}
}

func TestLoadAdditionalVPNs(t *testing.T) {
	t.Parallel()
	const prefix = "vpn:\n  tunnels:\n"
	const first = "    - name: second\n      domains: [.ПРИМЕР.РФ]\n      cidrs: [192.0.2.23/24]\n"
	cfg, err := config.Load(writeFile(t, "twarp.yaml", 0o600, validConfig()+prefix+first+"    - name: third\n      process_path_regex: ['^/bin/example$']\n"))
	if err != nil {
		t.Fatal(err)
	}
	want := []config.Tunnel{
		{Name: "second", DNS: "https://1.1.1.1/dns-query", Domains: []string{"xn--e1afmkfd.xn--p1ai"}, CIDRs: []string{"192.0.2.0/24"}},
		{Name: "third", DNS: "https://1.1.1.1/dns-query", Domains: []string{}, ProcessPathRegex: []string{"^/bin/example$"}},
	}
	if !reflect.DeepEqual(cfg.VPN.Tunnels, want) {
		t.Fatalf("tunnels = %#v, want %#v", cfg.VPN.Tunnels, want)
	}
	for _, tc := range []struct{ name, body, message string }{
		{"duplicate", first + first, "duplicate tunnel name"},
		{"name", "    - name: example.invalid\n", ".name"},
		{"no selectors", "    - name: second\n", "traffic selector"},
		{"default route", "    - name: second\n      cidrs: ['::/0']\n", ".cidrs"},
		{"regex", "    - name: second\n      process_path_regex: ['[']\n", ".process_path_regex"},
		{"dns", first + "      dns: http://example.test\n", ".dns"},
		{"unknown", first + "      domain: example.test\n", "field domain not found"},
		{"Xray ports missing", first + "      xray: {listen_port: 19080}\n", "xray.bridge_port must be a port"},
		{"Xray ports overlap", first + "      xray: {listen_port: 19080, bridge_port: 19080}\n", "xray.bridge_port conflicts"},
		{"Xray overlaps Clash API", first + "      xray: {listen_port: 9090, bridge_port: 19081}\n", "conflicts with clash_api"},
		{"Xray case alias", strings.Replace(first, "name: second", "name: Second", 1) + "      xray: {listen_port: 19080, bridge_port: 19081}\n", "requires a lowercase tunnel name"},
		{"Xray overlaps another tunnel", first + "      xray: {listen_port: 19080, bridge_port: 19081}\n    - name: third\n      domains: [example.test]\n      xray: {listen_port: 19081, bridge_port: 19082}\n", "vpn.tunnels.second.xray.bridge_port"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := config.Load(writeFile(t, "twarp.yaml", 0o600, validConfig()+prefix+tc.body))
			if err == nil || !strings.Contains(err.Error(), tc.message) {
				t.Fatalf("error = %v, want %q", err, tc.message)
			}
		})
	}
}

func TestLoadSecretsRedactsMalformedNamedCredentials(t *testing.T) {
	t.Parallel()
	const marker = "vless://synthetic-private-key-marker"
	path := writeFile(t, "secrets.yaml", 0o600, "vpn_uris:\n  "+marker+": a\n  "+marker+": b\n")
	if _, err := config.LoadSecrets(path); err == nil || strings.Contains(err.Error(), marker) {
		t.Fatal("expected a redacted error for duplicate YAML keys")
	}
}
