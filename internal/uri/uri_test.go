package uri_test

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/tiptop32/twarp/internal/singbox"
	uri "github.com/tiptop32/twarp/internal/uri"
)

func TestParseVLESSReality(t *testing.T) {
	t.Parallel()

	uuid := randomUUID(t)
	publicKey := randomX25519PublicKey(t)
	raw := makeVLESSURI(uuid, publicKey, url.Values{
		"security":   {"reality"},
		"encryption": {"none"},
		"headerType": {"none"},
		"fp":         {"edge"},
		"type":       {"tcp"},
		"flow":       {"xtls-rprx-vision"},
		"sni":        {"example.com"},
		"sid":        {"0123abcd"},
	})

	got, err := uri.Parse(raw)
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}

	want := singbox.Outbound{
		Type:       "vless",
		Tag:        "vpn",
		Server:     "vpn.example.com",
		ServerPort: 443,
		UUID:       uuid,
		Flow:       "xtls-rprx-vision",
		TLS: &singbox.OutboundTLS{
			Enabled:    true,
			ServerName: "example.com",
			UTLS: &singbox.UTLS{
				Enabled:     true,
				Fingerprint: "edge",
			},
			Reality: &singbox.Reality{
				Enabled:   true,
				PublicKey: publicKey,
				ShortID:   "0123abcd",
			},
		},
		DomainResolver: "direct",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Parse() = %#v, want %#v", got, want)
	}

	gotJSON, err := json.Marshal(got)
	if err != nil {
		t.Fatalf("json.Marshal(Parse()) error = %v", err)
	}
	wantJSON := fmt.Sprintf(`{"type":"vless","tag":"vpn","server":"vpn.example.com","server_port":443,"uuid":%q,"flow":"xtls-rprx-vision","tls":{"enabled":true,"server_name":"example.com","utls":{"enabled":true,"fingerprint":"edge"},"reality":{"enabled":true,"public_key":%q,"short_id":"0123abcd"}},"domain_resolver":"direct"}`, uuid, publicKey)
	if string(gotJSON) != wantJSON {
		t.Fatalf("json.Marshal(Parse()) = %s, want %s", gotJSON, wantJSON)
	}
}

func TestParseRejectsInvalidURIs(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		uuid      string
		publicKey string
		query     url.Values
		edit      func(string) string
		wantError string
	}{
		{
			name:      "VMess scheme",
			edit:      func(string) string { return "vmess://synthetic" },
			wantError: "unsupported scheme",
		},
		{
			name: "ss with plugin parameter",
			edit: func(string) string {
				return "ss://" + ssSIP002Userinfo("aes-256-gcm", "synthetic") + ":simple-obfs@example.com:8388#synthetic"
			},
			wantError: "shadowsocks plugins are not supported",
		},
		{
			name:      "non-REALITY security",
			query:     url.Values{"security": {"tls"}, "flow": {"xtls-rprx-vision"}},
			wantError: "TLS requires ws or xhttp",
		},
		{
			name:      "WebSocket with REALITY",
			query:     url.Values{"security": {"reality"}, "type": {"ws"}, "flow": {"xtls-rprx-vision"}},
			wantError: "REALITY requires tcp",
		},
		{
			name:      "missing public key",
			publicKey: "-",
			query:     url.Values{"security": {"reality"}, "flow": {"xtls-rprx-vision"}},
			wantError: "public key is required",
		},
		{
			name:      "invalid port",
			query:     url.Values{"security": {"reality"}, "flow": {"xtls-rprx-vision"}},
			edit:      func(raw string) string { return strings.Replace(raw, ":443?", ":70000?", 1) },
			wantError: "invalid port",
		},
		{
			name:      "zero port",
			query:     url.Values{"security": {"reality"}, "flow": {"xtls-rprx-vision"}},
			edit:      func(raw string) string { return strings.Replace(raw, ":443?", ":0?", 1) },
			wantError: "invalid port",
		},
		{
			name:      "empty UUID",
			uuid:      "-",
			query:     url.Values{"security": {"reality"}, "flow": {"xtls-rprx-vision"}},
			wantError: "invalid UUID",
		},
		{
			name:      "malformed UUID",
			uuid:      "not-a-uuid",
			query:     url.Values{"security": {"reality"}, "flow": {"xtls-rprx-vision"}},
			wantError: "invalid UUID",
		},
		{
			name:      "unsupported flow",
			query:     url.Values{"security": {"reality"}, "flow": {"xtls-rprx-direct"}},
			wantError: "flow must be xtls-rprx-vision or empty",
		},
		{
			name:      "unsupported encryption",
			query:     url.Values{"security": {"reality"}, "encryption": {"auto"}, "flow": {"xtls-rprx-vision"}},
			wantError: "encryption must be none",
		},
		{
			name:      "malformed public key",
			publicKey: "not-a-public-key",
			query:     url.Values{"security": {"reality"}, "flow": {"xtls-rprx-vision"}},
			wantError: "invalid public key",
		},
		{
			name:      "non-hex short ID",
			query:     url.Values{"security": {"reality"}, "flow": {"xtls-rprx-vision"}, "sid": {"not-hex"}},
			wantError: "invalid short ID",
		},
		{
			name:      "missing SNI",
			query:     url.Values{"security": {"reality"}, "flow": {"xtls-rprx-vision"}},
			wantError: "sni is required",
		},
		{
			name:      "missing host",
			query:     url.Values{"security": {"reality"}, "flow": {"xtls-rprx-vision"}},
			edit:      func(raw string) string { return strings.Replace(raw, "vpn.example.com", "", 1) },
			wantError: "invalid host",
		},
		{
			name:      "malformed domain",
			query:     url.Values{"security": {"reality"}, "flow": {"xtls-rprx-vision"}},
			edit:      func(raw string) string { return strings.Replace(raw, "vpn.example.com", "-bad..host", 1) },
			wantError: "invalid host",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			uuid := test.uuid
			switch uuid {
			case "":
				uuid = randomUUID(t)
			case "-":
				uuid = ""
			}
			publicKey := test.publicKey
			switch publicKey {
			case "":
				publicKey = randomX25519PublicKey(t)
			case "-":
				publicKey = ""
			}
			query := test.query.Clone()
			if query == nil {
				query = make(url.Values)
			}
			if !query.Has("sid") {
				query.Set("sid", "0123abcd")
			}
			raw := makeVLESSURI(uuid, publicKey, query)
			if test.edit != nil {
				raw = test.edit(raw)
			}

			_, err := uri.Parse(raw)
			if err == nil {
				t.Fatalf("Parse() error = nil, want %q", test.wantError)
			}
			if !strings.Contains(err.Error(), test.wantError) {
				t.Fatalf("Parse() error = %q, want it to contain %q", err, test.wantError)
			}
		})
	}
}

func TestWebSocketTLS(t *testing.T) {
	t.Parallel()
	query := url.Values{
		"type": {"ws"}, "security": {"tls"}, "sni": {"tls.example"}, "fp": {"chrome"},
		"host": {"edge.example:8443"}, "path": {"/socket/a+b"}, "allowInsecure": {"0"},
	}
	base := "vless://" + randomUUID(t) + "@192.0.2.1:443?"
	outbound, err := uri.Parse(base + query.Encode())
	if err != nil {
		t.Fatal(err)
	}
	ws, tls := outbound.WebSocket, outbound.TLS
	if ws == nil || ws.Type != "ws" || ws.Headers["Host"] != "edge.example:8443" || ws.Path != "/socket/a+b" ||
		tls == nil || !tls.Enabled || tls.ServerName != "tls.example" || tls.UTLS == nil || tls.UTLS.Fingerprint != "chrome" {
		t.Fatal("lost WebSocket routing or TLS identity")
	}
	for key, value := range map[string]string{"host": "edge.example\n", "path": "/socket?token=value"} {
		invalid := query.Clone()
		invalid.Set(key, value)
		if _, err := uri.Parse(base + invalid.Encode()); err == nil {
			t.Errorf("accepted invalid WebSocket %s", key)
		}
	}
	query.Set("host", "[2001:db8::1]:8443")
	if _, err := uri.Parse(base + query.Encode()); err != nil {
		t.Fatalf("IPv6 WebSocket authority: %v", err)
	}
	for _, suffix := range []string{"&insecure=1", "&flow=xtls-rprx-vision", "&mode=auto", "&alpn=h2"} {
		if _, err := uri.Parse(base + query.Encode() + suffix); err == nil {
			t.Errorf("accepted incompatible WebSocket option %s", suffix)
		}
	}
}

func TestParseRejectsUnsafeXHTTPProfiles(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name   string
		query  url.Values
		suffix string
		want   string
	}{
		{name: "Vision flow", query: url.Values{"flow": {"xtls-rprx-vision"}}, want: "empty flow"},
		{name: "REALITY XHTTP", query: url.Values{"security": {"reality"}}, want: "REALITY requires tcp"},
		{name: "stale public key", query: url.Values{"pbk": {"synthetic-secret"}}, want: "REALITY parameters"},
		{name: "stale short ID", query: url.Values{"sid": {"0123abcd"}}, want: "REALITY parameters"},
		{name: "invalid mode", query: url.Values{"mode": {"stream-down"}}, want: "invalid xhttp mode"},
		{name: "HTTP3", query: url.Values{"alpn": {"h3"}}, want: "TCP bridge"},
		{name: "mixed HTTP3", query: url.Values{"alpn": {"h2,h3"}}, want: "TCP bridge"},
		{name: "empty ALPN", query: url.Values{"alpn": {""}}, want: "TCP bridge"},
		{name: "empty extra", query: url.Values{"extra": {""}}, want: "JSON object"},
		{name: "malformed extra", query: url.Values{"extra": {`{"synthetic-secret":`}}, want: "JSON object"},
		{name: "array extra", query: url.Values{"extra": {`[]`}}, want: "JSON object"},
		{name: "null extra", query: url.Values{"extra": {`null`}}, want: "JSON object"},
		{name: "scalar extra", query: url.Values{"extra": {`42`}}, want: "JSON object"},
		{name: "multiple extra values", query: url.Values{"extra": {`{} {}`}}, want: "JSON object"},
		{name: "separate download route", query: url.Values{"extra": {`{"downloadSettings":{"address":"elsewhere.example","port":443}}`}}, want: "local bridge"},
		{name: "case insensitive download route", query: url.Values{"extra": {`{"DOWNLOADSETTINGS":{"address":"elsewhere.example","port":443}}`}}, want: "local bridge"},
		{name: "duplicate extra", query: url.Values{"extra": {`{}`, `{}`}}, want: "duplicate"},
		{name: "extra on TCP", query: url.Values{"security": {"reality"}, "type": {"tcp"}, "pbk": {"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}, "extra": {`{}`}}, want: "xhttp parameters"},
		{name: "malformed query delimiter", suffix: "&extra={};ignored=yes", want: "query parameters"},
		{name: "bad query encoding", suffix: "&extra=%xx", want: "query parameters"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			query := url.Values{"security": {"tls"}, "type": {"xhttp"}, "sni": {"tls.example.com"}}
			for key, values := range test.query {
				query[key] = values
			}
			raw := "vless://" + "11111111-1111-4111-8111-111111111111" + "@vpn.example.com:443?" + query.Encode() + test.suffix
			_, err := uri.Parse(raw)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("Parse() error = %v, want %q", err, test.want)
			}
			if strings.Contains(err.Error(), "synthetic-secret") || strings.Contains(err.Error(), "11111111-1111-4111-8111-111111111111") {
				t.Fatal("validation error exposes profile credentials")
			}
		})
	}
}

func TestParseAllowsEmptyXHTTPExtraObject(t *testing.T) {
	t.Parallel()
	for _, extra := range []string{`{}`, `{"downloadSettings":null}`} {
		query := url.Values{
			"security": {"tls"}, "type": {"xhttp"}, "sni": {"tls.example.com"}, "extra": {extra},
		}
		outbound, err := uri.Parse("vless://" + "11111111-1111-4111-8111-111111111111" + "@vpn.example.com:443?" + query.Encode())
		if err != nil {
			t.Fatal(err)
		}
		if outbound.XHTTP == nil || string(outbound.XHTTP.Extra) != extra {
			t.Fatal("empty or null download settings were not preserved")
		}
	}
}

func TestParseAllowsEmptyOptionalParameters(t *testing.T) {
	t.Parallel()

	uuid := randomUUID(t)
	publicKey := randomX25519PublicKey(t)
	raw := makeVLESSURI(uuid, publicKey, url.Values{
		"security": {"reality"},
		"sni":      {"example.com"},
	})

	got, err := uri.Parse(raw)
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	// sing-box rejects a REALITY client without uTLS, so an empty fp falls back to chrome.
	if got.TLS.UTLS == nil || !got.TLS.UTLS.Enabled || got.TLS.UTLS.Fingerprint != "chrome" {
		t.Fatalf("Parse() TLS.UTLS = %#v, want enabled chrome for an empty fp", got.TLS.UTLS)
	}
	if got.TLS.Reality.ShortID != "" {
		t.Fatalf("Parse() TLS.Reality.ShortID = %q, want empty", got.TLS.Reality.ShortID)
	}
	if got.Flow != "" {
		t.Fatalf("Parse() Flow = %q, want empty", got.Flow)
	}
}

func TestParseIPv6Host(t *testing.T) {
	t.Parallel()

	uuid := randomUUID(t)
	publicKey := randomX25519PublicKey(t)
	raw := makeVLESSURI(uuid, publicKey, url.Values{
		"security": {"reality"},
		"flow":     {"xtls-rprx-vision"},
		"sni":      {"example.com"},
	})
	raw = strings.Replace(raw, "vpn.example.com", "[2001:db8::1]", 1)

	got, err := uri.Parse(raw)
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	if got.Server != "2001:db8::1" {
		t.Fatalf("Parse() Server = %q, want %q", got.Server, "2001:db8::1")
	}
}

func TestParseErrorDoesNotExposeCredentials(t *testing.T) {
	t.Parallel()

	uuid := randomUUID(t)
	publicKey := randomX25519PublicKey(t)
	sid := "0123abcd"
	raw := makeVLESSURI(uuid, publicKey, url.Values{
		"security": {"tls"},
		"flow":     {"xtls-rprx-vision"},
		"sid":      {sid},
	})

	_, err := uri.Parse(raw)
	if err == nil {
		t.Fatal("Parse() error = nil, want an error")
	}
	for _, secret := range []string{uuid, publicKey, sid} {
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("Parse() error exposes a credential: %q", err)
		}
	}
}

func TestParseShadowsocksSIP002(t *testing.T) {
	t.Parallel()

	raw := "ss://" + ssSIP002Userinfo("2022-blake3-aes-256-gcm", "synthetic-password") + "@ss.example.com:8388#Outline"
	outbound, err := uri.Parse(raw)
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	want := singbox.Outbound{
		Type: "shadowsocks", Tag: "vpn", Server: "ss.example.com", ServerPort: 8388,
		Method: "2022-blake3-aes-256-gcm", Password: "synthetic-password",
		DomainResolver: "direct",
	}
	if !reflect.DeepEqual(outbound, want) {
		t.Fatalf("Parse() = %+v, want %+v", outbound, want)
	}
}

func TestParseShadowsocksOutlinePaddedUserinfo(t *testing.T) {
	t.Parallel()

	// Outline pads the websafe base64 userinfo with '=' and appends query
	// parameters (outline=1, prefix=...); both must parse.
	userinfo := base64.RawURLEncoding.EncodeToString([]byte("chacha20-ietf-poly1305:synthetic-password"))
	raw := "ss://" + userinfo + "=@ss.example.com:50562/?outline=1&prefix=%16%03%01#Outline"
	outbound, err := uri.Parse(raw)
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	if outbound.Server != "ss.example.com" || outbound.ServerPort != 50562 ||
		outbound.Method != "chacha20-ietf-poly1305" || outbound.Password != "synthetic-password" {
		t.Fatalf("Parse() = %+v", outbound)
	}
}

func TestParseShadowsocksLegacy(t *testing.T) {
	t.Parallel()

	payload := base64.URLEncoding.WithPadding(base64.NoPadding).EncodeToString([]byte("chacha20-ietf-poly1305:synthetic-password@ss.example.com:8388#Outline"))
	outbound, err := uri.Parse("ss://" + payload)
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	want := singbox.Outbound{
		Type: "shadowsocks", Tag: "vpn", Server: "ss.example.com", ServerPort: 8388,
		Method: "chacha20-ietf-poly1305", Password: "synthetic-password",
		DomainResolver: "direct",
	}
	if !reflect.DeepEqual(outbound, want) {
		t.Fatalf("Parse() = %+v, want %+v", outbound, want)
	}
}

func TestParseRejectsInvalidShadowsocks(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		raw       string
		wantError string
	}{
		{
			name:      "malformed userinfo",
			raw:       "ss://not-base64!!@ss.example.com:8388#synthetic",
			wantError: "invalid Shadowsocks userinfo",
		},
		{
			name:      "userinfo without separator",
			raw:       "ss://" + base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm")) + "@ss.example.com:8388",
			wantError: "invalid Shadowsocks credentials",
		},
		{
			name:      "empty password",
			raw:       "ss://" + ssSIP002Userinfo("aes-256-gcm", "") + "@ss.example.com:8388",
			wantError: "invalid Shadowsocks credentials",
		},
		{
			name:      "unsupported stream cipher",
			raw:       "ss://" + ssSIP002Userinfo("rc4-md5", "synthetic") + "@ss.example.com:8388",
			wantError: "unsupported Shadowsocks method",
		},
		{
			name:      "missing port",
			raw:       "ss://" + ssSIP002Userinfo("aes-256-gcm", "synthetic") + "@ss.example.com",
			wantError: "invalid port",
		},
		{
			name:      "bad host",
			raw:       "ss://" + ssSIP002Userinfo("aes-256-gcm", "synthetic") + "@bad_host:8388",
			wantError: "invalid host",
		},
		{
			name:      "legacy without fragment",
			raw:       "ss://" + base64.StdEncoding.WithPadding(base64.NoPadding).EncodeToString([]byte("aes-256-gcm:synthetic@ss.example.com:8388")),
			wantError: "invalid Shadowsocks URI encoding",
		},
		{
			name:      "legacy not base64",
			raw:       "ss://synthetic-not-base64",
			wantError: "invalid Shadowsocks URI encoding",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			_, err := uri.Parse(test.raw)
			if err == nil {
				t.Fatalf("Parse() error = nil, want %q", test.wantError)
			}
			if !strings.Contains(err.Error(), test.wantError) {
				t.Fatalf("Parse() error = %q, want %q", err, test.wantError)
			}
		})
	}
}

func TestParseShadowsocksErrorDoesNotExposeCredentials(t *testing.T) {
	t.Parallel()

	password := "synthetic-password-value"
	raw := "ss://" + ssSIP002Userinfo("bad-method-with-password", password) + "@ss.example.com:8388#Outline"
	_, err := uri.Parse(raw)
	if err == nil {
		t.Fatal("Parse() error = nil, want an error")
	}
	if strings.Contains(err.Error(), password) {
		t.Fatalf("Parse() error exposes the password: %q", err)
	}
}

func ssSIP002Userinfo(method, password string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(method + ":" + password))
}

func randomUUID(t *testing.T) string {
	t.Helper()

	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		t.Fatalf("generate UUID: %v", err)
	}
	id[6] = (id[6] & 0x0f) | 0x40
	id[8] = (id[8] & 0x3f) | 0x80
	hexID := hex.EncodeToString(id)
	return fmt.Sprintf("%s-%s-%s-%s-%s", hexID[:8], hexID[8:12], hexID[12:16], hexID[16:20], hexID[20:])
}

func randomX25519PublicKey(t *testing.T) string {
	t.Helper()

	privateKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate X25519 key: %v", err)
	}
	return base64.RawURLEncoding.EncodeToString(privateKey.PublicKey().Bytes())
}

func makeVLESSURI(uuid, publicKey string, query url.Values) string {
	if publicKey != "" {
		query.Set("pbk", publicKey)
	}
	return fmt.Sprintf("vless://%s@vpn.example.com:443?%s#ignored-name", uuid, query.Encode())
}
