// Package uri converts supported VPN share URIs into sing-box outbounds.
package uri

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/tiptop32/twarp/internal/singbox"
)

var uuidPattern = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// defaultFingerprint is used when the URI has no fp: sing-box refuses to start
// a REALITY client without uTLS ("uTLS is required by reality client").
const defaultFingerprint = "chrome"

// Parse converts a supported VPN share URI into a VPN outbound: VLESS
// REALITY/TLS or Shadowsocks (SIP002 and legacy base64 forms).
func Parse(raw string) (singbox.Outbound, error) {
	if strings.HasPrefix(raw, "ss://") {
		return parseSS(raw)
	}
	return parseVLESS(raw)
}

// allowedSSMethods are the AEAD ciphers sing-box accepts for a remote
// Shadowsocks server. Stream ciphers (rc4, chacha20, ...) are excluded.
var allowedSSMethods = map[string]bool{
	"aes-128-gcm": true, "aes-192-gcm": true, "aes-256-gcm": true,
	"chacha20-ietf-poly1305": true, "xchacha20-ietf-poly1305": true,
	"2022-blake3-aes-128-gcm": true, "2022-blake3-aes-256-gcm": true,
	"2022-blake3-chacha20-poly1305": true, "none": true,
}

// parseSS parses an ss:// URI into a Shadowsocks outbound. Outline shares the
// SIP002 form ss://base64url(method:password)@host:port#name; some generators
// emit the legacy form ss://base64(method:password@host:port)#name.
func parseSS(raw string) (singbox.Outbound, error) {
	parsed, err := url.Parse(raw)
	if err != nil {
		return singbox.Outbound{}, errors.New("invalid VPN URI")
	}
	outbound := singbox.Outbound{Type: "shadowsocks", Tag: "vpn", DomainResolver: "direct"}
	if parsed.User != nil {
		// SIP002: userinfo is websafe base64 of method:password, optionally
		// suffixed with :plugin (rejected: plugins change the wire protocol).
		if plugin, _ := parsed.User.Password(); plugin != "" {
			return singbox.Outbound{}, errors.New("shadowsocks plugins are not supported")
		}
		userinfo, err := base64.RawURLEncoding.DecodeString(parsed.User.Username())
		if err != nil {
			// Outline pads the websafe base64 with '='; URL-safe decoding
			// without a fixed length is impossible, so strip padding first.
			userinfo, err = base64.URLEncoding.WithPadding(base64.NoPadding).
				DecodeString(strings.TrimRight(parsed.User.Username(), "="))
		}
		if err != nil {
			return singbox.Outbound{}, errors.New("invalid Shadowsocks userinfo")
		}
		method, password, ok := strings.Cut(string(userinfo), ":")
		if !ok || method == "" || password == "" {
			return singbox.Outbound{}, errors.New("invalid Shadowsocks credentials")
		}
		outbound.Method, outbound.Password = method, password
	} else {
		// Legacy: the whole part after ss:// is base64(method:password@host:port#name).
		payload, err := base64.URLEncoding.WithPadding(base64.NoPadding).DecodeString(raw[5:])
		if err != nil {
			payload, err = base64.StdEncoding.WithPadding(base64.NoPadding).DecodeString(raw[5:])
		}
		if err != nil {
			return singbox.Outbound{}, errors.New("invalid Shadowsocks URI encoding")
		}
		creds, _, ok := strings.Cut(strings.TrimSuffix(string(payload), "/"), "#")
		if !ok {
			return singbox.Outbound{}, errors.New("invalid Shadowsocks URI encoding")
		}
		userinfo, server, ok := strings.Cut(creds, "@")
		if !ok {
			return singbox.Outbound{}, errors.New("invalid Shadowsocks credentials")
		}
		method, password, ok := strings.Cut(userinfo, ":")
		if !ok || method == "" || password == "" {
			return singbox.Outbound{}, errors.New("invalid Shadowsocks credentials")
		}
		outbound.Method, outbound.Password = method, password
		host, portText, err := net.SplitHostPort(server)
		if err != nil {
			return singbox.Outbound{}, errors.New("invalid Shadowsocks endpoint")
		}
		parsed = &url.URL{Host: host + ":" + portText}
	}
	if !allowedSSMethods[outbound.Method] {
		return singbox.Outbound{}, errors.New("unsupported Shadowsocks method")
	}
	host := parsed.Hostname()
	if !validServerHost(host) {
		return singbox.Outbound{}, errors.New("invalid host")
	}
	port, err := strconv.ParseUint(parsed.Port(), 10, 16)
	if err != nil || port == 0 {
		return singbox.Outbound{}, errors.New("invalid port")
	}
	outbound.Server, outbound.ServerPort = host, uint16(port)
	return outbound, nil
}

// parseVLESS converts a VLESS REALITY or TLS URI into a VPN outbound.
func parseVLESS(raw string) (singbox.Outbound, error) {
	parsed, err := url.Parse(raw)
	if err != nil {
		return singbox.Outbound{}, errors.New("invalid VPN URI")
	}
	if parsed.Scheme != "vless" {
		return singbox.Outbound{}, errors.New("unsupported scheme")
	}
	host := parsed.Hostname()
	if !validServerHost(host) {
		return singbox.Outbound{}, errors.New("invalid host")
	}

	port, err := strconv.ParseUint(parsed.Port(), 10, 16)
	if err != nil || port == 0 {
		return singbox.Outbound{}, errors.New("invalid port")
	}

	query, err := url.ParseQuery(parsed.RawQuery)
	if err != nil {
		return singbox.Outbound{}, errors.New("invalid VPN query parameters")
	}
	for _, values := range query {
		if len(values) != 1 {
			return singbox.Outbound{}, errors.New("duplicate VPN query parameter")
		}
	}
	uuid := ""
	if parsed.User != nil {
		uuid = parsed.User.Username()
	}
	if !uuidPattern.MatchString(uuid) {
		return singbox.Outbound{}, errors.New("invalid UUID")
	}
	security := query.Get("security")
	transport := query.Get("type")
	switch security {
	case "reality":
		if transport != "" && transport != "tcp" {
			return singbox.Outbound{}, errors.New("REALITY requires tcp transport")
		}
	case "tls":
		if transport != "ws" && transport != "xhttp" {
			return singbox.Outbound{}, errors.New("TLS requires ws or xhttp transport")
		}
	default:
		return singbox.Outbound{}, errors.New("security must be reality or tls")
	}
	if encryption := query.Get("encryption"); encryption != "" && encryption != "none" {
		return singbox.Outbound{}, errors.New("encryption must be none")
	}
	flow := query.Get("flow")
	if flow != "" && flow != "xtls-rprx-vision" {
		return singbox.Outbound{}, errors.New("flow must be xtls-rprx-vision or empty")
	}
	if (transport == "xhttp" || transport == "ws") && flow != "" {
		return singbox.Outbound{}, fmt.Errorf("%s requires empty flow", transport)
	}
	publicKey := query.Get("pbk")
	shortID := query.Get("sid")
	if security == "reality" {
		if publicKey == "" {
			return singbox.Outbound{}, errors.New("public key is required")
		}
		decodedPublicKey, err := base64.RawURLEncoding.DecodeString(publicKey)
		if err != nil || len(decodedPublicKey) != 32 {
			return singbox.Outbound{}, errors.New("invalid public key")
		}
		if _, err := hex.DecodeString(shortID); err != nil {
			return singbox.Outbound{}, errors.New("invalid short ID")
		}
	}
	if security == "tls" && (publicKey != "" || shortID != "") {
		return singbox.Outbound{}, errors.New("REALITY parameters are not supported with TLS")
	}

	// Keep the remote SNI even when Xray dials the loopback bridge.
	serverName := query.Get("sni")
	if transport == "ws" && serverName == "" {
		serverName = host
	}
	if serverName == "" {
		return singbox.Outbound{}, errors.New("sni is required")
	}
	fingerprint := query.Get("fp")
	if fingerprint == "" && transport != "ws" {
		fingerprint = defaultFingerprint
	}

	tls := &singbox.OutboundTLS{Enabled: true, ServerName: serverName}
	if fingerprint != "" {
		tls.UTLS = &singbox.UTLS{Enabled: true, Fingerprint: fingerprint}
	}
	if security == "reality" {
		tls.Reality = &singbox.Reality{Enabled: true, PublicKey: publicKey, ShortID: shortID}
	}

	outbound := singbox.Outbound{Type: "vless", Tag: "vpn", Server: host, ServerPort: uint16(port), UUID: uuid, Flow: flow, TLS: tls, DomainResolver: "direct"}
	if transport == "ws" {
		ws, err := parseWebSocket(query)
		if err != nil {
			return singbox.Outbound{}, err
		}
		outbound.WebSocket = ws
		// WebSocket uses the HTTP/1.1 Upgrade handshake, including with uTLS.
		tls.ALPN = []string{"http/1.1"}
		return outbound, nil
	}
	if transport == "xhttp" {
		outbound.Network = transport
		outbound.XHTTP = &singbox.XHTTP{Host: query.Get("host"), Path: query.Get("path"), Mode: query.Get("mode")}
		if extra := query.Get("extra"); query.Has("extra") {
			outbound.XHTTP.Extra = json.RawMessage(extra)
			if extra == "" {
				return singbox.Outbound{}, errors.New("xhttp extra must be a JSON object")
			}
		}
		if err := outbound.XHTTP.Validate(); err != nil {
			return singbox.Outbound{}, err
		}
		tls.ALPN = []string{"h2"}
		if query.Has("alpn") {
			tls.ALPN = strings.Split(query.Get("alpn"), ",")
			for _, protocol := range tls.ALPN {
				if protocol != "h2" && protocol != "http/1.1" {
					return singbox.Outbound{}, errors.New("xhttp ALPN must be h2 or http/1.1 for the TCP bridge")
				}
			}
		}
	} else if query.Has("extra") || query.Has("mode") || query.Has("host") || query.Has("path") {
		return singbox.Outbound{}, errors.New("xhttp parameters require xhttp transport")
	}
	return outbound, nil
}

func parseWebSocket(query url.Values) (*singbox.WebSocket, error) {
	if query.Has("extra") || query.Has("mode") {
		return nil, errors.New("xhttp parameters are not supported with WebSocket")
	}
	for _, key := range []string{"insecure", "allowInsecure"} {
		switch strings.ToLower(query.Get(key)) {
		case "", "0", "false":
		default:
			return nil, errors.New("WebSocket requires TLS certificate verification")
		}
	}
	if alpn := query.Get("alpn"); alpn != "" && !slices.Contains(strings.Split(alpn, ","), "http/1.1") {
		return nil, errors.New("WebSocket requires HTTP/1.1")
	}
	ws := &singbox.WebSocket{Type: "ws", Path: query.Get("path")}
	// sing-box assigns this to URL.Path, not RawQuery.
	if strings.Contains(ws.Path, "?") {
		return nil, errors.New("query parameters in WebSocket paths are not supported")
	}
	if host := query.Get("host"); host != "" {
		authority, err := url.Parse("//" + host)
		if err != nil || authority.Host != host || !validServerHost(authority.Hostname()) {
			return nil, errors.New("invalid WebSocket Host")
		}
		ws.Headers = map[string]string{"Host": host}
	}
	return ws, nil
}

func validServerHost(host string) bool {
	if host == "" {
		return false
	}
	if net.ParseIP(host) != nil {
		return true
	}
	if strings.Contains(host, ":") {
		return false
	}

	domain := strings.TrimSuffix(host, ".")
	if domain == "" || len(domain) > 253 {
		return false
	}
	for _, label := range strings.Split(domain, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, character := range label {
			if (character < 'a' || character > 'z') &&
				(character < 'A' || character > 'Z') &&
				(character < '0' || character > '9') && character != '-' {
				return false
			}
		}
	}
	return true
}
