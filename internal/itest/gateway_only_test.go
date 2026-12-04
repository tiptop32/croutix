//go:build integration && darwin

package itest

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/tiptop32/twarp/internal/render"
	"github.com/tiptop32/twarp/internal/singbox"
)

// A gateway hostname outside the saved CIDRs still needs a selective route.
// Its cached synthetic address must keep working after sing-box restarts.
func TestGatewayOnlyDNSMapsIPv4AndIPv6ToGatewayAcrossRestart(t *testing.T) {
	f := newRenderedFixtureWithTunnels(t, 0, "gateway_only: true\n", "  enabled: false\n")
	dnsPort := freeUDPPort(t)
	patchDirectDNSInbound(t, f.configPath, dnsPort, true)
	direct := startSOCKSServer(t)
	data, err := os.ReadFile(f.configPath)
	if err != nil {
		t.Fatal(err)
	}
	var cfg singbox.Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		t.Fatal(err)
	}
	cfg.Inbounds[len(cfg.Inbounds)-1].OverrideAddress = render.GatewayOnlyTUNDNS
	for i := range cfg.Outbounds {
		if cfg.Outbounds[i].Tag == "direct" {
			cfg.Outbounds[i] = socksOutbound("direct", direct.Port())
		}
	}
	data, err = json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.configPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	box := f.start(t)
	const host = "host.intra.example"
	addresses := make([]string, 0, 2)
	for _, typ := range []string{"A", "AAAA"} {
		output, err := exec.Command("/usr/bin/dig", "+short", "+time=1", "+tries=1", "@127.0.0.1", "-p", fmt.Sprint(dnsPort), host, typ).CombinedOutput()
		if err != nil {
			t.Fatalf("DNS %s: %v\n%s", typ, err, output)
		}
		address := strings.TrimSpace(string(output))
		ip, err := netip.ParseAddr(address)
		if err != nil || (typ == "A" && !netip.MustParsePrefix("100.127.0.0/16").Contains(ip)) || (typ == "AAAA" && !netip.MustParsePrefix("fdfe:dcba:9877:1::/64").Contains(ip)) {
			t.Fatalf("DNS %s must allocate a selective gateway address, got %q (%v)", typ, address, err)
		}
		addresses = append(addresses, address)
	}
	for _, typ := range []string{"HTTPS", "SVCB"} {
		output, err := exec.Command("/usr/bin/dig", "+noall", "+comments", "+answer", "+time=1", "+tries=1", "@127.0.0.1", "-p", fmt.Sprint(dnsPort), host, typ).CombinedOutput()
		if err != nil || !strings.Contains(string(output), "status: NOERROR") || !strings.Contains(string(output), "ANSWER: 0") {
			t.Fatalf("gateway %s address hints must be suppressed: %v\n%s", typ, err, output)
		}
	}
	connect := func(ip string, minimum int) {
		t.Helper()
		conn := box.openCONNECT(t, net.JoinHostPort(ip, "22"))
		defer func() { _ = conn.Close() }()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		var reply [10]byte
		if _, err := io.ReadFull(conn, reply[:]); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(conn, "SSH-2.0-gateway-test\r\n"); err != nil {
			t.Fatal(err)
		}
		f.gateway.waitForConnectCount(t, host+":22", minimum, time.Second)
	}
	connect(addresses[0], 1)
	connect(addresses[1], 2)
	box.stop()
	box = f.start(t)
	connect(addresses[0], 3)
	connect(addresses[1], 4)
	if direct.ConnectCount(host+":22") != 0 || f.vpn.ConnectCount(host+":22") != 0 {
		t.Fatal("gateway hostname escaped to another outbound")
	}

	// Explicit DNS to a gateway IP is a gateway connection, not a local query.
	dnsConn := box.openCONNECT(t, "100.64.0.53:53")
	_ = dnsConn.SetDeadline(time.Now().Add(time.Second))
	var dnsReply [10]byte
	if _, err := io.ReadFull(dnsConn, dnsReply[:]); err != nil {
		t.Fatal(err)
	}
	message := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: 1, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("ordinary.example."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
	}
	query, err := message.Pack()
	if err != nil {
		t.Fatal(err)
	}
	framed := binary.BigEndian.AppendUint16(nil, uint16(len(query)))
	if _, err := dnsConn.Write(append(framed, query...)); err != nil {
		t.Fatal(err)
	}
	f.gateway.waitForConnectCount(t, "100.64.0.53:53", 1, time.Second)
	_ = dnsConn.Close()

	// Losing the gateway must close the stream, not send it over the default VPN.
	f.gateway.stop()
	conn := box.openCONNECT(t, net.JoinHostPort(addresses[0], "22"))
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	var reply [10]byte
	_, _ = io.ReadFull(conn, reply[:])
	_, _ = io.WriteString(conn, "SSH-2.0-gateway-test\r\n")
	var payload [1]byte
	if _, err := conn.Read(payload[:]); err == nil || os.IsTimeout(err) {
		t.Fatalf("unavailable gateway must close its stream: %v", err)
	}
	if direct.ConnectCount(host+":22") != 0 || f.vpn.ConnectCount(host+":22") != 0 {
		t.Fatal("unavailable gateway fell back to another outbound")
	}
}
