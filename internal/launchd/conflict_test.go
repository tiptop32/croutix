package launchd_test

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/tiptop32/twarp/internal/launchd"
	"github.com/tiptop32/twarp/internal/sysexec"
)

func TestDetectConflict(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		route       string
		iface       string
		config      string
		configBytes []byte
		gatewayOnly bool
		want        launchd.Conflict
	}{
		{name: "clean system", route: "route-en0.txt", want: launchd.Conflict{Interface: "en0"}},
		{
			name:   "Outline owns default route",
			route:  "route-utun-outline.txt",
			iface:  "utun7",
			config: "ifconfig-utun-outline.txt",
			want: launchd.Conflict{
				Interface: "utun7",
				Addr:      "10.8.0.2",
				Hint:      "another VPN holds the default route; quit it first",
			},
		},
		{
			name:   "twarp owns default route",
			route:  "route-utun-own.txt",
			iface:  "utun9",
			config: "ifconfig-utun-own.txt",
			want: launchd.Conflict{
				Interface: "utun9",
				Addr:      "172.19.0.1",
				OwnTUN:    true,
			},
		},
		{
			name:  "system utun interfaces without default route",
			route: "route-en0.txt",
			want:  launchd.Conflict{Interface: "en0"},
		},
		{
			name:        "gateway-only foreign tunnel uses legacy address",
			route:       "route-utun-own.txt",
			iface:       "utun9",
			config:      "ifconfig-utun-own.txt",
			gatewayOnly: true,
			want:        launchd.Conflict{Interface: "utun9", Addr: "172.19.0.1"},
		},
		{
			name:        "gateway-only selective tunnel",
			route:       "route-utun-own.txt",
			iface:       "utun9",
			configBytes: []byte("utun9: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST>\n\tinet 172.20.0.1 --> 172.20.0.1 netmask 0xfffffffc\n"),
			gatewayOnly: true,
			want:        launchd.Conflict{Interface: "utun9", Addr: "172.20.0.1", OwnTUN: true},
		},
		{
			name:        "gateway-only physical route",
			route:       "route-en0.txt",
			gatewayOnly: true,
			want:        launchd.Conflict{Interface: "en0"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			destination := "1.1.1.1"
			if tt.gatewayOnly {
				destination = "172.20.0.2"
			}
			expect := []sysexec.ExpectedCall{{
				Call:     sysexec.Call{Name: "route", Args: []string{"-n", "get", destination}},
				Response: sysexec.Response{Output: fixture(t, tt.route)},
			}}
			if tt.iface != "" {
				output := tt.configBytes
				if output == nil {
					output = fixture(t, tt.config)
				}
				expect = append(expect, sysexec.ExpectedCall{
					Call:     sysexec.Call{Name: "ifconfig", Args: []string{tt.iface}},
					Response: sysexec.Response{Output: output},
				})
			}
			runner := &sysexec.Fake{Expect: expect}

			got, err := launchd.DetectConflict(context.Background(), runner, tt.gatewayOnly)
			if err != nil {
				t.Fatalf("DetectConflict() error = %v", err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("DetectConflict() = %#v, want %#v", got, tt.want)
			}
			if err := runner.Verify(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func fixture(t *testing.T, name string) []byte {
	t.Helper()

	contents, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatalf("read fixture %q: %v", name, err)
	}
	return contents
}
