package diag

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// routeLine builds one /proc/net/ipv6_route row for a default route on dev.
func defaultRouteLine(dev string) string {
	const zero = "00000000000000000000000000000000"
	return zero + " 00 " + zero + " 00 " + zero + " 00000400 00000001 00000000 00000003 " + dev + "\n"
}

func testChecker(t *testing.T, resolvConf, _ string, routes string) Checker {
	t.Helper()
	dir := t.TempDir()
	c := NewChecker("pvpn0")
	c.ResolvConfPath = writeFile(t, dir, "resolv.conf", resolvConf)
	c.IPv6RoutePath = writeFile(t, dir, "ipv6_route", routes)
	c.Run = func(_ string, args ...string) ([]byte, error) {
		return []byte(routeJSON(args[len(args)-1], "pvpn0")), nil
	}
	c.InterfaceAddrs = func() ([]net.Addr, error) { return nil, nil }
	return c
}

func routeJSON(dst, dev string) string {
	return `[{"dst":"` + dst + `","dev":"` + dev + `"}]`
}

func commandRunner(t *testing.T, outputs map[string]string, failures map[string]error) func(string, ...string) ([]byte, error) {
	t.Helper()
	return func(name string, args ...string) ([]byte, error) {
		command := strings.Join(append([]string{name}, args...), " ")
		if err, ok := failures[command]; ok {
			return nil, err
		}
		output, ok := outputs[command]
		if !ok {
			t.Fatalf("unexpected command %q", command)
		}
		return []byte(output), nil
	}
}

func TestCheckDNSUsesKernelRoute(t *testing.T) {
	tests := []struct{ resolver, command, output, leakInterface string }{
		{"10.2.0.1", "ip -j -4 route get 10.2.0.1", routeJSON("10.2.0.1", "pvpn0"), ""},
		{"2a07:b944::2:1", "ip -j -6 route get 2a07:b944::2:1", routeJSON("2a07:b944::2:1", "pvpn0"), ""},
		{"9.9.9.9", "ip -j -4 route get 9.9.9.9", routeJSON("9.9.9.9", "pvpn0"), ""},
		{"8.8.8.8", "ip -j -4 route get 8.8.8.8", `[{"dst":"8.8.8.8","gateway":"192.168.1.1","dev":"eth0"}]`, "eth0"},
		{"2001:4860:4860::8888", "ip -j -6 route get 2001:4860:4860::8888", `[{"dst":"2001:4860:4860::8888","gateway":"fe80::1","dev":"wlan0"}]`, "wlan0"},
	}
	for _, tt := range tests {
		t.Run(tt.resolver, func(t *testing.T) {
			c := testChecker(t, "nameserver "+tt.resolver+"\n", "", "")
			c.Run = func(name string, args ...string) ([]byte, error) {
				command := strings.Join(append([]string{name}, args...), " ")
				if command != tt.command {
					t.Fatalf("command = %q, want %q", command, tt.command)
				}
				return []byte(tt.output), nil
			}

			rep, err := c.Check()
			if err != nil {
				t.Fatal(err)
			}
			if tt.leakInterface == "" {
				if rep.DNSLeak() {
					t.Fatalf("expected resolver routed through tunnel, got %+v", rep.DNSLeaks)
				}
				return
			}
			want := DNSLeakRoute{Resolver: tt.resolver, Interface: tt.leakInterface}
			if len(rep.DNSLeaks) != 1 || rep.DNSLeaks[0] != want {
				t.Fatalf("DNSLeaks = %+v, want %+v", rep.DNSLeaks, want)
			}
		})
	}
}

func TestCheckDNSRouteCommandFailureIsSanitized(t *testing.T) {
	c := testChecker(t, "nameserver 8.8.8.8\n", "", "")
	c.Run = func(string, ...string) ([]byte, error) {
		return nil, errors.New("sensitive subprocess details")
	}
	_, err := c.Check()
	if err == nil {
		t.Fatal("expected route inspection error")
	}
	if strings.Contains(err.Error(), "sensitive subprocess details") {
		t.Fatalf("error exposes subprocess details: %v", err)
	}
}

func TestCheckDNSRouteMissingDev(t *testing.T) {
	const rawRouteSentinel = "RAW_ROUTE_OUTPUT_MUST_NOT_LEAK"
	c := testChecker(t, "nameserver 8.8.8.8\n", "", "")
	c.Run = func(string, ...string) ([]byte, error) {
		return []byte(`[{"dst":"8.8.8.8","note":"` + rawRouteSentinel + `"}]`), nil
	}
	_, err := c.Check()
	if err == nil {
		t.Fatalf("error = %v, want sanitized missing-interface error", err)
	}
	if strings.Contains(err.Error(), rawRouteSentinel) {
		t.Fatalf("error exposes raw route output: %v", err)
	}
}

func TestCheckDNSRouteRejectsUnsafeJSONResults(t *testing.T) {
	const rawRouteSentinel = "RAW_ROUTE_OUTPUT_MUST_NOT_LEAK"
	tests := []struct {
		name   string
		output string
	}{
		{"malformed JSON", `[{"dst":"8.8.8.8","dev":"eth0","raw":"` + rawRouteSentinel},
		{"zero routes", `[]`},
		{"multiple routes", `[{"dst":"8.8.8.8","dev":"pvpn0"},{"dst":"8.8.8.8","dev":"eth0"}]`},
		{"mismatched destination", routeJSON("9.9.9.9", "pvpn0")},
		{"missing dev", `[{"dst":"8.8.8.8","raw":"` + rawRouteSentinel + `"}]`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := testChecker(t, "nameserver 8.8.8.8\n", "", "")
			c.Run = func(string, ...string) ([]byte, error) { return []byte(tt.output), nil }
			_, err := c.Check()
			if err == nil {
				t.Fatal("expected inconclusive route inspection error")
			}
			if strings.Contains(err.Error(), rawRouteSentinel) || strings.Contains(err.Error(), tt.output) {
				t.Fatalf("error exposes raw route output: %v", err)
			}
		})
	}
}

func TestCheckCleanTunnelDNS(t *testing.T) {
	c := testChecker(t, "nameserver 10.2.0.1\n", "", "")
	rep, err := c.Check()
	if err != nil {
		t.Fatal(err)
	}
	if rep.DNSLeak() || rep.IPv6Leak {
		t.Fatalf("expected clean report, got %+v", rep)
	}
	if len(rep.DNSServers) != 1 || rep.DNSServers[0] != "10.2.0.1" {
		t.Fatalf("DNSServers = %v", rep.DNSServers)
	}
}

func TestCheckDNSLeakOutsideTunnel(t *testing.T) {
	c := testChecker(t, "nameserver 192.168.1.1\nnameserver 10.2.0.1\n", "", "")
	c.Run = func(_ string, args ...string) ([]byte, error) {
		if args[len(args)-1] == "192.168.1.1" {
			return []byte(routeJSON("192.168.1.1", "eth0")), nil
		}
		return []byte(routeJSON("10.2.0.1", "pvpn0")), nil
	}
	rep, _ := c.Check()
	if !rep.DNSLeak() {
		t.Fatal("expected DNS leak")
	}
	want := DNSLeakRoute{Resolver: "192.168.1.1", Interface: "eth0"}
	if len(rep.DNSLeaks) != 1 || rep.DNSLeaks[0] != want {
		t.Fatalf("DNSLeaks = %v", rep.DNSLeaks)
	}
}

func TestCheckSystemdStubUsesTunnelLinkResolvers(t *testing.T) {
	for _, stub := range []string{"127.0.0.53", "127.0.0.54"} {
		t.Run(stub, func(t *testing.T) {
			c := testChecker(t, "nameserver "+stub+"\n", "nameserver 8.8.8.8\n", "")
			c.Run = commandRunner(t, map[string]string{
				"resolvectl domain pvpn0":           "Link 7 (pvpn0): ~.\n",
				"resolvectl dns pvpn0":              "Link 7 (pvpn0): 10.2.0.1 2a07:b944::2:1 10.2.0.1\n",
				"ip -j -4 route get 10.2.0.1":       routeJSON("10.2.0.1", "pvpn0"),
				"ip -j -6 route get 2a07:b944::2:1": routeJSON("2a07:b944::2:1", "pvpn0"),
			}, nil)

			rep, err := c.Check()
			if err != nil {
				t.Fatal(err)
			}
			want := []string{"10.2.0.1", "2a07:b944::2:1"}
			if strings.Join(rep.DNSServers, ",") != strings.Join(want, ",") {
				t.Fatalf("DNSServers = %v, want %v", rep.DNSServers, want)
			}
		})
	}
}

func TestCheckSystemdStubRequiresTunnelRoutingDomain(t *testing.T) {
	c := testChecker(t, "nameserver 127.0.0.53\n", "", "")
	c.Run = commandRunner(t, map[string]string{
		"resolvectl domain pvpn0": "Link 7 (pvpn0): ~corp.example\n",
	}, nil)

	_, err := c.Check()
	if err == nil || err.Error() != "tunnel does not own the DNS routing domain" {
		t.Fatalf("error = %v", err)
	}
}

func TestCheckSystemdStubCommandFailuresAreSanitized(t *testing.T) {
	tests := []struct {
		name    string
		outputs map[string]string
		failure string
		want    string
	}{
		{
			name:    "domain",
			failure: "resolvectl domain pvpn0",
			want:    "inspect tunnel DNS routing domain",
		},
		{
			name: "dns",
			outputs: map[string]string{
				"resolvectl domain pvpn0": "Link 7 (pvpn0): ~.\n",
			},
			failure: "resolvectl dns pvpn0",
			want:    "inspect tunnel DNS servers",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := testChecker(t, "nameserver 127.0.0.53\n", "", "")
			c.Run = commandRunner(t, tt.outputs, map[string]error{
				tt.failure: errors.New("sensitive subprocess details"),
			})

			_, err := c.Check()
			if err == nil || err.Error() != tt.want {
				t.Fatalf("error = %v, want %q", err, tt.want)
			}
			if strings.Contains(err.Error(), "sensitive subprocess details") {
				t.Fatalf("error exposes subprocess details: %v", err)
			}
		})
	}
}

func TestCheckSystemdStubRejectsMalformedDNSOutput(t *testing.T) {
	c := testChecker(t, "nameserver 127.0.0.53\n", "", "")
	c.Run = commandRunner(t, map[string]string{
		"resolvectl domain pvpn0": "Link 7 (pvpn0): ~.\n",
		"resolvectl dns pvpn0":    "Link 7 (pvpn0): not-an-address\n",
	}, nil)

	_, err := c.Check()
	if err == nil || err.Error() != "tunnel has no readable DNS servers" {
		t.Fatalf("error = %v", err)
	}
}

func TestCheckSystemdStubRejectsMixedValidAndMalformedDNSOutput(t *testing.T) {
	c := testChecker(t, "nameserver 127.0.0.53\n", "", "")
	c.Run = commandRunner(t, map[string]string{
		"resolvectl domain pvpn0": "Link 7 (pvpn0): ~.\n",
		"resolvectl dns pvpn0":    "Link 7 (pvpn0): 10.2.0.1 not-an-address\n",
	}, nil)

	_, err := c.Check()
	if err == nil {
		t.Fatal("expected malformed DNS token to make discovery inconclusive")
	}
}

func TestCheckSystemdDNSAddressFormsNormalizeForRouting(t *testing.T) {
	tests := []struct {
		name, token, normalized, command string
	}{
		{"IPv4 port and SNI", "1.1.1.1:853#dns.example", "1.1.1.1", "ip -j -4 route get 1.1.1.1"},
		{"IPv4 port interface and SNI", "1.1.1.1:853%eth0#dns.example", "1.1.1.1", "ip -j -4 route get 1.1.1.1"},
		{"bracketed IPv6 port and SNI", "[2606:4700:4700::1111]:853#dns.example", "2606:4700:4700::1111", "ip -j -6 route get 2606:4700:4700::1111"},
		{"bracketed IPv6 port interface and SNI", "[2606:4700:4700::1111]:853%pvpn0#dns.example", "2606:4700:4700::1111", "ip -j -6 route get 2606:4700:4700::1111"},
		{"plain IPv6 interface", "2606:4700:4700::1111%pvpn0", "2606:4700:4700::1111", "ip -j -6 route get 2606:4700:4700::1111"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := testChecker(t, "nameserver 127.0.0.53\n", "", "")
			c.Run = commandRunner(t, map[string]string{
				"resolvectl domain pvpn0": "Link 7 (pvpn0): ~.\n",
				"resolvectl dns pvpn0":    "Link 7 (pvpn0): " + tt.token + "\n",
				tt.command:                routeJSON(tt.normalized, "pvpn0"),
			}, nil)

			rep, err := c.Check()
			if err != nil {
				t.Fatal(err)
			}
			if len(rep.DNSServers) != 1 || rep.DNSServers[0] != tt.normalized {
				t.Fatalf("DNSServers = %v, want [%s]", rep.DNSServers, tt.normalized)
			}
		})
	}
}

func TestParseResolvedAddressRejectsMalformedSuffixGrammar(t *testing.T) {
	tokens := []string{
		"1.1.1.1%eth0:853",
		"1.1.1.1%eth0%extra",
		"1.1.1.1#dns.example#extra",
		"1.1.1.1#dns.example%eth0",
		"1.1.1.1%",
		"1.1.1.1%bad/name",
		"1.1.1.1%interface-name-too-long",
		"1.1.1.1#",
		"1.1.1.1#-dns.example",
		"1.1.1.1#dns..example",
		"1.1.1.1#dns_example",
	}
	for _, token := range tokens {
		t.Run(token, func(t *testing.T) {
			_, err := parseResolvedAddress(token)
			if err == nil {
				t.Fatal("expected malformed resolver specification to be rejected")
			}
			if strings.Contains(err.Error(), token) {
				t.Fatalf("error exposes rejected token: %v", err)
			}
		})
	}
}

func TestCheckDeduplicatesDirectAndTunnelResolversInFirstSeenOrder(t *testing.T) {
	c := testChecker(t, "nameserver 9.9.9.9\nnameserver 9.9.9.9\nnameserver 127.0.0.53\nnameserver 10.2.0.1\n", "", "")
	c.Run = commandRunner(t, map[string]string{
		"resolvectl domain pvpn0":           "Link 7 (pvpn0): ~.\n",
		"resolvectl dns pvpn0":              "Link 7 (pvpn0): 10.2.0.1 2a07:b944::2:1 9.9.9.9\n",
		"ip -j -4 route get 9.9.9.9":        routeJSON("9.9.9.9", "pvpn0"),
		"ip -j -4 route get 10.2.0.1":       routeJSON("10.2.0.1", "pvpn0"),
		"ip -j -6 route get 2a07:b944::2:1": routeJSON("2a07:b944::2:1", "pvpn0"),
	}, nil)

	rep, err := c.Check()
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"9.9.9.9", "10.2.0.1", "2a07:b944::2:1"}
	if strings.Join(rep.DNSServers, ",") != strings.Join(want, ",") {
		t.Fatalf("DNSServers = %v, want %v", rep.DNSServers, want)
	}
}

func TestCheckSystemdStubStripsIPv6ZoneSuffix(t *testing.T) {
	c := testChecker(t, "nameserver 127.0.0.53\n", "", "")
	c.Run = commandRunner(t, map[string]string{
		"resolvectl domain pvpn0":    "Link 7 (pvpn0): ~.\n",
		"resolvectl dns pvpn0":       "Link 7 (pvpn0): fe80::1%pvpn0\n",
		"ip -j -6 route get fe80::1": routeJSON("fe80::1", "pvpn0"),
	}, nil)

	rep, err := c.Check()
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.DNSServers) != 1 || rep.DNSServers[0] != "fe80::1" {
		t.Fatalf("DNSServers = %v", rep.DNSServers)
	}
}

func TestCheckSystemdDiscoveredLoopbackResolverIsInconclusive(t *testing.T) {
	for _, resolver := range []string{"127.0.0.1", "::1"} {
		t.Run(resolver, func(t *testing.T) {
			c := testChecker(t, "nameserver 127.0.0.53\n", "", "")
			c.Run = func(name string, args ...string) ([]byte, error) {
				command := strings.Join(append([]string{name}, args...), " ")
				switch command {
				case "resolvectl domain pvpn0":
					return []byte("Link 7 (pvpn0): ~.\n"), nil
				case "resolvectl dns pvpn0":
					return []byte("Link 7 (pvpn0): " + resolver + "\n"), nil
				default:
					t.Fatalf("loopback resolver must not be route-inspected: %q", command)
					return nil, nil
				}
			}

			_, err := c.Check()
			if err == nil || err.Error() != "cannot identify upstream DNS servers for loopback resolver" {
				t.Fatalf("error = %v", err)
			}
		})
	}
}

func TestCheckUnmapsAndDeduplicatesIPv4MappedIPv6InFirstSeenOrder(t *testing.T) {
	c := testChecker(t, "nameserver ::ffff:9.9.9.9\nnameserver 10.2.0.1\nnameserver 9.9.9.9\nnameserver 127.0.0.53\n", "", "")
	c.Run = commandRunner(t, map[string]string{
		"resolvectl domain pvpn0":           "Link 7 (pvpn0): ~.\n",
		"resolvectl dns pvpn0":              "Link 7 (pvpn0): ::ffff:10.2.0.1 2a07:b944::2:1 ::ffff:9.9.9.9\n",
		"ip -j -4 route get 9.9.9.9":        routeJSON("9.9.9.9", "pvpn0"),
		"ip -j -4 route get 10.2.0.1":       routeJSON("10.2.0.1", "pvpn0"),
		"ip -j -6 route get 2a07:b944::2:1": routeJSON("2a07:b944::2:1", "pvpn0"),
	}, nil)

	rep, err := c.Check()
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"9.9.9.9", "10.2.0.1", "2a07:b944::2:1"}
	if strings.Join(rep.DNSServers, ",") != strings.Join(want, ",") {
		t.Fatalf("DNSServers = %v, want %v", rep.DNSServers, want)
	}
}

func TestCheckSystemdUnknownLoopbackResolverIsInconclusive(t *testing.T) {
	for _, resolver := range []string{"127.0.0.1", "::1"} {
		t.Run(resolver, func(t *testing.T) {
			c := testChecker(t, "nameserver "+resolver+"\n", "", "")
			c.Run = func(string, ...string) ([]byte, error) {
				t.Fatal("unknown loopback resolver must not be routed or expanded")
				return nil, nil
			}

			_, err := c.Check()
			if err == nil || err.Error() != "cannot identify upstream DNS servers for loopback resolver" {
				t.Fatalf("error = %v", err)
			}
			if strings.Contains(err.Error(), resolver) {
				t.Fatalf("error exposes resolver details: %v", err)
			}
		})
	}
}

func TestCheckIPv6Leak(t *testing.T) {
	routes := defaultRouteLine("eth0") + defaultRouteLine("pvpn0") + defaultRouteLine("lo")
	c := testChecker(t, "nameserver 10.2.0.1\n", "", routes)
	c.InterfaceAddrs = func() ([]net.Addr, error) {
		_, global, _ := net.ParseCIDR("2001:db8::1/64")
		global.IP = net.ParseIP("2001:db8::1")
		_, ula, _ := net.ParseCIDR("fd00::1/64")
		ula.IP = net.ParseIP("fd00::1")
		return []net.Addr{global, ula}, nil
	}
	rep, _ := c.Check()
	if !rep.IPv6Leak {
		t.Fatalf("expected IPv6 leak, got %+v", rep)
	}
	if len(rep.IPv6Routes) != 1 || rep.IPv6Routes[0] != "eth0" {
		t.Fatalf("IPv6Routes = %v", rep.IPv6Routes)
	}
	if len(rep.IPv6Addrs) != 1 || rep.IPv6Addrs[0] != "2001:db8::1" {
		t.Fatalf("IPv6Addrs should exclude ULA, got %v", rep.IPv6Addrs)
	}
}

func TestCheckNoIPv6LeakWithoutGlobalAddr(t *testing.T) {
	c := testChecker(t, "nameserver 10.2.0.1\n", "", defaultRouteLine("eth0"))
	rep, _ := c.Check()
	if rep.IPv6Leak {
		t.Fatal("default route without a global address is not a leak")
	}
}

func TestParseNameserversZoneSuffix(t *testing.T) {
	got := parseNameservers("nameserver fe80::1%eth0\n# comment\nsearch lan\n")
	if len(got) != 1 || got[0].String() != "fe80::1" {
		t.Fatalf("got %v", got)
	}
}

func TestLatency(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err == nil {
			conn.Close()
		}
	}()
	d, err := Latency(context.Background(), ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if d <= 0 || d > time.Second {
		t.Fatalf("implausible latency %v", d)
	}
}
