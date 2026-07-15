package diag

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"time"
)

type DNSLeakRoute struct {
	Resolver  string
	Interface string
}

// LeakReport is the outcome of a leak check taken while a tunnel is up.
type LeakReport struct {
	// DNSServers are the effective upstream resolvers (loopback stubs are
	// replaced by the resolved upstreams they forward to, when readable).
	DNSServers []string
	// DNSLeaks are resolvers whose kernel route bypasses the VPN.
	DNSLeaks []DNSLeakRoute
	// IPv6Routes are non-tunnel interfaces holding an IPv6 default route.
	IPv6Routes []string
	// IPv6Addrs are global unicast IPv6 addresses assigned to this host.
	IPv6Addrs []string
	// IPv6Leak is set when a global IPv6 address can reach the internet via a
	// default route that does not go through the tunnel.
	IPv6Leak  bool
	CheckedAt time.Time
}

func (r LeakReport) DNSLeak() bool { return len(r.DNSLeaks) > 0 }

// Checker holds the inputs for a leak check; fields exist so tests can point
// at fixture files instead of the live system.
type Checker struct {
	ResolvConfPath string
	IPv6RoutePath  string
	TunnelIface    string
	Run            func(string, ...string) ([]byte, error)
	InterfaceAddrs func() ([]net.Addr, error)
}

// NewChecker returns a Checker wired to the live system for the given tunnel
// interface.
func NewChecker(tunnelIface string) Checker {
	return Checker{
		ResolvConfPath: "/etc/resolv.conf",
		IPv6RoutePath:  "/proc/net/ipv6_route",
		TunnelIface:    tunnelIface,
		Run:            runCommand,
		InterfaceAddrs: net.InterfaceAddrs,
	}
}

func runCommand(name string, args ...string) ([]byte, error) {
	return exec.Command(name, args...).Output()
}

func (c Checker) Check() (LeakReport, error) {
	rep := LeakReport{CheckedAt: time.Now()}
	resolvers, err := c.effectiveResolvers()
	if err != nil {
		return rep, err
	}
	for _, addr := range resolvers {
		rep.DNSServers = append(rep.DNSServers, addr.String())
		iface, err := c.routeInterface(addr)
		if err != nil {
			return rep, err
		}
		if iface != c.TunnelIface {
			rep.DNSLeaks = append(rep.DNSLeaks, DNSLeakRoute{Resolver: addr.String(), Interface: iface})
		}
	}
	for _, iface := range parseIPv6DefaultRoutes(readFileOrEmpty(c.IPv6RoutePath)) {
		if iface == c.TunnelIface || iface == "lo" {
			continue
		}
		rep.IPv6Routes = append(rep.IPv6Routes, iface)
	}
	if c.InterfaceAddrs != nil {
		addrs, _ := c.InterfaceAddrs()
		for _, a := range addrs {
			ipnet, ok := a.(*net.IPNet)
			if !ok || ipnet.IP.To4() != nil {
				continue
			}
			ip, ok := netip.AddrFromSlice(ipnet.IP)
			if ok && isPublicIPv6(ip) {
				rep.IPv6Addrs = append(rep.IPv6Addrs, ip.String())
			}
		}
	}
	rep.IPv6Leak = len(rep.IPv6Routes) > 0 && len(rep.IPv6Addrs) > 0
	return rep, nil
}

func (c Checker) routeInterface(addr netip.Addr) (string, error) {
	addr = addr.Unmap()
	family := "-4"
	if addr.Is6() {
		family = "-6"
	}
	if c.Run == nil {
		return "", errors.New("DNS route inspection is unavailable")
	}
	out, err := c.Run("ip", "-j", family, "route", "get", addr.String())
	if err != nil {
		return "", fmt.Errorf("inspect route for DNS resolver %s", addr)
	}
	var routes []struct {
		Destination string `json:"dst"`
		Device      string `json:"dev"`
	}
	if err := json.Unmarshal(out, &routes); err != nil || len(routes) != 1 {
		return "", fmt.Errorf("inspect route for DNS resolver %s: inconclusive result", addr)
	}
	destination, err := netip.ParseAddr(routes[0].Destination)
	if err != nil || destination.Unmap() != addr || strings.TrimSpace(routes[0].Device) == "" {
		return "", fmt.Errorf("inspect route for DNS resolver %s: inconclusive result", addr)
	}
	return routes[0].Device, nil
}

// effectiveResolvers reads resolv.conf and replaces known systemd-resolved
// stubs with the DNS servers assigned to the tunnel link.
func (c Checker) effectiveResolvers() ([]netip.Addr, error) {
	var out []netip.Addr
	seen := map[netip.Addr]bool{}
	add := func(addrs []netip.Addr) {
		for _, a := range addrs {
			a = a.Unmap()
			if !seen[a] {
				seen[a] = true
				out = append(out, a)
			}
		}
	}
	resolvedStub := false
	for _, a := range parseNameservers(readFileOrEmpty(c.ResolvConfPath)) {
		if a.IsLoopback() {
			if a.String() != "127.0.0.53" && a.String() != "127.0.0.54" {
				return nil, errors.New("cannot identify upstream DNS servers for loopback resolver")
			}
			resolvedStub = true
			continue
		}
		add([]netip.Addr{a})
	}
	if resolvedStub {
		addrs, err := c.resolvedTunnelResolvers()
		if err != nil {
			return nil, err
		}
		add(addrs)
	}
	return out, nil
}

func (c Checker) resolvedTunnelResolvers() ([]netip.Addr, error) {
	if c.Run == nil {
		return nil, errors.New("inspect tunnel DNS routing domain")
	}
	domains, err := c.Run("resolvectl", "domain", c.TunnelIface)
	if err != nil {
		return nil, errors.New("inspect tunnel DNS routing domain")
	}
	if !containsFieldAfterColon(string(domains), "~.") {
		return nil, errors.New("tunnel does not own the DNS routing domain")
	}
	dns, err := c.Run("resolvectl", "dns", c.TunnelIface)
	if err != nil {
		return nil, errors.New("inspect tunnel DNS servers")
	}
	addrs, err := parseAddressesAfterColon(string(dns))
	if err != nil || len(addrs) == 0 {
		return nil, errors.New("tunnel has no readable DNS servers")
	}
	for _, addr := range addrs {
		if addr.IsLoopback() {
			return nil, errors.New("cannot identify upstream DNS servers for loopback resolver")
		}
	}
	return addrs, nil
}

func containsFieldAfterColon(output, want string) bool {
	for _, line := range strings.Split(output, "\n") {
		_, fields, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		for _, field := range strings.Fields(fields) {
			if field == want {
				return true
			}
		}
	}
	return false
}

func parseAddressesAfterColon(output string) ([]netip.Addr, error) {
	var out []netip.Addr
	seen := map[netip.Addr]bool{}
	_, fields, ok := strings.Cut(output, ":")
	if !ok {
		return nil, errors.New("missing DNS server list")
	}
	for _, field := range strings.Fields(fields) {
		addr, err := parseResolvedAddress(field)
		if err != nil {
			return nil, errors.New("unreadable DNS server")
		}
		addr = addr.Unmap()
		if !seen[addr] {
			seen[addr] = true
			out = append(out, addr)
		}
	}
	return out, nil
}

func parseResolvedAddress(field string) (netip.Addr, error) {
	if strings.Count(field, "#") > 1 {
		return netip.Addr{}, errors.New("invalid DNS server specification")
	}
	addressAndPort, serverName, hasServerName := strings.Cut(field, "#")
	if hasServerName && !validDNSHostname(serverName) {
		return netip.Addr{}, errors.New("invalid DNS server name")
	}
	if strings.Count(addressAndPort, "%") > 1 {
		return netip.Addr{}, errors.New("invalid DNS server specification")
	}
	addressAndPort, iface, hasInterface := strings.Cut(addressAndPort, "%")
	if hasInterface && !validInterfaceSpec(iface) {
		return netip.Addr{}, errors.New("invalid DNS server interface")
	}
	if addr, err := netip.ParseAddr(addressAndPort); err == nil {
		return addr.Unmap(), nil
	}
	addrPort, err := netip.ParseAddrPort(addressAndPort)
	if err != nil {
		return netip.Addr{}, errors.New("invalid DNS server address")
	}
	return addrPort.Addr().Unmap(), nil
}

func validInterfaceSpec(spec string) bool {
	if len(spec) == 0 || len(spec) > 15 {
		return false
	}
	for _, r := range spec {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') ||
			(r >= '0' && r <= '9') || r == '_' || r == '-' || r == '.' {
			continue
		}
		return false
	}
	return true
}

func validDNSHostname(name string) bool {
	if strings.HasSuffix(name, ".") {
		name = strings.TrimSuffix(name, ".")
	}
	if len(name) == 0 || len(name) > 253 {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 || !isASCIIAlphanumeric(label[0]) || !isASCIIAlphanumeric(label[len(label)-1]) {
			return false
		}
		for i := 1; i < len(label)-1; i++ {
			if !isASCIIAlphanumeric(label[i]) && label[i] != '-' {
				return false
			}
		}
	}
	return true
}

func isASCIIAlphanumeric(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

func parseNameservers(conf string) []netip.Addr {
	var out []netip.Addr
	for _, line := range strings.Split(conf, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 2 || fields[0] != "nameserver" {
			continue
		}
		// resolvectl writes v6 servers with a zone suffix like %eth0.
		host, _, _ := strings.Cut(fields[1], "%")
		if addr, err := netip.ParseAddr(host); err == nil {
			out = append(out, addr.Unmap())
		}
	}
	return out
}

// parseIPv6DefaultRoutes returns the device names carrying an IPv6 default
// route (::/0) in /proc/net/ipv6_route, whose rows are:
// dst(32 hex) dstlen(2) src(32) srclen(2) nexthop(32) metric ref use flags dev
func parseIPv6DefaultRoutes(table string) []string {
	const zero128 = "00000000000000000000000000000000"
	var out []string
	seen := map[string]bool{}
	for _, line := range strings.Split(table, "\n") {
		f := strings.Fields(line)
		if len(f) < 10 || f[0] != zero128 || f[1] != "00" {
			continue
		}
		if dev := f[len(f)-1]; !seen[dev] {
			seen[dev] = true
			out = append(out, dev)
		}
	}
	return out
}

// isPublicIPv6 reports whether ip is a global unicast address that is
// internet-routable (excluding ULA fc00::/7, which cannot leak beyond the
// local site).
func isPublicIPv6(ip netip.Addr) bool {
	return ip.Is6() && !ip.Is4In6() && ip.IsGlobalUnicast() && !ip.IsPrivate()
}

func readFileOrEmpty(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return string(b)
}
