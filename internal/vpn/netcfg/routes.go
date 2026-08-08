package netcfg

import (
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

const (
	killSwitchMetric   = 42760
	mainRulePriority   = 5200
	tunnelRulePriority = 5210
)

func RouteFamilies(allowedIPs []string) (ipv4, ipv6 bool) {
	for _, raw := range allowedIPs {
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			continue
		}
		if p.Bits() == 0 && p.Addr().Is4() {
			ipv4 = true
		}
		if p.Bits() == 0 && p.Addr().Is6() {
			ipv6 = true
		}
	}
	return
}

func BuildRoutePlan(link string, fwmark int, allowedIPs []string) []string {
	ipv4, ipv6 := RouteFamilies(allowedIPs)
	plan := make([]string, 0, 12)
	for _, family := range []struct {
		tunneled bool
		flag     string
	}{
		{ipv4, "-4"},
		{ipv6, "-6"},
	} {
		if !family.tunneled {
			// A full-tunnel VPN must not silently leak an omitted address
			// family. Preserve specific main-table routes (for LAN traffic),
			// but install the terminal rule first so partial setup fails closed.
			plan = append(plan,
				fmt.Sprintf("%s rule add unreachable pref %d", family.flag, tunnelRulePriority),
				fmt.Sprintf("%s rule add table main suppress_prefixlength 0 pref %d", family.flag, mainRulePriority),
			)
			continue
		}
		plan = append(plan,
			// The unreachable fallback remains if the interface disappears and
			// its device route is removed by the kernel, preventing fallback to
			// the physical default route.
			fmt.Sprintf("%s route add unreachable default table %d metric %d", family.flag, fwmark, killSwitchMetric),
			fmt.Sprintf("%s rule add not fwmark %d table %d pref %d", family.flag, fwmark, fwmark, tunnelRulePriority),
			fmt.Sprintf("%s rule add table main suppress_prefixlength 0 pref %d", family.flag, mainRulePriority),
			fmt.Sprintf("%s route add default dev %s table %d", family.flag, link, fwmark),
		)
	}
	return plan
}

func ApplyRoutes(link string, fwmark int, allowedIPs []string) error {
	for _, line := range BuildRoutePlan(link, fwmark, allowedIPs) {
		args := strings.Fields(line)
		if out, err := Run("ip", args...); err != nil {
			return fmt.Errorf("ip %s: %w: %s", line, err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

// RestoreRoutes undoes BuildRoutePlan. Missing rules and tables are expected
// during partial setup and repeated teardown; other failures are retained
// while every family-specific cleanup command is still attempted.
func RestoreRoutes(link string, fwmark int, ipv4, ipv6, leakProtection bool) error {
	var cleanupErrs []error
	for _, family := range []struct {
		tunneled bool
		flag     string
	}{
		{ipv4, "-4"},
		{ipv6, "-6"},
	} {
		var commands [][]string
		switch {
		case family.tunneled:
			commands = [][]string{
				{family.flag, "route", "del", "default", "dev", link, "table", strconv.Itoa(fwmark)},
				{family.flag, "rule", "del", "table", "main", "suppress_prefixlength", "0", "pref", strconv.Itoa(mainRulePriority)},
				{family.flag, "rule", "del", "not", "fwmark", strconv.Itoa(fwmark), "table", strconv.Itoa(fwmark), "pref", strconv.Itoa(tunnelRulePriority)},
			}
			if leakProtection {
				commands = append(commands, []string{family.flag, "route", "del", "unreachable", "default", "table", strconv.Itoa(fwmark), "metric", strconv.Itoa(killSwitchMetric)})
			}
		case leakProtection:
			commands = [][]string{
				{family.flag, "rule", "del", "table", "main", "suppress_prefixlength", "0", "pref", strconv.Itoa(mainRulePriority)},
				{family.flag, "rule", "del", "unreachable", "pref", strconv.Itoa(tunnelRulePriority)},
			}
		default:
			continue
		}
		for _, args := range commands {
			out, err := Run("ip", args...)
			if err == nil || missingRouteState(out) {
				continue
			}
			cleanupErrs = append(cleanupErrs, fmt.Errorf("ip %s: %w: %s",
				strings.Join(args, " "), err, strings.TrimSpace(string(out))))
		}
	}
	return errors.Join(cleanupErrs...)
}

// SelectRoutingTable returns the first unoccupied routing table at or above
// start. Both route families and policy-rule references are checked so pvpn
// never adds to, or later deletes from, a table owned by another application.
func SelectRoutingTable(start int) (int, error) {
	if start <= 0 {
		return 0, errors.New("routing table start must be positive")
	}
	rules := make(map[string]string, 2)
	for _, family := range []string{"-4", "-6"} {
		out, err := Run("ip", family, "rule", "show")
		if err != nil {
			return 0, fmt.Errorf("inspect %s policy rules: %w: %s", family, err, strings.TrimSpace(string(out)))
		}
		rules[family] = string(out)
		if rulePriorityOccupied(rules[family], mainRulePriority, tunnelRulePriority) {
			return 0, fmt.Errorf("%s policy-rule priority %d or %d is already in use", family, mainRulePriority, tunnelRulePriority)
		}
	}
	const attempts = 1024
	for table := start; table < start+attempts; table++ {
		free, err := routingTableFree(table, rules)
		if err != nil {
			return 0, err
		}
		if free {
			return table, nil
		}
	}
	return 0, fmt.Errorf("no free routing table in range %d-%d", start, start+attempts-1)
}

func routingTableFree(table int, rules map[string]string) (bool, error) {
	tableText := strconv.Itoa(table)
	for _, family := range []string{"-4", "-6"} {
		out, err := Run("ip", family, "route", "show", "table", tableText)
		if err != nil && !missingRouteState(out) {
			return false, fmt.Errorf("inspect %s routing table %d: %w: %s", family, table, err, strings.TrimSpace(string(out)))
		}
		if err == nil && strings.TrimSpace(string(out)) != "" {
			return false, nil
		}
		if ruleReferencesTable(rules[family], tableText) {
			return false, nil
		}
	}
	return true, nil
}

func rulePriorityOccupied(rules string, priorities ...int) bool {
	wanted := make(map[string]struct{}, len(priorities))
	for _, priority := range priorities {
		wanted[strconv.Itoa(priority)] = struct{}{}
	}
	for _, line := range strings.Split(rules, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		priority := strings.TrimSuffix(fields[0], ":")
		if _, ok := wanted[priority]; ok {
			return true
		}
	}
	return false
}

func ruleReferencesTable(rules, table string) bool {
	fields := strings.Fields(rules)
	for i := 0; i+1 < len(fields); i++ {
		if (fields[i] == "lookup" || fields[i] == "table") && fields[i+1] == table {
			return true
		}
	}
	return false
}

func missingRouteState(output []byte) bool {
	message := strings.ToLower(string(output))
	for _, recognized := range []string{
		"rtnetlink answers: no such file or directory",
		"rtnetlink answers: no such process",
		"fib table does not exist",
		"cannot find device",
		"device does not exist",
	} {
		if strings.Contains(message, recognized) {
			return true
		}
	}
	return false
}
