package netcfg

import (
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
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
	plan := make([]string, 0, 6)
	for _, family := range []struct {
		enabled bool
		flag    string
	}{
		{ipv4, "-4"},
		{ipv6, "-6"},
	} {
		if !family.enabled {
			continue
		}
		plan = append(plan,
			fmt.Sprintf("%s route add default dev %s table %d", family.flag, link, fwmark),
			fmt.Sprintf("%s rule add not fwmark %d table %d pref 5210", family.flag, fwmark, fwmark),
			fmt.Sprintf("%s rule add table main suppress_prefixlength 0 pref 5200", family.flag),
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
func RestoreRoutes(fwmark int, ipv4, ipv6 bool) error {
	var cleanupErrs []error
	for _, family := range []struct {
		enabled bool
		flag    string
	}{
		{ipv4, "-4"},
		{ipv6, "-6"},
	} {
		if !family.enabled {
			continue
		}
		for _, args := range [][]string{
			{family.flag, "rule", "del", "not", "fwmark", strconv.Itoa(fwmark), "table", strconv.Itoa(fwmark), "pref", "5210"},
			{family.flag, "rule", "del", "table", "main", "suppress_prefixlength", "0", "pref", "5200"},
			{family.flag, "route", "flush", "table", strconv.Itoa(fwmark)},
		} {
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

func missingRouteState(output []byte) bool {
	message := strings.ToLower(string(output))
	for _, recognized := range []string{
		"rtnetlink answers: no such file or directory",
		"rtnetlink answers: no such process",
		"fib table does not exist",
	} {
		if strings.Contains(message, recognized) {
			return true
		}
	}
	return false
}
