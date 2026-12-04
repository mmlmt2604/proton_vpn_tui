package protection

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"reflect"
	"runtime"
	"strconv"
)

type object = map[string]any

type nftDocument struct {
	NFTables []object `json:"nftables"`
}

func runNFT(ctx context.Context, stdin []byte, args ...string) ([]byte, error) {
	if runtime.GOOS != "linux" {
		return nil, fmt.Errorf("%w: Linux is required", ErrUnavailable)
	}
	// The helper runs as root. Do not resolve its executable from a caller's PATH.
	var path string
	for _, candidate := range []string{"/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft", "/bin/nft"} {
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() && info.Mode()&0111 != 0 {
			path = candidate
			break
		}
	}
	if path == "" {
		return nil, fmt.Errorf("%w: install nftables in this distribution", ErrUnavailable)
	}
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Stdin = bytes.NewReader(stdin)
	return cmd.CombinedOutput()
}

func tableObject() object { return object{"family": "inet", "name": Table} }

func chainObject(chain string) object {
	return object{"family": "inet", "table": Table, "name": chain, "type": "filter", "hook": chain, "prio": -200, "policy": "drop"}
}

func match(left, right any) object {
	return object{"match": object{"op": "==", "left": left, "right": right}}
}
func meta(key string) object { return object{"meta": object{"key": key}} }
func payload(protocol, field string) object {
	return object{"payload": object{"protocol": protocol, "field": field}}
}

func ruleObject(chain string, expr ...object) object {
	return object{"family": "inet", "table": Table, "chain": chain, "expr": expr}
}

// rules builds the full owned ruleset. The loopback rule carries the
// installation owner token in its comment; the kernel preserves rule comments
// but drops table and chain comments.
func rules(endpoint string, mark uint32, owner string) []object {
	rules := []object{
		func() object {
			r := ruleObject("output", match(meta("oifname"), "lo"), object{"accept": nil})
			r["comment"] = ownerPrefix + owner
			return r
		}(),
		ruleObject("output", match(meta("oifname"), Interface), object{"accept": nil}),
	}
	if endpoint != "" {
		addr := netip.MustParseAddrPort(endpoint)
		protocol := "ip"
		if addr.Addr().Is6() {
			protocol = "ip6"
		}
		rules = append(rules, ruleObject("output",
			match(payload(protocol, "daddr"), addr.Addr().String()),
			match(payload("udp", "dport"), addr.Port()),
			match(meta("mark"), mark), object{"accept": nil}))
	}
	return append(rules, ruleObject("forward", match(meta("oifname"), Interface), object{"accept": nil}))
}

func (m *Manager) tablePresent(ctx context.Context) (bool, error) {
	out, err := m.run(ctx, nil, "-j", "list", "tables")
	if err != nil {
		return false, err
	}
	var doc nftDocument
	if err := json.Unmarshal(out, &doc); err != nil {
		return false, fmt.Errorf("%w: decode nft table list: %w", ErrEnforcement, err)
	}
	if doc.NFTables == nil {
		return false, fmt.Errorf("%w: missing nft table list", ErrEnforcement)
	}
	for _, entry := range doc.NFTables {
		if table, ok := entry["table"].(map[string]any); ok && table["family"] == "inet" && table["name"] == Table {
			return true, nil
		}
	}
	return false, nil
}

// ownedTable verifies installation ownership before exposing a deletion handle.
// Deleting by kernel handle prevents a concurrent foreign replacement from being
// mistaken for the table we inspected, even though distributions sharing this
// network namespace keep separate locks and identity files.
func (m *Manager) ownedTable(ctx context.Context) (bool, object, error) {
	present, err := m.tablePresent(ctx)
	if err != nil || !present {
		return present, nil, err
	}
	out, err := m.run(ctx, nil, "-j", "list", "table", "inet", Table)
	if err != nil {
		return true, nil, err
	}
	var doc nftDocument
	if err := json.Unmarshal(out, &doc); err != nil {
		return true, nil, fmt.Errorf("%w: decode table: %w", ErrEnforcement, err)
	}
	stamped, ok := markerOwner(doc)
	if !ok {
		return true, nil, fmt.Errorf("%w: table inet %s has no verifiable owner", ErrOwnership, Table)
	}
	if _, err := m.verifyOwner(stamped); err != nil {
		return true, nil, err
	}
	for _, entry := range doc.NFTables {
		table, isTable := entry["table"].(map[string]any)
		if !isTable || table["family"] != "inet" || table["name"] != Table {
			continue
		}
		handle, ok := table["handle"].(float64)
		if !ok || handle <= 0 || handle != float64(uint64(handle)) {
			return true, nil, fmt.Errorf("%w: missing table handle", ErrEnforcement)
		}
		return true, object{"family": "inet", "handle": handle}, nil
	}
	return true, nil, fmt.Errorf("%w: missing table identity", ErrOwnership)
}

func (m *Manager) apply(ctx context.Context, endpoint string, mark uint32) error {
	// Verify before creating an identity file so a foreign table is never
	// mutated and a failed attempt leaves no new state behind.
	present, deletion, err := m.ownedTable(ctx)
	if err != nil {
		return err
	}
	owner, err := m.ensureOwner()
	if err != nil {
		return err
	}
	doc := nftDocument{}
	if present {
		doc.NFTables = append(doc.NFTables, object{"delete": object{"table": deletion}})
	}
	// create fails if a foreign installation wins an absent-table race; add
	// would silently reuse its table and append our chains and exceptions.
	doc.NFTables = append(doc.NFTables, object{"create": object{"table": tableObject()}})
	for _, name := range []string{"output", "forward"} {
		doc.NFTables = append(doc.NFTables, object{"add": object{"chain": chainObject(name)}})
	}
	for _, rule := range rules(endpoint, mark, owner) {
		doc.NFTables = append(doc.NFTables, object{"add": object{"rule": rule}})
	}
	if err := m.transaction(ctx, doc); err != nil {
		if _, _, ownershipErr := m.ownedTable(ctx); errors.Is(ownershipErr, ErrOwnership) {
			return ownershipErr
		}
		return err
	}
	_, gotEndpoint, gotMark, valid, err := m.inspect(ctx)
	if err != nil {
		return err
	}
	if !valid || gotEndpoint != endpoint || gotMark != mark {
		return fmt.Errorf("%w: rules after transaction do not match requested policy", ErrEnforcement)
	}
	return nil
}

func (m *Manager) remove(ctx context.Context) error {
	present, deletion, err := m.ownedTable(ctx)
	if err != nil || !present {
		return err
	}
	if err := m.transaction(ctx, nftDocument{NFTables: []object{{"delete": object{"table": deletion}}}}); err != nil {
		return err
	}
	present, err = m.tablePresent(ctx)
	if err != nil {
		return err
	}
	if present {
		return fmt.Errorf("%w: table remains after deletion; inspect ownership before retrying", ErrEnforcement)
	}
	return nil
}

func (m *Manager) transaction(ctx context.Context, doc nftDocument) error {
	input, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	_, err = m.run(ctx, input, "-j", "-f", "-")
	return err
}

func (m *Manager) inspect(ctx context.Context) (present bool, endpoint string, mark uint32, valid bool, err error) {
	present, err = m.tablePresent(ctx)
	if err != nil || !present {
		return
	}
	out, err := m.run(ctx, nil, "-j", "list", "table", "inet", Table)
	if err != nil {
		return true, "", 0, false, err
	}
	var doc nftDocument
	if err := json.Unmarshal(out, &doc); err != nil {
		return true, "", 0, false, fmt.Errorf("%w: decode owned table: %w", ErrEnforcement, err)
	}
	stamped, ok := markerOwner(doc)
	if !ok {
		return true, "", 0, false, fmt.Errorf("%w: table inet %s has no verifiable owner", ErrOwnership, Table)
	}
	owner, ownerErr := m.verifyOwner(stamped)
	if ownerErr != nil {
		return true, "", 0, false, ownerErr
	}
	var tables []object
	chains := map[string]object{}
	chainRules := map[string][]object{}
	for _, entry := range doc.NFTables {
		if len(entry) != 1 {
			return true, "", 0, false, nil
		}
		for kind, value := range entry {
			if kind == "metainfo" {
				continue
			}
			obj, ok := value.(map[string]any)
			if !ok {
				return true, "", 0, false, nil
			}
			delete(obj, "handle")
			switch kind {
			case "table":
				tables = append(tables, obj)
			case "chain":
				name, _ := obj["name"].(string)
				if _, duplicate := chains[name]; duplicate {
					return true, "", 0, false, nil
				}
				chains[name] = obj
			case "rule":
				chain, _ := obj["chain"].(string)
				chainRules[chain] = append(chainRules[chain], obj)
			default:
				return true, "", 0, false, nil
			}
		}
	}
	if len(tables) != 1 || !sameJSON(tables[0], tableObject()) || len(chains) != 2 || len(chainRules) != 2 {
		return true, "", 0, false, nil
	}
	for _, name := range []string{"output", "forward"} {
		if !sameJSON(chains[name], chainObject(name)) {
			return true, "", 0, false, nil
		}
	}
	output := chainRules["output"]
	if len(output) == 3 {
		endpoint, mark, err = endpointFromRule(output[2])
		if err != nil {
			return true, "", 0, false, nil
		}
	} else if len(output) != 2 {
		return true, "", 0, false, nil
	}
	expected := map[string][]object{}
	for _, rule := range rules(endpoint, mark, owner) {
		name := rule["chain"].(string)
		expected[name] = append(expected[name], rule)
	}
	if !sameJSON(chainRules, expected) {
		return true, endpoint, mark, false, nil
	}
	return true, endpoint, mark, true, nil
}

func sameJSON(a, b any) bool {
	// Round-trip both sides so the decoder's float64 matches constructor integers.
	aJSON, errA := json.Marshal(a)
	bJSON, errB := json.Marshal(b)
	if errA != nil || errB != nil {
		return false
	}
	var decodedA, decodedB any
	if json.Unmarshal(aJSON, &decodedA) != nil || json.Unmarshal(bJSON, &decodedB) != nil {
		return false
	}
	return reflect.DeepEqual(decodedA, decodedB)
}

func endpointFromRule(rule object) (string, uint32, error) {
	expr, ok := rule["expr"].([]any)
	if !ok || len(expr) != 4 {
		return "", 0, errors.New("unexpected endpoint rule")
	}
	right := func(index int) any {
		obj, _ := expr[index].(map[string]any)
		match, _ := obj["match"].(map[string]any)
		return match["right"]
	}
	ip, ok := right(0).(string)
	if !ok {
		return "", 0, errors.New("missing endpoint IP")
	}
	port, ok := right(1).(float64)
	if !ok || port != float64(uint16(port)) || port == 0 {
		return "", 0, errors.New("invalid endpoint port")
	}
	addr, err := parseEndpoint(net.JoinHostPort(ip, strconv.Itoa(int(port))))
	if err != nil {
		return "", 0, err
	}
	mark, ok := right(2).(float64)
	if !ok || mark <= 0 || mark > float64(^uint32(0)) || mark != float64(uint32(mark)) {
		return "", 0, errors.New("invalid endpoint mark")
	}
	return addr.String(), uint32(mark), nil
}
