package netcfg

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

const (
	KillSwitchTableFamily = "inet"
	KillSwitchTableName   = "pvpn"
	KillSwitchChainName   = "output"
	killSwitchCommentPref = "pvpn-ks:v1:"
)

type KillSwitchMode string

const (
	KillSwitchModeClosed KillSwitchMode = "closed"
	KillSwitchModeTunnel KillSwitchMode = "tunnel"
)

type KillSwitchOwnership int

const (
	OwnershipAbsent KillSwitchOwnership = iota
	OwnershipOwned
	OwnershipForeign
)

var (
	ErrKillSwitchUnavailable = errors.New("nftables kill switch is unavailable")
	ErrForeignTableCollision = errors.New("foreign nftables table inet pvpn already exists")
	ErrSessionMismatch       = errors.New("nftables table inet pvpn belongs to a different session")
)

type KillSwitchPolicy struct {
	Mode           KillSwitchMode
	SessionID      string
	Interface      string
	InterfaceIndex int
	FwMark         uint32
	Peer           netip.AddrPort
}

func (p KillSwitchPolicy) Validate() error {
	if !validSessionID(p.SessionID) {
		return fmt.Errorf("invalid kill switch session id %q", p.SessionID)
	}
	switch p.Mode {
	case KillSwitchModeClosed:
		return nil
	case KillSwitchModeTunnel:
		if !validInterfaceName(p.Interface) {
			return fmt.Errorf("invalid tunnel interface %q", p.Interface)
		}
		if p.InterfaceIndex <= 0 {
			return fmt.Errorf("invalid tunnel interface index %d", p.InterfaceIndex)
		}
		if p.FwMark == 0 {
			return errors.New("kill switch tunnel policy requires a nonzero WireGuard fwmark")
		}
		if !p.Peer.IsValid() || !p.Peer.Addr().Is4() || p.Peer.Addr().IsUnspecified() || p.Peer.Port() == 0 {
			return fmt.Errorf("kill switch tunnel policy requires a numeric IPv4 peer address and nonzero port, got %q", p.Peer.String())
		}
		return nil
	default:
		return fmt.Errorf("unknown kill switch policy mode %q", p.Mode)
	}
}

type KillSwitchInspection struct {
	Present   bool
	Ownership KillSwitchOwnership
	SessionID string
	Mode      KillSwitchMode
	Hook      string
	Policy    string
	Interface string
	IfIndex   int
	FwMark    uint32
	Peer      netip.AddrPort
	Valid     bool
	Detail    string
}

type KillSwitch interface {
	Available() error
	Apply(policy KillSwitchPolicy) error
	Inspect() (KillSwitchInspection, error)
	Remove(expectedSessionID string) error
}

type NFTKillSwitch struct {
	run          func(name string, args ...string) ([]byte, error)
	runStdin     func(stdin string, name string, args ...string) ([]byte, error)
	lookPath     func(name string) (string, error)
	lookupIfIdx  func(name string) (int, error)
}

func NewNFTKillSwitch() *NFTKillSwitch {
	return &NFTKillSwitch{}
}

func (k *NFTKillSwitch) execRun(name string, args ...string) ([]byte, error) {
	if k.run != nil {
		return k.run(name, args...)
	}
	return Run(name, args...)
}

func (k *NFTKillSwitch) execRunStdin(stdin string, name string, args ...string) ([]byte, error) {
	if k.runStdin != nil {
		return k.runStdin(stdin, name, args...)
	}
	return RunStdin(stdin, name, args...)
}

func (k *NFTKillSwitch) execLookPath(name string) (string, error) {
	if k.lookPath != nil {
		return k.lookPath(name)
	}
	return LookPath(name)
}

func (k *NFTKillSwitch) execLookupIfIdx(name string) (int, error) {
	if k.lookupIfIdx != nil {
		return k.lookupIfIdx(name)
	}
	return LookupInterfaceIndex(name)
}

func (k *NFTKillSwitch) Available() error {
	if _, err := k.execLookPath("nft"); err != nil {
		return fmt.Errorf("%w: nft binary not found: %v", ErrKillSwitchUnavailable, err)
	}
	return nil
}

func (k *NFTKillSwitch) Inspect() (KillSwitchInspection, error) {
	if err := k.Available(); err != nil {
		return KillSwitchInspection{}, err
	}
	out, err := k.execRun("nft", "-j", "list", "table", KillSwitchTableFamily, KillSwitchTableName)
	if err != nil {
		if missingNFTTable(out) {
			return KillSwitchInspection{
				Present:   false,
				Ownership: OwnershipAbsent,
			}, nil
		}
		return KillSwitchInspection{}, fmt.Errorf("inspect nft table %s %s: %w: %s",
			KillSwitchTableFamily, KillSwitchTableName, err, strings.TrimSpace(string(out)))
	}
	return ParseKillSwitchInspection(out)
}

func (k *NFTKillSwitch) Apply(policy KillSwitchPolicy) error {
	if err := policy.Validate(); err != nil {
		return err
	}
	if err := k.Available(); err != nil {
		return err
	}
	if policy.Mode == KillSwitchModeTunnel {
		liveIdx, err := k.execLookupIfIdx(policy.Interface)
		if err != nil {
			return fmt.Errorf("verify tunnel interface %s: %w", policy.Interface, err)
		}
		if liveIdx != policy.InterfaceIndex {
			return fmt.Errorf("tunnel interface %s index changed: got %d, want %d",
				policy.Interface, liveIdx, policy.InterfaceIndex)
		}
	}

	existing, err := k.Inspect()
	if err != nil {
		return err
	}
	if existing.Present {
		if existing.Ownership != OwnershipOwned {
			return fmt.Errorf("%w: %s", ErrForeignTableCollision, existing.Detail)
		}
		if existing.SessionID != "" && existing.SessionID != policy.SessionID {
			return fmt.Errorf("%w: found %q, expected %q", ErrSessionMismatch, existing.SessionID, policy.SessionID)
		}
	}

	batch, err := BuildKillSwitchBatch(policy, existing.Present)
	if err != nil {
		return err
	}
	if out, err := k.execRunStdin(batch, "nft", "-f", "-"); err != nil {
		return fmt.Errorf("apply nft kill switch batch: %w: %s", err, strings.TrimSpace(string(out)))
	}

	verified, err := k.Inspect()
	if err != nil {
		return fmt.Errorf("verify nft kill switch after apply: %w", err)
	}
	if err := verifyInspectionMatchesPolicy(verified, policy); err != nil {
		return fmt.Errorf("verify nft kill switch after apply: %w", err)
	}
	if policy.Mode == KillSwitchModeTunnel {
		liveIdx, err := k.execLookupIfIdx(policy.Interface)
		if err != nil {
			return fmt.Errorf("re-verify tunnel interface %s after apply: %w", policy.Interface, err)
		}
		if liveIdx != policy.InterfaceIndex {
			return fmt.Errorf("tunnel interface %s index changed during apply: got %d, want %d",
				policy.Interface, liveIdx, policy.InterfaceIndex)
		}
	}
	return nil
}

func (k *NFTKillSwitch) Remove(expectedSessionID string) error {
	if err := k.Available(); err != nil {
		return err
	}
	existing, err := k.Inspect()
	if err != nil {
		return err
	}
	if !existing.Present {
		return nil
	}
	if existing.Ownership != OwnershipOwned {
		return fmt.Errorf("%w: %s", ErrForeignTableCollision, existing.Detail)
	}
	if expectedSessionID != "" && existing.SessionID != expectedSessionID {
		return fmt.Errorf("%w: found %q, expected %q", ErrSessionMismatch, existing.SessionID, expectedSessionID)
	}

	batch := fmt.Sprintf("delete table %s %s\n", KillSwitchTableFamily, KillSwitchTableName)
	if out, err := k.execRunStdin(batch, "nft", "-f", "-"); err != nil {
		if !missingNFTTable(out) {
			return fmt.Errorf("delete nft kill switch table: %w: %s", err, strings.TrimSpace(string(out)))
		}
	}

	after, err := k.Inspect()
	if err != nil {
		return fmt.Errorf("verify nft kill switch removal: %w", err)
	}
	if after.Present {
		return errors.New("nft kill switch table still present after deletion")
	}
	return nil
}

func BuildKillSwitchBatch(policy KillSwitchPolicy, tableExists bool) (string, error) {
	if err := policy.Validate(); err != nil {
		return "", err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "add table %s %s\n", KillSwitchTableFamily, KillSwitchTableName)
	fmt.Fprintf(&b, "add chain %s %s %s { type filter hook output priority 0; policy drop; }\n",
		KillSwitchTableFamily, KillSwitchTableName, KillSwitchChainName)
	if tableExists {
		fmt.Fprintf(&b, "flush chain %s %s %s\n",
			KillSwitchTableFamily, KillSwitchTableName, KillSwitchChainName)
	}
	fmt.Fprintf(&b, "add rule %s %s %s oifname \"lo\" accept comment \"%s\"\n",
		KillSwitchTableFamily, KillSwitchTableName, KillSwitchChainName,
		ruleComment(policy.SessionID, "loopback", 0))
	if policy.Mode == KillSwitchModeTunnel {
		fmt.Fprintf(&b, "add rule %s %s %s oifname \"%s\" meta oif %d accept comment \"%s\"\n",
			KillSwitchTableFamily, KillSwitchTableName, KillSwitchChainName,
			policy.Interface, policy.InterfaceIndex,
			ruleComment(policy.SessionID, "tunnel", policy.InterfaceIndex))
		fmt.Fprintf(&b, "add rule %s %s %s meta mark 0x%x ip daddr %s udp dport %d accept comment \"%s\"\n",
			KillSwitchTableFamily, KillSwitchTableName, KillSwitchChainName,
			policy.FwMark, policy.Peer.Addr().String(), policy.Peer.Port(),
			ruleComment(policy.SessionID, "peer", 0))
	}
	return b.String(), nil
}

func ruleComment(sessionID, role string, ifindex int) string {
	if ifindex > 0 {
		return fmt.Sprintf("%ssession=%s:role=%s:ifindex=%d", killSwitchCommentPref, sessionID, role, ifindex)
	}
	return fmt.Sprintf("%ssession=%s:role=%s", killSwitchCommentPref, sessionID, role)
}

func parseRuleComment(comment string) (sessionID, role string, ifindex int, owned bool) {
	if !strings.HasPrefix(comment, killSwitchCommentPref) {
		return "", "", 0, false
	}
	rest := strings.TrimPrefix(comment, killSwitchCommentPref)
	parts := strings.Split(rest, ":")
	for _, part := range parts {
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			return "", "", 0, false
		}
		switch k {
		case "session":
			sessionID = v
		case "role":
			role = v
		case "ifindex":
			idx, err := strconv.Atoi(v)
			if err != nil || idx <= 0 {
				return "", "", 0, false
			}
			ifindex = idx
		default:
			return "", "", 0, false
		}
	}
	if !validSessionID(sessionID) || role == "" {
		return "", "", 0, false
	}
	return sessionID, role, ifindex, true
}

type nftDocument struct {
	NFTables []nftItem `json:"nftables"`
}

type nftItem struct {
	Table *nftTable `json:"table,omitempty"`
	Chain *nftChain `json:"chain,omitempty"`
	Rule  *nftRule  `json:"rule,omitempty"`
}

type nftTable struct {
	Family string `json:"family"`
	Name   string `json:"name"`
}

type nftChain struct {
	Family string `json:"family"`
	Table  string `json:"table"`
	Name   string `json:"name"`
	Type   string `json:"type"`
	Hook   string `json:"hook"`
	Prio   int    `json:"prio"`
	Policy string `json:"policy"`
}

type nftRule struct {
	Family  string            `json:"family"`
	Table   string            `json:"table"`
	Chain   string            `json:"chain"`
	Comment string            `json:"comment"`
	Expr    []json.RawMessage `json:"expr"`
}

func ParseKillSwitchInspection(data []byte) (KillSwitchInspection, error) {
	var doc nftDocument
	if err := json.Unmarshal(data, &doc); err != nil {
		return KillSwitchInspection{}, fmt.Errorf("decode nftables JSON: %w", err)
	}
	if doc.NFTables == nil {
		return KillSwitchInspection{}, errors.New("malformed nftables JSON: missing nftables array")
	}

	var tables []nftTable
	var chains []nftChain
	var rules []nftRule
	for _, item := range doc.NFTables {
		if item.Table != nil {
			tables = append(tables, *item.Table)
		}
		if item.Chain != nil {
			chains = append(chains, *item.Chain)
		}
		if item.Rule != nil {
			rules = append(rules, *item.Rule)
		}
	}

	if len(tables) == 0 {
		return KillSwitchInspection{}, errors.New("malformed nftables JSON: missing table object")
	}

	var matchedTable bool
	for _, tbl := range tables {
		if tbl.Family == KillSwitchTableFamily && tbl.Name == KillSwitchTableName {
			matchedTable = true
		}
	}
	if !matchedTable {
		return KillSwitchInspection{}, errors.New("malformed nftables JSON: table inet pvpn not found in output")
	}

	insp := KillSwitchInspection{
		Present:   true,
		Ownership: OwnershipForeign,
	}

	if len(rules) == 0 {
		insp.Detail = "table has no pvpn-owned rules"
		return insp, nil
	}

	seenOwned := false
	seenForeign := false
	sessionID := ""
	mixedSession := false
	for _, r := range rules {
		sid, _, _, owned := parseRuleComment(r.Comment)
		if !owned {
			seenForeign = true
			continue
		}
		seenOwned = true
		if sessionID == "" {
			sessionID = sid
		} else if sessionID != sid {
			mixedSession = true
		}
	}

	if !seenOwned || seenForeign {
		insp.Ownership = OwnershipForeign
		insp.Detail = "table contains rules not owned by pvpn"
		return insp, nil
	}
	insp.Ownership = OwnershipOwned
	insp.SessionID = sessionID

	if mixedSession {
		insp.Detail = "table contains rules from multiple pvpn sessions"
		return insp, nil
	}

	if len(chains) != 1 {
		insp.Detail = fmt.Sprintf("expected 1 chain in table inet pvpn, found %d", len(chains))
		return insp, nil
	}
	ch := chains[0]
	insp.Hook = ch.Hook
	insp.Policy = ch.Policy
	if ch.Family != KillSwitchTableFamily || ch.Table != KillSwitchTableName ||
		ch.Name != KillSwitchChainName || ch.Type != "filter" ||
		ch.Hook != "output" || ch.Policy != "drop" {
		insp.Detail = fmt.Sprintf("unexpected chain definition %s/%s type=%s hook=%s policy=%s",
			ch.Table, ch.Name, ch.Type, ch.Hook, ch.Policy)
		return insp, nil
	}

	var hasLoopback, hasTunnel, hasPeer bool
	for _, r := range rules {
		if r.Family != KillSwitchTableFamily || r.Table != KillSwitchTableName || r.Chain != KillSwitchChainName {
			insp.Detail = fmt.Sprintf("rule in unexpected chain %s/%s", r.Table, r.Chain)
			return insp, nil
		}
		_, role, commentIfIdx, _ := parseRuleComment(r.Comment)
		switch role {
		case "loopback":
			if hasLoopback {
				insp.Detail = "duplicate loopback rule"
				return insp, nil
			}
			if !matchLoopbackExpr(r.Expr) {
				insp.Detail = "loopback rule expressions do not match expected policy"
				return insp, nil
			}
			hasLoopback = true
		case "tunnel":
			if hasTunnel {
				insp.Detail = "duplicate tunnel rule"
				return insp, nil
			}
			iface, exprIfIdx, ok := parseTunnelExpr(r.Expr)
			if !ok {
				insp.Detail = "tunnel rule expressions do not match expected policy"
				return insp, nil
			}
			if exprIfIdx > 0 && commentIfIdx > 0 && exprIfIdx != commentIfIdx {
				insp.Detail = fmt.Sprintf("tunnel rule ifindex mismatch: expr=%d comment=%d", exprIfIdx, commentIfIdx)
				return insp, nil
			}
			if commentIfIdx > 0 {
				insp.IfIndex = commentIfIdx
			} else {
				insp.IfIndex = exprIfIdx
			}
			insp.Interface = iface
			hasTunnel = true
		case "peer":
			if hasPeer {
				insp.Detail = "duplicate peer rule"
				return insp, nil
			}
			mark, peer, ok := parsePeerExpr(r.Expr)
			if !ok {
				insp.Detail = "peer rule expressions do not match expected policy"
				return insp, nil
			}
			insp.FwMark = mark
			insp.Peer = peer
			hasPeer = true
		default:
			insp.Detail = fmt.Sprintf("unexpected rule role %q", role)
			return insp, nil
		}
	}

	switch {
	case hasLoopback && !hasTunnel && !hasPeer && len(rules) == 1:
		insp.Mode = KillSwitchModeClosed
		insp.Valid = true
	case hasLoopback && hasTunnel && hasPeer && len(rules) == 3:
		insp.Mode = KillSwitchModeTunnel
		insp.Valid = true
	default:
		insp.Detail = fmt.Sprintf("incomplete kill switch rule set (loopback=%v tunnel=%v peer=%v total=%d)",
			hasLoopback, hasTunnel, hasPeer, len(rules))
	}
	return insp, nil
}

func verifyInspectionMatchesPolicy(insp KillSwitchInspection, policy KillSwitchPolicy) error {
	if !insp.Present {
		return errors.New("table inet pvpn not present")
	}
	if insp.Ownership != OwnershipOwned {
		return fmt.Errorf("%w: %s", ErrForeignTableCollision, insp.Detail)
	}
	if !insp.Valid {
		return fmt.Errorf("invalid kill switch table: %s", insp.Detail)
	}
	if insp.SessionID != policy.SessionID {
		return fmt.Errorf("%w: got %q, want %q", ErrSessionMismatch, insp.SessionID, policy.SessionID)
	}
	if insp.Hook != "output" || insp.Policy != "drop" {
		return fmt.Errorf("unexpected hook/policy %q/%q", insp.Hook, insp.Policy)
	}
	if insp.Mode != policy.Mode {
		return fmt.Errorf("policy mode = %q, want %q", insp.Mode, policy.Mode)
	}
	if policy.Mode == KillSwitchModeTunnel {
		if insp.Interface != policy.Interface {
			return fmt.Errorf("tunnel interface = %q, want %q", insp.Interface, policy.Interface)
		}
		if insp.IfIndex != policy.InterfaceIndex {
			return fmt.Errorf("tunnel interface index = %d, want %d", insp.IfIndex, policy.InterfaceIndex)
		}
		if insp.FwMark != policy.FwMark {
			return fmt.Errorf("wireguard mark = 0x%x, want 0x%x", insp.FwMark, policy.FwMark)
		}
		if insp.Peer != policy.Peer {
			return fmt.Errorf("peer endpoint = %s, want %s", insp.Peer, policy.Peer)
		}
	}
	return nil
}

type nftMatchExpr struct {
	Match *struct {
		Op    string          `json:"op"`
		Left  json.RawMessage `json:"left"`
		Right json.RawMessage `json:"right"`
	} `json:"match,omitempty"`
}

func isAcceptExpr(raw json.RawMessage) bool {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return false
	}
	_, ok := m["accept"]
	return ok && len(m) == 1
}

func decodeMatch(raw json.RawMessage) (kind, key string, right json.RawMessage, ok bool) {
	var expr nftMatchExpr
	if err := json.Unmarshal(raw, &expr); err != nil || expr.Match == nil || expr.Match.Op != "==" {
		return "", "", nil, false
	}
	var left struct {
		Meta *struct {
			Key string `json:"key"`
		} `json:"meta,omitempty"`
		Payload *struct {
			Protocol string `json:"protocol"`
			Field    string `json:"field"`
		} `json:"payload,omitempty"`
	}
	if err := json.Unmarshal(expr.Match.Left, &left); err != nil {
		return "", "", nil, false
	}
	if left.Meta != nil && left.Meta.Key != "" {
		return "meta", left.Meta.Key, expr.Match.Right, true
	}
	if left.Payload != nil && left.Payload.Protocol != "" && left.Payload.Field != "" {
		return "payload", left.Payload.Protocol + "." + left.Payload.Field, expr.Match.Right, true
	}
	return "", "", nil, false
}

func decodeJSONString(raw json.RawMessage) (string, bool) {
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", false
	}
	return s, true
}

func decodeJSONUint32(raw json.RawMessage) (uint32, bool) {
	var n uint64
	if err := json.Unmarshal(raw, &n); err == nil && n <= 0xffffffff {
		return uint32(n), true
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		parsed, err := strconv.ParseUint(strings.TrimSpace(s), 0, 32)
		if err == nil {
			return uint32(parsed), true
		}
	}
	return 0, false
}

func matchLoopbackExpr(exprs []json.RawMessage) bool {
	if len(exprs) != 2 || !isAcceptExpr(exprs[1]) {
		return false
	}
	kind, key, right, ok := decodeMatch(exprs[0])
	if !ok || kind != "meta" || key != "oifname" {
		return false
	}
	name, ok := decodeJSONString(right)
	return ok && name == "lo"
}

func parseTunnelExpr(exprs []json.RawMessage) (iface string, ifindex int, ok bool) {
	if len(exprs) != 3 || !isAcceptExpr(exprs[2]) {
		return "", 0, false
	}
	var gotName string
	var gotOif bool
	var gotIdx int
	for _, raw := range exprs[:2] {
		kind, key, right, matched := decodeMatch(raw)
		if !matched || kind != "meta" {
			return "", 0, false
		}
		switch key {
		case "oifname":
			name, isStr := decodeJSONString(right)
			if !isStr || !validInterfaceName(name) || gotName != "" {
				return "", 0, false
			}
			gotName = name
		case "oif":
			if gotOif {
				return "", 0, false
			}
			if idx, isNum := decodeJSONUint32(right); isNum && idx > 0 {
				gotOif = true
				gotIdx = int(idx)
			} else if name, isStr := decodeJSONString(right); isStr && validInterfaceName(name) {
				gotOif = true
				if gotName != "" && gotName != name {
					return "", 0, false
				}
			} else {
				return "", 0, false
			}
		default:
			return "", 0, false
		}
	}
	if gotName == "" || !gotOif {
		return "", 0, false
	}
	return gotName, gotIdx, true
}

func parsePeerExpr(exprs []json.RawMessage) (mark uint32, peer netip.AddrPort, ok bool) {
	if len(exprs) != 4 || !isAcceptExpr(exprs[3]) {
		return 0, netip.AddrPort{}, false
	}
	var gotMark bool
	var gotAddr netip.Addr
	var gotPort uint16
	for _, raw := range exprs[:3] {
		kind, key, right, matched := decodeMatch(raw)
		if !matched {
			return 0, netip.AddrPort{}, false
		}
		switch kind + ":" + key {
		case "meta:mark":
			m, isNum := decodeJSONUint32(right)
			if !isNum || m == 0 || gotMark {
				return 0, netip.AddrPort{}, false
			}
			mark = m
			gotMark = true
		case "payload:ip.daddr":
			addrStr, isStr := decodeJSONString(right)
			if !isStr || gotAddr.IsValid() {
				return 0, netip.AddrPort{}, false
			}
			addr, err := netip.ParseAddr(addrStr)
			if err != nil || !addr.Is4() || addr.IsUnspecified() {
				return 0, netip.AddrPort{}, false
			}
			gotAddr = addr
		case "payload:udp.dport":
			p, isNum := decodeJSONUint32(right)
			if !isNum || p == 0 || p > 65535 || gotPort != 0 {
				return 0, netip.AddrPort{}, false
			}
			gotPort = uint16(p)
		default:
			return 0, netip.AddrPort{}, false
		}
	}
	if !gotMark || !gotAddr.IsValid() || gotPort == 0 {
		return 0, netip.AddrPort{}, false
	}
	return mark, netip.AddrPortFrom(gotAddr, gotPort), true
}

func missingNFTTable(output []byte) bool {
	msg := strings.ToLower(string(output))
	return strings.Contains(msg, "no such file or directory") ||
		strings.Contains(msg, "does not exist")
}

func validSessionID(id string) bool {
	if len(id) < 4 || len(id) > 64 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			continue
		}
		return false
	}
	return true
}

func validInterfaceName(name string) bool {
	if name == "" || len(name) > 15 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' {
			continue
		}
		return false
	}
	return true
}
