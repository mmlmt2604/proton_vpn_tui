package netcfg

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"
)

func renderFakeNFTJSON(policy KillSwitchPolicy) []byte {
	rules := []map[string]any{
		{
			"rule": map[string]any{
				"family":  "inet",
				"table":   "pvpn",
				"chain":   "output",
				"comment": ruleComment(policy.SessionID, "loopback", 0),
				"expr": []any{
					map[string]any{"match": map[string]any{"op": "==", "left": map[string]any{"meta": map[string]any{"key": "oifname"}}, "right": "lo"}},
					map[string]any{"accept": nil},
				},
			},
		},
	}
	if policy.Mode == KillSwitchModeTunnel {
		rules = append(rules,
			map[string]any{
				"rule": map[string]any{
					"family":  "inet",
					"table":   "pvpn",
					"chain":   "output",
					"comment": ruleComment(policy.SessionID, "tunnel", policy.InterfaceIndex),
					"expr": []any{
						map[string]any{"match": map[string]any{"op": "==", "left": map[string]any{"meta": map[string]any{"key": "oifname"}}, "right": policy.Interface}},
						map[string]any{"match": map[string]any{"op": "==", "left": map[string]any{"meta": map[string]any{"key": "oif"}}, "right": policy.Interface}},
						map[string]any{"accept": nil},
					},
				},
			},
			map[string]any{
				"rule": map[string]any{
					"family":  "inet",
					"table":   "pvpn",
					"chain":   "output",
					"comment": ruleComment(policy.SessionID, "peer", 0),
					"expr": []any{
						map[string]any{"match": map[string]any{"op": "==", "left": map[string]any{"meta": map[string]any{"key": "mark"}}, "right": policy.FwMark}},
						map[string]any{"match": map[string]any{"op": "==", "left": map[string]any{"payload": map[string]any{"protocol": "ip", "field": "daddr"}}, "right": policy.Peer.Addr().String()}},
						map[string]any{"match": map[string]any{"op": "==", "left": map[string]any{"payload": map[string]any{"protocol": "udp", "field": "dport"}}, "right": policy.Peer.Port()}},
						map[string]any{"accept": nil},
					},
				},
			},
		)
	}
	items := []any{
		map[string]any{"metainfo": map[string]any{"json_schema_version": 1}},
		map[string]any{"table": map[string]any{"family": "inet", "name": "pvpn"}},
		map[string]any{"chain": map[string]any{
			"family": "inet", "table": "pvpn", "name": "output",
			"type": "filter", "hook": "output", "prio": 0, "policy": "drop",
		}},
	}
	for _, r := range rules {
		items = append(items, r)
	}
	b, _ := json.Marshal(map[string]any{"nftables": items})
	return b
}

type fakeNFTRuntime struct {
	present    bool
	rawJSON    []byte
	ifIndex    int
	ifIndexErr error
	nftMissing bool
	applyErr   error
	deleteErr  error
	batches    []string
}

func (f *fakeNFTRuntime) killSwitch() *NFTKillSwitch {
	return &NFTKillSwitch{
		lookPath: func(name string) (string, error) {
			if name == "nft" && f.nftMissing {
				return "", errors.New("executable file not found")
			}
			return "/usr/sbin/" + name, nil
		},
		lookupIfIdx: func(name string) (int, error) {
			if f.ifIndexErr != nil {
				return 0, f.ifIndexErr
			}
			return f.ifIndex, nil
		},
		run: func(name string, args ...string) ([]byte, error) {
			if !f.present {
				return []byte("Error: No such file or directory\nlist table inet pvpn\n"), errors.New("exit status 1")
			}
			return f.rawJSON, nil
		},
		runStdin: func(stdin string, name string, args ...string) ([]byte, error) {
			f.batches = append(f.batches, stdin)
			if strings.HasPrefix(stdin, "delete table ") {
				if f.deleteErr != nil {
					return []byte("permission denied"), f.deleteErr
				}
				f.present = false
				f.rawJSON = nil
				return nil, nil
			}
			if f.applyErr != nil {
				return []byte("Error: syntax error"), f.applyErr
			}
			// Parse back the policy from the batch to update fake state cleanly.
			f.present = true
			return nil, nil
		},
	}
}

func TestKillSwitchPolicy_Validate(t *testing.T) {
	validPeer := netip.MustParseAddrPort("203.0.113.10:51820")
	tests := []struct {
		name    string
		policy  KillSwitchPolicy
		wantErr bool
	}{
		{
			name:   "valid closed",
			policy: KillSwitchPolicy{Mode: KillSwitchModeClosed, SessionID: "abcd1234"},
		},
		{
			name: "valid tunnel",
			policy: KillSwitchPolicy{
				Mode:           KillSwitchModeTunnel,
				SessionID:      "abcd1234",
				Interface:      "pvpn0",
				InterfaceIndex: 7,
				FwMark:         0xca6c,
				Peer:           validPeer,
			},
		},
		{
			name:    "invalid session id",
			policy:  KillSwitchPolicy{Mode: KillSwitchModeClosed, SessionID: "bad id;"},
			wantErr: true,
		},
		{
			name: "ipv6 peer rejected",
			policy: KillSwitchPolicy{
				Mode:           KillSwitchModeTunnel,
				SessionID:      "abcd1234",
				Interface:      "pvpn0",
				InterfaceIndex: 7,
				FwMark:         0xca6c,
				Peer:           netip.MustParseAddrPort("[2001:db8::1]:51820"),
			},
			wantErr: true,
		},
		{
			name: "zero port rejected",
			policy: KillSwitchPolicy{
				Mode:           KillSwitchModeTunnel,
				SessionID:      "abcd1234",
				Interface:      "pvpn0",
				InterfaceIndex: 7,
				FwMark:         0xca6c,
				Peer:           netip.MustParseAddrPort("203.0.113.10:0"),
			},
			wantErr: true,
		},
		{
			name: "unspecified ipv4 rejected",
			policy: KillSwitchPolicy{
				Mode:           KillSwitchModeTunnel,
				SessionID:      "abcd1234",
				Interface:      "pvpn0",
				InterfaceIndex: 7,
				FwMark:         0xca6c,
				Peer:           netip.MustParseAddrPort("0.0.0.0:51820"),
			},
			wantErr: true,
		},
		{
			name: "zero mark rejected",
			policy: KillSwitchPolicy{
				Mode:           KillSwitchModeTunnel,
				SessionID:      "abcd1234",
				Interface:      "pvpn0",
				InterfaceIndex: 7,
				FwMark:         0,
				Peer:           validPeer,
			},
			wantErr: true,
		},
		{
			name: "zero interface index rejected",
			policy: KillSwitchPolicy{
				Mode:           KillSwitchModeTunnel,
				SessionID:      "abcd1234",
				Interface:      "pvpn0",
				InterfaceIndex: 0,
				FwMark:         0xca6c,
				Peer:           validPeer,
			},
			wantErr: true,
		},
		{
			name: "invalid interface name rejected",
			policy: KillSwitchPolicy{
				Mode:           KillSwitchModeTunnel,
				SessionID:      "abcd1234",
				Interface:      "pvpn0;flush",
				InterfaceIndex: 7,
				FwMark:         0xca6c,
				Peer:           validPeer,
			},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.policy.Validate()
			if (err != nil) != tt.wantErr {
				t.Fatalf("Validate() error = %v, wantErr = %v", err, tt.wantErr)
			}
		})
	}
}

func TestBuildKillSwitchBatch_NeverFlushesHostRuleset(t *testing.T) {
	closed := KillSwitchPolicy{Mode: KillSwitchModeClosed, SessionID: "sess-1234"}
	batch, err := BuildKillSwitchBatch(closed, false)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(batch, "flush ruleset") || strings.Contains(batch, "flush chain") {
		t.Fatalf("fresh closed batch unexpectedly flushed:\n%s", batch)
	}
	if !strings.Contains(batch, "policy drop;") || !strings.Contains(batch, `oifname "lo" accept`) {
		t.Fatalf("fresh closed batch missing expected rules:\n%s", batch)
	}

	tunnel := KillSwitchPolicy{
		Mode:           KillSwitchModeTunnel,
		SessionID:      "sess-1234",
		Interface:      "pvpn0",
		InterfaceIndex: 9,
		FwMark:         0xca6d,
		Peer:           netip.MustParseAddrPort("198.51.100.7:51820"),
	}
	replaceBatch, err := BuildKillSwitchBatch(tunnel, true)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(replaceBatch, "flush ruleset") {
		t.Fatalf("replacement batch must never flush host ruleset:\n%s", replaceBatch)
	}
	for _, want := range []string{
		"flush chain inet pvpn output",
		`oifname "lo" accept`,
		`oifname "pvpn0" meta oif 9 accept`,
		"meta mark 0xca6d ip daddr 198.51.100.7 udp dport 51820 accept",
	} {
		if !strings.Contains(replaceBatch, want) {
			t.Fatalf("replacement batch missing %q:\n%s", want, replaceBatch)
		}
	}
}

func TestNFTKillSwitch_ApplyTransitionAndRemove(t *testing.T) {
	closed := KillSwitchPolicy{Mode: KillSwitchModeClosed, SessionID: "sess-a1b2"}
	tunnel1 := KillSwitchPolicy{
		Mode:           KillSwitchModeTunnel,
		SessionID:      "sess-a1b2",
		Interface:      "pvpn0",
		InterfaceIndex: 5,
		FwMark:         0xca6c,
		Peer:           netip.MustParseAddrPort("203.0.113.10:51820"),
	}
	tunnel2 := KillSwitchPolicy{
		Mode:           KillSwitchModeTunnel,
		SessionID:      "sess-a1b2",
		Interface:      "pvpn0",
		InterfaceIndex: 6,
		FwMark:         0xca6d,
		Peer:           netip.MustParseAddrPort("198.51.100.20:51820"),
	}

	rt := &fakeNFTRuntime{ifIndex: 5}
	ks := rt.killSwitch()
	baseRunStdin := ks.runStdin
	var nextPolicy KillSwitchPolicy
	ks.runStdin = func(stdin string, name string, args ...string) ([]byte, error) {
		out, err := baseRunStdin(stdin, name, args...)
		if err == nil && !strings.HasPrefix(stdin, "delete table ") {
			rt.rawJSON = renderFakeNFTJSON(nextPolicy)
		}
		return out, err
	}

	nextPolicy = closed
	if err := ks.Apply(closed); err != nil {
		t.Fatalf("Apply(closed): %v", err)
	}
	insp, err := ks.Inspect()
	if err != nil {
		t.Fatal(err)
	}
	if !insp.Present || !insp.Valid || insp.Mode != KillSwitchModeClosed || insp.SessionID != "sess-a1b2" {
		t.Fatalf("closed inspection = %#v", insp)
	}

	nextPolicy = tunnel1
	if err := ks.Apply(tunnel1); err != nil {
		t.Fatalf("Apply(tunnel1): %v", err)
	}
	insp, err = ks.Inspect()
	if err != nil {
		t.Fatal(err)
	}
	if !insp.Valid || insp.Mode != KillSwitchModeTunnel || insp.FwMark != 0xca6c || insp.Peer != tunnel1.Peer || insp.IfIndex != 5 {
		t.Fatalf("tunnel1 inspection = %#v", insp)
	}

	// Switch mark, peer, and interface index atomically.
	rt.ifIndex = 6
	nextPolicy = tunnel2
	if err := ks.Apply(tunnel2); err != nil {
		t.Fatalf("Apply(tunnel2): %v", err)
	}
	insp, err = ks.Inspect()
	if err != nil {
		t.Fatal(err)
	}
	if !insp.Valid || insp.FwMark != 0xca6d || insp.Peer != tunnel2.Peer || insp.IfIndex != 6 {
		t.Fatalf("tunnel2 inspection = %#v", insp)
	}

	// Remove and repeat safely.
	if err := ks.Remove("sess-a1b2"); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if err := ks.Remove("sess-a1b2"); err != nil {
		t.Fatalf("repeated Remove: %v", err)
	}
}

func TestNFTKillSwitch_MissingNFTBinaryFails(t *testing.T) {
	rt := &fakeNFTRuntime{nftMissing: true}
	ks := rt.killSwitch()
	if err := ks.Available(); !errors.Is(err, ErrKillSwitchUnavailable) {
		t.Fatalf("Available error = %v, want ErrKillSwitchUnavailable", err)
	}
	if err := ks.Apply(KillSwitchPolicy{Mode: KillSwitchModeClosed, SessionID: "sess-1234"}); !errors.Is(err, ErrKillSwitchUnavailable) {
		t.Fatalf("Apply error = %v, want ErrKillSwitchUnavailable", err)
	}
	if _, err := ks.Inspect(); !errors.Is(err, ErrKillSwitchUnavailable) {
		t.Fatalf("Inspect error = %v, want ErrKillSwitchUnavailable", err)
	}
	if err := ks.Remove("sess-1234"); !errors.Is(err, ErrKillSwitchUnavailable) {
		t.Fatalf("Remove error = %v, want ErrKillSwitchUnavailable", err)
	}
}

func TestNFTKillSwitch_ForeignTableRejectedOnApplyAndRemove(t *testing.T) {
	foreignJSON := []byte(`{"nftables":[
		{"table":{"family":"inet","name":"pvpn"}},
		{"chain":{"family":"inet","table":"pvpn","name":"output","type":"filter","hook":"output","prio":0,"policy":"accept"}},
		{"rule":{"family":"inet","table":"pvpn","chain":"output","comment":"user-custom","expr":[{"accept":null}]}}
	]}`)
	rt := &fakeNFTRuntime{present: true, rawJSON: foreignJSON}
	ks := rt.killSwitch()

	if err := ks.Apply(KillSwitchPolicy{Mode: KillSwitchModeClosed, SessionID: "sess-1234"}); !errors.Is(err, ErrForeignTableCollision) {
		t.Fatalf("Apply error = %v, want ErrForeignTableCollision", err)
	}
	if err := ks.Remove("sess-1234"); !errors.Is(err, ErrForeignTableCollision) {
		t.Fatalf("Remove error = %v, want ErrForeignTableCollision", err)
	}
	if len(rt.batches) != 0 {
		t.Fatalf("nft batch was executed despite foreign table collision: %v", rt.batches)
	}
}

func TestNFTKillSwitch_SessionMismatchRejected(t *testing.T) {
	other := KillSwitchPolicy{Mode: KillSwitchModeClosed, SessionID: "other-999"}
	rt := &fakeNFTRuntime{present: true, rawJSON: renderFakeNFTJSON(other)}
	ks := rt.killSwitch()

	if err := ks.Apply(KillSwitchPolicy{Mode: KillSwitchModeClosed, SessionID: "mine-1111"}); !errors.Is(err, ErrSessionMismatch) {
		t.Fatalf("Apply error = %v, want ErrSessionMismatch", err)
	}
	if err := ks.Remove("mine-1111"); !errors.Is(err, ErrSessionMismatch) {
		t.Fatalf("Remove error = %v, want ErrSessionMismatch", err)
	}
	if len(rt.batches) != 0 {
		t.Fatalf("nft batch was executed despite session mismatch")
	}
}

func TestNFTKillSwitch_FailedBatchPreservesPreviousPolicy(t *testing.T) {
	closed := KillSwitchPolicy{Mode: KillSwitchModeClosed, SessionID: "sess-keep"}
	rt := &fakeNFTRuntime{
		present:  true,
		rawJSON:  renderFakeNFTJSON(closed),
		ifIndex:  5,
		applyErr: errors.New("exit status 1"),
	}
	ks := rt.killSwitch()

	err := ks.Apply(KillSwitchPolicy{
		Mode:           KillSwitchModeTunnel,
		SessionID:      "sess-keep",
		Interface:      "pvpn0",
		InterfaceIndex: 5,
		FwMark:         0xca6c,
		Peer:           netip.MustParseAddrPort("203.0.113.10:51820"),
	})
	if err == nil {
		t.Fatal("expected Apply error")
	}
	insp, inspectErr := ks.Inspect()
	if inspectErr != nil {
		t.Fatal(inspectErr)
	}
	if !insp.Valid || insp.Mode != KillSwitchModeClosed {
		t.Fatalf("previous closed policy not preserved: %#v", insp)
	}
}

func TestNFTKillSwitch_InterfaceIndexMismatchRejected(t *testing.T) {
	rt := &fakeNFTRuntime{ifIndex: 9}
	ks := rt.killSwitch()
	err := ks.Apply(KillSwitchPolicy{
		Mode:           KillSwitchModeTunnel,
		SessionID:      "sess-idx",
		Interface:      "pvpn0",
		InterfaceIndex: 5,
		FwMark:         0xca6c,
		Peer:           netip.MustParseAddrPort("203.0.113.10:51820"),
	})
	if err == nil || !strings.Contains(err.Error(), "index changed") {
		t.Fatalf("Apply error = %v, want interface index mismatch", err)
	}
	if len(rt.batches) != 0 {
		t.Fatalf("batch executed despite interface index mismatch")
	}
}

func TestNFTKillSwitch_VerificationCatchesChangedMarkOrDrift(t *testing.T) {
	want := KillSwitchPolicy{
		Mode:           KillSwitchModeTunnel,
		SessionID:      "sess-drift",
		Interface:      "pvpn0",
		InterfaceIndex: 5,
		FwMark:         0xca6d,
		Peer:           netip.MustParseAddrPort("203.0.113.10:51820"),
	}
	stale := want
	stale.FwMark = 0xca6c
	rt := &fakeNFTRuntime{ifIndex: 5}
	ks := rt.killSwitch()
	ks.runStdin = func(stdin string, name string, args ...string) ([]byte, error) {
		rt.present = true
		rt.rawJSON = renderFakeNFTJSON(stale)
		return nil, nil
	}

	err := ks.Apply(want)
	if err == nil || !strings.Contains(err.Error(), "wireguard mark") {
		t.Fatalf("Apply error = %v, want mark verification failure", err)
	}
}

func TestParseKillSwitchInspection_MalformedAndTamperedOutputs(t *testing.T) {
	tests := []struct {
		name      string
		raw       string
		wantErr   bool
		wantOwned bool
		wantValid bool
	}{
		{
			name:    "invalid json",
			raw:     `{not json`,
			wantErr: true,
		},
		{
			name:    "missing nftables array",
			raw:     `{}`,
			wantErr: true,
		},
		{
			name:    "missing table entry",
			raw:     `{"nftables":[{"metainfo":{"json_schema_version":1}}]}`,
			wantErr: true,
		},
		{
			name: "wrong policy accept",
			raw: fmt.Sprintf(`{"nftables":[
				{"table":{"family":"inet","name":"pvpn"}},
				{"chain":{"family":"inet","table":"pvpn","name":"output","type":"filter","hook":"output","prio":0,"policy":"accept"}},
				{"rule":{"family":"inet","table":"pvpn","chain":"output","comment":"%s","expr":[
					{"match":{"op":"==","left":{"meta":{"key":"oifname"}},"right":"lo"}},
					{"accept":null}
				]}}
			]}`, ruleComment("sess-1234", "loopback", 0)),
			wantOwned: true,
			wantValid: false,
		},
		{
			name: "extra chain rejected",
			raw: fmt.Sprintf(`{"nftables":[
				{"table":{"family":"inet","name":"pvpn"}},
				{"chain":{"family":"inet","table":"pvpn","name":"output","type":"filter","hook":"output","prio":0,"policy":"drop"}},
				{"chain":{"family":"inet","table":"pvpn","name":"extra","type":"filter","hook":"input","prio":0,"policy":"accept"}},
				{"rule":{"family":"inet","table":"pvpn","chain":"output","comment":"%s","expr":[
					{"match":{"op":"==","left":{"meta":{"key":"oifname"}},"right":"lo"}},
					{"accept":null}
				]}}
			]}`, ruleComment("sess-1234", "loopback", 0)),
			wantOwned: true,
			wantValid: false,
		},
		{
			name: "peer rule without mark rejected",
			raw: fmt.Sprintf(`{"nftables":[
				{"table":{"family":"inet","name":"pvpn"}},
				{"chain":{"family":"inet","table":"pvpn","name":"output","type":"filter","hook":"output","prio":0,"policy":"drop"}},
				{"rule":{"family":"inet","table":"pvpn","chain":"output","comment":"%s","expr":[
					{"match":{"op":"==","left":{"meta":{"key":"oifname"}},"right":"lo"}},
					{"accept":null}
				]}},
				{"rule":{"family":"inet","table":"pvpn","chain":"output","comment":"%s","expr":[
					{"match":{"op":"==","left":{"meta":{"key":"oifname"}},"right":"pvpn0"}},
					{"match":{"op":"==","left":{"meta":{"key":"oif"}},"right":5}},
					{"accept":null}
				]}},
				{"rule":{"family":"inet","table":"pvpn","chain":"output","comment":"%s","expr":[
					{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"daddr"}},"right":"203.0.113.10"}},
					{"match":{"op":"==","left":{"payload":{"protocol":"udp","field":"dport"}},"right":51820}},
					{"accept":null}
				]}}
			]}`, ruleComment("sess-1234", "loopback", 0), ruleComment("sess-1234", "tunnel", 5), ruleComment("sess-1234", "peer", 0)),
			wantOwned: true,
			wantValid: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			insp, err := ParseKillSwitchInspection([]byte(tt.raw))
			if tt.wantErr {
				if err == nil {
					t.Fatal("expected parse error")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected parse error: %v", err)
			}
			if gotOwned := insp.Ownership == OwnershipOwned; gotOwned != tt.wantOwned {
				t.Fatalf("owned = %v, want %v (%#v)", gotOwned, tt.wantOwned, insp)
			}
			if insp.Valid != tt.wantValid {
				t.Fatalf("valid = %v, want %v (%#v)", insp.Valid, tt.wantValid, insp)
			}
		})
	}
}
