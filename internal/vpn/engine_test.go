package vpn

import (
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestUp_RollsBackOnDNSFailure(t *testing.T) {
	b := &fakeBackend{}
	e := NewEngineWithDeps(b, failingDNS{}, filepath.Join(t.TempDir(), "state.json"))
	err := e.Up(WireGuardConfig{DNS: []string{"10.2.0.1"}})
	if err == nil {
		t.Fatal("expected error")
	}
	if !b.down {
		t.Fatal("backend Down not called")
	}
}

func TestUpDown_DNSLessConfigNeverMutatesDNS(t *testing.T) {
	dns := &fakeDNS{}
	e := NewEngineWithDeps(&fakeBackend{}, dns, filepath.Join(t.TempDir(), "state.json"))
	if err := e.Up(WireGuardConfig{AllowedIPs: []string{"0.0.0.0/0"}}); err != nil {
		t.Fatal(err)
	}
	if err := e.Down(); err != nil {
		t.Fatal(err)
	}
	if dns.applyCalls != 0 || dns.restoreCalls != 0 {
		t.Fatalf("DNS Apply/Restore calls = %d/%d, want 0/0", dns.applyCalls, dns.restoreCalls)
	}
}

func TestUp_WritesVersionedSecretFreeRecoveryBeforeMutation(t *testing.T) {
	journal := filepath.Join(t.TempDir(), "state.json")
	b := &journalObservingBackend{journal: journal}
	dns := &fakeDNS{}
	e := NewEngineWithDeps(b, dns, journal)
	cfg := WireGuardConfig{
		PrivateKey:    "PRIVATE-KEY-MUST-NOT-BE-JOURNALED",
		PeerPublicKey: "PUBLIC-KEY-MUST-NOT-BE-JOURNALED",
		FwMark:        424242,
		AllowedIPs:    []string{"0.0.0.0/0"},
		DNS:           []string{"10.2.0.1"},
	}

	if err := e.Up(cfg); err != nil {
		t.Fatal(err)
	}
	version, ok := b.recoveryAtUp["version"].(float64)
	if !ok || int(version) != 1 {
		t.Fatalf("journal version at backend Up = %#v, want 1", b.recoveryAtUp["version"])
	}
	mark, ok := b.recoveryAtUp["fwmark"].(float64)
	if !ok || int(mark) != cfg.FwMark {
		t.Fatalf("journal fwmark at backend Up = %#v, want %d", b.recoveryAtUp["fwmark"], cfg.FwMark)
	}
	if b.recoveryAtUp["ipv4"] != true || b.recoveryAtUp["ipv6"] != false {
		t.Fatalf("journal families at backend Up = %#v", b.recoveryAtUp)
	}
	if b.recoveryAtUp["dns_intended"] != true || b.recoveryAtUp["dns_applied"] != false {
		t.Fatalf("journal DNS state before backend mutation = %#v", b.recoveryAtUp)
	}

	data, err := os.ReadFile(journal)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), cfg.PrivateKey) || strings.Contains(string(data), cfg.PeerPublicKey) {
		t.Fatalf("recovery journal contains key material: %s", data)
	}
	var final map[string]any
	if err := json.Unmarshal(data, &final); err != nil {
		t.Fatal(err)
	}
	if final["dns_applied"] != true {
		t.Fatalf("final journal DNS state = %#v, want applied", final)
	}
}

func TestReconcile_UsesRecordedCustomMarkFamiliesAndDNSIntent(t *testing.T) {
	journal := filepath.Join(t.TempDir(), "state.json")
	firstBackend := &cleanupAwareBackend{}
	firstDNS := &fakeDNS{}
	first := NewEngineWithDeps(firstBackend, firstDNS, journal)
	cfg := WireGuardConfig{
		FwMark:     424242,
		AllowedIPs: []string{"0.0.0.0/0"},
	}
	if err := first.Up(cfg); err != nil {
		t.Fatal(err)
	}

	restartedBackend := &cleanupAwareBackend{}
	restartedDNS := &fakeDNS{}
	restarted := NewEngineWithDeps(restartedBackend, restartedDNS, journal)
	if err := restarted.ReconcileStaleState(); err != nil {
		t.Fatal(err)
	}
	if restartedBackend.fwmark != cfg.FwMark || !restartedBackend.ipv4 || restartedBackend.ipv6 {
		t.Fatalf("restart cleanup config = mark %d families %v/%v", restartedBackend.fwmark, restartedBackend.ipv4, restartedBackend.ipv6)
	}
	if restartedDNS.restoreCalls != 0 {
		t.Fatalf("restart DNS Restore calls = %d, want 0", restartedDNS.restoreCalls)
	}
	if _, err := os.Stat(journal); !os.IsNotExist(err) {
		t.Fatalf("journal remains: %v", err)
	}
}

func TestDown_Idempotent(t *testing.T) {
	b := &fakeBackend{}
	e := NewEngineWithDeps(b, okDNS{}, filepath.Join(t.TempDir(), "state.json"))
	if err := e.Down(); err != nil {
		t.Fatal(err)
	}
	if err := e.Down(); err != nil {
		t.Fatal(err)
	}
}

func TestStatus_DisconnectedDoesNotReadBackendStats(t *testing.T) {
	b := &fakeBackend{statsErr: errors.New("no interface")}
	e := NewEngineWithDeps(b, okDNS{}, filepath.Join(t.TempDir(), "state.json"))

	status, err := e.Status()
	if err != nil {
		t.Fatal(err)
	}
	if status.State != StateDisconnected {
		t.Fatalf("state = %v, want disconnected", status.State)
	}
	if b.statsCalls != 0 {
		t.Fatalf("Stats calls = %d, want 0", b.statsCalls)
	}
}

func TestStatus_ConnectedReturnsBackendStatsError(t *testing.T) {
	wantErr := errors.New("stats failed")
	b := &fakeBackend{}
	e := NewEngineWithDeps(b, okDNS{}, filepath.Join(t.TempDir(), "state.json"))
	if err := e.Up(WireGuardConfig{ServerName: "NL#42"}); err != nil {
		t.Fatal(err)
	}
	b.statsErr = wantErr

	if _, err := e.Status(); !errors.Is(err, wantErr) {
		t.Fatalf("Status error = %v, want %v", err, wantErr)
	}
	if b.statsCalls != 1 {
		t.Fatalf("Stats calls = %d, want 1", b.statsCalls)
	}
}

func TestDown_DNSFailureStillAttemptsBackendAndRetainsJournal(t *testing.T) {
	wantErr := errors.New("restore DNS failed")
	journal := filepath.Join(t.TempDir(), "state.json")
	b := &fakeBackend{}
	dns := &fakeDNS{restoreErr: wantErr}
	e := NewEngineWithDeps(b, dns, journal)
	if err := e.Up(WireGuardConfig{DNS: []string{"10.2.0.1"}}); err != nil {
		t.Fatal(err)
	}

	err := e.Down()
	if !errors.Is(err, wantErr) {
		t.Fatalf("Down error = %v, want DNS error %v", err, wantErr)
	}
	if b.downCalls != 1 {
		t.Fatalf("backend Down calls = %d, want 1", b.downCalls)
	}
	if _, statErr := os.Stat(journal); statErr != nil {
		t.Fatalf("journal not retained: %v", statErr)
	}
	status, statusErr := e.Status()
	if statusErr != nil {
		t.Fatal(statusErr)
	}
	if status.State != StateError || !strings.Contains(status.Err, wantErr.Error()) {
		t.Fatalf("status = %#v, want error containing %q", status, wantErr)
	}
}

func TestDown_BackendFailureStillAttemptsDNSAndRetainsJournal(t *testing.T) {
	wantErr := errors.New("backend down failed")
	journal := filepath.Join(t.TempDir(), "state.json")
	b := &fakeBackend{downErr: wantErr}
	dns := &fakeDNS{}
	e := NewEngineWithDeps(b, dns, journal)
	if err := e.Up(WireGuardConfig{DNS: []string{"10.2.0.1"}}); err != nil {
		t.Fatal(err)
	}

	err := e.Down()
	if !errors.Is(err, wantErr) {
		t.Fatalf("Down error = %v, want backend error %v", err, wantErr)
	}
	if dns.restoreCalls != 1 {
		t.Fatalf("DNS Restore calls = %d, want 1", dns.restoreCalls)
	}
	if _, statErr := os.Stat(journal); statErr != nil {
		t.Fatalf("journal not retained: %v", statErr)
	}
	status, statusErr := e.Status()
	if statusErr != nil {
		t.Fatal(statusErr)
	}
	if status.State != StateError || !strings.Contains(status.Err, wantErr.Error()) {
		t.Fatalf("status = %#v, want error containing %q", status, wantErr)
	}
}

func TestReconcile_CleansJournal(t *testing.T) {
	dir := t.TempDir()
	j := filepath.Join(dir, "state.json")
	if err := os.WriteFile(j, []byte(`{"iface":"pvpn0"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	b := &cleanupAwareBackend{}
	dns := &fakeDNS{}
	e := NewEngineWithDeps(b, dns, j)
	if err := e.ReconcileStaleState(); err != nil {
		t.Fatal(err)
	}
	if !b.down {
		t.Fatal("backend Down not called")
	}
	if _, err := os.Stat(j); !os.IsNotExist(err) {
		t.Fatalf("journal remains: %v", err)
	}
	if b.fwmark != DefaultFwMark || !b.ipv4 || !b.ipv6 {
		t.Fatalf("legacy cleanup config = mark %d families %v/%v", b.fwmark, b.ipv4, b.ipv6)
	}
	if dns.restoreCalls != 1 {
		t.Fatalf("legacy DNS Restore calls = %d, want 1", dns.restoreCalls)
	}
}

type fakeBackend struct {
	down       bool
	downCalls  int
	downErr    error
	statsCalls int
	statsErr   error
}

func (f *fakeBackend) Up(WireGuardConfig) error { return nil }
func (f *fakeBackend) Down() error {
	f.down = true
	f.downCalls++
	return f.downErr
}
func (f *fakeBackend) Stats() (int64, int64, time.Time, error) {
	f.statsCalls++
	return 1, 2, time.Unix(3, 0), f.statsErr
}
func (f *fakeBackend) Name() string { return "fake" }

type cleanupAwareBackend struct {
	fakeBackend
	fwmark     int
	ipv4, ipv6 bool
}

func (b *cleanupAwareBackend) SetCleanupConfig(fwmark int, ipv4, ipv6 bool) {
	b.fwmark, b.ipv4, b.ipv6 = fwmark, ipv4, ipv6
}

type journalObservingBackend struct {
	fakeBackend
	journal      string
	recoveryAtUp map[string]any
}

func (b *journalObservingBackend) Up(WireGuardConfig) error {
	data, err := os.ReadFile(b.journal)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, &b.recoveryAtUp)
}

type fakeDNS struct {
	applyErr     error
	applyCalls   int
	restoreErr   error
	restoreCalls int
}

func (d *fakeDNS) Apply([]netip.Addr) error {
	d.applyCalls++
	return d.applyErr
}
func (d *fakeDNS) Restore() error {
	d.restoreCalls++
	return d.restoreErr
}
func (d *fakeDNS) Name() string { return "fake" }

type okDNS struct{}

func (okDNS) Apply([]netip.Addr) error { return nil }
func (okDNS) Restore() error           { return nil }
func (okDNS) Name() string             { return "ok" }

type failingDNS struct{}

func (failingDNS) Apply([]netip.Addr) error { return errors.New("dns fail") }
func (failingDNS) Restore() error           { return nil }
func (failingDNS) Name() string             { return "fail" }
