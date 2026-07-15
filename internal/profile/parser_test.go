package profile

import (
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"proton_vpn_tui/internal/vpn"
)

func testKey() string {
	return base64.StdEncoding.EncodeToString(make([]byte, 32))
}

func validProfileConfig() string {
	key := testKey()
	return fmt.Sprintf(`[Interface]
PrivateKey = %s
Address = 10.2.0.2/32, 2a07:b944::2/128
DNS = 10.2.0.1, 2a07:b944::1
MTU = 1420
FwMark = 51820

[Peer]
PublicKey = %s
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = 203.0.113.10:51820
PersistentKeepalive = 25
`, key, key)
}

func TestParse_IPv4(t *testing.T) {
	key := testKey()
	raw := fmt.Sprintf(`[Interface]
PrivateKey = %s
Address = 10.2.0.2/32
DNS = 10.2.0.1

[Peer]
PublicKey = %s
AllowedIPs = 0.0.0.0/0
Endpoint = 203.0.113.10:51820
`, key, key)

	got, err := Parse("nested/Proton-HK.conf", strings.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != "Proton-HK" {
		t.Fatalf("Name = %q, want %q", got.Name, "Proton-HK")
	}
	if !got.ImportedAt.IsZero() {
		t.Fatalf("ImportedAt = %v, want zero", got.ImportedAt)
	}
	want := vpn.WireGuardConfig{
		PrivateKey:          key,
		Addresses:           []string{"10.2.0.2/32"},
		DNS:                 []string{"10.2.0.1"},
		PeerPublicKey:       key,
		Endpoint:            "203.0.113.10:51820",
		AllowedIPs:          []string{"0.0.0.0/0"},
		MTU:                 1420,
		FwMark:              vpn.DefaultFwMark,
		PersistentKeepalive: 0,
	}
	if !reflect.DeepEqual(got.Config, want) {
		t.Fatalf("Config = %#v, want %#v", got.Config, want)
	}
}

func TestParse_DualStack(t *testing.T) {
	key := testKey()
	raw := fmt.Sprintf(`[Interface]
PrivateKey = %s
Address = 10.2.0.2/32, 2a07:b944::2/128
DNS = 10.2.0.1, 2a07:b944::1
MTU = 1420

[Peer]
PublicKey = %s
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = 203.0.113.10:51820
PersistentKeepalive = 25
`, key, key)

	got, err := Parse(`"nested/Profile:* 01.conf"`, strings.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != "Profile- 01" {
		t.Fatalf("Name = %q, want %q", got.Name, "Profile- 01")
	}
	if !reflect.DeepEqual(got.Config.Addresses, []string{"10.2.0.2/32", "2a07:b944::2/128"}) {
		t.Fatalf("Addresses = %q", got.Config.Addresses)
	}
	if !reflect.DeepEqual(got.Config.DNS, []string{"10.2.0.1", "2a07:b944::1"}) {
		t.Fatalf("DNS = %q", got.Config.DNS)
	}
	if !reflect.DeepEqual(got.Config.AllowedIPs, []string{"0.0.0.0/0", "::/0"}) {
		t.Fatalf("AllowedIPs = %q", got.Config.AllowedIPs)
	}
	if got.Config.Endpoint != "203.0.113.10:51820" || got.Config.MTU != 1420 || got.Config.FwMark != vpn.DefaultFwMark || got.Config.PersistentKeepalive != 25 {
		t.Fatalf("Config scalar fields = %#v", got.Config)
	}
}

func TestParse_DNSIsOptional(t *testing.T) {
	raw := strings.Replace(validProfileConfig(), "DNS = 10.2.0.1, 2a07:b944::1\n", "", 1)

	got, err := Parse("dnsless.conf", strings.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Config.DNS) != 0 {
		t.Fatalf("DNS = %q, want empty", got.Config.DNS)
	}
}

func TestParse_AcceptsValidEndpointHosts(t *testing.T) {
	valid := validProfileConfig()
	for _, endpoint := range []string{
		"vpn.example.com:51820",
		"vpn.example.com.:51820",
		"[2001:db8::10]:51820",
	} {
		t.Run(endpoint, func(t *testing.T) {
			raw := strings.Replace(valid, "203.0.113.10:51820", endpoint, 1)
			got, err := Parse("profile.conf", strings.NewReader(raw))
			if err != nil {
				t.Fatal(err)
			}
			if got.Config.Endpoint != endpoint {
				t.Fatalf("Endpoint = %q, want %q", got.Config.Endpoint, endpoint)
			}
		})
	}
}

func TestParse_IsCaseInsensitiveAndDefaultsZeroFwMark(t *testing.T) {
	key := testKey()
	raw := fmt.Sprintf(`[iNtErFaCe]
pRiVaTeKeY = %s
aDdReSs = 10.2.0.2/32
dNs = 10.2.0.1
fWmArK = 0

[pEeR]
pUbLiCkEy = %s
aLlOwEdIpS = 0.0.0.0/0
eNdPoInT = vpn.example.com:51820
`, key, key)

	got, err := Parse("profile.conf", strings.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	if got.Config.FwMark != vpn.DefaultFwMark {
		t.Fatalf("FwMark = %d, want %d", got.Config.FwMark, vpn.DefaultFwMark)
	}
}

func TestParse_FwMarkFitsArchitectureInt(t *testing.T) {
	maxAllowed := uint64(1<<32 - 1)
	if strconv.IntSize == 32 {
		maxAllowed = uint64(1<<31 - 1)
	}

	raw := strings.Replace(validProfileConfig(), "FwMark = 51820", fmt.Sprintf("FwMark = %d", maxAllowed), 1)
	got, err := Parse("profile.conf", strings.NewReader(raw))
	if err != nil {
		t.Fatalf("Parse(maximum architecture-safe FwMark) error = %v", err)
	}
	if got.Config.FwMark != int(maxAllowed) {
		t.Fatalf("FwMark = %d, want %d", got.Config.FwMark, maxAllowed)
	}

	if strconv.IntSize == 32 {
		overflow := fmt.Sprintf("%d", maxAllowed+1)
		raw = strings.Replace(validProfileConfig(), "FwMark = 51820", "FwMark = "+overflow, 1)
		_, err = Parse("profile.conf", strings.NewReader(raw))
		if err == nil {
			t.Fatal("Parse(FwMark above maximum int) error = nil")
		}
		if strings.Contains(err.Error(), overflow) {
			t.Fatalf("FwMark error leaked rejected value: %v", err)
		}
	}
}

func TestParse_RejectsInvalidProfiles(t *testing.T) {
	valid := validProfileConfig()
	key := testKey()
	replace := func(old, new string) string {
		t.Helper()
		return strings.Replace(valid, old, new, 1)
	}
	cases := []struct {
		name      string
		config    string
		forbidden []string
	}{
		{name: "missing interface section", config: valid[strings.Index(valid, "[Peer]"):]},
		{name: "missing peer section", config: valid[:strings.Index(valid, "[Peer]")]},
		{name: "missing private key", config: replace("PrivateKey = "+key+"\n", "")},
		{name: "missing address", config: replace("Address = 10.2.0.2/32, 2a07:b944::2/128\n", "")},
		{name: "missing public key", config: replace("PublicKey = "+key+"\n", "")},
		{name: "missing allowed IPs", config: replace("AllowedIPs = 0.0.0.0/0, ::/0\n", "")},
		{name: "missing endpoint", config: replace("Endpoint = 203.0.113.10:51820\n", "")},
		{name: "duplicate private key", config: replace("PrivateKey = "+key, "PrivateKey = "+key+"\nprivateKEY = "+key)},
		{name: "multiple peers", config: valid + "\n[Peer]\nPublicKey = " + key + "\n"},
		{name: "invalid private key base64", config: replace("PrivateKey = "+key, "PrivateKey = not-base64"), forbidden: []string{"not-base64"}},
		{name: "invalid public key base64", config: replace("PublicKey = "+key, "PublicKey = also-not-base64"), forbidden: []string{"also-not-base64"}},
		{name: "invalid private key length", config: replace("PrivateKey = "+key, "PrivateKey = "+base64.StdEncoding.EncodeToString(make([]byte, 31)))},
		{name: "invalid public key length", config: replace("PublicKey = "+key, "PublicKey = "+base64.StdEncoding.EncodeToString(make([]byte, 33)))},
		{name: "invalid address CIDR", config: replace("Address = 10.2.0.2/32, 2a07:b944::2/128", "Address = 10.2.0.2")},
		{name: "empty address CIDR", config: replace("Address = 10.2.0.2/32, 2a07:b944::2/128", "Address = 10.2.0.2/32, ")},
		{name: "invalid allowed IP CIDR", config: replace("AllowedIPs = 0.0.0.0/0, ::/0", "AllowedIPs = 0.0.0.0/99")},
		{name: "invalid DNS address", config: replace("DNS = 10.2.0.1, 2a07:b944::1", "DNS = dns.example")},
		{name: "empty DNS address", config: replace("DNS = 10.2.0.1, 2a07:b944::1", "DNS = 10.2.0.1, ")},
		{name: "endpoint missing port", config: replace("Endpoint = 203.0.113.10:51820", "Endpoint = 203.0.113.10")},
		{name: "endpoint missing host", config: replace("Endpoint = 203.0.113.10:51820", "Endpoint = :51820")},
		{name: "endpoint host contains spaces", config: replace("Endpoint = 203.0.113.10:51820", "Endpoint = invalid host:51820")},
		{name: "endpoint host has empty label", config: replace("Endpoint = 203.0.113.10:51820", "Endpoint = vpn..example:51820")},
		{name: "endpoint host label starts with dash", config: replace("Endpoint = 203.0.113.10:51820", "Endpoint = -vpn.example:51820")},
		{name: "endpoint zero port", config: replace("Endpoint = 203.0.113.10:51820", "Endpoint = 203.0.113.10:0")},
		{name: "endpoint port overflow", config: replace("Endpoint = 203.0.113.10:51820", "Endpoint = 203.0.113.10:65536")},
		{name: "invalid MTU", config: replace("MTU = 1420", "MTU = wide")},
		{name: "MTU below minimum", config: replace("MTU = 1420", "MTU = 575")},
		{name: "MTU above maximum", config: replace("MTU = 1420", "MTU = 9001")},
		{name: "invalid mark", config: replace("FwMark = 51820", "FwMark = mark")},
		{name: "negative mark", config: replace("FwMark = 51820", "FwMark = -1")},
		{name: "mark overflow", config: replace("FwMark = 51820", "FwMark = 4294967296")},
		{name: "invalid keepalive", config: replace("PersistentKeepalive = 25", "PersistentKeepalive = forever")},
		{name: "negative keepalive", config: replace("PersistentKeepalive = 25", "PersistentKeepalive = -1")},
		{name: "keepalive overflow", config: replace("PersistentKeepalive = 25", "PersistentKeepalive = 65536")},
		{name: "unknown directive", config: replace("MTU = 1420", "Table = auto")},
		{name: "unknown section", config: "[sensitive-section]\n", forbidden: []string{"sensitive-section"}},
		{name: "malformed section", config: replace("[Interface]", "[Interface")},
		{name: "PreUp hook", config: replace("MTU = 1420", "PreUp = echo unsafe")},
		{name: "PostUp hook", config: replace("MTU = 1420", "PostUp = echo unsafe")},
		{name: "PreDown hook", config: replace("MTU = 1420", "PreDown = echo unsafe")},
		{name: "PostDown hook", config: replace("MTU = 1420", "PostDown = echo unsafe")},
		{name: "oversized input", config: valid + strings.Repeat("#", MaxConfigSize)},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse("profile.conf", strings.NewReader(tc.config))
			if err == nil {
				t.Fatal("Parse() error = nil")
			}
			for _, secret := range append([]string{key}, tc.forbidden...) {
				if strings.Contains(err.Error(), secret) {
					t.Fatalf("error leaked key material: %v", err)
				}
			}
		})
	}
}

type errorReader struct {
	err error
}

func (r errorReader) Read([]byte) (int, error) {
	return 0, r.err
}

func TestParse_ErrorsDoNotLeakSecrets(t *testing.T) {
	key := testKey()
	_, err := Parse("profile.conf", errorReader{err: errors.New("reader exposed " + key)})
	if err == nil {
		t.Fatal("Parse() error = nil")
	}
	if strings.Contains(err.Error(), key) {
		t.Fatalf("error leaked key material: %v", err)
	}
}

func TestNormalizePath(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	relativeWant, err := filepath.Abs(filepath.Join("relative", "profile.conf"))
	if err != nil {
		t.Fatal(err)
	}
	tildeLiteralWant, err := filepath.Abs(filepath.Join("folder", "~", "profile.conf"))
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name, input, want string
	}{
		{name: "relative", input: " relative/./profile.conf ", want: relativeWant},
		{name: "tilde slash", input: "~/profile.conf", want: filepath.Join(home, "profile.conf")},
		{name: "tilde alone", input: "~", want: home},
		{name: "double quotes", input: ` "~/profile.conf" `, want: filepath.Join(home, "profile.conf")},
		{name: "single quotes", input: ` '~/profile.conf' `, want: filepath.Join(home, "profile.conf")},
		{name: "nonleading tilde", input: "folder/~/profile.conf", want: tildeLiteralWant},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := NormalizePath(tc.input)
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Fatalf("NormalizePath(%q) = %q, want %q", tc.input, got, tc.want)
			}
			if !filepath.IsAbs(got) || got != filepath.Clean(got) {
				t.Fatalf("NormalizePath(%q) returned non-absolute or unclean path %q", tc.input, got)
			}
		})
	}
}

func TestNormalizePath_RejectsEmptyPath(t *testing.T) {
	for _, input := range []string{"", "   ", `""`, "''"} {
		if _, err := NormalizePath(input); err == nil {
			t.Fatalf("NormalizePath(%q) error = nil", input)
		}
	}
}

func TestPreview_ParsesRegularFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "  Profile::**--HK..conf")
	if err := os.WriteFile(path, []byte(validProfileConfig()), 0o600); err != nil {
		t.Fatal(err)
	}
	before := time.Now()
	got, err := Preview(`"` + path + `"`)
	after := time.Now()
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != "Profile-HK" {
		t.Fatalf("Name = %q, want %q", got.Name, "Profile-HK")
	}
	if got.ImportedAt.Before(before) || got.ImportedAt.After(after) {
		t.Fatalf("ImportedAt = %v, want within [%v, %v]", got.ImportedAt, before, after)
	}
	if strings.Contains(got.Name, dir) || got.Config.ServerName != "" {
		t.Fatalf("Preview retained source path: %#v", got)
	}
}

func TestPreview_AcceptsFileAtSizeLimit(t *testing.T) {
	raw := validProfileConfig()
	raw += strings.Repeat("#", MaxConfigSize-len(raw))
	path := filepath.Join(t.TempDir(), "limit.conf")
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Preview(path); err != nil {
		t.Fatalf("Preview() error = %v", err)
	}
}

func TestPreview_RejectsNonRegularAndOversizedFiles(t *testing.T) {
	dir := t.TempDir()
	if _, err := Preview(dir); err == nil {
		t.Fatal("Preview(directory) error = nil")
	}

	path := filepath.Join(dir, "oversized.conf")
	if err := os.WriteFile(path, []byte(strings.Repeat("#", MaxConfigSize+1)), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := Preview(path)
	if err == nil {
		t.Fatal("Preview(oversized file) error = nil")
	}
	if !got.ImportedAt.IsZero() {
		t.Fatalf("ImportedAt = %v after failed validation", got.ImportedAt)
	}
}

func TestPreview_ClassifiesFilesystemErrorsWithoutLeakingPaths(t *testing.T) {
	key := testKey()
	rawLine := "PrivateKey = " + key
	missingPath := filepath.Join(t.TempDir(), rawLine)
	_, err := Preview(missingPath)
	assertSafeError(t, err, "profile file does not exist", rawLine, key, missingPath)

	path := filepath.Join(t.TempDir(), "profile.conf")
	if err := os.WriteFile(path, []byte(validProfileConfig()), 0o600); err != nil {
		t.Fatal(err)
	}
	injectedPath := filepath.Join(t.TempDir(), rawLine)
	cases := []struct {
		name     string
		cause    error
		wantStat string
		wantOpen string
	}{
		{
			name:     "not exist",
			cause:    os.ErrNotExist,
			wantStat: "profile file does not exist",
			wantOpen: "profile file does not exist",
		},
		{
			name:     "permission",
			cause:    os.ErrPermission,
			wantStat: "permission denied reading profile file",
			wantOpen: "permission denied reading profile file",
		},
		{
			name:     "generic",
			cause:    errors.New("filesystem exposed " + rawLine),
			wantStat: "inspect profile file",
			wantOpen: "open profile file",
		},
	}
	for _, tc := range cases {
		t.Run("stat/"+tc.name, func(t *testing.T) {
			_, err := preview(path, func(string) (os.FileInfo, error) {
				return nil, &os.PathError{Op: "stat", Path: injectedPath, Err: tc.cause}
			}, os.Open)
			assertSafeError(t, err, tc.wantStat, rawLine, key, injectedPath)
		})
		t.Run("open/"+tc.name, func(t *testing.T) {
			_, err := preview(path, os.Stat, func(string) (*os.File, error) {
				return nil, &os.PathError{Op: "open", Path: injectedPath, Err: tc.cause}
			})
			assertSafeError(t, err, tc.wantOpen, rawLine, key, injectedPath)
		})
	}
}

func assertSafeError(t *testing.T, err error, want string, forbidden ...string) {
	t.Helper()
	if err == nil {
		t.Fatal("error = nil")
	}
	if err.Error() != want {
		t.Fatalf("error = %q, want %q", err, want)
	}
	for _, value := range forbidden {
		if strings.Contains(err.Error(), value) {
			t.Fatalf("error leaked caller-controlled text %q: %v", value, err)
		}
	}
}
