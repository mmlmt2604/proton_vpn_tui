package profile

import (
	"bufio"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"

	"proton_vpn_tui/internal/vpn"
)

type parsedFields struct {
	privateKey, publicKey      string
	addresses, dns, allowedIPs []string
	endpoint                   string
	mtu, fwmark, keepalive     int
}

type countingReader struct {
	r io.Reader
	n int
}

func (r *countingReader) Read(p []byte) (int, error) {
	n, err := r.r.Read(p)
	r.n += n
	return n, err
}

func Parse(name string, r io.Reader) (Profile, error) {
	limited := &countingReader{r: io.LimitReader(r, MaxConfigSize+1)}
	scanner := bufio.NewScanner(limited)
	scanner.Buffer(make([]byte, 1024), MaxConfigSize+1)

	var fields parsedFields
	section := ""
	sections := map[string]bool{}
	seen := map[string]bool{}
	lineNumber := 0
	for scanner.Scan() {
		lineNumber++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			if section != "interface" && section != "peer" {
				return Profile{}, fmt.Errorf("unsupported section on line %d", lineNumber)
			}
			if sections[section] {
				return Profile{}, fmt.Errorf("duplicate [%s] section", section)
			}
			sections[section] = true
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			return Profile{}, fmt.Errorf("invalid assignment on line %d", lineNumber)
		}
		key = strings.ToLower(strings.TrimSpace(key))
		value = strings.TrimSpace(value)
		fieldID := section + "." + key
		if !recognizedField(section, key) {
			return Profile{}, fmt.Errorf("unsupported directive on line %d", lineNumber)
		}
		if seen[fieldID] {
			return Profile{}, fmt.Errorf("duplicate %s field", displayField(key))
		}
		seen[fieldID] = true
		if err := assignField(&fields, section, key, value); err != nil {
			return Profile{}, err
		}
	}
	if limited.n > MaxConfigSize {
		return Profile{}, fmt.Errorf("WireGuard profile exceeds %d bytes", MaxConfigSize)
	}
	if err := scanner.Err(); err != nil {
		return Profile{}, fmt.Errorf("read WireGuard profile")
	}
	if !sections["interface"] || !sections["peer"] {
		return Profile{}, fmt.Errorf("profile requires one [Interface] and one [Peer] section")
	}
	for _, required := range []struct {
		id, name string
	}{
		{"interface.privatekey", "PrivateKey"},
		{"interface.address", "Address"},
		{"peer.publickey", "PublicKey"},
		{"peer.allowedips", "AllowedIPs"},
		{"peer.endpoint", "Endpoint"},
	} {
		if !seen[required.id] {
			return Profile{}, fmt.Errorf("missing %s field", required.name)
		}
	}
	if fields.mtu == 0 {
		fields.mtu = 1420
	}
	if fields.fwmark == 0 {
		fields.fwmark = vpn.DefaultFwMark
	}
	return Profile{
		Name: sanitizeName(name),
		Config: vpn.WireGuardConfig{
			PrivateKey:          fields.privateKey,
			Addresses:           fields.addresses,
			DNS:                 fields.dns,
			PeerPublicKey:       fields.publicKey,
			Endpoint:            fields.endpoint,
			AllowedIPs:          fields.allowedIPs,
			MTU:                 fields.mtu,
			FwMark:              fields.fwmark,
			PersistentKeepalive: fields.keepalive,
		},
	}, nil
}

func recognizedField(section, key string) bool {
	switch section + "." + key {
	case "interface.privatekey", "interface.address", "interface.dns", "interface.mtu", "interface.fwmark",
		"peer.publickey", "peer.allowedips", "peer.endpoint", "peer.persistentkeepalive":
		return true
	default:
		return false
	}
}

func assignField(fields *parsedFields, section, key, value string) error {
	switch section + "." + key {
	case "interface.privatekey":
		if err := validateKey("PrivateKey", value); err != nil {
			return err
		}
		fields.privateKey = value
	case "interface.address":
		values, err := parsePrefixes("Address", value)
		if err != nil {
			return err
		}
		fields.addresses = values
	case "interface.dns":
		values, err := parseAddresses("DNS", value)
		if err != nil {
			return err
		}
		fields.dns = values
	case "interface.mtu":
		mtu, err := strconv.Atoi(value)
		if err != nil || mtu < 576 || mtu > 9000 {
			return fmt.Errorf("MTU must be an integer from 576 through 9000")
		}
		fields.mtu = mtu
	case "interface.fwmark":
		mark, err := parseFwMark(value)
		if err != nil {
			return fmt.Errorf("FwMark must be an unsigned 32-bit integer")
		}
		if mark > uint64(^uint(0)>>1) {
			return fmt.Errorf("FwMark exceeds the supported integer range")
		}
		fields.fwmark = int(mark)
	case "peer.publickey":
		if err := validateKey("PublicKey", value); err != nil {
			return err
		}
		fields.publicKey = value
	case "peer.allowedips":
		values, err := parsePrefixes("AllowedIPs", value)
		if err != nil {
			return err
		}
		fields.allowedIPs = values
	case "peer.endpoint":
		if err := validateEndpoint(value); err != nil {
			return err
		}
		fields.endpoint = value
	case "peer.persistentkeepalive":
		keepalive, err := strconv.ParseUint(value, 10, 16)
		if err != nil {
			return fmt.Errorf("PersistentKeepalive must be an integer from 0 through 65535")
		}
		fields.keepalive = int(keepalive)
	default:
		return fmt.Errorf("unsupported directive in WireGuard profile")
	}
	return nil
}

func splitList(value string) []string {
	parts := strings.Split(value, ",")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	return parts
}

func validateKey(field, value string) error {
	decoded, err := base64.StdEncoding.DecodeString(value)
	if err != nil || len(decoded) != 32 {
		return fmt.Errorf("%s must be a base64-encoded 32-byte key", field)
	}
	return nil
}

func parsePrefixes(field, value string) ([]string, error) {
	values := splitList(value)
	for _, raw := range values {
		if _, err := netip.ParsePrefix(raw); err != nil {
			return nil, fmt.Errorf("%s must contain valid CIDR prefixes", field)
		}
	}
	return values, nil
}

func parseAddresses(field, value string) ([]string, error) {
	values := splitList(value)
	for _, raw := range values {
		if _, err := netip.ParseAddr(raw); err != nil {
			return nil, fmt.Errorf("%s must contain valid IP addresses", field)
		}
	}
	return values, nil
}

func validateEndpoint(value string) error {
	host, portText, err := net.SplitHostPort(value)
	if err != nil || !validEndpointHost(host) {
		return fmt.Errorf("Endpoint must contain a host and port")
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 {
		return fmt.Errorf("Endpoint port must be an integer from 1 through 65535")
	}
	return nil
}

func validEndpointHost(host string) bool {
	if host == "" || strings.TrimSpace(host) != host {
		return false
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return true
	}

	host = strings.TrimSuffix(host, ".")
	if host == "" || len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '-' {
				return false
			}
		}
	}
	return true
}

func parseFwMark(value string) (uint64, error) {
	base := 10
	if strings.HasPrefix(value, "0x") || strings.HasPrefix(value, "0X") {
		base = 0
	}
	return strconv.ParseUint(value, base, 32)
}

func NormalizePath(path string) (string, error) {
	path = strings.TrimSpace(path)
	if len(path) >= 2 && ((path[0] == '\'' && path[len(path)-1] == '\'') || (path[0] == '"' && path[len(path)-1] == '"')) {
		path = strings.TrimSpace(path[1 : len(path)-1])
	}
	if path == "" {
		return "", fmt.Errorf("profile path is empty")
	}
	if path == "~" || strings.HasPrefix(path, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("resolve home directory")
		}
		if path == "~" {
			path = home
		} else {
			path = filepath.Join(home, strings.TrimPrefix(path, "~/"))
		}
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", fmt.Errorf("resolve profile path")
	}
	return filepath.Clean(abs), nil
}

func Preview(path string) (Profile, error) {
	return preview(path, os.Stat, os.Open)
}

func preview(
	path string,
	stat func(string) (os.FileInfo, error),
	open func(string) (*os.File, error),
) (Profile, error) {
	normalized, err := NormalizePath(path)
	if err != nil {
		return Profile{}, err
	}
	info, err := stat(normalized)
	if err != nil {
		return Profile{}, profileFileError("inspect", err)
	}
	if !info.Mode().IsRegular() {
		return Profile{}, fmt.Errorf("profile path is not a regular file")
	}
	if info.Size() > MaxConfigSize {
		return Profile{}, fmt.Errorf("WireGuard profile exceeds %d bytes", MaxConfigSize)
	}
	f, err := open(normalized)
	if err != nil {
		return Profile{}, profileFileError("open", err)
	}
	defer f.Close()

	profile, err := Parse(filepath.Base(normalized), f)
	if err != nil {
		return Profile{}, err
	}
	profile.ImportedAt = time.Now()
	return profile, nil
}

func profileFileError(action string, err error) error {
	switch {
	case errors.Is(err, os.ErrNotExist):
		return errors.New("profile file does not exist")
	case errors.Is(err, os.ErrPermission):
		return errors.New("permission denied reading profile file")
	default:
		return fmt.Errorf("%s profile file", action)
	}
}

func displayField(key string) string {
	for _, field := range []string{"PrivateKey", "Address", "DNS", "MTU", "FwMark", "PublicKey", "AllowedIPs", "Endpoint", "PersistentKeepalive"} {
		if strings.EqualFold(key, field) {
			return field
		}
	}
	return "directive"
}

func sanitizeName(name string) string {
	name = strings.TrimSpace(name)
	if len(name) >= 2 && ((name[0] == '\'' && name[len(name)-1] == '\'') || (name[0] == '"' && name[len(name)-1] == '"')) {
		name = strings.TrimSpace(name[1 : len(name)-1])
	}
	name = filepath.Base(name)
	name = strings.TrimSuffix(name, filepath.Ext(name))
	name = strings.TrimSpace(name)
	var b strings.Builder
	lastDash := false
	for _, r := range name {
		hostile := unicode.IsControl(r) || strings.ContainsRune(`<>:"/\\|?*`, r)
		if hostile || r == '-' {
			if !lastDash {
				b.WriteByte('-')
				lastDash = true
			}
			continue
		}
		b.WriteRune(r)
		lastDash = r == '-'
	}
	name = strings.Trim(b.String(), ".- ")
	if name == "" {
		return "profile"
	}
	return name
}
