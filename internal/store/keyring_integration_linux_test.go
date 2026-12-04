package store

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/godbus/dbus/v5"
	ss "github.com/zalando/go-keyring/secret_service"
	"proton_vpn_tui/internal/api"
)

func TestKeyringRealServiceInContainer(t *testing.T) {
	if os.Getenv("PVPN_KEYRING_ISOLATED_CONTAINER") != "1" {
		t.Skip("requires scripts/keyring-smoke.sh")
	}
	if _, err := os.Stat("/.dockerenv"); err != nil {
		t.Fatal("refusing real keyring fixture outside Docker")
	}
	dir := t.TempDir()
	st := OpenWithOptions(Options{Policy: "keyring", Dir: dir})
	if err := Check(st); err != nil {
		t.Fatal(err)
	}
	if _, err := st.LoadSession(); !errors.Is(err, ErrNotFound) {
		t.Fatalf("initial session: %v", err)
	}
	seed := bytes.Repeat([]byte{7}, 32)
	session := api.Session{UID: "isolated-test", AccessToken: "fixture-token", RefreshToken: "fixture-refresh"}
	files := NewFileStore(dir)
	if err := files.SaveSession(session); err != nil {
		t.Fatal(err)
	}
	if err := files.SaveSeed(seed); err != nil {
		t.Fatal(err)
	}
	if err := Migrate(st); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"session.json", "seed.json"} {
		if _, err := os.Stat(filepath.Join(dir, name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("legacy %s survives migration: %v", name, err)
		}
	}
	reopened := OpenWithOptions(Options{Policy: "keyring", Dir: dir})
	got, err := reopened.LoadSession()
	if err != nil || got.AccessToken != session.AccessToken {
		t.Fatalf("session round trip: %v", err)
	}
	gotSeed, err := reopened.LoadSeed()
	if err != nil || !bytes.Equal(gotSeed, seed) {
		t.Fatalf("seed round trip: %v", err)
	}
	if err := reopened.Clear(); err != nil {
		t.Fatal(err)
	}
	if _, err := reopened.LoadSeed(); !errors.Is(err, ErrNotFound) {
		t.Fatalf("clear seed: %v", err)
	}
	service, err := ss.NewSecretService()
	if err != nil {
		t.Fatal(err)
	}
	collection := service.GetLoginCollection()
	if call := service.Object("org.freedesktop.secrets", dbus.ObjectPath("/org/freedesktop/secrets")).Call("org.freedesktop.Secret.Service.Lock", 0, []dbus.ObjectPath{collection.Path()}); call.Err != nil {
		t.Fatal(call.Err)
	}
	if err := Check(reopened); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("locked collection must fail without unlock prompt: %v", err)
	}
}
