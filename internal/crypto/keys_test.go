package crypto

import (
	"crypto/x509"
	"encoding/pem"
	"testing"
)

func TestDerivation_MatchesKnownVector(t *testing.T) {
	seed := []byte("0123456789abcdef0123456789abcdef")
	kp, err := FromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := kp.WGPrivateBase64(), "AHKoYZ68u82Rq82hujiaw25yliiHswGd4zcqVh/ZYlo="; got != want {
		t.Fatalf("WGPrivateBase64 = %s, want %s", got, want)
	}
}

func TestFromSeed_Deterministic(t *testing.T) {
	seed := []byte("0123456789abcdef0123456789abcdef")
	a, err := FromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	b, err := FromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	if a.WGPublicKey != b.WGPublicKey || a.Ed25519Pub == nil {
		t.Fatalf("not deterministic")
	}
}

func TestPEM_ParsesAsEd25519(t *testing.T) {
	kp, err := FromSeed([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode([]byte(kp.Ed25519PublicPEM()))
	if block == nil {
		t.Fatal("no pem block")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if pub == nil {
		t.Fatal("nil pub")
	}
}
