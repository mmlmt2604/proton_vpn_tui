package crypto

import (
	stdcrypto "crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"

	"golang.org/x/crypto/curve25519"
)

type KeyPair struct {
	Ed25519Priv  ed25519.PrivateKey
	Ed25519Pub   ed25519.PublicKey
	WGPrivateKey [32]byte
	WGPublicKey  [32]byte
}

func NewKeyPair() (KeyPair, error) {
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return KeyPair{}, err
	}
	return FromSeed(seed)
}

func FromSeed(seed []byte) (KeyPair, error) {
	if len(seed) != ed25519.SeedSize {
		return KeyPair{}, errors.New("ed25519 seed must be 32 bytes")
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	h := sha512.Sum512(seed)
	var wgPriv [32]byte
	copy(wgPriv[:], h[:32])
	wgPriv[0] &= 248
	wgPriv[31] &= 127
	wgPriv[31] |= 64
	wgPubBytes, err := curve25519.X25519(wgPriv[:], curve25519.Basepoint)
	if err != nil {
		return KeyPair{}, err
	}
	var wgPub [32]byte
	copy(wgPub[:], wgPubBytes)
	return KeyPair{Ed25519Priv: priv, Ed25519Pub: pub, WGPrivateKey: wgPriv, WGPublicKey: wgPub}, nil
}

func (k KeyPair) WGPrivateBase64() string {
	return base64.StdEncoding.EncodeToString(k.WGPrivateKey[:])
}
func (k KeyPair) WGPublicBase64() string { return base64.StdEncoding.EncodeToString(k.WGPublicKey[:]) }

func (k KeyPair) Ed25519PublicPEM() string {
	der, err := x509.MarshalPKIXPublicKey(stdcrypto.PublicKey(k.Ed25519Pub))
	if err != nil {
		return ""
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}
