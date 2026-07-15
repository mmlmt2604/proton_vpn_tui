package api

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestLogin_HappyPath(t *testing.T) {
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		switch r.URL.Path {
		case PathAuthInfo:
			_, _ = w.Write([]byte(`{"Code":1000,"Value":{"Version":4,"Salt":"","Modulus":"","ServerEphemeral":"","SRPSession":"srp-session"}}`))
		case PathAuth:
			_, _ = w.Write([]byte(`{"Code":1000,"Value":{"UID":"uid","AccessToken":"access","RefreshToken":"refresh","Scope":"vpn","ServerProof":"fixture-server-proof"}}`))
		default:
			t.Fatalf("unexpected path %s", r.URL.Path)
		}
	}))
	defer srv.Close()
	c := NewClient(srv.URL, nil, nil)
	c.srp = fixtureSRP{clientEphemeral: "client", clientProof: "proof", serverProof: "fixture-server-proof"}
	res, err := c.Login(context.Background(), "alice", "secret")
	if err != nil {
		t.Fatal(err)
	}
	if res.NeedTwoFactor || res.Session.AccessToken != "access" {
		t.Fatalf("result = %#v", res)
	}
	if len(paths) != 2 || paths[0] != PathAuthInfo || paths[1] != PathAuth {
		t.Fatalf("paths = %#v, want auth info then auth", paths)
	}
}

func TestLogin_ServerProofMismatchRejected(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case PathAuthInfo:
			_, _ = w.Write([]byte(`{"Code":1000,"Value":{"Version":4,"Salt":"","Modulus":"","ServerEphemeral":"","SRPSession":"srp-session"}}`))
		case PathAuth:
			_, _ = w.Write([]byte(`{"Code":1000,"Value":{"UID":"uid","AccessToken":"access","RefreshToken":"refresh","ServerProof":"wrong"}}`))
		}
	}))
	defer srv.Close()
	c := NewClient(srv.URL, nil, nil)
	c.srp = fixtureSRP{clientEphemeral: "client", clientProof: "proof", serverProof: "expected"}
	_, err := c.Login(context.Background(), "alice", "secret")
	if !errors.Is(err, ErrServerProofMismatch) {
		t.Fatalf("err = %v, want ErrServerProofMismatch", err)
	}
}

func TestLogin_TwoFactorRequired(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case PathAuthInfo:
			_, _ = w.Write([]byte(`{"Code":1000,"Value":{"Version":4,"SRPSession":"srp-session"}}`))
		case PathAuth:
			_, _ = w.Write([]byte(`{"Code":1000,"Value":{"UID":"uid","AccessToken":"access","RefreshToken":"refresh","Scope":"vpn","2FA":{"Enabled":1},"ServerProof":"expected"}}`))
		}
	}))
	defer srv.Close()
	c := NewClient(srv.URL, nil, nil)
	c.srp = fixtureSRP{serverProof: "expected"}
	res, err := c.Login(context.Background(), "alice", "secret")
	if err != nil {
		t.Fatal(err)
	}
	if !res.NeedTwoFactor {
		t.Fatalf("NeedTwoFactor = false")
	}
}

func TestSubmitTOTP_WrongCode(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"Code":8002,"Error":"bad code"}`))
	}))
	defer srv.Close()
	err := NewClient(srv.URL, &Session{UID: "uid", AccessToken: "access"}, nil).SubmitTOTP(context.Background(), "000000")
	if !errors.Is(err, ErrBadPassword) {
		t.Fatalf("err = %v, want ErrBadPassword", err)
	}
}

type fixtureSRP struct{ clientEphemeral, clientProof, serverProof string }

func (f fixtureSRP) Proofs(info authInfo, username, password string) (srpProofs, error) {
	return srpProofs{ClientEphemeral: f.clientEphemeral, ClientProof: f.clientProof, ExpectedServerProof: f.serverProof}, nil
}
