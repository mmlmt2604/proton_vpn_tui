package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	pvpncrypto "proton_vpn_tui/internal/crypto"
)

func TestRegisterKey_SendsPEMAndMode(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		buf := make([]byte, r.ContentLength)
		_, _ = r.Body.Read(buf)
		body := string(buf)
		if !strings.Contains(body, "BEGIN PUBLIC KEY") || !strings.Contains(body, `"Mode":"session"`) {
			t.Fatalf("body = %s", body)
		}
		_, _ = w.Write([]byte(`{"Code":1000,"Value":{"PEM":"cert","SerialNumber":"1","ExpirationTime":"2030-01-01T00:00:00Z","RefreshTime":"2029-12-31T00:00:00Z"}}`))
	}))
	defer srv.Close()
	kp, _ := pvpncrypto.FromSeed([]byte("0123456789abcdef0123456789abcdef"))
	cert, err := NewClient(srv.URL, nil, nil).RegisterKey(context.Background(), kp)
	if err != nil {
		t.Fatal(err)
	}
	if cert.PEM != "cert" || cert.SerialNumber != "1" {
		t.Fatalf("cert = %#v", cert)
	}
}

func TestRegisterKey_DecodesEpochTimestamps(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"Code":1000,"Value":{"PEM":"cert","SerialNumber":"1","ExpirationTime":1893456000,"RefreshTime":1893369600}}`))
	}))
	defer srv.Close()
	kp, _ := pvpncrypto.FromSeed([]byte("0123456789abcdef0123456789abcdef"))
	cert, err := NewClient(srv.URL, nil, nil).RegisterKey(context.Background(), kp)
	if err != nil {
		t.Fatal(err)
	}
	if !cert.ExpirationTime.Equal(time.Unix(1893456000, 0)) {
		t.Fatalf("ExpirationTime = %v", cert.ExpirationTime)
	}
	if !cert.RefreshTime.Equal(time.Unix(1893369600, 0)) {
		t.Fatalf("RefreshTime = %v", cert.RefreshTime)
	}
}

func TestCertificate_DecodesNullAndMissingTimes(t *testing.T) {
	var cert Certificate
	if err := cert.UnmarshalJSON([]byte(`{"PEM":"cert","SerialNumber":"1","ExpirationTime":null}`)); err != nil {
		t.Fatal(err)
	}
	if !cert.ExpirationTime.IsZero() || !cert.RefreshTime.IsZero() {
		t.Fatalf("cert = %#v", cert)
	}
}

func TestNeedsRefresh_Boundary(t *testing.T) {
	rt := time.Unix(100, 0)
	c := Certificate{RefreshTime: rt}
	if c.NeedsRefresh(rt.Add(-time.Nanosecond)) {
		t.Fatal("refreshed too early")
	}
	if !c.NeedsRefresh(rt) {
		t.Fatal("did not refresh at boundary")
	}
}
