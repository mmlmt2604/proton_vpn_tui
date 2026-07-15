package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	pvpncrypto "proton_vpn_tui/internal/crypto"
)

type Certificate struct {
	PEM            string
	SerialNumber   string
	ExpirationTime time.Time
	RefreshTime    time.Time
}

// UnmarshalJSON accepts the live API's Unix-epoch timestamps as well as
// RFC3339 strings for ExpirationTime and RefreshTime.
func (c *Certificate) UnmarshalJSON(b []byte) error {
	var raw struct {
		PEM            string
		SerialNumber   string
		ExpirationTime json.RawMessage
		RefreshTime    json.RawMessage
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	c.PEM, c.SerialNumber = raw.PEM, raw.SerialNumber
	var err error
	if c.ExpirationTime, err = parseProtonTime(raw.ExpirationTime); err != nil {
		return fmt.Errorf("ExpirationTime: %w", err)
	}
	if c.RefreshTime, err = parseProtonTime(raw.RefreshTime); err != nil {
		return fmt.Errorf("RefreshTime: %w", err)
	}
	return nil
}

func parseProtonTime(raw json.RawMessage) (time.Time, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return time.Time{}, nil
	}
	if raw[0] == '"' {
		var t time.Time
		err := json.Unmarshal(raw, &t)
		return t, err
	}
	var epoch float64
	if err := json.Unmarshal(raw, &epoch); err != nil {
		return time.Time{}, err
	}
	if epoch == 0 {
		return time.Time{}, nil
	}
	sec := int64(epoch)
	return time.Unix(sec, int64((epoch-float64(sec))*1e9)), nil
}

func (c *Client) RegisterKey(ctx context.Context, kp pvpncrypto.KeyPair) (Certificate, error) {
	var cert Certificate
	body := map[string]string{"ClientPublicKey": kp.Ed25519PublicPEM(), "Mode": "session"}
	err := c.Do(ctx, http.MethodPost, PathCertificate, body, &cert)
	return cert, err
}

func (cert Certificate) NeedsRefresh(now time.Time) bool {
	return !cert.RefreshTime.IsZero() && !now.Before(cert.RefreshTime)
}
