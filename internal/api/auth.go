package api

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"time"

	srp "github.com/ProtonMail/go-srp"
)

var ErrServerProofMismatch = errors.New("server proof mismatch")

type LoginResult struct {
	Session       Session
	NeedTwoFactor bool
}

type authInfo struct {
	Version         int
	Modulus         string
	ServerEphemeral string
	Salt            string
	SRPSession      string
	TwoFA           twoFAInfo `json:"2FA"`
}

type twoFAInfo struct {
	Enabled int
}

type srpProofs struct {
	ClientEphemeral     string
	ClientProof         string
	ExpectedServerProof string
}

type srpGenerator interface {
	Proofs(info authInfo, username, password string) (srpProofs, error)
}

type goSRPGenerator struct{}

func (goSRPGenerator) Proofs(info authInfo, username, password string) (srpProofs, error) {
	auth, err := srp.NewAuth(info.Version, username, []byte(password), info.Salt, info.Modulus, info.ServerEphemeral)
	if err != nil {
		return srpProofs{}, err
	}
	proofs, err := auth.GenerateProofs(2048)
	if err != nil {
		return srpProofs{}, err
	}
	return srpProofs{
		ClientEphemeral:     base64.StdEncoding.EncodeToString(proofs.ClientEphemeral),
		ClientProof:         base64.StdEncoding.EncodeToString(proofs.ClientProof),
		ExpectedServerProof: base64.StdEncoding.EncodeToString(proofs.ExpectedServerProof),
	}, nil
}

func (c *Client) Login(ctx context.Context, username, password string) (LoginResult, error) {
	var info authInfo
	if err := c.Do(ctx, http.MethodPost, PathAuthInfo, map[string]string{"Username": username}, &info); err != nil {
		return LoginResult{}, err
	}
	gen := c.srp
	if gen == nil {
		gen = goSRPGenerator{}
	}
	proofs, err := gen.Proofs(info, username, password)
	if err != nil {
		return LoginResult{}, err
	}
	var authResp struct {
		UID          string
		AccessToken  string
		RefreshToken string
		Scope        string
		ServerProof  string
		TwoFA        twoFAInfo `json:"2FA"`
	}
	body := map[string]string{
		"Username":        username,
		"ClientEphemeral": proofs.ClientEphemeral,
		"ClientProof":     proofs.ClientProof,
		"SRPSession":      info.SRPSession,
	}
	if err := c.Do(ctx, http.MethodPost, PathAuth, body, &authResp); err != nil {
		return LoginResult{}, err
	}
	if subtle.ConstantTimeCompare([]byte(authResp.ServerProof), []byte(proofs.ExpectedServerProof)) != 1 {
		return LoginResult{}, ErrServerProofMismatch
	}
	sess := Session{UID: authResp.UID, Username: username, AccessToken: authResp.AccessToken, RefreshToken: authResp.RefreshToken, Scopes: strings.Fields(authResp.Scope), SavedAt: time.Now()}
	c.sess = &sess
	return LoginResult{Session: sess, NeedTwoFactor: authResp.TwoFA.Enabled > 0 || info.TwoFA.Enabled > 0}, nil
}

func (c *Client) SubmitTOTP(ctx context.Context, code string) error {
	return c.Do(ctx, http.MethodPost, PathAuth2FA, map[string]string{"TwoFactorCode": code}, nil)
}

func (c *Client) Logout(ctx context.Context) error {
	return c.Do(ctx, http.MethodDelete, PathAuth, nil, nil)
}
