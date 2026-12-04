package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

var (
	ErrHumanVerification = errors.New("human verification required")
	ErrBadPassword       = errors.New("bad password")
)

// HumanVerificationError is returned when Proton demands a CAPTCHA (code 9001).
// It matches ErrHumanVerification via errors.Is and carries the verification
// URL the user must open in a browser before retrying.
type HumanVerificationError struct {
	Token   string
	Methods []string
	WebURL  string
}

func (e *HumanVerificationError) Error() string {
	if e.WebURL != "" {
		return fmt.Sprintf("human verification required: open %s in a browser, complete the CAPTCHA, then retry", e.WebURL)
	}
	return "human verification required"
}

func (e *HumanVerificationError) Is(target error) bool { return target == ErrHumanVerification }

type Client struct {
	baseURL         string
	httpClient      *http.Client
	sess            *Session
	onSessionUpdate func(Session) error
	srp             srpGenerator
}

func NewClient(baseURL string, sess *Session, onSessionUpdate func(Session) error) *Client {
	if baseURL == "" {
		baseURL = DefaultBaseURL
	}
	return &Client{baseURL: strings.TrimRight(baseURL, "/"), httpClient: &http.Client{Timeout: 30 * time.Second}, sess: sess, onSessionUpdate: onSessionUpdate}
}

func (c *Client) Do(ctx context.Context, method, path string, body, out any) error {
	return c.do(ctx, method, path, body, out, true)
}

func (c *Client) do(ctx context.Context, method, path string, body, out any, refresh bool) error {
	reqBody, err := encodeBody(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, reqBody)
	if err != nil {
		return err
	}
	req.Header.Set("x-pm-appversion", AppVersion)
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("Accept", Accept)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.sess != nil {
		if c.sess.UID != "" {
			req.Header.Set("x-pm-uid", c.sess.UID)
		}
		if c.sess.AccessToken != "" {
			req.Header.Set("Authorization", "Bearer "+c.sess.AccessToken)
		}
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized && refresh && c.sess != nil && c.sess.RefreshToken != "" {
		if err := c.refresh(ctx); err != nil {
			return err
		}
		return c.do(ctx, method, path, body, out, false)
	}
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		// Proton returns API errors (e.g. 9001 human verification) with non-2xx
		// statuses; prefer the decoded envelope error over the raw body.
		var env envelope
		if json.Unmarshal(raw, &env) == nil && env.Code != 0 {
			if err := env.asError(); err != nil {
				return err
			}
		}
		detail := strings.TrimSpace(string(raw))
		if detail != "" {
			return fmt.Errorf("proton http %d: %s", resp.StatusCode, detail)
		}
		return fmt.Errorf("proton http %d", resp.StatusCode)
	}
	return decodeEnvelope(raw, out)
}

func (c *Client) refresh(ctx context.Context) error {
	var raw struct {
		AccessToken  string
		RefreshToken string
		UID          string
	}
	if err := c.do(ctx, http.MethodPost, PathAuthRefresh, map[string]string{"RefreshToken": c.sess.RefreshToken}, &raw, false); err != nil {
		return err
	}
	c.sess.AccessToken = raw.AccessToken
	c.sess.RefreshToken = raw.RefreshToken
	if raw.UID != "" {
		c.sess.UID = raw.UID
	}
	c.sess.SavedAt = time.Now()
	if c.onSessionUpdate != nil {
		if err := c.onSessionUpdate(*c.sess); err != nil {
			return fmt.Errorf("persist refreshed session: %w", err)
		}
	}
	return nil
}

func encodeBody(body any) (io.Reader, error) {
	if body == nil {
		return nil, nil
	}
	var buf bytes.Buffer
	if err := json.NewEncoder(&buf).Encode(body); err != nil {
		return nil, err
	}
	return &buf, nil
}

type envelope struct {
	Code    int             `json:"Code"`
	Error   string          `json:"Error"`
	Value   json.RawMessage `json:"Value"`
	Details struct {
		HumanVerificationToken   string   `json:"HumanVerificationToken"`
		HumanVerificationMethods []string `json:"HumanVerificationMethods"`
		WebURL                   string   `json:"WebUrl"`
	} `json:"Details"`
}

func (e *envelope) asError() error {
	switch e.Code {
	case 0, 1000:
		return nil
	case 9001:
		return &HumanVerificationError{
			Token:   e.Details.HumanVerificationToken,
			Methods: e.Details.HumanVerificationMethods,
			WebURL:  e.Details.WebURL,
		}
	case 8002:
		return ErrBadPassword
	default:
		return fmt.Errorf("proton code %d: %s", e.Code, e.Error)
	}
}

func decodeEnvelope(raw []byte, out any) error {
	var env envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return err
	}
	if err := env.asError(); err != nil {
		return err
	}
	if out == nil {
		return nil
	}
	payload := env.Value
	if len(payload) == 0 {
		payload = raw
	}
	return json.Unmarshal(payload, out)
}
