package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"time"

	oskeyring "github.com/zalando/go-keyring"
)

const workerArgument = "--pvpn-internal-keyring-worker"

type keyringRequest struct {
	Operation string `json:"operation"`
	Service   string `json:"service"`
	Account   string `json:"account"`
	Value     string `json:"value,omitempty"`
}

type keyringResponse struct {
	Value  string `json:"value,omitempty"`
	Status string `json:"status"`
}

// The upstream API has no cancellation and can block in an unlock prompt.
// Re-exec lets deadlines terminate blocked local calls. A failed write may
// already have reached the service; migration reconciles it by reading on retry.
// Only this private argument enters the worker. Secrets travel through pipes,
// never arguments, environment variables, temporary files, or raw errors.
func init() {
	if len(os.Args) != 2 || os.Args[1] != workerArgument {
		return
	}
	var req keyringRequest
	if err := json.NewDecoder(io.LimitReader(os.Stdin, 1<<20)).Decode(&req); err != nil || req.Service != keyringService || (req.Account != sessionAccount && req.Account != seedAccount) {
		os.Exit(1)
	}
	res := keyringResponse{Status: "unavailable"}
	if noninteractiveKeyring(req) == nil {
		var err error
		switch req.Operation {
		case "get":
			res.Value, err = oskeyring.Get(req.Service, req.Account)
		case "set":
			err = oskeyring.Set(req.Service, req.Account, req.Value)
		case "delete":
			err = oskeyring.Delete(req.Service, req.Account)
		default:
			os.Exit(1)
		}
		if err == nil {
			res.Status = "ok"
		} else if errors.Is(err, oskeyring.ErrNotFound) {
			res.Status = "missing"
		}
	}
	if res.Status != "ok" {
		res.Value = ""
	}
	if json.NewEncoder(os.Stdout).Encode(res) != nil {
		os.Exit(1)
	}
	os.Exit(0)
}

type processKeyring struct{}

func (p processKeyring) Get(ctx context.Context, service, account string) (string, error) {
	return p.call(ctx, keyringRequest{Operation: "get", Service: service, Account: account})
}
func (p processKeyring) Set(ctx context.Context, service, account, value string) error {
	_, err := p.call(ctx, keyringRequest{Operation: "set", Service: service, Account: account, Value: value})
	return err
}
func (p processKeyring) Delete(ctx context.Context, service, account string) error {
	_, err := p.call(ctx, keyringRequest{Operation: "delete", Service: service, Account: account})
	return err
}

func (processKeyring) call(ctx context.Context, req keyringRequest) (string, error) {
	path, err := os.Executable()
	if err != nil {
		return "", ErrUnavailable
	}
	data, err := json.Marshal(req)
	if err != nil {
		return "", ErrInvalidData
	}
	cmd := exec.CommandContext(ctx, path, workerArgument)
	configureWorker(cmd)
	cmd.Stdin = bytes.NewReader(data)
	cmd.WaitDelay = 100 * time.Millisecond
	out, err := cmd.Output()
	if err != nil {
		return "", ErrUnavailable
	}
	var res keyringResponse
	if json.Unmarshal(out, &res) != nil {
		return "", ErrUnavailable
	}
	switch res.Status {
	case "ok":
		return res.Value, nil
	case "missing":
		return "", ErrNotFound
	default:
		return "", ErrUnavailable
	}
}
