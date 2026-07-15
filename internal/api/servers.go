package api

import (
	"context"
	"net/http"
	"sort"
	"strings"
)

type Filter struct {
	Country, City, Query string
	MaxTier              int
	Feature              ServerFeatures
	OnlineOnly           bool
}

func (c *Client) VPNAccount(ctx context.Context) (VPNAccount, error) {
	// The /vpn endpoint nests plan details under a "VPN" object rather than
	// returning them at the top level, so decode through a wrapper.
	var wrap struct {
		VPN VPNAccount
	}
	err := c.Do(ctx, http.MethodGet, PathVPN, nil, &wrap)
	return wrap.VPN, err
}

// User fetches the account identity so the UI can show who is signed in even
// when the stored session predates username capture.
func (c *Client) User(ctx context.Context) (User, error) {
	var wrap struct {
		User User
	}
	err := c.Do(ctx, http.MethodGet, PathUsers, nil, &wrap)
	return wrap.User, err
}

// Location reports the public IP the API sees this client connecting from,
// so callers can verify the tunnel actually changed the egress address.
func (c *Client) Location(ctx context.Context) (string, error) {
	var out struct {
		IP string
	}
	if err := c.Do(ctx, http.MethodGet, PathLocation, nil, &out); err != nil {
		return "", err
	}
	return out.IP, nil
}

func (c *Client) Logicals(ctx context.Context) ([]LogicalServer, error) {
	var raw struct {
		LogicalServers []LogicalServer
	}
	if err := c.Do(ctx, http.MethodGet, PathLogicals, nil, &raw); err != nil {
		return nil, err
	}
	return raw.LogicalServers, nil
}

func FilterServers(all []LogicalServer, f Filter) []LogicalServer {
	var out []LogicalServer
	for _, s := range all {
		if f.OnlineOnly && s.Status != 1 {
			continue
		}
		if f.MaxTier >= 0 && s.Tier > f.MaxTier {
			continue
		}
		if f.Country != "" && !strings.EqualFold(s.ExitCountry, f.Country) {
			continue
		}
		if f.City != "" && !strings.EqualFold(s.City, f.City) {
			continue
		}
		if f.Query != "" && !strings.Contains(strings.ToLower(s.Name+" "+s.City+" "+s.ExitCountry), strings.ToLower(f.Query)) {
			continue
		}
		if f.Feature != 0 && s.Features&f.Feature == 0 {
			continue
		}
		out = append(out, s)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Load == out[j].Load {
			return out[i].Name < out[j].Name
		}
		return out[i].Load < out[j].Load
	})
	return out
}
