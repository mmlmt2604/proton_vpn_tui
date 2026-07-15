package api

import "time"

type Session struct {
	UID          string    `json:"uid"`
	Username     string    `json:"username,omitempty"`
	AccessToken  string    `json:"access_token"`
	RefreshToken string    `json:"refresh_token"`
	Scopes       []string  `json:"scopes"`
	SavedAt      time.Time `json:"saved_at"`
}

type VPNAccount struct {
	// PlanName is Proton's internal plan code (e.g. "free", "vpn2024" — the
	// suffix is the year that plan generation launched), not a display name.
	PlanName string
	// PlanTitle is the human-readable plan name ("VPN Plus"); null for free
	// accounts.
	PlanTitle  string
	MaxTier    int
	MaxConnect int
}

// DisplayPlan returns the plan name fit for the UI: the API's PlanTitle when
// present, else a mapping of known internal codes, else the raw code.
func (a VPNAccount) DisplayPlan() string {
	if a.PlanTitle != "" {
		return a.PlanTitle
	}
	switch a.PlanName {
	case "free":
		return "Proton Free"
	case "vpn2022", "vpn2024":
		return "VPN Plus"
	case "bundle2022":
		return "Proton Unlimited"
	}
	return a.PlanName
}

// User is the account identity from /core/v4/users; Name is the login
// username, Email the primary address.
type User struct {
	Name  string
	Email string
}

type ServerFeatures int

const (
	FeatureSecureCore ServerFeatures = 1 << iota
	FeatureTor
	FeatureP2P
	FeatureStreaming
	FeatureIPv6
)

type LogicalServer struct {
	ID, Name, EntryCountry, ExitCountry, City string
	Tier                                      int
	Features                                  ServerFeatures
	Load                                      int
	Score                                     float64
	Status                                    int
	Servers                                   []PhysicalServer
}

type PhysicalServer struct {
	ID, Domain, EntryIP, ExitIP, X25519PublicKey string
	Status                                       int
}
