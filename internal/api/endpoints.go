package api

const (
	DefaultBaseURL = "https://vpn-api.proton.me"
	// Proton gates unrecognized clients behind CAPTCHA (code 9001); present as
	// the official Linux CLI like other third-party clients do.
	AppVersion = "linux-vpn-cli@4.13.1+x86-64"
	UserAgent  = "ProtonVPN/4.13.1 (Linux; x86_64)"
	Accept     = "application/vnd.protonmail.v1+json"

	PathAuthSessions = "/auth/v4/sessions"
	PathAuthInfo     = "/auth/v4/info"
	PathAuth         = "/auth/v4"
	PathAuth2FA      = "/auth/v4/2fa"
	PathAuthRefresh  = "/auth/v4/refresh"
	PathVPN          = "/vpn"
	PathLogicals     = "/vpn/v1/logicals"
	PathCertificate  = "/vpn/v1/certificate"
	PathLocation     = "/vpn/location"
	PathUsers        = "/core/v4/users"
)
