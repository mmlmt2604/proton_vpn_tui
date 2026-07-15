package store

// Keyring support is intentionally hidden behind Store. Open currently chooses
// the 0600 file fallback because headless Linux and WSL often lack Secret Service.
const keyringService = "proton-vpn-tui"
