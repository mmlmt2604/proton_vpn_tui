package store

import ss "github.com/zalando/go-keyring/secret_service"

// Reject locked collections and items before the upstream adapter tries Unlock,
// which can display an interactive prompt and wait indefinitely.
func noninteractiveKeyring(req keyringRequest) error {
	svc, err := ss.NewSecretService()
	if err != nil {
		return ErrUnavailable
	}
	collection := svc.GetLoginCollection()
	locked, err := collection.GetProperty("org.freedesktop.Secret.Collection.Locked")
	if err != nil || locked.Value() != false {
		return ErrUnavailable
	}
	items, err := svc.SearchItems(collection, map[string]string{"service": req.Service, "username": req.Account})
	if err != nil {
		return ErrUnavailable
	}
	for _, path := range items {
		locked, err := svc.Object("org.freedesktop.secrets", path).GetProperty("org.freedesktop.Secret.Item.Locked")
		if err != nil || locked.Value() != false {
			return ErrUnavailable
		}
	}
	return nil
}
