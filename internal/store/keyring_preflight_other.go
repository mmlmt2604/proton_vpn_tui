//go:build !linux

package store

func noninteractiveKeyring(keyringRequest) error { return nil }
