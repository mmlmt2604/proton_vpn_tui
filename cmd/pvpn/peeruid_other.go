//go:build !linux

package main

import (
	"errors"
	"net"
)

func peerUID(net.Conn) (int, error) {
	return -1, errors.New("helper SO_PEERCRED authentication is only supported on Linux")
}
