package helper

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestWaitForHelperReturnsChildExitImmediately(t *testing.T) {
	wantErr := errors.New("sudo authentication failed")
	exited := make(chan error, 1)
	exited <- wantErr
	started := time.Now()

	_, err := waitForHelper(
		context.Background(),
		time.Now().Add(time.Hour),
		exited,
		func(context.Context) (*HelperClient, error) {
			return nil, errors.New("socket unavailable")
		},
	)

	if !errors.Is(err, wantErr) || !strings.Contains(err.Error(), "privileged helper exited before startup") {
		t.Fatalf("error = %v, want wrapped child-exit failure", err)
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("child exit took %v to return", elapsed)
	}
}
