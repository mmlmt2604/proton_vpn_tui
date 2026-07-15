package helper

import (
	"bytes"
	"testing"
)

func TestProtoRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	req := Request{ID: 7, Op: "status"}
	if err := WriteJSONLine(&buf, req); err != nil {
		t.Fatal(err)
	}
	var got Request
	if err := ReadJSONLine(&buf, &got); err != nil {
		t.Fatal(err)
	}
	if got != req {
		t.Fatalf("got %#v want %#v", got, req)
	}
}

func TestUnknownOpError(t *testing.T) {
	if err := ValidateOp("bogus"); err == nil {
		t.Fatal("expected error")
	}
}
