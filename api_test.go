package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestNonNilStringsSerializesAsEmptyArray(t *testing.T) {
	b, err := json.Marshal(nonNilStrings(nil))
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != "[]" {
		t.Fatalf("expected [], got %s", string(b))
	}
}

func TestDetectActiveVPNInterfacesNeverNil(t *testing.T) {
	ifaces := detectActiveVPNInterfaces()
	if ifaces == nil {
		t.Fatal("detectActiveVPNInterfaces returned nil slice")
	}
	b, err := json.Marshal(map[string]any{"active_vpn": ifaces})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "null") {
		t.Fatalf("expected non-null active_vpn JSON, got %s", string(b))
	}
}
