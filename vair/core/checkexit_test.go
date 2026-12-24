package core

import (
	"encoding/json"
	"testing"
)

// The explanation an error answer carries, in the shapes the check-IP services
// use. The ipinfo.io one is what a shared VPN exit address gets.
func TestTheCheckIPServiceSaysWhyItRefused(t *testing.T) {
	for body, want := range map[string]string{
		`{"status":429,"error":{"title":"Rate limit hit","message":"Sign up at ipinfo.io"}}`: "Rate limit hit",
		`{"success":false,"message":"You've hit the monthly limit"}`:                         "You've hit the monthly limit",
		`{"error":"Too many requests"}`:                                                      "Too many requests",
		`{"status":500}`:                                                                     "",
	} {
		var raw map[string]interface{}
		if err := json.Unmarshal([]byte(body), &raw); err != nil {
			t.Fatal(err)
		}
		if got := serviceMessage(raw); got != want {
			t.Errorf("%s: %q, want %q", body, got, want)
		}
	}
}
