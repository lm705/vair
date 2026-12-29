package engine

import (
	"encoding/base64"
	"strings"
	"testing"

	"vair/mobile/internal/fetch"
	"vair/mobile/internal/server"
)

// xray panics over this one while it reads it.
func TestAConfigurationXrayPanicsOver(t *testing.T) {
	p, _ := testPhone(t)
	n, err := server.Parse("vair-json://" + base64.RawURLEncoding.EncodeToString([]byte(`{"protocol":"vless",
		"settings":{"vnext":[{"address":"192.0.2.1","port":443,"users":[{"id":"`+uuid+`","encryption":"none"}]}]},
		"streamSettings":{"network":"raw","security":"tls","tlsSettings":{"certificates":[null]}}}`)))
	if err != nil {
		t.Fatal(err)
	}
	err = Probe(p, n, Wish{}, func(fetch.Dial) error { t.Error("it runs"); return nil })
	if err == nil || !strings.Contains(err.Error(), "the engine cannot read the configuration") {
		t.Error(err)
	}
}
