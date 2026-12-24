package main

import "testing"

func TestTranslateDesync(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		// The defaults of Zapret GUI's function, written out.
		{"tls_multisplit_sni", "multidisorder:pos=" + tlsMultisplitSNIPos + ":seqovl=211:seqovl_pattern=fake_default_tls:payload=tls_client_hello"},
		// Its own seqovl and pattern; other arguments kept in their order.
		{"tls_multisplit_sni:seqovl=652:seqovl_pattern=tls_google:repeats=2:nodrop",
			"multidisorder:pos=" + tlsMultisplitSNIPos + ":seqovl=652:seqovl_pattern=tls_google:payload=tls_client_hello:repeats=2:nodrop"},
		// Anything else is left as it is.
		{"multisplit:pos=1:seqovl=568", "multisplit:pos=1:seqovl=568"},
	} {
		if got := translateDesync(c.in); got != c.want {
			t.Errorf("translateDesync(%q)\n got %q\nwant %q", c.in, got, c.want)
		}
	}
}

func TestRenameBlobs(t *testing.T) {
	defs := map[string]string{"tls_google": "@bin/x.bin", "tls7": "@bin/y.bin"}
	used := map[string]bool{}
	got := renameBlobs("multidisorder:seqovl=652:seqovl_pattern=tls_google:blob=fake_default_tls", defs, used)
	if want := "multidisorder:seqovl=652:seqovl_pattern=zg_tls_google:blob=fake_default_tls"; got != want {
		t.Errorf("renameBlobs = %q, want %q", got, want)
	}
	if !used["tls_google"] || used["tls7"] {
		t.Errorf("used = %v", used)
	}
}
