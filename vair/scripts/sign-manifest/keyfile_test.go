package main

import (
	"bufio"
	"crypto/ed25519"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A sealed key opens with its passphrase and with no other, and a plain key
// file from before keys were sealed still reads.
func TestSealedKeyOpensOnlyWithItsPassphrase(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := sealKey(priv, "correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if !isSealed(sealed) {
		t.Fatal("not recognised as sealed")
	}
	got, err := openKey(sealed, func() (string, error) { return "correct horse battery", nil })
	if err != nil || !got.Equal(priv) {
		t.Fatalf("right passphrase: %v", err)
	}
	if _, err := openKey(sealed, func() (string, error) { return "wrong horse battery", nil }); err == nil {
		t.Fatal("a wrong passphrase opened the key")
	}
	plain := []byte(base64.StdEncoding.EncodeToString(priv) + "\n")
	got, err = openKey(plain, func() (string, error) {
		t.Fatal("a plain key asked for a passphrase")
		return "", nil
	})
	if err != nil || !got.Equal(priv) {
		t.Fatalf("plain key: %v", err)
	}
}

// A sealed file with a byte changed does not open — wherever the change is.
// One bit flipped in the last character of a base64 line can land in its
// padding bits, which the lenient decoder ignored: the file opened anyway, and
// this test passed or failed by the luck of the key. The end of the sealed line
// is tried character by character, the rest at a few places — each attempt is
// a full key derivation.
func TestDamagedSealedKeyIsRefused(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(nil)
	sealed, err := sealKey(priv, "correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	text := strings.TrimRight(string(sealed), "\r\n")
	start := strings.LastIndex(text, "\n") + 1
	for i := start; i < len(text); i++ {
		if text[i] == '=' {
			continue // padding: changing it makes the line unreadable, which is refused anyway
		}
		if i < len(text)-6 && (i-start)%25 != 0 {
			continue
		}
		damaged := []byte(text)
		damaged[i] ^= 0x01
		if _, err := openKey(damaged, func() (string, error) { return "correct horse battery", nil }); err == nil {
			t.Fatalf("a file damaged at character %d of the sealed key opened", i-start)
		}
	}
}

// -encrypt writes the sealed copy beside the plain file and leaves the plain
// file alone: deleting it is the maintainer's step.
func TestEncryptKeyKeepsThePlainFile(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(nil)
	plain := filepath.Join(t.TempDir(), "release.key")
	if err := os.WriteFile(plain, []byte(base64.StdEncoding.EncodeToString(priv)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	prev := stdin
	stdin = bufio.NewReader(strings.NewReader("correct horse battery\ncorrect horse battery\n"))
	defer func() { stdin = prev }()
	if err := encryptKey(plain); err != nil {
		t.Fatal(err)
	}
	sealed, err := os.ReadFile(plain + ".enc")
	if err != nil {
		t.Fatal(err)
	}
	got, err := openKey(sealed, func() (string, error) { return "correct horse battery", nil })
	if err != nil || !got.Equal(priv) {
		t.Fatalf("sealed copy: %v", err)
	}
	if _, err := os.Stat(plain); err != nil {
		t.Fatal("the plain file was removed")
	}
	if err := encryptKey(plain); err == nil {
		t.Fatal("an existing sealed file was overwritten")
	}
}
