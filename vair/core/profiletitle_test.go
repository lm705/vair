package core

import "testing"

// Subscription titles arrive either as plain text or as "base64:<b64>" (in the
// Profile-Title header AND in a #profile-title comment). The tagged form must be
// decoded, and a plain title that merely LOOKS like base64 must be left alone.
func TestDecodeProfileTitle(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{
			"tagged base64 (the barry-far feed)",
			"base64:8J+GkyBHaXRodWIgfCBCYXJyeS1mYXIg8J+ltw==",
			"🆓 Github | Barry-far 🥷",
		},
		{"tagged with spaces", "base64: 8J+GkyBHaXRodWIgfCBCYXJyeS1mYXIg8J+ltw==", "🆓 Github | Barry-far 🥷"},
		{"bare base64 decoding to text", "0J/RgNC40LLQtdGC", "Привет"},
		{"plain ASCII title", "My Subscription", "My Subscription"},
		{"plain cyrillic title", "Моя подписка", "Моя подписка"},
		// Valid base64 alphabet + length, but decodes to binary garbage: must be
		// kept as the literal title instead of being mangled.
		{"coincidentally base64-shaped", "VairVPN1", "VairVPN1"},
		{"short word", "Free", "Free"},
		{"empty", "", ""},
	}
	for _, c := range cases {
		if got := decodeProfileTitle(c.in); got != c.want {
			t.Errorf("%s: decodeProfileTitle(%q) = %q, want %q", c.name, c.in, got, c.want)
		}
	}
}

func TestIsPlainText(t *testing.T) {
	if !isPlainText("hello мир 🆓") {
		t.Errorf("readable UTF-8 must be plain text")
	}
	if isPlainText(string([]byte{0x01, 0x02})) {
		t.Errorf("control bytes must not be plain text")
	}
	if isPlainText(string([]byte{0xff, 0xfe})) {
		t.Errorf("invalid UTF-8 must not be plain text")
	}
	if isPlainText("") {
		t.Errorf("empty is not plain text")
	}
}
