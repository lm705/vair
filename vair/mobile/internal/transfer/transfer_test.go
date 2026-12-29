package transfer

import (
	"bytes"
	"slices"
	"strings"
	"testing"
)

const password = "a long password"

func seal(t *testing.T, what string) []byte {
	t.Helper()
	file, err := Seal([]byte(what), password)
	if err != nil {
		t.Fatal(err)
	}
	return file
}

func TestWhatIsSealedIsOpened(t *testing.T) {
	const what = "vless://secret@example.com"
	file := seal(t, what)
	if bytes.Contains(file, []byte("secret")) || bytes.Contains(file, []byte("example")) {
		t.Error("it can be read as it is")
	}
	for _, p := range []string{password, " " + password + "\n"} { // as it comes from a clipboard
		if got, err := Open(file, p); err != nil || string(got) != what {
			t.Errorf("%q: %q %v", p, got, err)
		}
	}
	if got, err := Open(seal(t, ""), password); err != nil || len(got) != 0 {
		t.Errorf("nothing inside: %q %v", got, err)
	}
	if again := seal(t, what); bytes.Equal(again[:head], file[:head]) || bytes.Equal(again[head:], file[head:]) {
		t.Error("two files are alike")
	}
}

func TestAFileIsNotOpened(t *testing.T) {
	file := seal(t, "something")
	if _, err := Open(file, strings.ToUpper(password)); err != ErrPassword {
		t.Errorf("another password: %v", err)
	}
	// A change of any part of it is seen: the version, the cost, the salt, the nonce, the
	// end of what is sealed.
	for _, at := range []int{4, 5, 6, 7, 8, 30, head, len(file) - 1} {
		changed := slices.Clone(file)
		changed[at] ^= 1
		if _, err := Open(changed, password); err != ErrPassword {
			t.Errorf("changed at %d: %v", at, err)
		}
	}
	for name, c := range map[string]struct {
		file []byte
		want error
	}{
		"empty":     {nil, ErrNotOurs},
		"a picture": {[]byte("\x89PNG and more of it"), ErrNotOurs},
		"newer":     {append([]byte(mark), version+1), ErrNewer},
		"cut":       {file[:head+3], ErrPassword},
		"its head":  {file[:6], ErrPassword},
		"no cost":   {slices.Concat(file[:5], []byte{0, 0, 0}, file[8:]), ErrPassword},
		"much cost": {slices.Concat(file[:5], []byte{64, 255, 4}, file[8:]), ErrPassword},
	} {
		if _, err := Open(c.file, password); err != c.want {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestThePassword(t *testing.T) {
	if _, err := Seal(nil, " short  "); err != ErrShort {
		t.Errorf("a short one: %v", err)
	}
	if _, err := Seal(nil, "восемь88"); err != nil {
		t.Errorf("eight letters: %v", err)
	}
	one, two := Password(), Password()
	if one == two || len(one) != 19 || strings.Count(one, "-") != 3 || strings.ContainsAny(one+two, "01loi") {
		t.Errorf("%s %s", one, two)
	}
}
