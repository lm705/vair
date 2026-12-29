// Package transfer seals what the user has into a file for another phone, and opens
// such a file. The file lies wherever the user puts it, a messenger or a cloud, and
// what is in it is the key to the user's servers. So all the protection there is
// comes from the password: the key is made from it at a cost in time and memory
// (Argon2id), and nothing in the file can be read or changed without it
// (XChaCha20-Poly1305). What is inside is the caller's (client/transfer.go).
//
// A file is the word "VAIR", the version of the format, the cost of the key (memory
// in MiB, passes, threads: a byte each), the salt, the nonce, and what is sealed. All
// that is ahead of what is sealed is sealed with it against a change.
package transfer

import (
	"crypto/rand"
	"errors"
	"strings"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	mark    = "VAIR"
	version = 1
	saltLen = 16

	// Most is the size of the largest file opened.
	Most = 64 << 20

	// Shortest is how many characters a password has at the least.
	Shortest = 8
)

// cost is what a key costs to make, and to guess: RFC 9106's choice for where
// memory is short, a phone.
type cost struct{ mib, passes, threads byte }

var usual = cost{64, 3, 4}

// A file says its cost itself, and one made to do harm could ask for more than a
// phone has.
var highest = cost{128, 10, 16}

const head = len(mark) + 1 + 3 + saltLen + chacha20poly1305.NonceSizeX

var (
	ErrShort    = errors.New("the password is too short")
	ErrNotOurs  = errors.New("this is not a file of Vair")
	ErrNewer    = errors.New("the file is of a newer Vair")
	ErrPassword = errors.New("the password is another one, or the file is damaged")
)

// letters are what a made-up password is of: none of them is taken for another one
// when it is copied by hand, as l is for 1 and o for 0.
const letters = "abcdefghjkmnpqrstuvwxyz23456789"

// Password makes up a password: 79 bits, in four groups.
func Password() string {
	var out []byte
	for some := make([]byte, 1); len(out) < 19; {
		if len(out)%5 == 4 {
			out = append(out, '-')
		}
		_, _ = rand.Read(some) // it does not fail
		if n := int(some[0] & 31); n < len(letters) {
			out = append(out, letters[n])
		}
	}
	return string(out)
}

func key(password string, salt []byte, c cost) []byte {
	return argon2.IDKey([]byte(password), salt, uint32(c.passes), uint32(c.mib)<<10, c.threads, chacha20poly1305.KeySize)
}

// Seal makes a file.
func Seal(what []byte, password string) ([]byte, error) {
	password = strings.TrimSpace(password)
	if len([]rune(password)) < Shortest {
		return nil, ErrShort
	}
	file := make([]byte, head, head+len(what)+chacha20poly1305.Overhead)
	n := copy(file, mark)
	n += copy(file[n:], []byte{version, usual.mib, usual.passes, usual.threads})
	_, _ = rand.Read(file[n:]) // the salt and the nonce; it does not fail
	aead, err := chacha20poly1305.NewX(key(password, file[n:n+saltLen], usual))
	if err != nil {
		return nil, err
	}
	return aead.Seal(file, file[n+saltLen:head], what, file[:head]), nil
}

// Check says what is wrong with a file that no password would open.
func Check(file []byte) error {
	switch {
	case len(file) < len(mark)+1 || string(file[:len(mark)]) != mark || len(file) > Most:
		return ErrNotOurs
	case file[len(mark)] > version:
		return ErrNewer
	}
	return nil
}

// Open gives back what was sealed.
func Open(file []byte, password string) ([]byte, error) {
	if err := Check(file); err != nil {
		return nil, err
	}
	if len(file) < head+chacha20poly1305.Overhead {
		return nil, ErrPassword
	}
	n := len(mark) + 1
	c := cost{file[n], file[n+1], file[n+2]}
	if c.mib == 0 || c.passes == 0 || c.threads == 0 || c.mib > highest.mib || c.passes > highest.passes || c.threads > highest.threads {
		return nil, ErrPassword
	}
	n += 3
	aead, err := chacha20poly1305.NewX(key(strings.TrimSpace(password), file[n:n+saltLen], c))
	if err != nil {
		return nil, err
	}
	what, err := aead.Open(nil, file[n+saltLen:head], file[head:], file[:head])
	if err != nil {
		return nil, ErrPassword
	}
	return what, nil
}
