package sealedkey

import (
	"crypto/rand"
	"errors"
	"fmt"
	"runtime/debug"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
)

// The parameters RFC 9106 names for Argon2id with 64 MiB. A copied folder can
// be tried at leisure, so they are above those of a sign-in.
const (
	argonMemory = 64 * 1024
	argonPasses = 3
	argonLanes  = 4
	saltLen     = 16
)

// seal is the key locked with any one of several secrets, a box for each.
type seal struct {
	Salt  []byte   `json:"salt"`
	Boxes [][]byte `json:"boxes"`
}

func newSeal(key []byte, label string, secrets ...string) (*seal, error) {
	s := &seal{Salt: make([]byte, saltLen)}
	if _, err := rand.Read(s.Salt); err != nil {
		return nil, fmt.Errorf("sealedkey: %w", err)
	}
	for _, secret := range secrets {
		if secret == "" {
			return nil, errors.New("sealedkey: an empty secret locks nothing")
		}
		aead, err := chacha20poly1305.NewX(s.derive(secret))
		if err != nil {
			return nil, fmt.Errorf("sealedkey: %w", err)
		}
		nonce := make([]byte, aead.NonceSize(), aead.NonceSize()+KeySize+aead.Overhead())
		if _, err := rand.Read(nonce); err != nil {
			return nil, fmt.Errorf("sealedkey: %w", err)
		}
		s.Boxes = append(s.Boxes, aead.Seal(nonce, nonce, key, []byte(label)))
	}
	return s, nil
}

// open returns the key and which box one of secrets opened, or -1.
func (s *seal) open(label string, secrets ...string) ([]byte, int) {
	for _, secret := range secrets {
		aead, err := chacha20poly1305.NewX(s.derive(secret))
		if err != nil {
			continue
		}
		for i, box := range s.Boxes {
			if len(box) < aead.NonceSize() {
				continue
			}
			key, err := aead.Open(nil, box[:aead.NonceSize()], box[aead.NonceSize():], []byte(label))
			if err == nil && len(key) == KeySize {
				return key, i
			}
		}
	}
	return nil, -1
}

// derive makes the key of a box. The 64 MB each one takes would add up until
// the next collection, which can be more than a small container has.
func (s *seal) derive(secret string) []byte {
	defer debug.FreeOSMemory()
	return argon2.IDKey([]byte(secret), s.Salt, argonPasses, argonMemory, argonLanes, chacha20poly1305.KeySize)
}
