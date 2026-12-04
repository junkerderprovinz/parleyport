package relay

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/sha256"
	"io"
	"sync"

	"filippo.io/age"
	"github.com/junkerderprovinz/parleyport/kit/keys"
	"github.com/junkerderprovinz/parleyport/kit/member"
)

// A call or answer whose receiver's age recipient is known goes as an age
// file to that receiver alone, so the phrase that every member holds no longer
// opens it. Each member names its recipient, signed, in every call and every
// answer it sends. Until a member has heard it from the other, it seals under
// the frame key, which members older than age read as well.

// ageHeader opens every age file. A frame seal starts with a random nonce,
// which leaves the two apart.
const ageHeader = "age-encryption.org/v1\n"

func sealedWithAge(sealed []byte) bool {
	return bytes.HasPrefix(sealed, []byte(ageHeader))
}

// The group's own age key is drawn from the frame key, so every member holds
// it without pairing again. A first call goes to it instead of under the frame
// key when the target announced that it reads age but its own recipient is not
// known yet.

var groupAges sync.Map

func groupAge(frameKey []byte) *age.HybridIdentity {
	if id, ok := groupAges.Load(string(frameKey)); ok {
		return id.(*age.HybridIdentity)
	}
	seed, err := hkdf.Key(sha256.New, frameKey, nil, "parleyport group age key v1", 32)
	if err != nil {
		panic(err) // hkdf fails only for a length SHA-256 cannot give
	}
	id, err := member.AgeFromSeed(seed)
	if err != nil {
		panic(err) // any 32 bytes make an age key
	}
	groupAges.Store(string(frameKey), id)
	return id
}

// GroupRecipient is the age recipient of the group whose frame key is
// frameKey.
func GroupRecipient(frameKey []byte) age.Recipient {
	return groupAge(frameKey).Recipient()
}

func ageSeal(to age.Recipient, plain []byte) ([]byte, error) {
	var out bytes.Buffer
	w, err := age.Encrypt(&out, to)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(plain); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// ageOpen reverses ageSeal with own, or else with the group's key, and
// reports whether it took the group's. It returns ErrSealed for every
// failure, as open does. What it opens is never longer than sealed.
func ageOpen(own, group age.Identity, sealed []byte) (plain []byte, toGroup bool, err error) {
	for _, id := range []age.Identity{own, group} {
		if id == nil {
			continue
		}
		r, err := age.Decrypt(bytes.NewReader(sealed), id)
		if err != nil {
			continue
		}
		plain, err := io.ReadAll(io.LimitReader(r, int64(len(sealed))))
		if err != nil {
			return nil, false, ErrSealed
		}
		return plain, id == group, nil
	}
	return nil, false, ErrSealed
}

// ageMessage is what member id signs to name recipient as its own. The label
// is the app's call label with a suffix, so it stays apart from every call.
func ageMessage(sg keys.Signing, id, recipient string) []byte {
	return member.Message(sg.Call+"/age-recipient", 0, []byte(id), []byte(recipient))
}

func signedRecipient(sg keys.Signing, id string, key ed25519.PublicKey, recipient string, sig []byte) age.Recipient {
	if recipient == "" || len(key) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize ||
		!ed25519.Verify(key, ageMessage(sg, id, recipient), sig) {
		return nil
	}
	r, err := age.ParseHybridRecipient(recipient)
	if err != nil {
		return nil
	}
	return r
}

// ReplyTo is the age recipient the caller signed for in c, which its answer
// is sealed to, or nil for a caller that names none.
func (c ProxyCall) ReplyTo(sg keys.Signing) age.Recipient {
	if member.ID(c.Kind, c.Key) != c.From {
		return nil
	}
	return signedRecipient(sg, c.From, c.Key, c.Age, c.AgeSig)
}

// maxRecipients bounds the recipients a member keeps. It learns them only
// from members it calls itself.
const maxRecipients = 1024

// Recipients are the age recipients of the members this one calls, each
// learned from an answer the member signed.
type Recipients struct {
	mu      sync.Mutex
	known   map[string]recipient
	onLearn func(id, recipient string)
	// ageStreams are the members that said they take streams as age files.
	ageStreams map[string]bool
}

type recipient struct {
	text string
	r    age.Recipient
}

// NewRecipients starts from known, as kept from an earlier run, and calls
// onLearn, if set, with every recipient learned that it did not know.
func NewRecipients(known map[string]string, onLearn func(id, recipient string)) *Recipients {
	r := &Recipients{known: map[string]recipient{}, onLearn: onLearn, ageStreams: map[string]bool{}}
	for id, text := range known {
		if parsed, err := age.ParseHybridRecipient(text); err == nil && len(r.known) < maxRecipients {
			r.known[id] = recipient{text, parsed}
		}
	}
	return r
}

// Known is every recipient known, by member id.
func (r *Recipients) Known() map[string]string {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make(map[string]string, len(r.known))
	for id, k := range r.known {
		out[id] = k.text
	}
	return out
}

// For is the recipient of member id, nil when none is known.
func (r *Recipients) For(id string) age.Recipient {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if k, ok := r.known[id]; ok {
		return k.r
	}
	return nil
}

// AgeStreamTo is the recipient to send member id a stream or an upload to as
// an age file, nil when it named none or takes streams only in pieces.
func (r *Recipients) AgeStreamTo(id string) age.Recipient {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if k, ok := r.known[id]; ok && r.ageStreams[id] {
		return k.r
	}
	return nil
}

// Learn keeps the recipient that res names for target, if target's own key,
// the one its id is made from, signed it.
func (r *Recipients) Learn(sg keys.Signing, target string, res ProxyResult) {
	if member.ID(member.KindInstance, res.Key) != target {
		return
	}
	r.mu.Lock()
	if res.Streams == StreamsAge && len(r.ageStreams) < maxRecipients {
		r.ageStreams[target] = true
	} else if res.Streams != StreamsAge {
		delete(r.ageStreams, target)
	}
	if r.known[target].text == res.Age || len(r.known) >= maxRecipients {
		r.mu.Unlock()
		return
	}
	r.mu.Unlock()
	parsed := signedRecipient(sg, target, res.Key, res.Age, res.AgeSig)
	if parsed == nil {
		return
	}
	r.mu.Lock()
	r.known[target] = recipient{res.Age, parsed}
	r.mu.Unlock()
	if r.onLearn != nil {
		r.onLearn(target, res.Age)
	}
}
