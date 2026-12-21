package fortress

import (
	"errors"

	"github.com/junkerderprovinz/parleyport/kit/group"
)

// ErrSteppedOut is what Open says for an instance that stepped out of the
// fortress and has not rejoined.
var ErrSteppedOut = errors.New("fortress: this instance stepped out of the fortress")

// StepOut takes this instance out of the fortress until it rejoins, and
// closes f. The members in reach stop listing it at once and the others hear
// it from them, but all of them keep its place, so Rejoin brings it back on
// the phrase it holds. The pairing stays: OpenPairing opens it alone
// meanwhile, and Open says ErrSteppedOut.
func (f *Fortress) StepOut() error {
	if err := f.store.markOut(true); err != nil {
		return err
	}
	for _, g := range []*group.Group{f.group, f.old} {
		if g != nil {
			g.StepOut()
		}
	}
	return f.Close()
}

// SteppedOut reports whether the instance whose fortress store is store
// stepped out and has not rejoined.
func SteppedOut(store group.Store) (bool, error) {
	s := &splitStore{store: store}
	if err := s.load(); err != nil {
		return false, err
	}
	return s.doc.Out, nil
}

// MarkOut records that the instance whose fortress store is store stepped
// out, without opening the fortress, for an instance that was out and follows
// its group into a new one. Until Rejoin, Open returns ErrSteppedOut.
func MarkOut(store group.Store) error {
	s := &splitStore{store: store}
	if err := s.load(); err != nil {
		return err
	}
	return s.markOut(true)
}

// Rejoin takes the instance whose fortress store is store back into the
// fortress it stepped out of, with no new phrase. Open opens it again, and the
// members list it once it calls them.
func Rejoin(store group.Store) error {
	s := &splitStore{store: store}
	if err := s.load(); err != nil || !s.doc.Out {
		return err
	}
	return s.markOut(false)
}

// OpenPairing opens the app's pairing alone, for an instance that stepped out
// of the fortress. The instances paired before stay paired, and one that
// joins meanwhile is approved once a member that is in passes it on.
func OpenPairing(cfg Config) (*group.Group, error) {
	if err := cfg.check(); err != nil {
		return nil, err
	}
	if cfg.Pairing == nil {
		return nil, errors.New("fortress: the app has no pairing")
	}
	pc := pairingConfig(cfg)
	pc.OnRemoved = cfg.OnRemoved
	return group.Open(pc, cfg.Pairing.Serve)
}
