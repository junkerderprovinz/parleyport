package fortress

import (
	"context"
	"crypto/ecdh"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sort"
	"sync"
	"time"

	"github.com/junkerderprovinz/parleyport/kit/group"
	"github.com/junkerderprovinz/parleyport/kit/member"
	"github.com/junkerderprovinz/parleyport/kit/phrase"
)

// moveBody is the secret as a kit without moveKeyPath sends it. Such a
// sibling still moves this instance.
type moveBody struct {
	Secret []byte `json:"secret"`
}

// Move hands the fortress secret to every instance the app's own pairing old
// approved and reaches now, so that the pairing moves into the fortress along
// with the instance that joins it. It returns the ids that took it. A member
// taken out of old may still read what travels there, so the secret is sealed
// for a one-off key of its receiver. An instance that was away, or whose kit
// offers no such key, keeps the app's own phrase until the fortress phrase is
// entered there, and Left lists it.
func Move(ctx context.Context, old *group.Group, secret []byte) []string {
	var (
		mu   sync.Mutex
		took []string
		wg   sync.WaitGroup
	)
	for _, m := range old.Members() {
		if m.Kind != member.KindInstance || m.State != group.StateApproved || !m.Online() {
			continue
		}
		wg.Go(func() {
			if handSecret(ctx, old, m.ID, secret) {
				mu.Lock()
				took = append(took, m.ID)
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	sort.Strings(took)
	return took
}

// handSecret asks instance id of g for a one-off key, sends secret sealed for
// it and reports whether id kept it.
func handSecret(ctx context.Context, g *group.Group, id string, secret []byte) bool {
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	status, raw, err := g.Call(ctx, id, http.MethodPost, moveKeyPath, nil)
	var key newPhraseAsk
	if err != nil || status != http.StatusOK || json.Unmarshal(raw, &key) != nil {
		return false
	}
	sealed, err := sealNewPhrase(key.Key, newPhrase{Secret: secret}, nil, "", "")
	if err != nil {
		return false
	}
	body, err := json.Marshal(sealed)
	if err != nil {
		return false
	}
	status, _, err = g.Call(ctx, id, http.MethodPost, movePath, body)
	return err == nil && status == http.StatusNoContent
}

// Moving serves next to the app's own pairing while the instance is in no
// fortress, and hands the fortress secret an approved sibling passes on with
// Move to keeper. The app then opens its Fortress with the pairing's secret as
// Pairing.Previous. Keep may set off closing the old pairing; the sibling
// still hears that the secret was kept.
func Moving(next http.Handler, keeper Keeper) http.Handler {
	var offered offers
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != movePath && r.URL.Path != moveKeyPath {
			next.ServeHTTP(w, r)
			return
		}
		caller, ok := group.CallerOf(r.Context())
		switch {
		case !ok || caller.Kind != member.KindInstance:
			writeError(w, http.StatusForbidden, "forbidden")
		case r.Method != http.MethodPost:
			writeError(w, http.StatusMethodNotAllowed, "method_not_allowed")
		case r.URL.Path == moveKeyPath:
			offered.serve(w, caller.ID)
		default:
			own, _ := offered.take(caller.ID)
			takeSecret(w, r, own, keeper)
		}
	})
}

// takeSecret hands the secret a member sent, sealed for own or as an older
// kit sends it, to keeper.
func takeSecret(w http.ResponseWriter, r *http.Request, own *ecdh.PrivateKey, keeper Keeper) {
	raw, err := io.ReadAll(r.Body)
	var b moveBody
	if err == nil {
		err = json.Unmarshal(raw, &b)
	}
	if err == nil && len(b.Secret) == 0 && own != nil {
		var p newPhrase
		p, err = openNewPhrase(own, raw, nil, "", "")
		b.Secret = p.Secret
	}
	if err != nil || len(b.Secret) != phrase.SecretLen {
		writeError(w, http.StatusBadRequest, "bad_request")
		return
	}
	if err := keeper.Keep(b.Secret); err != nil {
		writeError(w, http.StatusInternalServerError, "internal")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ChangePhrase gives the fortress a new phrase. This instance's keeper keeps
// it first, then every instance in reach that holds the phrase and does not
// wait for approval gets it to keep, sealed for that instance alone, with the
// removals this one knows, and the ids of those that did come back. A member
// taken out does not get it. One that is away gets it to keep from the first
// member it meets that took it, within 30 days of the change, if it holds the
// old phrase and has a Keeper; otherwise it is out until the new phrase is
// entered there, and then in again as the member it was. A member that holds
// only keys follows with NewKeys instead. The app opens the fortress again
// with the new secret and the old one as Config.Previous; the old phrase lets
// nobody new in from then on.
func (f *Fortress) ChangePhrase(ctx context.Context) ([]string, error) {
	if f.keeper == nil || len(f.secret) == 0 {
		return nil, errors.New("fortress: a new phrase needs a keeper and the phrase itself")
	}
	secret, _, err := phrase.New()
	if err != nil {
		return nil, err
	}
	changed := time.Now().Round(0)
	if err := f.moveBook(&handed{Changed: changed}); err != nil {
		return nil, err
	}
	if err := f.keeper.Keep(secret); err != nil {
		_ = f.moveBook(nil)
		return nil, err
	}
	p := f.handing(secret, changed)
	var (
		mu   sync.Mutex
		took []string
		wg   sync.WaitGroup
	)
	f.mu.Lock()
	since := f.book.Changed
	f.mu.Unlock()
	removed := f.removedSince(since)
	for _, m := range f.group.Members() {
		if m.Kind != member.KindInstance || m.State == group.StatePending || !m.Online() {
			continue
		}
		if !f.heardBefore(m.ID, removed) {
			continue
		}
		wg.Go(func() {
			if f.handPhraseAgain(ctx, m.ID, p) == nil {
				mu.Lock()
				took = append(took, m.ID)
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	sort.Strings(took)
	return took, nil
}

// handAgainAfter are the pauses before handing the new phrase to a member
// once more. An answer lost on the way back leaves a member that took the
// phrase looking as if it had not, and a member takes the same change again
// without keeping it twice.
var handAgainAfter = []time.Duration{250 * time.Millisecond, time.Second}

// handPhraseAgain is handPhrase, tried again after each pause in
// handAgainAfter until member id took p.
func (f *Fortress) handPhraseAgain(ctx context.Context, id string, p newPhrase) error {
	err := f.handPhrase(ctx, id, p)
	for _, wait := range handAgainAfter {
		if err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(wait):
		}
		err = f.handPhrase(ctx, id, p)
	}
	return err
}

// handPhrase hands member id p to take: it asks id for a one-off key and
// sends p sealed for it.
func (f *Fortress) handPhrase(ctx context.Context, id string, p newPhrase) error {
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	status, raw, err := f.group.Call(ctx, id, http.MethodPost, phraseKeyPath, nil)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return refusal(status, raw)
	}
	var key newPhraseAsk
	if err := json.Unmarshal(raw, &key); err != nil {
		return err
	}
	answer, err := sealNewPhrase(key.Key, p, f.secret, f.self, id)
	if err != nil {
		return err
	}
	body, err := json.Marshal(answer)
	if err != nil {
		return err
	}
	status, raw, err = f.group.Call(ctx, id, http.MethodPost, phrasePath, body)
	if err != nil {
		return err
	}
	if status != http.StatusNoContent {
		return refusal(status, raw)
	}
	return nil
}
