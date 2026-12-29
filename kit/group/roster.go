package group

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"maps"
	"strings"
	"time"

	"github.com/junkerderprovinz/parleyport/kit/member"
	"github.com/junkerderprovinz/parleyport/kit/relay"
)

// Roster is what a group keeps of its members: the ones whose key is pinned
// here, the ids taken out and the member keys revoked, each with when.
type Roster struct {
	// Members are the members whose key is pinned here, each StatePending or
	// StateApproved. Direct, Relay and Awaiting mean nothing in a roster.
	Members []Member
	Removed map[string]time.Time
	// Revoked holds every revoked member key in hex.
	Revoked map[string]time.Time
	// Left are the members that left themselves, which counts as no removal.
	Left map[string]time.Time
}

// Roster returns what this instance keeps of the group, for an app that shows
// who was taken out or answers instances on a format of its own.
func (g *Group) Roster() Roster {
	g.mu.Lock()
	defer g.mu.Unlock()
	r := Roster{Members: make([]Member, 0, len(g.st.Members)), Removed: maps.Clone(g.st.Removed), Revoked: maps.Clone(g.st.Revoked), Left: maps.Clone(g.st.Left)}
	for id, rec := range g.st.Members {
		r.Members = append(r.Members, Member{
			ID: id, Kind: rec.Kind, Name: rec.Name, Deployment: rec.Deployment, Address: rec.Address,
			Key: bytes.Clone(rec.Key), State: rec.state(), ApprovalFrom: rec.ApprovalFrom, LastSeen: later(rec.Seen, rec.Used), vouched: rec.Vouched,
		})
	}
	sortMembers(r.Members)
	return r
}

// Import takes from r what this instance lacks, as if it had been decided
// here, and passes nothing on. An app moves a group it kept in a format of its
// own onto this package with it, right after Open, and takes in the same way
// a decision an instance on that format passes on, such as an approval that
// comes with the device's key and kind.
//
// Removed ids and revoked keys come first, and a member they cover stays out.
// A member is pinned only under the id its key and kind make, never in place
// of another key, only while there is room and only in a kind the group
// takes. A member approved here stays approved, and a name or a last-seen time
// replaces the one known here only when it is newer. A time ahead of this
// instance's clock counts as now. The error is the store's.
func (g *Group) Import(r Roster) error {
	now := time.Now()
	g.mu.Lock()
	var gone []string
	changed := false
	for id, at := range r.Removed {
		if id != g.self && kindOfID(id) != "" && g.forgetLocked(id, earliest(at, now)) {
			gone = append(gone, id)
		}
	}
	var left []string
	for id, at := range r.Left {
		if id != g.self && kindOfID(id) != "" && g.leftLocked(id, earliest(at, now)) {
			left = append(left, id)
		}
	}
	for key, at := range r.Revoked {
		if !keyHex(key) {
			continue
		}
		at = earliest(at, now)
		for id, rec := range g.st.Members {
			if hex.EncodeToString(rec.Key) == key && g.forgetLocked(id, at) {
				gone = append(gone, id)
			}
		}
		if _, done := g.st.Revoked[key]; !done {
			g.revokeLocked(key, at)
			changed = true
		}
	}
	for _, m := range r.Members {
		if g.takeLocked(m, now) {
			changed = true
		}
	}
	var err error
	if changed || len(gone) > 0 || len(left) > 0 {
		if err = g.saveLocked(); err != nil {
			g.dirty = true
		}
	}
	g.mu.Unlock()
	if changed {
		g.poke()
	}
	if g.onRemove != nil {
		for _, id := range gone {
			g.onRemove(id)
		}
	}
	if g.onLeave != nil {
		for _, id := range left {
			g.onLeave(id)
		}
	}
	return err
}

// takeLocked pins or updates m as Import describes and reports whether it
// changed anything.
func (g *Group) takeLocked(m Member, now time.Time) bool {
	if m.ID == g.self || (m.State != StatePending && m.State != StateApproved) || kindOfID(m.ID) != m.Kind ||
		!g.takes(m.Kind) || !claimFits(m.ID, m.Kind, m.Key) {
		return false
	}
	st := &g.st
	_, removed := st.Removed[m.ID]
	_, left := st.Left[m.ID]
	if _, revoked := st.Revoked[hex.EncodeToString(m.Key)]; revoked || removed || left {
		return false
	}
	approved := m.State == StateApproved
	seen := earliest(m.LastSeen, now)
	rec, ok := st.Members[m.ID]
	if !ok {
		if g.vouchedOnly || !g.closedSince.IsZero() || !approved && waitingLocked(st) >= maxWaiting {
			return false
		}
		if len(st.Members) >= maxPinned {
			idle := idlePinLocked(st, now)
			if idle == "" {
				return false
			}
			delete(st.Members, idle)
		}
		used := seen
		if used.IsZero() {
			used = now
		}
		rec = record{Kind: m.Kind, Key: bytes.Clone(m.Key), Approved: approved, Vouched: m.vouched, ApprovalFrom: m.ApprovalFrom, Used: used, Seen: seen, Pinned: now}
		rec.describe(m, true)
		if st.Members == nil {
			st.Members = map[string]record{}
		}
		st.Members[m.ID] = rec
		return true
	}
	if !bytes.Equal(rec.Key, m.Key) {
		return false
	}
	changed := false
	if approved && !rec.Approved {
		// Approving counts as use, so a key approved and passed on is not
		// taken for idle before the device first calls.
		rec.Approved, rec.Vouched, rec.ApprovalFrom, rec.Used, changed = true, m.vouched, m.ApprovalFrom, now, true
	}
	newer := seen.After(later(rec.Seen, rec.Used))
	if newer {
		rec.Seen = seen
	}
	if rec.describe(m, newer) || newer {
		changed = true
	}
	if changed {
		st.Members[m.ID] = rec
	}
	return changed
}

// describe takes m's name, deployment and address, each only where m has one,
// and where r has none unless over is set. It reports whether r changed.
func (r *record) describe(m Member, over bool) bool {
	changed := false
	set := func(field *string, value string) {
		if value != "" && *field != value && (over || *field == "") {
			*field, changed = value, true
		}
	}
	set(&r.Name, relay.ClipName(m.Name))
	set(&r.Deployment, relay.ClipName(m.Deployment))
	set(&r.Address, relay.FitAddress(m.Address))
	return changed
}

func (r record) state() State {
	if r.Approved {
		return StateApproved
	}
	return StatePending
}

// forgetLocked takes id out of the group as of at and reports whether it was
// not out already: its key is revoked and its address dropped.
func (g *Group) forgetLocked(id string, at time.Time) bool {
	st := &g.st
	if _, done := st.Removed[id]; done {
		return false
	}
	rec, known := st.Members[id]
	delete(st.Members, id)
	if st.Removed == nil {
		st.Removed = map[string]time.Time{}
	}
	bounded(st.Removed)
	st.Removed[id] = at
	if known {
		g.revokeLocked(hex.EncodeToString(rec.Key), at)
	}
	g.dropLocked(id)
	return true
}

// leftLocked drops id, which left the group itself, as of at and reports
// whether it was not gone already. Its key stays unrevoked, since nobody holds
// it any more, and it counts as no removal.
func (g *Group) leftLocked(id string, at time.Time) bool {
	st := &g.st
	if _, done := st.Left[id]; done {
		return false
	}
	if _, done := st.Removed[id]; done {
		return false
	}
	delete(st.Members, id)
	if st.Left == nil {
		st.Left = map[string]time.Time{}
	}
	bounded(st.Left)
	st.Left[id] = at
	g.dropLocked(id)
	return true
}

// dropLocked forgets where member id, gone from the group, was reached, and
// has a relay it served and what is under way for it given up at once.
func (g *Group) dropLocked(id string) {
	delete(g.addrs, id)
	g.endTransfersLocked(id)
	if _, ok := g.served[id]; ok {
		delete(g.served, id)
		g.poke()
	}
}

// keepLeaveLocked keeps sig, member id's word that it left, to pass on in
// the roster, for as long as the leave is kept.
func (g *Group) keepLeaveLocked(id string, sig []byte) {
	st := &g.st
	if st.LeftSig == nil {
		st.LeftSig = map[string][]byte{}
	}
	st.LeftSig[id] = bytes.Clone(sig)
	for k := range st.LeftSig {
		if _, ok := st.Left[k]; !ok && k != id {
			delete(st.LeftSig, k)
		}
	}
}

func (g *Group) revokeLocked(key string, at time.Time) {
	if g.st.Revoked == nil {
		g.st.Revoked = map[string]time.Time{}
	}
	bounded(g.st.Revoked)
	g.st.Revoked[key] = at
}

// keyHex reports whether s is a member key in lowercase hex, as the revoked
// list keeps them.
func keyHex(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == ed25519.PublicKeySize && strings.ToLower(s) == s
}

// earliest keeps a time another instance reports from lying ahead of this
// instance's clock.
func earliest(at, now time.Time) time.Time {
	if at.After(now) {
		return now
	}
	return at
}

func later(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

// roster is what an instance tells the others of who is approved and who was
// taken out, for one that was away when it was decided, and of what each
// member goes by and when it was last there, for a phone or a browser the
// other never met.
type roster struct {
	Members []rosterMember       `json:"members"`
	Removed map[string]time.Time `json:"removed,omitempty"`
	Left    map[string]time.Time `json:"left,omitempty"`
	LeftSig map[string][]byte    `json:"leftSig,omitempty"`
	// Out are the members that stepped out, each with its own signature.
	Out    map[string]time.Time `json:"out,omitempty"`
	OutSig map[string][]byte    `json:"outSig,omitempty"`
}

type rosterMember struct {
	ID         string      `json:"id"`
	Kind       member.Kind `json:"kind"`
	Key        []byte      `json:"key"`
	Name       string      `json:"name,omitempty"`
	Deployment string      `json:"deployment,omitempty"`
	Seen       time.Time   `json:"seen,omitzero"`
	Vouched    bool        `json:"vouched,omitempty"`
}

func (g *Group) roster() roster {
	g.mu.Lock()
	defer g.mu.Unlock()
	r := roster{Members: []rosterMember{}, Removed: maps.Clone(g.st.Removed), Left: maps.Clone(g.st.Left), LeftSig: maps.Clone(g.st.LeftSig)}
	for id, rec := range g.st.Members {
		if rec.Approved {
			r.Members = append(r.Members, rosterMember{ID: id, Kind: rec.Kind, Key: bytes.Clone(rec.Key),
				Name: rec.Name, Deployment: rec.Deployment, Seen: later(rec.Seen, rec.Used), Vouched: rec.Vouched})
		}
		if rec.Out != 0 {
			if r.Out == nil {
				r.Out, r.OutSig = map[string]time.Time{}, map[string][]byte{}
			}
			r.Out[id], r.OutSig[id] = time.Unix(rec.Out, 0), bytes.Clone(rec.OutSig)
		}
	}
	return r
}

// merge takes from r, the roster of the approved instance from, the approvals,
// removals and sightings missing here, and the members that left or stepped
// out, in their own words, since another member's word would drop one unseen.
func (g *Group) merge(r roster, from string) {
	in := Roster{Removed: r.Removed}
	g.mu.Lock()
	for id, at := range r.Left {
		if g.leftInOwnWordsLocked(id, at.Unix(), r.LeftSig[id]) {
			if in.Left == nil {
				in.Left = map[string]time.Time{}
			}
			in.Left[id] = at
			g.keepLeaveLocked(id, r.LeftSig[id])
		}
	}
	for id, at := range r.Out {
		if g.markOutLocked(id, at.Unix(), r.OutSig[id]) {
			g.dirty = true
		}
	}
	g.mu.Unlock()
	for i, m := range r.Members {
		if i >= maxPinned {
			break
		}
		if g.vouchedElsewhere(m.Vouched, m.ID, m.Key) {
			continue
		}
		in.Members = append(in.Members, Member{ID: m.ID, Kind: m.Kind, Key: m.Key, State: StateApproved,
			ApprovalFrom: from, Name: m.Name, Deployment: m.Deployment, LastSeen: m.Seen, vouched: m.Vouched})
	}
	_ = g.Import(in)
}
