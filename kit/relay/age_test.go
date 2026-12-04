package relay

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"testing"

	"filippo.io/age"
)

func recipientOf(t *testing.T, text string) age.Recipient {
	t.Helper()
	r, err := age.ParseHybridRecipient(text)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestACallSealedToAMemberOpensWithItsKeyAlone(t *testing.T) {
	call := ProxyCall{Method: http.MethodGet, Path: "/api/secret", From: alphaID}
	sealed, err := SealCall(testFrameKey, recipientOf(t, bravoKey.Recipient()), "r1", bravoID, call)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(sealed, []byte(ageHeader)) || bytes.Contains(sealed, []byte("/api/secret")) {
		t.Fatal("the call is not an age file, or shows its path")
	}
	got, err := OpenCall(testFrameKey, bravoKey.Age(), testSigning, "r1", bravoID, sealed)
	if err != nil || got.Path != "/api/secret" {
		t.Fatalf("bravo opened %+v, %v", got, err)
	}
	for name, own := range map[string]age.Identity{"charlie": charlieKey.Age(), "a member without an age key": nil} {
		if _, err := OpenCall(testFrameKey, own, testSigning, "r1", bravoID, sealed); !errors.Is(err, ErrSealed) {
			t.Errorf("%s opened a call sealed to bravo: %v", name, err)
		}
	}
}

func TestACallWithoutARecipientIsSealedUnderTheFrameKey(t *testing.T) {
	sealed, err := SealCall(testFrameKey, nil, "r1", bravoID, ProxyCall{Path: "/api/x"})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.HasPrefix(sealed, []byte(ageHeader)) {
		t.Fatal("a call without a recipient went out as an age file")
	}
	if _, err := OpenCall(testFrameKey, nil, testSigning, "r1", bravoID, sealed); err != nil {
		t.Fatalf("a member without an age key does not open it: %v", err)
	}
}

func TestAnAnswerSealedToTheCallerOpensForItsOwnRequestAlone(t *testing.T) {
	to := recipientOf(t, alphaKey.Recipient())
	sealed, err := SealResult(testFrameKey, to, "r1", ProxyResult{Status: http.StatusOK, Body: []byte("ok")})
	if err != nil {
		t.Fatal(err)
	}
	if res, err := OpenResult(testFrameKey, alphaKey.Age(), "r1", sealed); err != nil || string(res.Body) != "ok" {
		t.Fatalf("alpha opened %+v, %v", res, err)
	}
	if _, err := OpenResult(testFrameKey, alphaKey.Age(), "r2", sealed); !errors.Is(err, ErrSealed) {
		t.Errorf("the answer to r1 opened as the answer to r2: %v", err)
	}
	if _, err := OpenResult(testFrameKey, bravoKey.Age(), "r1", sealed); !errors.Is(err, ErrSealed) {
		t.Errorf("bravo opened an answer sealed to alpha: %v", err)
	}
}

func TestASignedCallNamesItsCallersRecipient(t *testing.T) {
	call := SignCall(testSigning, &alphaKey, "r1", bravoID, ProxyCall{Method: http.MethodGet, Path: "/x"})
	if call.ReplyTo(testSigning) == nil {
		t.Fatal("a signed call names no recipient to answer to")
	}
	forged := call
	forged.Age = charlieKey.Recipient()
	if forged.ReplyTo(testSigning) != nil {
		t.Error("a call took a recipient its key did not sign")
	}
	if (ProxyCall{Method: http.MethodGet}).ReplyTo(testSigning) != nil {
		t.Error("an unsigned call names a recipient")
	}
}

func TestRecipientsLearnWhatTheTargetSignedAlone(t *testing.T) {
	var learned []string
	r := NewRecipients(nil, func(id, _ string) { learned = append(learned, id) })
	signed := SignResult(testSigning, &bravoKey, "r1", []byte("call"), ProxyResult{Status: http.StatusOK})
	r.Learn(testSigning, charlieID, signed)
	if r.For(charlieID) != nil {
		t.Fatal("bravo's recipient was learned for charlie")
	}
	r.Learn(testSigning, bravoID, signed)
	if r.For(bravoID) == nil || len(learned) != 1 || learned[0] != bravoID {
		t.Fatalf("bravo's own recipient was not learned: %v", learned)
	}
	r.Learn(testSigning, bravoID, signed)
	if len(learned) != 1 {
		t.Error("a recipient known already was kept again")
	}
	again := NewRecipients(map[string]string{bravoID: bravoKey.Recipient(), charlieID: "not a recipient"}, nil)
	if again.For(bravoID) == nil || again.For(charlieID) != nil {
		t.Error("recipients kept before do not load as they were")
	}
}

func TestStreamsGoAsAgeFilesOnlyToAMemberThatSaysItTakesThem(t *testing.T) {
	r := NewRecipients(nil, nil)
	signed := SignResult(testSigning, &bravoKey, "r1", []byte("call"), ProxyResult{Status: http.StatusOK})
	r.Learn(testSigning, bravoID, signed)
	if r.AgeStreamTo(bravoID) == nil {
		t.Fatal("a member that takes age streams gets none")
	}
	// An answer from before age streams names the recipient alone.
	signed.Streams = ""
	r.Learn(testSigning, bravoID, signed)
	if r.AgeStreamTo(bravoID) != nil || r.For(bravoID) == nil {
		t.Error("a member that went back to an older version still gets age streams")
	}
}

func TestAMemberLearnsTheTargetsRecipientFromItsFirstAnswer(t *testing.T) {
	addr := bridgeRelayOn(t, New())
	bravo := startClient(t, addr, bridgeKey, bravoID, func(context.Context, ProxyCall) (int, []byte) {
		return http.StatusOK, []byte("hi")
	})
	alpha := startClient(t, addr, bridgeKey, alphaID, nil)
	waitFor(t, "both members on the relay", func() bool { return alpha.Connected() && bravo.Connected() })
	for i := range 2 {
		body, status, err := alpha.Proxy(context.Background(), bravoID, http.MethodGet, "/x", nil)
		if err != nil || status != http.StatusOK || string(body) != "hi" {
			t.Fatalf("call %d = %q, %d, %v", i, body, status, err)
		}
		if alpha.recipients.For(bravoID) == nil {
			t.Fatalf("alpha knows no recipient for bravo after call %d", i)
		}
	}
}

func TestACallSealedToTheGroupOpensForEveryMemberAndShowsNothing(t *testing.T) {
	call := SignCall(testSigning, &alphaKey, "r1", bravoID, ProxyCall{Method: http.MethodGet, Path: "/api/secret"})
	sealed, err := SealCall(testFrameKey, GroupRecipient(testFrameKey), "r1", bravoID, call)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(sealed, []byte(ageHeader)) || bytes.Contains(sealed, []byte("/api/secret")) {
		t.Fatal("the call is not an age file, or shows its path")
	}
	for name, own := range map[string]age.Identity{"bravo": bravoKey.Age(), "a member without an age key": nil} {
		if got, err := OpenCall(testFrameKey, own, testSigning, "r1", bravoID, sealed); err != nil || got.Path != "/api/secret" {
			t.Errorf("%s opened %+v, %v", name, got, err)
		}
	}
	other := bytes.Repeat([]byte{7}, 32)
	if _, err := OpenCall(other, bravoKey.Age(), testSigning, "r1", bravoID, sealed); !errors.Is(err, ErrSealed) {
		t.Errorf("a member of another group opened the call: %v", err)
	}
}

// A call sealed to the group binds its target only by its signature, so an
// unsigned one would open for whichever member a relay hands it to.
func TestAnUnsignedCallSealedToTheGroupDoesNotOpen(t *testing.T) {
	sealed, err := SealCall(testFrameKey, GroupRecipient(testFrameKey), "r1", bravoID, ProxyCall{Method: http.MethodGet, Path: "/"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenCall(testFrameKey, bravoKey.Age(), testSigning, "r1", bravoID, sealed); !errors.Is(err, ErrSealed) {
		t.Errorf("an unsigned call to the group opened: %v", err)
	}
}

func TestAnnouncesSayTheMemberReadsAge(t *testing.T) {
	wire, err := sealAnnounce(testFrameKey, Announce{InstanceID: bravoID, Name: "bravo"})
	if err != nil {
		t.Fatal(err)
	}
	if got := openAnnounce(testFrameKey, wire); !got.Age || got.Name != "bravo" {
		t.Errorf("the announce opened as %+v", got)
	}
	// An announce from before age carries no mark, and calls to it stay
	// under the frame key.
	old, err := SealIdentity(testFrameKey, bravoID, Identity{Name: "bravo"})
	if err != nil {
		t.Fatal(err)
	}
	if got := openAnnounce(testFrameKey, Announce{InstanceID: bravoID, Sealed: old}); got.Age {
		t.Error("an announce from before age reads as one that reads age")
	}
}

func recipientText(r age.Recipient) string {
	if h, ok := r.(*age.HybridRecipient); ok {
		return h.String()
	}
	return ""
}

func TestAFirstCallGoesToTheGroupsKeyOnlyForAMemberThatReadsAge(t *testing.T) {
	c := &Client{
		frameKey: testFrameKey, identity: &alphaKey, recipients: NewRecipients(nil, nil),
		siblings: map[string]Announce{bravoID: {InstanceID: bravoID, Age: true}, charlieID: {InstanceID: charlieID}},
	}
	if got := recipientText(c.SealTo(bravoID)); got == "" || got != recipientText(GroupRecipient(testFrameKey)) {
		t.Error("a first call to a member that reads age is not sealed to the group")
	}
	if c.SealTo(charlieID) != nil {
		t.Error("a call to a member from before age is not sealed under the frame key")
	}
	c.recipients.Learn(testSigning, bravoID, SignResult(testSigning, &bravoKey, "r1", []byte("call"), ProxyResult{Status: http.StatusOK}))
	if recipientText(c.SealTo(bravoID)) != bravoKey.Recipient() {
		t.Error("a call to a member whose recipient is known is not sealed to it")
	}
	c.identity = nil
	c.recipients = NewRecipients(nil, nil)
	if c.SealTo(bravoID) != nil {
		t.Error("an unsigned call is sealed to the group, where it would not open")
	}
}
