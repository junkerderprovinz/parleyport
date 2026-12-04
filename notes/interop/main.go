// Command interop writes test/vectors.json: keys, seals and signatures made by
// the ParleyPort kit, which the TypeScript side has to open and reproduce.
// "interop member <relay>" joins the test group on a relay as a Go member that
// echoes every call, for the live test.
package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"os/signal"

	"filippo.io/age"
	"github.com/junkerderprovinz/parleyport/kit/keys"
	"github.com/junkerderprovinz/parleyport/kit/member"
	"github.com/junkerderprovinz/parleyport/kit/phrase"
	"github.com/junkerderprovinz/parleyport/kit/relay"
)

var b64 = base64.StdEncoding.EncodeToString

func main() {
	run := vectors
	if len(os.Args) == 3 && os.Args[1] == "member" {
		run = func() error { return echoMember(os.Args[2]) }
	}
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

const domain = "interop"

func vectors() error {
	seed := bytes.Repeat([]byte{7}, 32)
	secret := bytes.Repeat([]byte{9}, 16)
	target := "f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0"
	d := keys.Domain(domain)
	set := d.Keys(secret)
	sg := d.Signing()
	id, err := member.FromSeed(member.KindInstance, seed)
	if err != nil {
		return err
	}
	words, err := phrase.Encode(secret)
	if err != nil {
		return err
	}
	sealedID, err := relay.SealIdentity(set.Frame, id.ID(), relay.Identity{Name: "Gerät A", Deployment: "desktop", Age: true})
	if err != nil {
		return err
	}
	call := relay.ProxyCall{Method: "GET", Path: "/sync/changes?since=3", Body: []byte("körper"), Sent: 1700000000}
	frameCall, err := relay.SealSignedCall(set.Frame, nil, sg, &id, "req-frame", target, call)
	if err != nil {
		return err
	}
	own, err := age.ParseHybridRecipient(id.Recipient())
	if err != nil {
		return err
	}
	ageCall, err := relay.SealSignedCall(set.Frame, own, sg, &id, "req-age", id.ID(), call)
	if err != nil {
		return err
	}
	groupCall, err := relay.SealSignedCall(set.Frame, relay.GroupRecipient(set.Frame), sg, &id, "req-group", id.ID(), call)
	if err != nil {
		return err
	}
	result := relay.SignResult(sg, &id, "req-frame", frameCall, relay.ProxyResult{Status: 200, Body: []byte(`{"ok":true}`)})
	frameResult, err := relay.SealResult(set.Frame, nil, "req-frame", result)
	if err != nil {
		return err
	}
	ageResult, err := relay.SealResult(set.Frame, own, "req-frame", result)
	if err != nil {
		return err
	}
	out := map[string]any{
		"domain": domain, "seed": b64(seed), "secret": b64(secret), "words": words, "target": target,
		"groupKey": set.Group, "frameKey": b64(set.Frame),
		"id": id.ID(), "public": b64(id.Public()), "recipient": id.Recipient(),
		"groupRecipient": fmt.Sprint(relay.GroupRecipient(set.Frame)),
		"sealedIdentity": b64(sealedID),
		"frameCall":      b64(frameCall), "ageCall": b64(ageCall), "groupCall": b64(groupCall),
		"frameResult": b64(frameResult), "ageResult": b64(ageResult),
		"helloMessage": b64(member.HelloMessage(set.Group, "relay.example.org", id.ID(), member.KindInstance, []byte("challenge"))),
	}
	b, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile("../test/vectors.json", append(b, '\n'), 0o644)
}

func echoMember(relayURL string) error {
	d := keys.Domain(domain)
	set := d.Keys(bytes.Repeat([]byte{9}, 16))
	id, err := member.FromSeed(member.KindInstance, bytes.Repeat([]byte{5}, 32))
	if err != nil {
		return err
	}
	c, err := relay.NewClient(relay.ClientOptions{
		URL: relayURL, Key: set.Group, FrameKey: set.Frame, Signing: d.Signing(), Identity: &id,
		Self: relay.Announce{Name: "Go member", Deployment: "container"},
		Serve: func(_ context.Context, call relay.ProxyCall) (int, []byte) {
			return 200, append([]byte("go:"+call.From+":"), call.Body...)
		},
	})
	if err != nil {
		return err
	}
	c.Start()
	defer func() { _ = c.Close() }()
	fmt.Println(id.ID())
	stop, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	<-stop.Done()
	return nil
}
