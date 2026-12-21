// Command fortress lets an app without Go code, such as a plugin written in
// shell, take part in a fortress: join it with the phrase, list the members,
// read their status, ask one of them to run an action, take one out, step out
// for a while and leave.
//
//	fortress join -dir DIR -app ID -name DEVICE [-relay URL|off] [-lan] [-uses a.b,c.d] [-icon logo.svg] < phrase
//	fortress members -dir DIR [-json] [-wait 5s]
//	fortress status -dir DIR [-json] [-lang de] [-wait 5s]
//	fortress act -dir DIR [-wait 5s] MEMBER ACTION [BODY]
//	fortress remove -dir DIR [-wait 5s] MEMBER
//	fortress out -dir DIR [-wait 5s]
//	fortress rejoin -dir DIR
//	fortress leave -dir DIR [-wait 5s]
//	fortress components [-json] [-lang de]
//
// MEMBER is a member's id or the id of an app with one instance in reach.
// join keeps no phrase: DIR holds the plugin's member key and the keys the
// fortress derives for itself, readable by its owner alone, which open no
// app's pairing and lead back to no phrase. Whoever takes DIR is this one
// member at most, until somebody removes it. After the phrase changes, every
// command follows on its own, as the same member, for 30 days; joining again
// with the new phrase does the same any time. remove prints the member it
// takes out as JSON and returns once the members in reach took the removal;
// DIR keeps it out on every command after. out steps out of the fortress:
// the members in reach stop listing this one, DIR keeps the membership, and
// every command but rejoin, join and leave exits with 4, steppedOut on
// standard error. rejoin comes back without the phrase, and the members list
// it again on the next command. leave tells the members in reach
// that this one left, so they drop it rather than list it as away, and
// forgets DIR. Every command but join takes part for as long as it runs,
// waits up to -wait for the members to show, and leaves. A command that finds
// this member taken out by another forgets the membership, leaves the file
// removed-here in DIR and fails until join runs again. One the members turn
// away, since a member was taken out and the phrase has not changed since,
// prints what it found and exits with 3, closedUntilNewPhrase on standard
// error, until it joins with the new phrase. components lists the programs
// the helper brings along, for the app's components card.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync/atomic"
	"text/tabwriter"
	"time"

	"github.com/junkerderprovinz/parleyport/kit/components"
	"github.com/junkerderprovinz/parleyport/kit/fortress"
	"github.com/junkerderprovinz/parleyport/kit/group"
	"github.com/junkerderprovinz/parleyport/kit/lan"
	"github.com/junkerderprovinz/parleyport/kit/member"
	"github.com/junkerderprovinz/parleyport/kit/phrase"
	"github.com/junkerderprovinz/parleyport/kit/status"
)

// settle is how long after the relay connects the members it lists are taken
// as complete, and lanRound how long the members on this network take to
// announce themselves once.
const (
	settle   = 1500 * time.Millisecond
	lanRound = 6 * time.Second
)

// errUsage is a command line that does not make sense; it exits with 2.
var errUsage = errors.New("usage")

// errRemoved is a command that found this member taken out of its fortress.
var errRemoved = errors.New("this member was taken out of the fortress; join again with the current phrase")

// errShutOut is a command the members turned away because one of them was
// taken out and the phrase has not changed since; it exits with 3.
var errShutOut = errors.New(group.ClosedUntilNewPhrase + ": the fortress takes no new member until its phrase changes; join again with the new phrase once it has")

// errSteppedOut is a command for a member that stepped out; it exits with 4.
var errSteppedOut = errors.New("steppedOut: this member stepped out of the fortress; run fortress rejoin to come back")

// removedHere is all that stays in DIR of a membership another member ended,
// so the plugin can still say so on its next run.
const removedHere = "removed-here"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	err := dispatch(ctx, args, stdin, stdout)
	switch {
	case err == nil:
		return 0
	case errors.Is(err, errUsage):
		_, _ = fmt.Fprintln(stderr, err)
		return 2
	case errors.Is(err, errShutOut):
		_, _ = fmt.Fprintln(stderr, "fortress:", err)
		return 3
	case errors.Is(err, fortress.ErrSteppedOut):
		_, _ = fmt.Fprintln(stderr, "fortress:", errSteppedOut)
		return 4
	default:
		// The fortress package already starts its errors with the command's
		// name.
		_, _ = fmt.Fprintln(stderr, "fortress:", strings.TrimPrefix(err.Error(), "fortress: "))
		return 1
	}
}

func dispatch(ctx context.Context, args []string, stdin io.Reader, stdout io.Writer) error {
	if len(args) == 0 {
		return fmt.Errorf("%w: fortress join|members|status|act|remove|out|rejoin|leave -dir DIR, or fortress components", errUsage)
	}
	verb, args := args[0], args[1:]
	fs := flag.NewFlagSet(verb, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	dir := fs.String("dir", "", "the directory that keeps the membership")
	wait := fs.Duration("wait", 5*time.Second, "how long to wait for the members")
	asJSON := fs.Bool("json", false, "print JSON")
	lang := fs.String("lang", "", "the language of the status texts")
	app := fs.String("app", "", "the id of the app this joins for")
	name := fs.String("name", "", "the device it runs on")
	relayURL := fs.String("relay", "", `the relay: empty for the project's, a URL, or "off"`)
	useLAN := fs.Bool("lan", false, "find members on this network too")
	uses := fs.String("uses", "", "the actions it calls at others, comma separated")
	icon := fs.String("icon", "", "the app's logo, an SVG file the members show")
	if err := fs.Parse(args); err != nil {
		return fmt.Errorf("%w: %v", errUsage, err)
	}
	if verb == "components" {
		return listComponents(stdout, *lang, *asJSON)
	}
	if *dir == "" {
		return fmt.Errorf("%w: %s needs -dir", errUsage, verb)
	}
	rest := fs.Args()
	switch verb {
	case "join":
		if *app == "" || *name == "" {
			return fmt.Errorf("%w: join needs -app and -name", errUsage)
		}
		var list []string
		if *uses != "" {
			list = strings.Split(*uses, ",")
		}
		m := fortress.Membership{App: *app, Device: *name, Relay: *relayURL, LAN: *useLAN, Uses: list}
		if *icon != "" {
			svg, err := os.ReadFile(*icon) //nolint:gosec // G304: the operator names the logo
			if err != nil {
				return err
			}
			if m.Icon, err = status.IconFromSVG(svg); err != nil {
				return err
			}
		}
		return join(*dir, m, stdin)
	case "members":
		return withFortress(ctx, *dir, *wait, func(f *fortress.Fortress) error { return members(f, stdout, *asJSON) })
	case "status":
		return withFortress(ctx, *dir, *wait, func(f *fortress.Fortress) error { return statuses(ctx, f, stdout, *lang, *asJSON) })
	case "act":
		if len(rest) < 2 || len(rest) > 3 {
			return fmt.Errorf("%w: act MEMBER ACTION [BODY]", errUsage)
		}
		var body []byte
		if len(rest) == 3 {
			body = []byte(rest[2])
		}
		return withFortress(ctx, *dir, *wait, func(f *fortress.Fortress) error { return act(ctx, f, stdout, rest[0], rest[1], body) })
	case "remove":
		if len(rest) != 1 {
			return fmt.Errorf("%w: remove MEMBER", errUsage)
		}
		return withFortress(ctx, *dir, *wait, func(f *fortress.Fortress) error { return remove(f, stdout, rest[0]) })
	case "out":
		return withFortress(ctx, *dir, *wait, func(f *fortress.Fortress) error { return f.StepOut() })
	case "rejoin":
		return rejoin(*dir)
	case "leave":
		// A member that stepped out comes back for the members in reach to
		// hear it leave.
		if err := rejoin(*dir); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		err := withFortress(ctx, *dir, *wait, func(f *fortress.Fortress) error {
			f.Leave()
			return nil
		})
		return errors.Join(err, os.RemoveAll(*dir))
	}
	return fmt.Errorf("%w: unknown command %q", errUsage, verb)
}

func listComponents(w io.Writer, lang string, asJSON bool) error {
	list := components.List()
	if asJSON {
		return json.NewEncoder(w).Encode(list)
	}
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	for _, c := range list {
		hint := c.Hint[lang]
		if hint == "" {
			hint = c.Hint["en"]
		}
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", c.Name, c.Version, c.License, hint)
	}
	return tw.Flush()
}

func join(dir string, m fortress.Membership, stdin io.Reader) error {
	line, err := bufio.NewReader(stdin).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	secret, err := phrase.Decode(line)
	if err != nil {
		return err
	}
	defer clear(secret)
	if err := fortress.Join(dir, secret, m); err != nil {
		return err
	}
	if err := os.Remove(filepath.Join(dir, removedHere)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// rejoin takes the member kept in dir back into the fortress it stepped out
// of.
func rejoin(dir string) error {
	cfg, err := fortress.Load(dir)
	if err != nil {
		return err
	}
	if cfg.LAN != nil {
		_ = cfg.LAN.Close()
	}
	return fortress.Rejoin(cfg.Store)
}

// withFortress joins the fortress kept in dir, waits for its members and runs
// do. When the phrase changed since the last run, it follows first. A member
// that hears it was taken out forgets the membership and leaves removedHere.
func withFortress(ctx context.Context, dir string, wait time.Duration, do func(*fortress.Fortress) error) error {
	var removed atomic.Bool
	f, leave, err := openDir(ctx, dir, wait, &removed)
	if err != nil {
		return err
	}
	// A member out of reach is asked for the new keys again on the next run,
	// and do says what the old phrase still reaches.
	if moved, _ := fortress.Follow(ctx, dir, f); moved && !removed.Load() {
		if err := errors.Join(f.Close(), leave()); err != nil {
			return err
		}
		if f, leave, err = openDir(ctx, dir, wait, &removed); err != nil {
			return err
		}
	}
	err = do(f)
	shut := f.ShutOut()
	err = errors.Join(err, f.Close(), leave())
	if removed.Load() {
		return errors.Join(forget(dir), errRemoved)
	}
	if err == nil && shut {
		return errShutOut
	}
	return err
}

func forget(dir string) error {
	if err := os.RemoveAll(dir); err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, removedHere), nil, 0o600)
}

// openDir joins the fortress kept in dir and waits for its members. leave
// closes what it started besides the fortress.
func openDir(ctx context.Context, dir string, wait time.Duration, removed *atomic.Bool) (f *fortress.Fortress, leave func() error, err error) {
	cfg, err := fortress.Load(dir)
	if errors.Is(err, fs.ErrNotExist) {
		if _, gone := os.Stat(filepath.Join(dir, removedHere)); gone == nil {
			return nil, nil, errRemoved
		}
		return nil, nil, fmt.Errorf("%s holds no fortress yet; run fortress join first", dir)
	}
	if err != nil {
		return nil, nil, err
	}
	cfg.OnRemoved = func() { removed.Store(true) }
	leave = func() error { return nil }
	var ln net.Listener
	if cfg.LAN != nil {
		if ln, err = listenDirect(); err != nil {
			return nil, nil, err
		}
		if ln != nil {
			cfg.Self.DirectURL = "http://" + ln.Addr().String()
		}
		cfg.LAN.Start()
		leave = cfg.LAN.Close
	}
	if f, err = fortress.Open(cfg); err != nil {
		if ln != nil {
			_ = ln.Close()
		}
		return nil, nil, errors.Join(err, leave())
	}
	if ln != nil {
		srv := group.ServeDirect(ln, f.DirectHandler())
		leave = func() error { return errors.Join(srv.Close(), cfg.LAN.Close()) }
	}
	settled(ctx, f, cfg.Relay != group.RelayOff, cfg.LAN != nil, wait)
	return f, leave, nil
}

// listenDirect opens the port the members call this one on while a command
// runs, on the address it announces on this network and no other. The OS
// picks the port, since the announce carries it. A host without an IPv4
// address gets none and reaches the members through the relay alone.
func listenDirect() (net.Listener, error) {
	ip := lan.LocalIPv4()
	if ip == "" {
		return nil, nil
	}
	return net.Listen("tcp4", net.JoinHostPort(ip, "0"))
}

// settled waits until the relay lists the members, the network has had its
// round, and every instance in reach said what it is, or until wait ran out.
func settled(ctx context.Context, f *fortress.Fortress, relayed, onLAN bool, wait time.Duration) {
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	start := time.Now()
	var connected time.Time
	for {
		now := time.Now()
		if relayed && f.RelayConnected() && connected.IsZero() {
			connected = now
		}
		heard := !onLAN || now.Sub(start) >= lanRound || allInReach(f)
		if (!relayed || !connected.IsZero() && now.Sub(connected) >= settle) && heard && described(f) {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// allInReach reports whether every instance the fortress knows is in reach,
// and it knows one.
func allInReach(f *fortress.Fortress) bool {
	known := false
	for _, m := range f.Members() {
		if m.Kind != member.KindInstance {
			continue
		}
		if !m.Online() {
			return false
		}
		known = true
	}
	return known
}

func described(f *fortress.Fortress) bool {
	for _, m := range f.Members() {
		if m.Kind == member.KindInstance && m.Online() && m.App.ID == "" {
			return false
		}
	}
	return true
}

type memberOut struct {
	ID         string       `json:"id"`
	Kind       member.Kind  `json:"kind"`
	App        fortress.App `json:"app"`
	Device     string       `json:"device"`
	Deployment string       `json:"deployment,omitempty"`
	State      group.State  `json:"state"`
	Online     bool         `json:"online"`
	Direct     bool         `json:"direct"`
	LastSeen   time.Time    `json:"lastSeen,omitzero"`
	Actions    []string     `json:"actions"`
}

func outOf(m fortress.Member) memberOut {
	actions := m.Actions
	if actions == nil {
		actions = []string{}
	}
	return memberOut{ID: m.ID, Kind: m.Kind, App: m.App, Device: m.Device, Deployment: m.Deployment, State: m.State,
		Online: m.Online(), Direct: m.Direct, LastSeen: m.LastSeen, Actions: actions}
}

func members(f *fortress.Fortress, w io.Writer, asJSON bool) error {
	out := []memberOut{}
	for _, m := range f.Members() {
		out = append(out, outOf(m))
	}
	if asJSON {
		return json.NewEncoder(w).Encode(out)
	}
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "ID\tAPP\tVERSION\tDEVICE\tSTATE\tONLINE")
	for _, m := range out {
		state := string(m.State)
		if state == "" {
			state = "unknown"
		}
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%t\n", m.ID, m.App.ID, m.App.Version, m.Device, state, m.Online)
	}
	return tw.Flush()
}

type statusOut struct {
	memberOut
	Report *status.Report `json:"report,omitempty"`
	Error  string         `json:"error,omitempty"`
}

// statuses reads the status of every instance in reach.
func statuses(ctx context.Context, f *fortress.Fortress, w io.Writer, lang string, asJSON bool) error {
	out := []statusOut{}
	for _, m := range f.Members() {
		if m.Kind != member.KindInstance || !m.Online() {
			continue
		}
		s := statusOut{memberOut: outOf(m)}
		cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		r, err := f.Status(cctx, m.ID, lang)
		cancel()
		if err != nil {
			s.Error = err.Error()
		} else {
			s.Report = &r
		}
		out = append(out, s)
	}
	if asJSON {
		return json.NewEncoder(w).Encode(out)
	}
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "APP\tDEVICE\tSTATE\tNEEDS YOU\tWORK")
	for _, s := range out {
		if s.Report == nil {
			_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t\t\n", s.App.ID, s.Device, s.Error)
			continue
		}
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%d\n", s.App.ID, s.Device, s.Report.State, len(s.Report.NeedsYou), len(s.Report.Work))
	}
	return tw.Flush()
}

// act runs action at the member target names and prints its answer.
func act(ctx context.Context, f *fortress.Fortress, w io.Writer, target, action string, body []byte) error {
	m, err := resolve(f, target)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	out, err := f.Act(ctx, m.ID, action, body)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(w, string(out))
	return err
}

// remove takes the member target names out of the fortress and prints it.
// An app name will do only while the fortress knows a single member of it,
// away or not, since taking out the wrong one cannot be undone. Closing the
// fortress afterwards waits until the members in reach heard it.
func remove(f *fortress.Fortress, w io.Writer, target string) error {
	var found []fortress.Member
	for _, m := range f.Members() {
		if m.ID == target || m.App.ID == target {
			found = append(found, m)
		}
	}
	switch {
	case len(found) == 0:
		return fmt.Errorf("no member %s is known", target)
	case len(found) > 1:
		return fmt.Errorf("the fortress knows %d members of %s; name one by its id", len(found), target)
	}
	m := found[0]
	if err := f.Remove(m.ID); err != nil {
		return err
	}
	return json.NewEncoder(w).Encode(outOf(m))
}

// resolve finds the member target names: its id, or an app with exactly one
// instance in reach.
func resolve(f *fortress.Fortress, target string) (fortress.Member, error) {
	var found []fortress.Member
	for _, m := range f.Members() {
		if m.ID == target {
			return m, nil
		}
		if m.App.ID == target && m.Online() {
			found = append(found, m)
		}
	}
	switch len(found) {
	case 0:
		return fortress.Member{}, fmt.Errorf("no member %s is in reach", target)
	case 1:
		return found[0], nil
	}
	return fortress.Member{}, fmt.Errorf("%s runs on %d instances in reach; name one by its id", target, len(found))
}
