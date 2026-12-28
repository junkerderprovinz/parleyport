package group

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash"
	"io"
	"net/http"
	"time"

	"filippo.io/age"
)

// A stream or an upload between two members that both take age files goes
// as one age file to the receiver's recipient instead of in pieces under a
// key in its head, so that the phrase alone never opens it. The file holds
// the body, exactly as long as the head says, followed by the end the sender
// signs. age itself tells a file cut short from a whole one.

const formatAge = "age"

// streamAsk is the body of a stream call from a member that takes the stream
// as an age file. Members from before age streams ignore it.
type streamAsk struct {
	Format string `json:"format,omitempty"`
}

// writeAgeEnd writes the end the sender signs into the age file and closes
// it, which makes the file whole.
func writeAgeEnd(w io.WriteCloser, end streamEnd) error {
	b, _ := json.Marshal(end)
	if _, err := w.Write(b); err != nil {
		return err
	}
	return w.Close()
}

// ageReader opens a stream or an upload sent as an age file.
type ageReader struct {
	body   io.ReadCloser
	src    io.Reader
	cancel context.CancelFunc
	own    age.Identity
	plain  io.Reader
	length int64
	got    int64
	sum    hash.Hash
	verify func(end, sig []byte) bool
	err    error
}

func (r *ageReader) Read(p []byte) (int, error) {
	if r.err != nil {
		return 0, r.err
	}
	if r.plain == nil {
		// age reads the file's header here, which comes only once the
		// sender has something to send.
		plain, err := age.Decrypt(r.src, r.own)
		if err != nil {
			r.err = fmt.Errorf("%w: it does not open", ErrStreamBroken)
			return 0, r.err
		}
		r.plain = plain
	}
	if r.got < r.length {
		n, err := r.plain.Read(p[:min(int64(len(p)), r.length-r.got)])
		r.got += int64(n)
		r.sum.Write(p[:n])
		if err != nil {
			r.err = fmt.Errorf("%w: it ended after %d of %d bytes", ErrStreamBroken, r.got, r.length)
		}
		if n > 0 {
			return n, nil
		}
		return 0, r.err
	}
	r.err = r.end()
	return 0, r.err
}

func (r *ageReader) end() error {
	raw, err := io.ReadAll(io.LimitReader(r.plain, maxHeadBytes+1))
	var end streamEnd
	sum := r.sum.Sum(nil)
	switch {
	case err != nil:
		return fmt.Errorf("%w: it was cut short", ErrStreamBroken)
	case len(raw) > maxHeadBytes || json.Unmarshal(raw, &end) != nil:
		return fmt.Errorf("%w: its end is unreadable", ErrStreamBroken)
	case end.Length != r.length:
		return fmt.Errorf("%w: it ended after %d of %d bytes", ErrStreamBroken, r.got, r.length)
	case end.SHA256 != hex.EncodeToString(sum):
		return fmt.Errorf("%w: its SHA-256 does not match what arrived", ErrStreamBroken)
	case !r.verify(endBody(r.length, sum), end.Sig):
		return fmt.Errorf("%w: its end is not signed by the member", ErrStreamBroken)
	}
	return io.EOF
}

func (r *ageReader) Close() error {
	r.cancel()
	return r.body.Close()
}

// waiting calls wait before every read of r, so a connection gets time for
// what comes next, and reads nothing once wait fails.
type waiting struct {
	r    io.Reader
	wait func() error
}

func (w waiting) Read(p []byte) (int, error) {
	if err := w.wait(); err != nil {
		return 0, err
	}
	return w.r.Read(p)
}

// timedWriter gives every write to an answer streamWriteTimeout to go out,
// and writes nothing once ctx is done.
type timedWriter struct {
	ctx context.Context
	w   io.Writer
	rc  *http.ResponseController
}

func (t timedWriter) Write(p []byte) (int, error) {
	if err := t.ctx.Err(); err != nil {
		return 0, err
	}
	_ = t.rc.SetWriteDeadline(time.Now().Add(streamWriteTimeout))
	return t.w.Write(p)
}
