package group

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/junkerderprovinz/parleyport/kit/relay"
)

var ageMagic = []byte("age-encryption.org/v1")

// sniffing is a proxy in front of a member that hands everything on as it
// comes, 1xx answers included, and records whether a stream or an upload body
// carried an age file.
func sniffing(t *testing.T, saw *atomic.Bool) func(string) string {
	return func(target string) string {
		u, err := url.Parse(target)
		if err != nil {
			t.Fatal(err)
		}
		proxy := &httputil.ReverseProxy{
			Rewrite: func(pr *httputil.ProxyRequest) {
				pr.SetURL(u)
				if pr.Out.Header.Get("Content-Type") == uploadType {
					pr.Out.Body = &recording{ReadCloser: pr.Out.Body, saw: saw}
				}
			},
			ModifyResponse: func(r *http.Response) error {
				if r.Header.Get("Content-Type") == streamType {
					r.Body = &recording{ReadCloser: r.Body, saw: saw}
				}
				return nil
			},
		}
		srv := httptest.NewServer(proxy)
		t.Cleanup(srv.Close)
		return srv.URL
	}
}

type recording struct {
	io.ReadCloser
	mu   sync.Mutex
	seen []byte
	saw  *atomic.Bool
}

func (r *recording) Read(p []byte) (int, error) {
	n, err := r.ReadCloser.Read(p)
	r.mu.Lock()
	if len(r.seen) < 64<<10 {
		r.seen = append(r.seen, p[:n]...)
	}
	if bytes.Contains(r.seen, ageMagic) {
		r.saw.Store(true)
	}
	r.mu.Unlock()
	return n, err
}

func TestAStreamComesAsAnAgeFileToAMemberThatAsks(t *testing.T) {
	var saw atomic.Bool
	a, b, _ := streamingPair(t, sniffing(t, &saw))
	const size = 1<<20 + 3
	status, got, err := stream(t, a, b, "/backup/"+strconv.Itoa(size))
	if err != nil || status != http.StatusOK || !bytes.Equal(got, backupOf(size)) {
		t.Fatalf("a stream of %d bytes = %d, %d bytes, %v", size, status, len(got), err)
	}
	if !saw.Load() {
		t.Error("the stream did not come as an age file")
	}
}

// A caller from before age streams asks for none and gets the stream in
// pieces sealed under the key in its head, as it always did.
func TestAStreamComesInSealedPiecesToAMemberThatDoesNotAsk(t *testing.T) {
	var saw atomic.Bool
	a, b, _ := streamingPair(t, sniffing(t, &saw))
	urls, _ := a.g.routesTo(b.id)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	const size = 1<<20 + 3
	status, body, err := a.g.streamFrom(ctx, urls[0], b.id, relay.ProxyCall{Method: http.MethodGet, Path: streamPrefix + "/backup/" + strconv.Itoa(size)}, a.g.streamer)
	if err != nil || status != http.StatusOK {
		t.Fatalf("a stream without the ask = %d, %v", status, err)
	}
	defer func() { _ = body.Close() }()
	got, err := io.ReadAll(body)
	if err != nil || !bytes.Equal(got, backupOf(size)) {
		t.Fatalf("read %d bytes, %v", len(got), err)
	}
	if saw.Load() {
		t.Error("a caller that did not ask got an age file")
	}
}

func TestAnUploadGoesAsAnAgeFileToAMemberThatTakesOne(t *testing.T) {
	var saw atomic.Bool
	a, b, k := uploadingPair(t, sniffing(t, &saw))
	const size = 1<<20 + 5
	data := backupOf(size)
	if status, _, err := upload(t, a, b, "/restore", bytes.NewReader(data), size); err != nil || status != http.StatusOK {
		t.Fatalf("an upload = %d, %v", status, err)
	}
	if kept, _ := k.state(); len(kept) != 1 || !bytes.Equal(kept[0], data) {
		t.Fatalf("bravo kept %d uploads", len(kept))
	}
	if !saw.Load() {
		t.Error("the upload did not go as an age file")
	}
}

// Before alpha knows bravo's age recipient it cannot seal to bravo alone, so
// the upload goes in pieces, which every member reads.
func TestAnUploadToAMemberWithoutAKnownRecipientGoesInSealedPieces(t *testing.T) {
	var saw atomic.Bool
	a, b, k := uploadingPair(t, sniffing(t, &saw))
	urls, _ := a.g.routesTo(b.id)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	const size = 1<<20 + 5
	data := backupOf(size)
	status, _, err := a.g.uploadTo(ctx, urls[0], b.id, "/restore", nil, bytes.NewReader(data), size, a.g.uploader)
	if err != nil || status != http.StatusOK {
		t.Fatalf("an upload in pieces = %d, %v", status, err)
	}
	if kept, _ := k.state(); len(kept) != 1 || !bytes.Equal(kept[0], data) {
		t.Fatalf("bravo kept %d uploads", len(kept))
	}
	if saw.Load() {
		t.Error("the upload went as an age file without a recipient")
	}
}
