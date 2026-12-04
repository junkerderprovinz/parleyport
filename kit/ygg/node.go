// Package ygg runs an Yggdrasil node inside the process, with a TCP/IP stack
// of its own, so members reach each other over Yggdrasil without a system
// service, a TUN device or administrator rights.
//
// A node has no peers of its own choosing: the group hands it every link as
// a connection it opened and authenticated itself, to the relay or to another
// member, and names the key at the other end. Everything that crosses a link
// is end-to-end encrypted by Yggdrasil, and the group seals and signs its calls
// on top as on every other route.
package ygg

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"

	"github.com/junkerderprovinz/yggdrasil-go/src/address"
	"github.com/junkerderprovinz/yggdrasil-go/src/config"
	"github.com/junkerderprovinz/yggdrasil-go/src/core"
	"github.com/junkerderprovinz/yggstack/src/netstack"
)

// queueSize is how much may wait for one peer before Yggdrasil drops
// packets. With the 64 KiB packets of the overlay MTU, its own limit of
// 128 KiB holds two of them, and TCP recovers badly from what it then drops.
const queueSize = 4 << 20

// ErrNoLink is the error for a dial on a node that has no link at all, which
// fails at once instead of waiting for a path that cannot come.
var ErrNoLink = errors.New("ygg: the node has no link")

// Node is one Yggdrasil node with its own TCP/IP stack.
type Node struct {
	core  *core.Core
	stack *netstack.YggdrasilNetstack
	addr  netip.Addr
	links atomic.Int32

	mu     sync.Mutex
	conns  map[net.Conn]struct{}
	closed bool
	once   sync.Once
}

// New starts a node under key. It has no links until HandleConn gives it one.
func New(key ed25519.PrivateKey) (*Node, error) {
	cfg := &config.NodeConfig{PrivateKey: config.KeyBytes(key)}
	if err := cfg.GenerateSelfSignedCertificate(); err != nil {
		return nil, fmt.Errorf("ygg: certificate: %w", err)
	}
	c, err := core.New(cfg.Certificate, nil, core.PeerQueueSize(queueSize))
	if err != nil {
		return nil, fmt.Errorf("ygg: start the node: %w", err)
	}
	s, err := netstack.CreateYggdrasilNetstack(c)
	if err != nil {
		c.Stop()
		return nil, fmt.Errorf("ygg: start the network stack: %w", err)
	}
	addr, _ := netip.AddrFromSlice(c.Address())
	return &Node{core: c, stack: s, addr: addr, conns: map[net.Conn]struct{}{}}, nil
}

// Owns reports whether addr lies in Yggdrasil's address range, 200::/7.
func Owns(addr netip.Addr) bool {
	return addr.Is6() && addr.As16()[0]&0xfe == 0x02
}

// AddressFor is the address of the node holding key.
func AddressFor(key ed25519.PublicKey) netip.Addr {
	a := address.AddrForKey(key)
	if a == nil {
		return netip.Addr{}
	}
	return netip.AddrFrom16(*a)
}

// Address is the node's own address, made from its key.
func (n *Node) Address() netip.Addr { return n.addr }

// PublicKey is the key the node goes by.
func (n *Node) PublicKey() ed25519.PublicKey { return n.core.PublicKey() }

// Links is how many links the node runs.
func (n *Node) Links() int { return int(n.links.Load()) }

// HandleConn runs a link to the node holding peer over conn until either side
// ends it or the node closes. Whoever opened conn has to know that peer is at
// the other end: Yggdrasil takes the key on trust here, and a wrong one only
// keeps the link from carrying anything.
func (n *Node) HandleConn(conn net.Conn, peer ed25519.PublicKey) error {
	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		_ = conn.Close()
		return net.ErrClosed
	}
	n.conns[conn] = struct{}{}
	n.mu.Unlock()
	n.links.Add(1)
	defer func() {
		n.links.Add(-1)
		n.mu.Lock()
		delete(n.conns, conn)
		n.mu.Unlock()
		_ = conn.Close()
	}()
	return n.core.HandleConn(peer, conn, 0)
}

// DialContext opens a TCP connection to an address on Yggdrasil.
func (n *Node) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if network != "tcp" && network != "tcp6" {
		return nil, fmt.Errorf("ygg: %s is not supported", network)
	}
	if n.Links() == 0 {
		return nil, ErrNoLink
	}
	return n.stack.DialContext(ctx, "tcp", address)
}

// Listen takes TCP connections to the node's address on port.
func (n *Node) Listen(port int) (net.Listener, error) {
	l, err := n.stack.ListenTCP(&net.TCPAddr{IP: n.addr.AsSlice(), Port: port})
	if err != nil {
		return nil, fmt.Errorf("ygg: listen on port %d: %w", port, err)
	}
	return l, nil
}

// Close ends every link and connection and stops the node.
func (n *Node) Close() error {
	n.once.Do(func() {
		n.mu.Lock()
		n.closed = true
		for c := range n.conns {
			_ = c.Close()
		}
		n.mu.Unlock()
		n.stack.Close()
		n.core.Stop()
	})
	return nil
}
