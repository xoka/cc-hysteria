package outbounds

// FORK (cc): inline protocol recognition on the client->target direction of a
// TCP connection (CC-FORK.md, patch 1).

import (
	"errors"
	"net"
	"sync"
	"sync/atomic"
)

var errCCProtocolRejected = errors.New("rejected by ACL rule on protocol bittorrent")

// ccProtocolConn wraps the connection to the target. Its Write inspects the
// first bytes the client sends before they reach the target. The target was
// dialled right away (no waiting for client bytes), so server-first protocols
// are not delayed.
//
// Only stream starts that can still become a signature (0x13, "GET ",
// "POST ") are held back, everything else is decided on the first byte and
// written through. On a signature match the rules are re-checked with
// protocol == "bittorrent": if the matching rule rejects, the connection is
// closed (Write fails, the copy ends and both sides are closed by the
// caller); otherwise the held bytes are written and the stream goes on.
//
// The type embeds net.Conn (the interface), so no ReadFrom of the dialled
// connection is promoted and io.Copy cannot bypass Write.
type ccProtocolConn struct {
	net.Conn
	rematch func(ccTorrentSignature) (cut bool)

	decided atomic.Bool // set once; afterwards Write is a plain pass-through
	mu      sync.Mutex  // guards held/cut until decided
	held    []byte      // undecided stream start, not written yet
	cut     bool        // written before decided is set
}

func newCCProtocolConn(conn net.Conn, rematch func(ccTorrentSignature) bool) *ccProtocolConn {
	return &ccProtocolConn{Conn: conn, rematch: rematch}
}

func (c *ccProtocolConn) Write(p []byte) (int, error) {
	if c.decided.Load() {
		if c.cut {
			return 0, errCCProtocolRejected
		}
		return c.Conn.Write(p)
	}
	c.mu.Lock()
	if c.decided.Load() {
		c.mu.Unlock()
		return c.Write(p)
	}
	data := p
	if len(c.held) > 0 {
		c.held = append(c.held, p...)
		data = c.held
	}
	sig, decided := ccTorrentTCPVerdict(data)
	if !decided {
		if len(c.held) == 0 {
			// The caller owns p (the copier reuses its buffer): hold a copy.
			c.held = append(make([]byte, 0, max(len(p), 64)), p...)
		}
		c.mu.Unlock()
		return len(p), nil
	}
	c.held = nil
	if sig != ccTorrentNone && c.rematch(sig) {
		c.cut = true
		c.decided.Store(true)
		c.mu.Unlock()
		_ = c.Conn.Close()
		return 0, errCCProtocolRejected
	}
	c.decided.Store(true)
	c.mu.Unlock()
	n, err := c.Conn.Write(data)
	// data = earlier held bytes + p; report only what was written of p.
	prev := len(data) - len(p)
	return min(max(n-prev, 0), len(p)), err
}

// Close writes a still undecided stream start (the client stopped before a
// decision, so it is not a signature) and closes the connection.
func (c *ccProtocolConn) Close() error {
	c.mu.Lock()
	var flush []byte
	if !c.decided.Load() {
		flush, c.held = c.held, nil
		c.decided.Store(true)
	}
	c.mu.Unlock()
	if len(flush) > 0 {
		_, _ = c.Conn.Write(flush)
	}
	return c.Conn.Close()
}
