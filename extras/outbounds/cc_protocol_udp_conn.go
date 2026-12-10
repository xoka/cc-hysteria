package outbounds

// FORK (cc): per-datagram ACL decisions for UDP flows whose rules use the
// protocol or auth.tags env fields (CC-FORK.md, patches 1 and 2).

import (
	"github.com/apernet/hysteria/core/v2/server"
	"github.com/apernet/hysteria/extras/v2/outbounds/acl"
)

// ccUDPMaxDests bounds the per-flow destination states (same as the session
// ACL cache of core/server).
const ccUDPMaxDests = 256

// ccUDPConn is the UDP connection of one session when UDP decisions can change
// during the flow. The session caches CheckUDP per destination for its whole
// lifetime, so the engine's CheckUDP passes everything and the decision is
// made here, per datagram, from a per-destination state that is re-checked
// when the tag store changes or a tag of the user expires. On top of that each
// datagram is matched against the BitTorrent signatures; on a match the rules
// are re-checked with protocol == "bittorrent" for that destination.
//
// A dropped datagram is reported as written (len(b), nil): an error would
// make the session discard the rest of a batch of held datagrams, and it never
// closes the session either way.
//
// WriteTo is only called by the session's feed loop (one goroutine), so the
// state needs no lock. ReadFrom and Close go straight to the connection.
type ccUDPConn struct {
	UDPConn
	engine *aclEngine
	info   *server.RequestInfo

	last  *ccUDPDest
	dests map[ccUDPDestKey]*ccUDPDest
}

type ccUDPDestKey struct {
	host string
	port uint16
}

type ccUDPDest struct {
	key       ccUDPDestKey
	resolve   *ResolveInfo // resolved once per destination, like the session does
	resolved  bool
	evaluated bool
	gen       uint64 // tag store generation the decision was taken with
	recheckAt int64  // unix time from which a tag of the user expires
	drop      bool

	btChecked bool // the protocol re-match below is valid
	btDrop    bool
	btRule    *ccRuleTarget
}

// newCCUDPConn wraps conn, the connection dialled for first (as received),
// whose decision (pass) was taken with (gen, recheckAt).
func newCCUDPConn(engine *aclEngine, conn UDPConn, first *AddrEx, gen uint64, recheckAt int64) *ccUDPConn {
	c := &ccUDPConn{
		UDPConn: conn,
		engine:  engine,
		info:    first.Info,
		dests:   make(map[ccUDPDestKey]*ccUDPDest, 4),
	}
	d := &ccUDPDest{
		key:       ccUDPDestKey{first.Host, first.Port},
		resolve:   first.ResolveInfo,
		resolved:  true,
		evaluated: true,
		gen:       gen,
		recheckAt: recheckAt,
	}
	c.dests[d.key] = d
	c.last = d
	return c
}

func (c *ccUDPConn) WriteTo(b []byte, addr *AddrEx) (int, error) {
	d := c.dest(addr)
	cc := c.engine.cc
	if !d.evaluated || !cc.tagsValid(d.gen, d.recheckAt) {
		c.evaluate(d)
	}
	if d.drop {
		return len(b), nil
	}
	if cc.usage.Protocol {
		if sig := ccTorrentDatagramKind(b, addr.Port); sig != ccTorrentNone && c.protocolDrop(d, sig) {
			return len(b), nil
		}
	}
	return c.UDPConn.WriteTo(b, addr)
}

// dest returns the state of a destination, creating it if needed.
func (c *ccUDPConn) dest(addr *AddrEx) *ccUDPDest {
	if l := c.last; l != nil && l.key.port == addr.Port && l.key.host == addr.Host {
		return l
	}
	key := ccUDPDestKey{addr.Host, addr.Port}
	d, ok := c.dests[key]
	if !ok {
		if len(c.dests) >= ccUDPMaxDests {
			for k := range c.dests {
				delete(c.dests, k)
				break
			}
		}
		d = &ccUDPDest{key: key}
		c.dests[key] = d
	}
	c.last = d
	return d
}

// request returns a fresh request for d as received (with the session's
// info), resolving a domain destination once.
func (c *ccUDPConn) request(d *ccUDPDest) *AddrEx {
	a := &AddrEx{Host: d.key.host, Port: d.key.port, Info: c.info}
	if !d.resolved {
		d.resolved = true
		if !tryParseIP(a) && c.engine.cc.resolveUDP != nil {
			c.engine.cc.resolveUDP(a)
		}
		d.resolve = a.ResolveInfo
	}
	a.ResolveInfo = d.resolve
	return a
}

// evaluate takes the decision for d as the engine's CheckUDP would upstream:
// the matched outbound, then its CheckUDP.
func (c *ccUDPConn) evaluate(d *ccUDPDest) {
	cc := c.engine.cc
	gen, recheckAt := cc.tagCheck(c.authID()) // before the decision, see acl.UserTags.Check
	orig := c.request(d)
	r := *orig
	ob, t := c.engine.ccHandle(&r, acl.ProtocolUDP, "")
	cc.fire(t, orig, "udp", "")
	_, rejected := ob.(*aclRejectOutbound)
	d.drop = rejected || ob.CheckUDP(&r) != nil
	d.gen, d.recheckAt, d.evaluated = gen, recheckAt, true
	d.btChecked, d.btDrop, d.btRule = false, false, nil
}

// protocolDrop handles a datagram recognised as BitTorrent: the rules are
// re-checked once per destination state, the matched rule's webhook is fired
// for every such datagram (subject to its de-duplication).
func (c *ccUDPConn) protocolDrop(d *ccUDPDest, sig ccTorrentSignature) bool {
	cc := c.engine.cc
	if !d.btChecked {
		orig := c.request(d)
		d.btRule, d.btDrop = c.engine.rematch(orig, acl.ProtocolUDP, ccProtocolBitTorrent)
		d.btChecked = true
		cc.report(orig, "udp", sig, d.btRule, d.btDrop)
	}
	// Checked here first so that a de-duplicated event costs no allocation.
	if r := d.btRule; r != nil && r.Webhook != nil && !r.Webhook.suppressed(c.authID()) {
		cc.fire(r, c.request(d), "udp", ccProtocolBitTorrent)
	}
	return d.btDrop
}

func (c *ccUDPConn) authID() string {
	if c.info == nil {
		return ""
	}
	return c.info.AuthID
}
