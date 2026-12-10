package server

// FORK (cc): the glue between the upstream request handlers and the cc fork
// checks (CC-FORK.md, patches 1 and 2). The upstream functions only call these.

import (
	"errors"
	"io"
	"net"

	"github.com/apernet/hysteria/core/v2/internal/protocol"
)

var errCCPortRestricted = errors.New("destination port not allowed for this user")

// ccRejectTCP enforces the port restriction on a TCP request, before the hook
// and before dialing, so a failed TCP response can always be sent. Returns true
// if the request was rejected (response written, stream closed, error logged).
func (h *h3sHandler) ccRejectTCP(stream HyStream, reqAddr string) bool {
	cc := h.config.CC
	if cc == nil || cc.PortRestrictions == nil || cc.PortRestrictions.allowsAddr(h.authID, reqAddr) {
		return false
	}
	_ = protocol.WriteTCPResponse(stream, false, errCCPortRestricted.Error())
	_ = stream.Close()
	if h.config.EventLogger != nil {
		h.config.EventLogger.TCPError(h.conn.RemoteAddr(), h.authID, reqAddr, errCCPortRestricted)
	}
	return true
}

// ccInspectTCP sets up BitTorrent inspection of the client->target direction.
// It returns the client side to proxy from and the putback still to be written
// to the target. If the putback alone already matches, both sides are closed,
// the event is reported and cut is true.
func (h *h3sHandler) ccInspectTCP(stream HyStream, tConn net.Conn, putback []byte, reqAddr string) (clientRw io.ReadWriter, outPutback []byte, cut bool) {
	cc := h.config.CC
	if cc == nil || !cc.TorrentDetection {
		return stream, putback, false
	}
	clientRw, outPutback, cut = ccWrapTorrentStream(stream, putback, func(kind CCTorrentKind) {
		cc.reportTorrent(h.authID, h.conn.RemoteAddr(), kind, "tcp", reqAddr)
	})
	if cut {
		_ = tConn.Close()
		_ = stream.Close()
		if h.config.EventLogger != nil {
			h.config.EventLogger.TCPError(h.conn.RemoteAddr(), h.authID, reqAddr, errCCTorrentDetected)
		}
	}
	return clientRw, outPutback, cut
}

// ccWrapTorrentStream wraps stream for inspection, taking the hook putback into
// account. A putback decided "not BitTorrent" is returned unchanged (written by
// the upstream code) and the stream is not wrapped at all; a putback that needs
// more bytes is moved into the inspecting stream and reaches the target through
// the copier once decided; a matching putback reports and returns matched=true.
func ccWrapTorrentStream(stream io.ReadWriter, putback []byte, report func(CCTorrentKind)) (clientRw io.ReadWriter, outPutback []byte, matched bool) {
	if len(putback) == 0 {
		return newCCTorrentStream(stream, nil, report), nil, false
	}
	kind, decided := ccTorrentTCPVerdict(putback)
	switch {
	case decided && kind != ccTorrentNone:
		report(kind)
		return nil, nil, true
	case decided:
		return stream, putback, false
	default:
		return newCCTorrentStream(stream, putback, report), nil, false
	}
}

// ccDropDatagram reports whether a client datagram must be dropped by the port
// restriction or the BitTorrent detection.
func (io *udpIOImpl) ccDropDatagram(m *protocol.UDPMessage) bool {
	var client net.Addr
	if io.RequestInfo != nil {
		client = io.RequestInfo.ClientAddr
	}
	return ccDropDatagram(io.CC, io.AuthID, client, m)
}

// ccDropDatagram is the per-datagram check. The port restriction applies to
// every fragment (each carries the address); BitTorrent inspection only to
// complete datagrams.
func ccDropDatagram(cc *CCConfig, id string, client net.Addr, m *protocol.UDPMessage) bool {
	if cc == nil {
		return false
	}
	if cc.PortRestrictions != nil && !cc.PortRestrictions.allowsAddr(id, m.Addr) {
		return true
	}
	if cc.TorrentDetection && m.FragCount <= 1 {
		if kind := ccTorrentDatagramKind(m.Data); kind != ccTorrentNone {
			cc.reportTorrent(id, client, kind, "udp", m.Addr)
			return true
		}
	}
	return false
}
