package server

// FORK (cc): BitTorrent signatures (CC-FORK.md, patch 1). Pure functions,
// no allocations, no address lists.

import (
	"bytes"
	"encoding/binary"
)

const (
	// ccTorrentTCPInspectLimit caps how many bytes of a TCP stream start are
	// inspected (the HTTP request line of a tracker announce fits easily).
	ccTorrentTCPInspectLimit = 2048

	// ccUDPTrackerProtocolID is the magic connection id of a UDP tracker
	// connect request (BEP 15).
	ccUDPTrackerProtocolID = 0x41727101980

	// ccBencodeMaxDepth bounds the nesting of bencoded values we walk.
	ccBencodeMaxDepth = 16
	// ccBencodeMaxDigits bounds the digits of a bencoded length or integer.
	ccBencodeMaxDigits = 18
)

var (
	ccBTHandshake = []byte("\x13BitTorrent protocol")
	ccHTTPGet     = []byte("GET ")
	ccInfoHash    = []byte("info_hash=")
	ccAnnounceURL = []byte("/announce")
	ccScrapeURL   = []byte("/scrape")
)

// ccTorrentTCPVerdict inspects the first bytes a client sent on a TCP stream.
// It returns decided=false when more bytes are needed; once decided, kind is
// ccTorrentNone for "not BitTorrent" or the matched signature.
//
// Only two stream starts are ever held for more bytes: 0x13 (the BitTorrent
// handshake, at most 20 bytes) and "GET " (an HTTP request line, up to '\n' or
// ccTorrentTCPInspectLimit). Everything else is decided on the first byte.
func ccTorrentTCPVerdict(b []byte) (kind CCTorrentKind, decided bool) {
	if len(b) == 0 {
		return ccTorrentNone, false
	}
	switch b[0] {
	case ccBTHandshake[0]:
		n := min(len(b), len(ccBTHandshake))
		if !bytes.Equal(b[:n], ccBTHandshake[:n]) {
			return ccTorrentNone, true
		}
		if n == len(ccBTHandshake) {
			return CCTorrentHandshake, true
		}
		return ccTorrentNone, false
	case ccHTTPGet[0]:
		return ccTorrentHTTPVerdict(b)
	default:
		return ccTorrentNone, true
	}
}

// ccTorrentHTTPVerdict decides on an HTTP tracker announce/scrape by the
// request line only: "GET /announce?", "GET /scrape?" (or followed by a space),
// or any GET request line containing "info_hash=".
func ccTorrentHTTPVerdict(b []byte) (CCTorrentKind, bool) {
	n := min(len(b), len(ccHTTPGet))
	if !bytes.Equal(b[:n], ccHTTPGet[:n]) {
		return ccTorrentNone, true
	}
	if len(b) > ccTorrentTCPInspectLimit {
		b = b[:ccTorrentTCPInspectLimit]
	}
	line := b
	complete := len(b) == ccTorrentTCPInspectLimit
	if i := bytes.IndexByte(b, '\n'); i >= 0 {
		line = b[:i]
		complete = true
	}
	if len(line) > len(ccHTTPGet) {
		target := line[len(ccHTTPGet):]
		if ccIsTrackerPath(target, ccAnnounceURL) || ccIsTrackerPath(target, ccScrapeURL) ||
			bytes.Contains(target, ccInfoHash) {
			return CCTorrentAnnounce, true
		}
	}
	if complete {
		return ccTorrentNone, true
	}
	return ccTorrentNone, false
}

// ccIsTrackerPath reports whether the request target is exactly path,
// followed by a query or the end of the target.
func ccIsTrackerPath(target, path []byte) bool {
	if len(target) <= len(path) || !bytes.Equal(target[:len(path)], path) {
		return false
	}
	c := target[len(path)]
	return c == '?' || c == ' '
}

// ccTorrentDatagramKind inspects one complete (non-fragmented) UDP datagram
// sent by a client. It never matches uTP: its header overlaps the QUIC short
// header and cannot be told apart reliably.
func ccTorrentDatagramKind(b []byte) CCTorrentKind {
	if len(b) >= 16 &&
		binary.BigEndian.Uint64(b) == ccUDPTrackerProtocolID &&
		binary.BigEndian.Uint32(b[8:]) == 0 {
		return CCTorrentUDPTracker
	}
	if ccIsKRPC(b) {
		return CCTorrentDHT
	}
	return ccTorrentNone
}

// ccIsKRPC reports whether b is exactly one well-formed bencoded dictionary
// that is a DHT KRPC message (BEP 5): a string "t" (transaction id), a
// one-byte string "y" of q, r or e, and the body matching y: a dictionary "a"
// plus a string "q" for queries, a dictionary "r" for responses, a list "e"
// for errors. The whole datagram must be consumed by the dictionary.
func ccIsKRPC(b []byte) bool {
	if len(b) < 12 || b[0] != 'd' || b[len(b)-1] != 'e' {
		return false
	}
	var (
		hasT, hasQ          bool
		y                   byte
		aDict, rDict, eList bool
	)
	i := 1
	for i < len(b) && b[i] != 'e' {
		ks, ke := ccBencodeString(b, i)
		if ks < 0 {
			return false
		}
		key := b[ks:ke]
		vs := ke
		ve := ccBencodeSkip(b, vs, 1)
		if ve < 0 {
			return false
		}
		if len(key) == 1 {
			switch key[0] {
			case 't':
				hasT = b[vs] >= '0' && b[vs] <= '9'
			case 'y':
				if s, e := ccBencodeString(b, vs); s >= 0 && e-s == 1 {
					y = b[s]
				}
			case 'q':
				hasQ = b[vs] >= '0' && b[vs] <= '9'
			case 'a':
				aDict = b[vs] == 'd'
			case 'r':
				rDict = b[vs] == 'd'
			case 'e':
				eList = b[vs] == 'l'
			}
		}
		i = ve
	}
	if i != len(b)-1 || !hasT {
		return false
	}
	switch y {
	case 'q':
		return hasQ && aDict
	case 'r':
		return rDict
	case 'e':
		return eList
	default:
		return false
	}
}

// ccBencodeString parses a bencoded string "<len>:<bytes>" at i and returns
// the bounds of its bytes, or (-1, -1).
func ccBencodeString(b []byte, i int) (start, end int) {
	n, digits := 0, 0
	for i < len(b) && b[i] >= '0' && b[i] <= '9' {
		if digits == ccBencodeMaxDigits {
			return -1, -1
		}
		n = n*10 + int(b[i]-'0')
		// A string can never be longer than the datagram itself. Bounding n by len(b)
		// keeps it far from overflow on 32-bit platforms (int is 32 bits there and 18
		// digits would wrap negative, turning the slice bounds below into a panic).
		if n > len(b) {
			return -1, -1
		}
		digits++
		i++
	}
	if digits == 0 || i >= len(b) || b[i] != ':' {
		return -1, -1
	}
	i++
	if n > len(b)-i {
		return -1, -1
	}
	return i, i + n
}

// ccBencodeSkip returns the index right after the bencoded value at i, or -1.
func ccBencodeSkip(b []byte, i, depth int) int {
	if i >= len(b) || depth > ccBencodeMaxDepth {
		return -1
	}
	switch c := b[i]; {
	case c >= '0' && c <= '9':
		_, e := ccBencodeString(b, i)
		return e
	case c == 'i':
		i++
		if i < len(b) && b[i] == '-' {
			i++
		}
		digits := 0
		for i < len(b) && b[i] >= '0' && b[i] <= '9' {
			if digits == ccBencodeMaxDigits {
				return -1
			}
			digits++
			i++
		}
		if digits == 0 || i >= len(b) || b[i] != 'e' {
			return -1
		}
		return i + 1
	case c == 'l':
		i++
		for i < len(b) && b[i] != 'e' {
			if i = ccBencodeSkip(b, i, depth+1); i < 0 {
				return -1
			}
		}
		if i >= len(b) {
			return -1
		}
		return i + 1
	case c == 'd':
		i++
		for i < len(b) && b[i] != 'e' {
			_, ke := ccBencodeString(b, i)
			if ke < 0 {
				return -1
			}
			if i = ccBencodeSkip(b, ke, depth+1); i < 0 {
				return -1
			}
		}
		if i >= len(b) {
			return -1
		}
		return i + 1
	default:
		return -1
	}
}
