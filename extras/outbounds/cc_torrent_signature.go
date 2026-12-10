package outbounds

// FORK (cc): BitTorrent signatures (CC-FORK.md, patch 1). Pure functions, no
// allocations, no address lists. A match makes the ACL engine re-evaluate the
// rules with protocol == "bittorrent".

import (
	"bytes"
	"encoding/binary"
)

// ccTorrentSignature is the BitTorrent signature that matched, kept for
// diagnostics (the rules only see protocol == "bittorrent").
type ccTorrentSignature uint8

const (
	ccTorrentNone ccTorrentSignature = iota
	ccTorrentHandshake
	ccTorrentAnnounce
	ccTorrentScrape
	ccTorrentUDPTracker
	ccTorrentDHTAnnounce
	ccTorrentUTP
	ccTorrentUTPHandshake
)

func (k ccTorrentSignature) String() string {
	switch k {
	case ccTorrentHandshake:
		return "handshake"
	case ccTorrentAnnounce:
		return "announce"
	case ccTorrentScrape:
		return "scrape"
	case ccTorrentUDPTracker:
		return "udp_tracker"
	case ccTorrentDHTAnnounce:
		return "dht_announce"
	case ccTorrentUTP:
		return "utp"
	case ccTorrentUTPHandshake:
		return "utp_handshake"
	default:
		return "none"
	}
}

const (
	// ccProtocolBitTorrent is the value of the protocol env field on a match.
	ccProtocolBitTorrent = "bittorrent"

	// ccTorrentTCPInspectLimit caps how many bytes of a TCP stream start are
	// inspected (the HTTP request line of a tracker announce fits easily).
	ccTorrentTCPInspectLimit = 2048

	// ccUDPTrackerProtocolID is the magic connection id of a UDP tracker
	// connect request (BEP 15).
	ccUDPTrackerProtocolID = 0x41727101980

	// ccInfoHashLen is the length of an info_hash (BEP 3; BEP 52 announces use
	// the v2 hash truncated to the same 20 bytes).
	ccInfoHashLen = 20
	// ccPeerIDLen is the length of a peer_id (BEP 3).
	ccPeerIDLen = 20

	// ccBencodeMaxDepth bounds the nesting of bencoded values we walk.
	ccBencodeMaxDepth = 16
	// ccBencodeMaxDigits bounds the digits of a bencoded length or integer.
	ccBencodeMaxDigits = 18

	// uTP (BEP 29)
	ccUTPHeaderLen     = 20
	ccUTPVersion       = 1
	ccUTPTypeData      = 0
	ccUTPTypeState     = 2
	ccUTPTypeSyn       = 4
	ccUTPMaxExtensions = 4
	ccUTPMaxExtType    = 2
	// ccUTPMinPort keeps well-known services (QUIC on 443, DNS, ...) out of
	// the uTP checks entirely.
	ccUTPMinPort = 1024
)

var (
	ccBTHandshake   = []byte("\x13BitTorrent protocol")
	ccHTTPGet       = []byte("GET ")
	ccHTTPPost      = []byte("POST ")
	ccInfoHashKey   = []byte("info_hash")
	ccPeerIDKey     = []byte("peer_id")
	ccScrapeSegment = []byte("scrape")
)

// ccTorrentTCPVerdict inspects the first bytes a client sent on a TCP stream.
// It returns decided=false when more bytes are needed; once decided, kind is
// ccTorrentNone for "not BitTorrent" or the matched signature.
//
// Only three stream starts are ever held for more bytes: 0x13 (the BitTorrent
// handshake, at most 20 bytes), "GET " and "POST " (an HTTP request line, up
// to the end of the request target or ccTorrentTCPInspectLimit). Everything
// else is decided on the first byte.
func ccTorrentTCPVerdict(b []byte) (kind ccTorrentSignature, decided bool) {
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
			return ccTorrentHandshake, true
		}
		return ccTorrentNone, false
	case ccHTTPGet[0]:
		return ccTorrentHTTPVerdict(b, ccHTTPGet)
	case ccHTTPPost[0]:
		return ccTorrentHTTPVerdict(b, ccHTTPPost)
	default:
		return ccTorrentNone, true
	}
}

// ccTorrentHTTPVerdict decides on an HTTP tracker request (BEP 3, BEP 48) by
// the request target only (never the headers or a body):
//   - announce: the query has both info_hash and peer_id, each URL-decoding to
//     exactly 20 bytes;
//   - scrape: the last path segment starts with "scrape" and the query has an
//     info_hash URL-decoding to exactly 20 bytes.
//
// Nothing else matches: "/announce" or "/scrape" paths, or an info_hash
// alone, are ordinary URLs of ordinary sites (a false match bans an innocent
// user).
func ccTorrentHTTPVerdict(b, method []byte) (ccTorrentSignature, bool) {
	n := min(len(b), len(method))
	if !bytes.Equal(b[:n], method[:n]) {
		return ccTorrentNone, true
	}
	if len(b) < len(method) {
		return ccTorrentNone, false
	}
	limited := len(b) >= ccTorrentTCPInspectLimit
	if limited {
		b = b[:ccTorrentTCPInspectLimit]
	}
	target := b[len(method):]
	// The request target ends at the space before the HTTP version (or at the
	// end of the line for HTTP/0.9).
	end := bytes.IndexAny(target, " \r\n")
	complete := end >= 0
	if complete {
		target = target[:end]
	} else if !limited {
		return ccTorrentNone, false
	}
	q := bytes.IndexByte(target, '?')
	if q < 0 {
		return ccTorrentNone, true
	}
	path, query := target[:q], target[q+1:]
	if i := bytes.IndexByte(query, '#'); i >= 0 {
		query = query[:i]
	} else if !complete {
		// Cut at the inspection limit: the last parameter may be truncated,
		// only whole parameters count.
		i := bytes.LastIndexByte(query, '&')
		query = query[:max(i, 0)]
	}
	var infoHash, peerID bool
	for len(query) > 0 {
		param := query
		if i := bytes.IndexByte(query, '&'); i >= 0 {
			param, query = query[:i], query[i+1:]
		} else {
			query = nil
		}
		if v, ok := ccQueryValue(param, ccInfoHashKey); ok {
			infoHash = infoHash || ccURLDecodedLen(v) == ccInfoHashLen
		} else if v, ok := ccQueryValue(param, ccPeerIDKey); ok {
			peerID = peerID || ccURLDecodedLen(v) == ccPeerIDLen
		}
	}
	if !infoHash {
		return ccTorrentNone, true
	}
	if peerID {
		return ccTorrentAnnounce, true
	}
	segment := path[bytes.LastIndexByte(path, '/')+1:]
	if bytes.HasPrefix(segment, ccScrapeSegment) {
		return ccTorrentScrape, true
	}
	return ccTorrentNone, true
}

// ccQueryValue returns the value of param if its name is name.
func ccQueryValue(param, name []byte) ([]byte, bool) {
	if len(param) <= len(name) || param[len(name)] != '=' || !bytes.Equal(param[:len(name)], name) {
		return nil, false
	}
	return param[len(name)+1:], true
}

// ccURLDecodedLen returns the URL-decoded length of v, where each byte is
// either %XX (two hex digits) or a printable ASCII character; -1 if v holds
// anything else.
func ccURLDecodedLen(v []byte) int {
	n := 0
	for i := 0; i < len(v); n++ {
		c := v[i]
		switch {
		case c == '%':
			if i+2 >= len(v) || !ccIsHex(v[i+1]) || !ccIsHex(v[i+2]) {
				return -1
			}
			i += 3
		case c > 0x20 && c < 0x7f:
			i++
		default:
			return -1
		}
	}
	return n
}

func ccIsHex(c byte) bool {
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F'
}

// ccTorrentDatagramKind inspects one complete UDP datagram sent by a client
// to destination port port.
func ccTorrentDatagramKind(b []byte, port uint16) ccTorrentSignature {
	if len(b) >= 16 &&
		binary.BigEndian.Uint64(b) == ccUDPTrackerProtocolID &&
		binary.BigEndian.Uint32(b[8:]) == 0 {
		return ccTorrentUDPTracker
	}
	if ccIsDHTAnnouncePeer(b) {
		return ccTorrentDHTAnnounce
	}
	return ccUTPKind(b, port)
}

// ccUTPKind recognises uTP connection setup (BEP 29) and the plaintext
// BitTorrent handshake carried over uTP. The uTP header alone is weak (its
// first byte overlaps the QUIC short header), so a datagram only matches when
// all of these hold:
//   - destination port >= 1024;
//   - version 1, connection_id != 0, timestamp_microseconds != 0;
//   - a valid extension chain (types 1..2, at most 4, within the datagram);
//   - and one of:
//   - ST_SYN with timestamp_difference_microseconds == 0 and no payload;
//   - ST_DATA whose payload starts with the BitTorrent handshake.
//
// A QUIC short-header packet is never 20 bytes long (header protection needs
// at least 1 + 4 + 16 bytes). ST_STATE is deliberately not matched: with no
// field fixed to zero, about 1 in 256 random 20-byte datagrams starting with
// 0x21 pass the structural checks, too weak for a signal that bans a user. A
// client's own uTP connections start with ST_SYN, which is matched.
func ccUTPKind(b []byte, port uint16) ccTorrentSignature {
	if port < ccUTPMinPort || len(b) < ccUTPHeaderLen {
		return ccTorrentNone
	}
	typ, ver := b[0]>>4, b[0]&0x0f
	if ver != ccUTPVersion ||
		binary.BigEndian.Uint16(b[2:]) == 0 || // connection_id
		binary.BigEndian.Uint32(b[4:]) == 0 { // timestamp_microseconds
		return ccTorrentNone
	}
	if typ != ccUTPTypeSyn && typ != ccUTPTypeData {
		return ccTorrentNone
	}
	hdr := ccUTPHeaderEnd(b)
	if hdr < 0 {
		return ccTorrentNone
	}
	switch typ {
	case ccUTPTypeSyn:
		if binary.BigEndian.Uint32(b[8:]) == 0 && hdr == len(b) { // timestamp_difference_microseconds
			return ccTorrentUTP
		}
	case ccUTPTypeData:
		if bytes.HasPrefix(b[hdr:], ccBTHandshake) {
			return ccTorrentUTPHandshake
		}
	}
	return ccTorrentNone
}

// ccUTPHeaderEnd walks the extension chain after the fixed uTP header and
// returns where the payload starts, or -1 if the chain is invalid.
func ccUTPHeaderEnd(b []byte) int {
	ext := b[1]
	i := ccUTPHeaderLen
	for n := 0; ext != 0; n++ {
		if ext > ccUTPMaxExtType || n == ccUTPMaxExtensions || i+2 > len(b) {
			return -1
		}
		next, l := b[i], int(b[i+1])
		i += 2
		if l > len(b)-i {
			return -1
		}
		i += l
		ext = next
	}
	return i
}

// ccIsDHTAnnouncePeer reports whether b is a DHT announce_peer query (BEP 5):
// exactly one well-formed bencoded dictionary with a string "t" (transaction
// id), "y" = "q", "q" = "announce_peer" and a dictionary "a". The whole
// datagram must be consumed by the dictionary.
//
// Other DHT traffic is not a signal. An open client with no active torrent
// keeps its routing table fresh with get_peers to random targets (one node
// each, about every 5 s), pings, and answers other nodes' queries; that would
// ban a user for an idle program. announce_peer is sent only for a torrent the
// client downloads or seeds (stand 2026-12-10: 0 in ~34 min idle, 15-16 per
// torrent start, repeated every dht_announce_interval, 15 min by default).
func ccIsDHTAnnouncePeer(b []byte) bool {
	if len(b) < 12 || b[0] != 'd' || b[len(b)-1] != 'e' {
		return false
	}
	var (
		hasT, announce, aDict bool
		y                     byte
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
				if s, e := ccBencodeString(b, vs); s >= 0 {
					announce = string(b[s:e]) == "announce_peer"
				}
			case 'a':
				aDict = b[vs] == 'd'
			}
		}
		i = ve
	}
	return i == len(b)-1 && hasT && y == 'q' && announce && aDict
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
