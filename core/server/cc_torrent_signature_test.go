package server

// FORK (cc): tests of the BitTorrent signatures.

import (
	"bytes"
	"encoding/binary"
	"math/rand/v2"
	"testing"

	"github.com/stretchr/testify/assert"
)

var (
	ccTestNodeID   = "abcdefghij0123456789"
	ccTestInfoHash = "mnopqrstuvwxyz123456"
)

func ccTestHandshake() []byte {
	b := append([]byte{}, ccBTHandshake...)
	b = append(b, 0, 0, 0, 0, 0, 0x10, 0, 0x05) // reserved (extension protocol, DHT, fast)
	b = append(b, ccTestInfoHash...)
	b = append(b, "-qB4650-0123456789ab"...)
	return b
}

func ccTestUDPTrackerConnect() []byte {
	b := make([]byte, 16)
	binary.BigEndian.PutUint64(b, 0x41727101980)
	binary.BigEndian.PutUint32(b[8:], 0)           // action: connect
	binary.BigEndian.PutUint32(b[12:], 0x1234abcd) // transaction id
	return b
}

// KRPC messages as specified in BEP 5 (plus BEP 42 "ip" and the common "v").
func ccTestKRPCMessages() map[string]string {
	id, ih := ccTestNodeID, ccTestInfoHash
	return map[string]string{
		"ping query":          "d1:ad2:id20:" + id + "e1:q4:ping1:t2:aa1:y1:qe",
		"find_node query":     "d1:ad2:id20:" + id + "6:target20:" + ih + "e1:q9:find_node1:t2:aa1:y1:qe",
		"get_peers query":     "d1:ad2:id20:" + id + "9:info_hash20:" + ih + "e1:q9:get_peers1:t2:aa1:y1:qe",
		"announce_peer query": "d1:ad2:id20:" + id + "12:implied_porti1e9:info_hash20:" + ih + "4:porti6881e5:token8:aoeusnthe1:q13:announce_peer1:t2:aa1:y1:qe",
		"query with version":  "d1:ad2:id20:" + id + "e1:q4:ping1:t4:\x00\x01\x02\x031:v4:LT\x01\x021:y1:qe",
		"ping response":       "d1:rd2:id20:" + ih + "e1:t2:aa1:y1:re",
		"find_node response":  "d1:rd2:id20:" + ih + "5:nodes26:" + id + "\x7f\x00\x00\x01\x1a\xe1" + "e1:t2:aa1:y1:re",
		"get_peers response":  "d1:rd2:id20:" + id + "5:token8:aoeusnth6:valuesl6:axje.u6:idhtnmee1:t2:aa1:y1:re",
		"bep42 response":      "d2:ip6:\x01\x02\x03\x04\x1a\xe11:rd2:id20:" + id + "e1:t2:aa1:y1:re",
		"error":               "d1:eli201e23:A Generic Error Ocurrede1:t2:aa1:y1:ee",
	}
}

func ccTestDNSQuery() []byte {
	b := []byte{0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	b = append(b, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0)
	return append(b, 0x00, 0x01, 0x00, 0x01)
}

func ccTestSTUNBinding() []byte {
	b := []byte{0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xa4, 0x42}
	return append(b, "0123456789ab"...)
}

func ccTestRandom(seed uint64, n int) []byte {
	r := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(r.Uint32())
	}
	return b
}

func ccTestWireGuardInit() []byte {
	b := []byte{0x01, 0x00, 0x00, 0x00}
	return append(b, ccTestRandom(1, 144)...)
}

func ccTestQUICLong() []byte {
	b := []byte{0xc3, 0x00, 0x00, 0x00, 0x01, 0x08}
	return append(b, ccTestRandom(2, 1194)...)
}

func ccTestQUICShort(first byte) []byte {
	return append([]byte{first}, ccTestRandom(uint64(first), 1199)...)
}

func ccTestTLSClientHello() []byte {
	b := []byte{0x16, 0x03, 0x01, 0x02, 0x00, 0x01, 0x00, 0x01, 0xfc, 0x03, 0x03}
	return append(b, ccTestRandom(3, 500)...)
}

func TestCCTorrentTCPVerdictPositive(t *testing.T) {
	cases := map[string]struct {
		data []byte
		kind CCTorrentKind
	}{
		"handshake":         {ccTestHandshake(), CCTorrentHandshake},
		"handshake only":    {append([]byte{}, ccBTHandshake...), CCTorrentHandshake},
		"announce":          {[]byte("GET /announce?info_hash=%12%34%56&peer_id=-qB4650-abcdef&port=6881&uploaded=0&downloaded=0&left=0&compact=1 HTTP/1.1\r\nHost: tracker.example\r\n\r\n"), CCTorrentAnnounce},
		"announce no query": {[]byte("GET /announce HTTP/1.0\r\n\r\n"), CCTorrentAnnounce},
		"scrape":            {[]byte("GET /scrape?info_hash=%12%34 HTTP/1.1\r\n\r\n"), CCTorrentAnnounce},
		"passkey path":      {[]byte("GET /a1b2c3d4/announce.php?passkey=x&info_hash=%12%34 HTTP/1.1\r\n\r\n"), CCTorrentAnnounce},
		"announce partial":  {[]byte("GET /announce?peer_id=x"), CCTorrentAnnounce},
	}
	for name, c := range cases {
		kind, decided := ccTorrentTCPVerdict(c.data)
		assert.True(t, decided, name)
		assert.Equal(t, c.kind, kind, name)
	}
}

func TestCCTorrentTCPVerdictNegative(t *testing.T) {
	cases := map[string][]byte{
		"tls client hello":    ccTestTLSClientHello(),
		"http get":            []byte("GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n"),
		"http announcements":  []byte("GET /announcements HTTP/1.1\r\nHost: example.com\r\n\r\n"),
		"http scraper":        []byte("GET /scraper?x=1 HTTP/1.1\r\n\r\n"),
		"info_hash in header": []byte("GET / HTTP/1.1\r\nX-Q: info_hash=1\r\n\r\n"),
		"http post":           []byte("POST /announce?info_hash=1 HTTP/1.1\r\n\r\n"),
		"ssh banner":          []byte("SSH-2.0-OpenSSH_9.6\r\n"),
		"0x13 other":          []byte("\x13BitTorrent protocoX"),
		"G other":             []byte("GIF89a"),
		"long line":           append([]byte("GET /"), bytes.Repeat([]byte("a"), ccTorrentTCPInspectLimit)...),
		"random":              ccTestRandom(4, 4096),
	}
	for name, data := range cases {
		kind, decided := ccTorrentTCPVerdict(data)
		assert.True(t, decided, name)
		assert.Equal(t, ccTorrentNone, kind, name)
	}
}

func TestCCTorrentTCPVerdictUndecided(t *testing.T) {
	for _, data := range [][]byte{
		nil,
		[]byte("\x13"),
		[]byte("\x13BitTorrent protoco"),
		[]byte("G"),
		[]byte("GET /announce"),
		[]byte("GET /index.html HTTP/1.1"),
	} {
		_, decided := ccTorrentTCPVerdict(data)
		assert.False(t, decided, "%q", data)
	}
}

func TestCCTorrentDatagramKindPositive(t *testing.T) {
	assert.Equal(t, CCTorrentUDPTracker, ccTorrentDatagramKind(ccTestUDPTrackerConnect()))
	for name, msg := range ccTestKRPCMessages() {
		assert.Equal(t, CCTorrentDHT, ccTorrentDatagramKind([]byte(msg)), name)
	}
}

func TestCCTorrentDatagramKindNegative(t *testing.T) {
	trackerAnnounce := ccTestUDPTrackerConnect()
	binary.BigEndian.PutUint32(trackerAnnounce[8:], 1)
	krpc := ccTestKRPCMessages()
	cases := map[string][]byte{
		"quic long header":      ccTestQUICLong(),
		"quic short header":     ccTestQUICShort(0x41),
		"quic short header 'd'": ccTestQUICShort('d'),
		"dns query":             ccTestDNSQuery(),
		"stun binding":          ccTestSTUNBinding(),
		"wireguard init":        ccTestWireGuardInit(),
		"utp syn":               append([]byte{0x41, 0x00, 0x12, 0x34}, ccTestRandom(5, 16)...),
		"udp tracker short":     ccTestUDPTrackerConnect()[:15],
		"udp tracker action 1":  trackerAnnounce,
		"bencoded torrent":      []byte("d8:announce30:http://tracker.example/announce4:infod6:lengthi1e4:name1:aee"),
		"krpc without t":        []byte("d1:ad2:id20:" + ccTestNodeID + "e1:q4:ping1:y1:qe"),
		"krpc bad y":            []byte("d1:ad2:id20:" + ccTestNodeID + "e1:q4:ping1:t2:aa1:y1:xe"),
		"query without a":       []byte("d1:q4:ping1:t2:aa1:y1:qe"),
		"response r not dict":   []byte("d1:r4:abcd1:t2:aa1:y1:re"),
		"krpc trailing garbage": []byte(krpc["ping query"] + "x"),
		"krpc truncated":        []byte(krpc["ping query"][:30]),
		"krpc substrings only":  []byte("dxx1:y1:q1:t2:aa1:ad2:id20:" + ccTestNodeID + "ee"),
		"random":                ccTestRandom(6, 1200),
	}
	for name, data := range cases {
		assert.Equal(t, ccTorrentNone, ccTorrentDatagramKind(data), name)
	}
}

func TestCCTorrentRandomNoMatch(t *testing.T) {
	r := rand.New(rand.NewPCG(7, 8))
	buf := make([]byte, 1500)
	for i := 0; i < 200000; i++ {
		n := 1 + r.IntN(len(buf))
		for j := 0; j < n; j++ {
			buf[j] = byte(r.Uint32())
		}
		if i%4 == 0 {
			buf[0] = 'd' // exercise the bencode walker
		}
		if k := ccTorrentDatagramKind(buf[:n]); k != ccTorrentNone {
			t.Fatalf("random datagram matched %v: %x", k, buf[:n])
		}
		if k, _ := ccTorrentTCPVerdict(buf[:n]); k != ccTorrentNone {
			t.Fatalf("random stream start matched %v: %x", k, buf[:n])
		}
	}
}

func TestCCBencodeDepthLimit(t *testing.T) {
	deep := bytes.Repeat([]byte("l"), 1000)
	deep = append(deep, bytes.Repeat([]byte("e"), 1000)...)
	msg := append([]byte("d1:ad1:x"), deep...)
	msg = append(msg, "e1:q4:ping1:t2:aa1:y1:qe"...)
	assert.Equal(t, ccTorrentNone, ccTorrentDatagramKind(msg))
}

// FORK (cc): a declared string length is bounded by the datagram length while it is
// parsed, so 18 digits can never wrap a 32-bit int into a negative slice bound.
func TestCCBencodeStringLengthBound(t *testing.T) {
	for _, msg := range []string{
		"d1:t999999999999999999:x1:y1:qe",
		"d1:t9223372036854775807:x1:y1:qe",
		"d1:t2147483648:aa1:y1:qe",
		"d1:t5:aa1:y1:qe",
	} {
		assert.NotPanics(t, func() { ccTorrentDatagramKind([]byte(msg)) }, msg)
		assert.Equal(t, ccTorrentNone, ccTorrentDatagramKind([]byte(msg)), msg)
	}
	start, end := ccBencodeString([]byte("2147483648:aa"), 0)
	assert.Equal(t, -1, start)
	assert.Equal(t, -1, end)
}

func TestCCSignatureAllocs(t *testing.T) {
	dht := []byte(ccTestKRPCMessages()["announce_peer query"])
	quic := ccTestQUICShort(0x41)
	announce := []byte("GET /x?info_hash=1 HTTP/1.1\r\n\r\n")
	handshake := ccTestHandshake()
	allocs := testing.AllocsPerRun(100, func() {
		_ = ccTorrentDatagramKind(dht)
		_ = ccTorrentDatagramKind(quic)
		_, _ = ccTorrentTCPVerdict(announce)
		_, _ = ccTorrentTCPVerdict(handshake)
	})
	assert.Zero(t, allocs)
}
