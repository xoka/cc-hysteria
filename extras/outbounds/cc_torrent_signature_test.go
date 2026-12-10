package outbounds

// FORK (cc): tests of the BitTorrent signatures.

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"strings"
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

// ccTestUTP builds a uTP packet (BEP 29): type, connection_id, timestamp,
// timestamp_difference, extensions (type, data) and payload.
func ccTestUTP(typ byte, connID uint16, ts, tdiff uint32, exts [][2][]byte, payload []byte) []byte {
	b := make([]byte, ccUTPHeaderLen)
	b[0] = typ<<4 | ccUTPVersion
	if len(exts) > 0 {
		b[1] = exts[0][0][0]
	}
	binary.BigEndian.PutUint16(b[2:], connID)
	binary.BigEndian.PutUint32(b[4:], ts)
	binary.BigEndian.PutUint32(b[8:], tdiff)
	binary.BigEndian.PutUint32(b[12:], 1<<20) // wnd_size
	binary.BigEndian.PutUint16(b[16:], 1)     // seq_nr
	binary.BigEndian.PutUint16(b[18:], 0)     // ack_nr
	for i, e := range exts {
		next := byte(0)
		if i+1 < len(exts) {
			next = exts[i+1][0][0]
		}
		b = append(b, next, byte(len(e[1])))
		b = append(b, e[1]...)
	}
	return append(b, payload...)
}

var (
	ccTestUTPSackExt = [2][]byte{{1}, {0xff, 0x00, 0x00, 0x00}}
	ccTestUTPBitsExt = [2][]byte{{2}, {0, 0, 0, 0, 0, 0, 0, 0}}
)

// ccTestHTTPAnnounces are tracker requests as real clients send them.
func ccTestHTTPAnnounces() map[string]string {
	return map[string]string{
		"qbittorrent announce": "GET /announce?info_hash=%9b%a1%bd%1a%e7H%c8%15%e2%f7%e3%3c%5d%07A%28T%86%b3%c9&peer_id=-qB5140-u3Wv.rA1x7yS&port=31337&uploaded=0&downloaded=0&left=4294967296&corrupt=0&key=0D2FB7C4&event=started&numwant=200&compact=1&no_peer_id=1&supportcrypto=1&redundant=0 HTTP/1.1\r\nHost: tracker.example.org:6969\r\nUser-Agent: qBittorrent/5.1.4\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n",
		"libtorrent v2 hash":   "GET /announce.php?passkey=0123456789abcdef&info_hash=%12%34V%78%9a%bc%de%f0%01%23E%67%89%ab%cd%ef%10%32TV&peer_id=-LT2090-a%2b%3c%3d%e4%f5%01%02%03%04%05%06&port=6881&uploaded=0&downloaded=0&left=0&event=started&compact=1 HTTP/1.1\r\n\r\n",
		"transmission":         "GET /announce?info_hash=%D5%FF%22%C8%C1%E1%84%A7%DE%A1%C0%9F%88%A9%A5%22%B1%DB%A3%0F&peer_id=-TR4060-q8l5h3k2m1n0&port=51413&uploaded=0&downloaded=0&left=734003200&numwant=80&key=6f2a1c&compact=1&supportcrypto=1&event=started HTTP/1.1\r\nHost: tracker.example:80\r\nUser-Agent: Transmission/4.0.6\r\n\r\n",
		"deluge":               "GET /announce?info_hash=%B4%15%C9%13d%3E%5F%F4%9F%E3%7D0O%BB%5Ef%04%E3%1E%25&peer_id=-DE211s-Q1w2E3r4T5y6&port=6882&uploaded=0&downloaded=0&left=12345&corrupt=0&key=1A2B3C4D&event=started&numwant=200&compact=1&no_peer_id=1&supportcrypto=1&redundant=0 HTTP/1.0\r\n\r\n",
		"peer_id first":        "GET /a/announce?peer_id=-qB5140-%01%02%03%04%05%06%07%08%09%0a%0b%0c&info_hash=aaaaaaaaaaaaaaaaaaaa&port=1 HTTP/1.1\r\n\r\n",
		"post announce":        "POST /announce?info_hash=%9b%a1%bd%1a%e7H%c8%15%e2%f7%e3%3c%5d%07A%28T%86%b3%c9&peer_id=-qB5140-u3Wv.rA1x7yS HTTP/1.1\r\nContent-Length: 0\r\n\r\n",
		"no http version":      "GET /announce?info_hash=%9b%a1%bd%1a%e7H%c8%15%e2%f7%e3%3c%5d%07A%28T%86%b3%c9&peer_id=-qB5140-u3Wv.rA1x7yS\r\n",
		"absolute form":        "GET http://tracker.example/announce?info_hash=%9b%a1%bd%1a%e7H%c8%15%e2%f7%e3%3c%5d%07A%28T%86%b3%c9&peer_id=-qB5140-u3Wv.rA1x7yS&port=1 HTTP/1.1\r\n\r\n",
	}
}

func ccTestHTTPScrapes() map[string]string {
	return map[string]string{
		"scrape":         "GET /scrape?info_hash=%9b%a1%bd%1a%e7H%c8%15%e2%f7%e3%3c%5d%07A%28T%86%b3%c9 HTTP/1.1\r\n\r\n",
		"scrape php":     "GET /tracker/scrape.php?info_hash=%9b%a1%bd%1a%e7H%c8%15%e2%f7%e3%3c%5d%07A%28T%86%b3%c9&info_hash=%D5%FF%22%C8%C1%E1%84%A7%DE%A1%C0%9F%88%A9%A5%22%B1%DB%A3%0F HTTP/1.1\r\n\r\n",
		"passkey scrape": "GET /0123abcd/scrape?info_hash=bbbbbbbbbbbbbbbbbbbb HTTP/1.0\r\n\r\n",
	}
}

// ccTestHTTPNegatives returns legitimate request lines (and some near
// misses) that must never match. A false match bans an innocent user.
func ccTestHTTPNegatives() []string {
	ih := "%9b%a1%bd%1a%e7H%c8%15%e2%f7%e3%3c%5d%07A%28T%86%b3%c9" // 20 bytes
	pid := "-qB5140-u3Wv.rA1x7yS"                                  // 20 bytes
	hex40 := strings.Repeat("ab", 20)
	paths := []string{
		"/", "/index.html", "/announce", "/announce/", "/announce.php", "/announce.html",
		"/forum/announce.php?f=3", "/forum/announce.php?f=3&t=12", "/news/announce/2026", "/news/announce/2026/12/10",
		"/announcements/", "/announcements?page=2", "/company/announcements/q4-results", "/scrape", "/scrape/",
		"/scrape?x=1", "/scraper/api", "/scraper/api?url=https%3A%2F%2Fexample.com", "/blog/scrape-data",
		"/blog/scrape-data?utm_source=x", "/page?info_hash=abc", "/page?info_hash=", "/page?info_hash",
		"/wp-admin/admin-ajax.php?action=heartbeat", "/wp-json/wp/v2/posts?per_page=10",
		"/search?q=info_hash", "/search?q=info_hash%3D" + hex40, "/search?q=announce&peer_id=1",
		"/api/v1/torrents?hash=" + hex40, "/torrent/" + hex40 + "?info=1", "/magnet?xt=urn:btih:" + hex40,
		"/r/torrents/comments/abc/announce_peer_id/", "/info_hash/" + hex40, "/" + pid + "/announce",
		"/images/logo.png?v=1700000000", "/static/js/app.min.js?v=3.2.1", "/favicon.ico",
		"/oauth2/authorize?response_type=code&client_id=abc&redirect_uri=https%3A%2F%2Fapp.example%2Fcb&scope=openid&state=xyz",
		"/collect?v=1&tid=UA-12345-1&cid=555&t=pageview&dp=%2Fannounce",
		"/g/collect?v=2&tid=G-ABC123&gtm=45je&_p=123&cid=1.2&ul=en-us&sr=1920x1080&en=page_view&dl=http%3A%2F%2Fexample.com%2Fannounce",
		"/pixel.gif?event=view&info=abc&hash=" + hex40, "/track?infohash=" + hex40 + "&peer=1",
		"/api?info_hash=" + hex40 + "&peer_id=" + pid, "/api?info_hash=" + strings.Repeat("a", 32) + "&peer_id=" + pid,
		"/api?info_hash=" + strings.Repeat("a", 19) + "&peer_id=" + pid, "/api?info_hash=" + strings.Repeat("a", 21) + "&peer_id=" + pid,
		"/api?info_hash=&peer_id=" + pid, "/api?peer_id=" + pid, "/api?peer_id=" + pid + "&port=6881&uploaded=0",
		"/api?info_hash=" + ih, "/api?info_hash=" + ih + "&peer_id=short", "/api?info_hash=" + ih + "&peer_id=" + strings.Repeat("x", 21),
		"/api?info_hash=" + ih + "&peer_id=", "/api?INFO_HASH=" + ih + "&PEER_ID=" + pid, "/api?Info_Hash=" + ih + "&Peer_Id=" + pid,
		"/api?xinfo_hash=" + ih + "&xpeer_id=" + pid, "/api?info_hash_v2=" + ih + "&peer_id=" + pid,
		"/api?info_hashes=" + ih + "&peer_ids=" + pid, "/api#info_hash=" + ih + "&peer_id=" + pid,
		"/api?a=1#&info_hash=" + ih + "&peer_id=" + pid, "/announce?info_hash=" + ih + "&peer_id=%zz%zz-qB5140-u3Wv.rA1x7",
		"/announce?info_hash=%9b%a1%bd%1a%e7H%c8%15%e2%f7%e3%3c%5d%07A%28T%86%b3%c&peer_id=" + pid,
		"/announce?info_hash=%9b%a1%bd%1a%e7H%c8%15%e2%f7%e3%3c%5d%07A%28T%86%b3%c9%&peer_id=" + pid,
		"/scrape?x=1&y=2", "/scrape?info_hash=" + hex40, "/scrape?info_hash=abc", "/scrape?infohash=" + ih,
		"/scrapes/list?info_hash=abc", "/scraping?info_hash=" + strings.Repeat("a", 19), "/api/scrape/" + "?q=1",
		"/xscrape?info_hash=" + ih, "/my-scrape?info_hash=" + ih, "/scrape/x?info_hash=" + ih, "/Scrape?info_hash=" + ih,
		"/SCRAPE?info_hash=" + ih, "/scrape?peer_id=" + pid, "/announce?info_hash=" + ih,
		"/v1/messages?limit=50&before=1733800000", "/graphql?query=%7Bviewer%7Bid%7D%7D&variables=%7B%7D",
		"/maps/api/js?key=AIzaSyD&libraries=places&callback=initMap", "/watch?v=dQw4w9WgXcQ&t=42s&list=PL123",
		"/embed/video?autoplay=1&mute=1&loop=1", "/cdn-cgi/challenge-platform/h/b/orchestrate/jsch/v1?ray=8f2c",
		"/socket.io/?EIO=4&transport=polling&t=Ox1", "/ws?token=abc.def.ghi", "/health", "/robots.txt", "/sitemap.xml",
		"/feed/rss2", "/category/news/page/3/", "/tag/announce/", "/forum/viewtopic.php?f=2&t=4412&start=20",
		"/forum/index.php?board=announce;action=display", "/index.php?option=com_content&view=article&id=12:announce",
		"/download.php?id=12345&file=ubuntu.torrent", "/files/ubuntu-24.04.iso.torrent", "/torrents/browse?cat=1&page=2",
		"/rss.php?passkey=0123456789abcdef&info_hash=abc", "/details.php?id=1&hit=1&info_hash=" + hex40,
		"/update?os=win&arch=x64&version=5.1.4&peer_id=" + pid, "/stats?uploaded=0&downloaded=0&left=0&event=started&compact=1",
		"/announce?uploaded=0&downloaded=0&left=0&event=started&compact=1&port=6881",
		"/announce?info=" + ih + "&peer=" + pid, "/announce?hash=" + ih + "&id=" + pid,
		"/announce?info_hash=" + ih + "%20&peer_id=" + pid, "/announce?info_hash=" + ih + "&peer_id=" + pid + "%",
	}
	var out []string
	for _, p := range paths {
		out = append(out,
			"GET "+p+" HTTP/1.1\r\nHost: news.example.com\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\n\r\n",
			"POST "+p+" HTTP/1.1\r\nHost: forum.example\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 64\r\n\r\ninfo_hash="+ih+"&peer_id="+pid,
		)
	}
	// Methods other than GET / POST never match, whatever the target.
	full := "/announce?info_hash=" + ih + "&peer_id=" + pid + "&port=6881"
	for _, m := range []string{"HEAD", "OPTIONS", "PUT", "DELETE", "PATCH", "CONNECT", "TRACE", "get", "Get", "post", "PROPFIND"} {
		out = append(out, m+" "+full+" HTTP/1.1\r\n\r\n")
	}
	out = append(out,
		"CONNECT tracker.example:443 HTTP/1.1\r\nHost: tracker.example:443\r\n\r\n",
		"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
		"GET /page HTTP/1.1\r\nReferer: http://t.example/announce?info_hash="+ih+"&peer_id="+pid+"\r\n\r\n",
		"GET /page HTTP/1.1\r\nX-Info: info_hash="+ih+"&peer_id="+pid+"\r\n\r\n",
		"POST /submit HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\ninfo_hash="+ih+"&peer_id="+pid+"&port=6881",
		"POST /api/torrents/add HTTP/1.1\r\nContent-Type: application/json\r\n\r\n{\"info_hash\":\""+hex40+"\",\"peer_id\":\""+pid+"\"}",
		"GET /"+strings.Repeat("a", 3000)+"?info_hash="+ih+"&peer_id="+pid+" HTTP/1.1\r\n\r\n",
		"GET /long?"+strings.Repeat("x=1&", 600)+"info_hash="+ih+"&peer_id="+pid+" HTTP/1.1\r\n\r\n",
		"GET /long?"+strings.Repeat("q", 2030)+"&info_hash="+ih+"&peer_id="+pid+" HTTP/1.1\r\n\r\n",
		"GET\t/announce?info_hash="+ih+"&peer_id="+pid+" HTTP/1.1\r\n\r\n",
		"GET  /announce?info_hash="+ih+"&peer_id="+pid+" HTTP/1.1\r\n\r\n",
		"GET /announce?info_hash="+ih+"\x00&peer_id="+pid+" HTTP/1.1\r\n\r\n",
		"GET /announce?info_hash="+strings.Replace(ih, "H", "\xc3\xa9", 1)+"&peer_id="+pid+" HTTP/1.1\r\n\r\n",
	)
	return out
}

func TestCCTorrentTCPVerdictPositive(t *testing.T) {
	cases := map[string]struct {
		data []byte
		kind ccTorrentSignature
	}{
		"handshake":      {ccTestHandshake(), ccTorrentHandshake},
		"handshake only": {append([]byte{}, ccBTHandshake...), ccTorrentHandshake},
	}
	for name, line := range ccTestHTTPAnnounces() {
		cases[name] = struct {
			data []byte
			kind ccTorrentSignature
		}{[]byte(line), ccTorrentAnnounce}
	}
	for name, line := range ccTestHTTPScrapes() {
		cases[name] = struct {
			data []byte
			kind ccTorrentSignature
		}{[]byte(line), ccTorrentScrape}
	}
	for name, c := range cases {
		kind, decided := ccTorrentTCPVerdict(c.data)
		assert.True(t, decided, name)
		assert.Equal(t, c.kind, kind, name)
	}
}

func TestCCTorrentHTTPNegativeCorpus(t *testing.T) {
	corpus := ccTestHTTPNegatives()
	if len(corpus) < 200 {
		t.Fatalf("negative corpus has only %d entries", len(corpus))
	}
	for _, line := range corpus {
		kind, decided := ccTorrentTCPVerdict([]byte(line))
		assert.True(t, decided, "%q", line)
		assert.Equal(t, ccTorrentNone, kind, "%q", line)
		// Byte by byte (as a slow client would send it): never a match either.
		for i := 1; i <= len(line); i++ {
			if k, _ := ccTorrentTCPVerdict([]byte(line[:i])); k != ccTorrentNone {
				t.Fatalf("prefix %q of %q matched %v", line[:i], line, k)
			}
		}
	}
	t.Logf("HTTP negative corpus: %d request lines, 0 matches", len(corpus))
}

func TestCCTorrentTCPVerdictNegative(t *testing.T) {
	cases := map[string][]byte{
		"tls client hello": ccTestTLSClientHello(),
		"ssh banner":       []byte("SSH-2.0-OpenSSH_9.6\r\n"),
		"0x13 other":       []byte("\x13BitTorrent protocoX"),
		"G other":          []byte("GIF89a"),
		"P other":          []byte("PROXY TCP4 1.2.3.4 5.6.7.8 1 2\r\n"),
		"long line":        append([]byte("GET /"), bytes.Repeat([]byte("a"), ccTorrentTCPInspectLimit)...),
		"random":           ccTestRandom(4, 4096),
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
		[]byte("P"),
		[]byte("POST"),
		[]byte("GET /announce"),
		[]byte("GET /announce?info_hash=%9b%a1"),
	} {
		_, decided := ccTorrentTCPVerdict(data)
		assert.False(t, decided, "%q", data)
	}
}

func TestCCURLDecodedLen(t *testing.T) {
	for v, want := range map[string]int{
		"":              0,
		"abc":           3,
		"%41%42":        2,
		"%4":            -1,
		"%":             -1,
		"%zz":           -1,
		"a b":           -1,
		"a\x7f":         -1,
		"%9b%a1H.-_~+":  8,
		"\xc3\xa9":      -1,
		"%9B%A1%bd%1Ae": 5,
	} {
		assert.Equal(t, want, ccURLDecodedLen([]byte(v)), "%q", v)
	}
}

func TestCCTorrentDatagramKindPositive(t *testing.T) {
	assert.Equal(t, ccTorrentUDPTracker, ccTorrentDatagramKind(ccTestUDPTrackerConnect(), 6969))
	assert.Equal(t, ccTorrentUDPTracker, ccTorrentDatagramKind(ccTestUDPTrackerConnect(), 80))
	announce := ccTestKRPCMessages()["announce_peer query"]
	assert.Equal(t, ccTorrentDHTAnnounce, ccTorrentDatagramKind([]byte(announce), 6881))
	// Keys in another (still sorted-or-not) order, libtorrent's "v" and BEP 42 "ip".
	reordered := "d1:t2:aa1:y1:q1:q13:announce_peer1:v4:LT\x01\x021:ad2:id20:" + ccTestNodeID +
		"9:info_hash20:" + ccTestInfoHash + "4:porti6881e5:token8:aoeusnthee"
	assert.Equal(t, ccTorrentDHTAnnounce, ccTorrentDatagramKind([]byte(reordered), 6881))
}

// An open client with no active torrent still talks DHT: get_peers to random
// targets (routing-table refresh), pings and answers to other nodes. None of
// it may count, or a user is banned for an idle program (stand 2026-12-10).
func TestCCTorrentDHTIdleIsNotASignal(t *testing.T) {
	for name, msg := range ccTestKRPCMessages() {
		if name == "announce_peer query" {
			continue
		}
		assert.Equal(t, ccTorrentNone, ccTorrentDatagramKind([]byte(msg), 6881), name)
	}
	// announce_peer as a response or an error body is not a query.
	asResponse := "d1:q13:announce_peer1:rd2:id20:" + ccTestNodeID + "e1:t2:aa1:y1:re"
	assert.Equal(t, ccTorrentNone, ccTorrentDatagramKind([]byte(asResponse), 6881))
	// Method name that only starts like announce_peer.
	prefix := "d1:ad2:id20:" + ccTestNodeID + "e1:q14:announce_peerx1:t2:aa1:y1:qe"
	assert.Equal(t, ccTorrentNone, ccTorrentDatagramKind([]byte(prefix), 6881))
}

func TestCCTorrentUTPPositive(t *testing.T) {
	cases := map[string]struct {
		b    []byte
		kind ccTorrentSignature
	}{
		"syn":                  {ccTestUTP(ccUTPTypeSyn, 0x1234, 0xdeadbeef, 0, nil, nil), ccTorrentUTP},
		"syn with ext bits":    {ccTestUTP(ccUTPTypeSyn, 0x1234, 0xdeadbeef, 0, [][2][]byte{ccTestUTPBitsExt}, nil), ccTorrentUTP},
		"data with handshake":  {ccTestUTP(ccUTPTypeData, 0x1235, 7, 9, nil, ccTestHandshake()), ccTorrentUTPHandshake},
		"data, ext, handshake": {ccTestUTP(ccUTPTypeData, 0x1235, 7, 9, [][2][]byte{ccTestUTPSackExt}, ccTestHandshake()), ccTorrentUTPHandshake},
	}
	for name, c := range cases {
		assert.Equal(t, c.kind, ccTorrentDatagramKind(c.b, 6881), name)
		assert.Equal(t, c.kind, ccTorrentDatagramKind(c.b, 1024), name)
		// Never to well-known ports (QUIC on 443, DNS, ...).
		for _, port := range []uint16{53, 80, 123, 443, 1023} {
			assert.Equal(t, ccTorrentNone, ccTorrentDatagramKind(c.b, port), "%s to %d", name, port)
		}
	}
}

func TestCCTorrentUTPNegative(t *testing.T) {
	five := make([][2][]byte, 5)
	for i := range five {
		five[i] = ccTestUTPSackExt
	}
	cases := map[string][]byte{
		"syn with payload":       ccTestUTP(ccUTPTypeSyn, 0x1234, 1, 0, nil, []byte{0}),
		"syn with tdiff":         ccTestUTP(ccUTPTypeSyn, 0x1234, 1, 1, nil, nil),
		"syn zero conn id":       ccTestUTP(ccUTPTypeSyn, 0, 1, 0, nil, nil),
		"syn zero timestamp":     ccTestUTP(ccUTPTypeSyn, 0x1234, 0, 0, nil, nil),
		"state with payload":     ccTestUTP(ccUTPTypeState, 0x1234, 1, 1, nil, []byte("x")),
		"data without handshake": ccTestUTP(ccUTPTypeData, 0x1234, 1, 1, nil, []byte("hello world, not bittorrent")),
		"data short handshake":   ccTestUTP(ccUTPTypeData, 0x1234, 1, 1, nil, ccBTHandshake[:19]),
		"fin":                    ccTestUTP(1, 0x1234, 1, 0, nil, nil),
		"reset":                  ccTestUTP(3, 0x1234, 1, 0, nil, nil),
		"five extensions":        ccTestUTP(ccUTPTypeState, 0x1234, 1, 1, five, nil),
		"extension type 3":       ccTestUTP(ccUTPTypeState, 0x1234, 1, 1, [][2][]byte{{{3}, {0, 0, 0, 0}}}, nil),
		"truncated header":       ccTestUTP(ccUTPTypeSyn, 0x1234, 1, 0, nil, nil)[:19],
	}
	wrongVersion := ccTestUTP(ccUTPTypeSyn, 0x1234, 1, 0, nil, nil)
	wrongVersion[0] = ccUTPTypeSyn<<4 | 2
	cases["version 2"] = wrongVersion
	extOverrun := ccTestUTP(ccUTPTypeState, 0x1234, 1, 1, [][2][]byte{ccTestUTPSackExt}, nil)
	extOverrun[ccUTPHeaderLen+1] = 200 // extension length beyond the datagram
	cases["extension overrun"] = extOverrun
	chainOpen := ccTestUTP(ccUTPTypeState, 0x1234, 1, 1, [][2][]byte{ccTestUTPSackExt}, nil)
	chainOpen[ccUTPHeaderLen] = 1 // next extension announced, but the datagram ends
	cases["unterminated chain"] = chainOpen
	for name, b := range cases {
		assert.Equal(t, ccTorrentNone, ccTorrentDatagramKind(b, 6881), name)
	}
}

// TestCCTorrentUTPRandom: random 20-byte datagrams with the first byte of a
// uTP SYN (0x41, also a QUIC short header) never match with a non-zero
// timestamp difference, and with the first byte of ST_STATE (0x21) never match
// at all (ST_STATE is not a signal). Longer random datagrams with these first
// bytes and no extension never match.
func TestCCTorrentUTPRandom(t *testing.T) {
	r := rand.New(rand.NewPCG(11, 12))
	for i := 0; i < 200000; i++ {
		b := make([]byte, 20)
		for j := range b {
			b[j] = byte(r.Uint32())
		}
		b[0] = 0x41
		if binary.BigEndian.Uint32(b[8:]) == 0 {
			b[11] = 1
		}
		if k := ccTorrentDatagramKind(b, 50000); k != ccTorrentNone {
			t.Fatalf("random 0x41 datagram matched %v: %x", k, b)
		}
		b[0] = 0x21
		if k := ccTorrentDatagramKind(b, 50000); k != ccTorrentNone {
			t.Fatalf("random 0x21 datagram matched %v: %x", k, b)
		}
		long := append(b, ccTestRandom(uint64(i), 1+r.IntN(1300))...)
		long[1] = 0
		for _, first := range []byte{0x41, 0x21, 0x01} {
			long[0] = first
			if k := ccTorrentDatagramKind(long, 50000); k != ccTorrentNone {
				t.Fatalf("random long datagram %#x matched %v", first, k)
			}
		}
	}
}

// TestCCTorrentUTPStateIsNotASignal: even a structurally exact ST_STATE (no
// payload, valid extensions) does not match.
func TestCCTorrentUTPStateIsNotASignal(t *testing.T) {
	for name, b := range map[string][]byte{
		"state":                 ccTestUTP(ccUTPTypeState, 0x1235, 0xdeadbeef, 12345, nil, nil),
		"state with sack":       ccTestUTP(ccUTPTypeState, 0x1235, 0xdeadbeef, 12345, [][2][]byte{ccTestUTPSackExt}, nil),
		"state with sack, bits": ccTestUTP(ccUTPTypeState, 0x1235, 1, 2, [][2][]byte{ccTestUTPSackExt, ccTestUTPBitsExt}, nil),
	} {
		assert.Equal(t, ccTorrentNone, ccTorrentDatagramKind(b, 6881), name)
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
		"quic short 0x21":       ccTestQUICShort(0x21),
		"quic short 0x01":       ccTestQUICShort(0x01),
		"dns query":             ccTestDNSQuery(),
		"stun binding":          ccTestSTUNBinding(),
		"wireguard init":        ccTestWireGuardInit(),
		"udp tracker short":     ccTestUDPTrackerConnect()[:15],
		"udp tracker action 1":  trackerAnnounce,
		"bencoded torrent":      []byte("d8:announce30:http://tracker.example/announce4:infod6:lengthi1e4:name1:aee"),
		"krpc without t":        []byte("d1:ad2:id20:" + ccTestNodeID + "e1:q13:announce_peer1:y1:qe"),
		"krpc bad y":            []byte("d1:ad2:id20:" + ccTestNodeID + "e1:q13:announce_peer1:t2:aa1:y1:xe"),
		"query without a":       []byte("d1:q13:announce_peer1:t2:aa1:y1:qe"),
		"a not dict":            []byte("d1:a4:abcd1:q13:announce_peer1:t2:aa1:y1:qe"),
		"krpc trailing garbage": []byte(krpc["announce_peer query"] + "x"),
		"krpc truncated":        []byte(krpc["announce_peer query"][:60]),
		"krpc substrings only":  []byte("dxx1:y1:q1:t2:aa1:q13:announce_peer1:ad2:id20:" + ccTestNodeID + "ee"),
		"random":                ccTestRandom(6, 1200),
	}
	for name, data := range cases {
		for _, port := range []uint16{53, 443, 3478, 19302, 50000} {
			assert.Equal(t, ccTorrentNone, ccTorrentDatagramKind(data, port), "%s to %d", name, port)
		}
	}
	// Anything to 443 or 53 that is not a UDP tracker / DHT message, including
	// uTP setup (only matched on ports >= 1024).
	assert.Equal(t, ccTorrentNone, ccTorrentDatagramKind(ccTestUTP(ccUTPTypeSyn, 1, 1, 0, nil, nil), 443))
	assert.Equal(t, ccTorrentNone, ccTorrentDatagramKind(ccTestUTP(ccUTPTypeState, 1, 1, 1, nil, nil), 53))
}

func TestCCTorrentRandomNoMatch(t *testing.T) {
	r := rand.New(rand.NewPCG(7, 8))
	buf := make([]byte, 1500)
	for i := 0; i < 200000; i++ {
		n := 1 + r.IntN(len(buf))
		for j := 0; j < n; j++ {
			buf[j] = byte(r.Uint32())
		}
		switch i % 4 {
		case 0:
			buf[0] = 'd' // exercise the bencode walker
		case 1:
			copy(buf, "GET /announce?info_hash=")
		}
		if k := ccTorrentDatagramKind(buf[:n], 443); k != ccTorrentNone {
			t.Fatalf("random datagram matched %v: %x", k, buf[:n])
		}
		if k, _ := ccTorrentTCPVerdict(buf[:n]); k != ccTorrentNone {
			t.Fatalf("random stream start matched %v: %q", k, buf[:n])
		}
	}
}

func TestCCBencodeDepthLimit(t *testing.T) {
	deep := bytes.Repeat([]byte("l"), 1000)
	deep = append(deep, bytes.Repeat([]byte("e"), 1000)...)
	msg := append([]byte("d1:ad1:x"), deep...)
	msg = append(msg, "e1:q4:ping1:t2:aa1:y1:qe"...)
	assert.Equal(t, ccTorrentNone, ccTorrentDatagramKind(msg, 6881))
}

// A declared string length is bounded by the datagram length while it is
// parsed, so 18 digits can never wrap a 32-bit int into a negative slice bound.
func TestCCBencodeStringLengthBound(t *testing.T) {
	for _, msg := range []string{
		"d1:t999999999999999999:x1:y1:qe",
		"d1:t9223372036854775807:x1:y1:qe",
		"d1:t2147483648:aa1:y1:qe",
		"d1:t5:aa1:y1:qe",
	} {
		assert.NotPanics(t, func() { ccTorrentDatagramKind([]byte(msg), 6881) }, msg)
		assert.Equal(t, ccTorrentNone, ccTorrentDatagramKind([]byte(msg), 6881), msg)
	}
	start, end := ccBencodeString([]byte("2147483648:aa"), 0)
	assert.Equal(t, -1, start)
	assert.Equal(t, -1, end)
}

func TestCCSignatureAllocs(t *testing.T) {
	dht := []byte(ccTestKRPCMessages()["announce_peer query"])
	quic := ccTestQUICShort(0x41)
	utp := ccTestUTP(ccUTPTypeSyn, 1, 1, 0, nil, nil)
	announce := []byte(ccTestHTTPAnnounces()["qbittorrent announce"])
	handshake := ccTestHandshake()
	allocs := testing.AllocsPerRun(100, func() {
		_ = ccTorrentDatagramKind(dht, 6881)
		_ = ccTorrentDatagramKind(quic, 443)
		_ = ccTorrentDatagramKind(utp, 6881)
		_, _ = ccTorrentTCPVerdict(announce)
		_, _ = ccTorrentTCPVerdict(handshake)
	})
	assert.Zero(t, allocs)
}

func TestCCTorrentSignatureNames(t *testing.T) {
	got := fmt.Sprint(ccTorrentHandshake, ccTorrentAnnounce, ccTorrentScrape, ccTorrentUDPTracker,
		ccTorrentDHTAnnounce, ccTorrentUTP, ccTorrentUTPHandshake, ccTorrentNone)
	assert.Equal(t, "handshake announce scrape udp_tracker dht_announce utp utp_handshake none", got)
}
