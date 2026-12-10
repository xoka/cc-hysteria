package outbounds

// FORK (cc): tests of the cc parts of the ACL engine: protocol, auth.tags and
// rule webhooks.

import (
	"encoding/json"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/apernet/hysteria/core/v2/server"
	"github.com/apernet/hysteria/extras/v2/outbounds/acl"
)

// ccTestConn is a dialled target connection that records what it receives.
type ccTestConn struct {
	mu     sync.Mutex
	writes [][]byte
	closed bool
}

func (c *ccTestConn) Read([]byte) (int, error) { return 0, io.EOF }
func (c *ccTestConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return 0, net.ErrClosed
	}
	c.writes = append(c.writes, append([]byte{}, p...))
	return len(p), nil
}

func (c *ccTestConn) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	return nil
}
func (c *ccTestConn) LocalAddr() net.Addr              { return nil }
func (c *ccTestConn) RemoteAddr() net.Addr             { return nil }
func (c *ccTestConn) SetDeadline(time.Time) error      { return nil }
func (c *ccTestConn) SetReadDeadline(time.Time) error  { return nil }
func (c *ccTestConn) SetWriteDeadline(time.Time) error { return nil }
func (c *ccTestConn) ReadFrom(r io.Reader) (int64, error) {
	panic("ReadFrom must not be reachable through the wrapper")
}

func (c *ccTestConn) received() (data []byte, writes int, closed bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, w := range c.writes {
		data = append(data, w...)
	}
	return data, len(c.writes), c.closed
}

// ccTestUDPConn records datagrams per destination.
type ccTestUDPConn struct {
	sent   map[string]int
	count  int
	closed bool
}

func (c *ccTestUDPConn) ReadFrom([]byte) (int, *AddrEx, error) { return 0, nil, io.EOF }
func (c *ccTestUDPConn) WriteTo(b []byte, addr *AddrEx) (int, error) {
	c.count++
	if c.sent != nil {
		c.sent[addr.String()]++
	}
	return len(b), nil
}
func (c *ccTestUDPConn) Close() error { c.closed = true; return nil }

// ccTestOutbound hands out ccTestConn / ccTestUDPConn.
type ccTestOutbound struct {
	tcp []*ccTestConn
	udp []*ccTestUDPConn
}

func (o *ccTestOutbound) TCP(*AddrEx) (net.Conn, error) {
	c := &ccTestConn{}
	o.tcp = append(o.tcp, c)
	return c, nil
}

func (o *ccTestOutbound) UDP(*AddrEx) (UDPConn, error) {
	c := &ccTestUDPConn{sent: map[string]int{}}
	o.udp = append(o.udp, c)
	return c, nil
}

func (o *ccTestOutbound) CheckUDP(*AddrEx) error { return nil }

// ccTestWebhook collects events as generic JSON objects.
type ccTestWebhook struct {
	srv    *httptest.Server
	events chan map[string]any
}

func newCCTestWebhook(t *testing.T) *ccTestWebhook {
	w := &ccTestWebhook{events: make(chan map[string]any, 1024)}
	w.srv = httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodPost, r.Method)
		assert.Equal(t, "application/json", r.Header.Get("Content-Type"))
		var ev map[string]any
		assert.NoError(t, json.NewDecoder(r.Body).Decode(&ev))
		w.events <- ev
	}))
	t.Cleanup(w.srv.Close)
	return w
}

func (w *ccTestWebhook) next(t *testing.T) map[string]any {
	t.Helper()
	select {
	case ev := <-w.events:
		return ev
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for a webhook event")
		return nil
	}
}

func (w *ccTestWebhook) none(t *testing.T) {
	t.Helper()
	select {
	case ev := <-w.events:
		t.Fatalf("unexpected webhook event %v", ev)
	case <-time.After(200 * time.Millisecond):
	}
}

var ccTestClient = &net.UDPAddr{IP: net.ParseIP("198.51.100.7"), Port: 40000}

func ccTestAddr(id, host string, port uint16) *AddrEx {
	return &AddrEx{Host: host, Port: port, Info: &server.RequestInfo{AuthID: id, ClientAddr: ccTestClient}}
}

type ccTestClock struct{ unix atomic.Int64 }

func (c *ccTestClock) now() time.Time { return time.Unix(c.unix.Load(), 0) }

func newCCTestEngine(t *testing.T, rules []acl.Rule, opts ACLEngineOptions) (*aclEngine, *ccTestOutbound) {
	t.Helper()
	ob := &ccTestOutbound{}
	e, err := NewACLEngineCC(rules, []OutboundEntry{{Name: "default", Outbound: ob}}, nil, opts)
	require.NoError(t, err)
	t.Cleanup(func() { CloseACLEngine(e) })
	return e.(*aclEngine), ob
}

func TestCCACLEngineUpstreamWhenUnused(t *testing.T) {
	rules, err := acl.TranslateText("reject(blocked.example)\ndefault(all)", "")
	require.NoError(t, err)
	rules = append(rules,
		acl.Rule{Outbound: "reject", Match: `auth.id == "x" && dst.port == 1`},
		acl.Rule{Outbound: "reject", Match: `$env.auth.id == "y"`},
		acl.Rule{Outbound: "reject", Match: `let a = auth; a.id == "z"`})
	e, ob := newCCTestEngine(t, rules, ACLEngineOptions{UserTags: acl.NewUserTags()})
	assert.Nil(t, e.cc, "no protocol / auth.tags / webhook: upstream engine")
	assert.NotNil(t, e.RuleSet)
	assert.False(t, ACLEngineUsesTags(e))
	conn, err := e.TCP(ccTestAddr("a", "203.0.113.5", 6881))
	require.NoError(t, err)
	assert.Same(t, ob.tcp[0], conn, "TCP connection is not wrapped")
	uconn, err := e.UDP(ccTestAddr("a", "203.0.113.5", 6881))
	require.NoError(t, err)
	assert.Same(t, ob.udp[0], uconn, "UDP connection is not wrapped")
	_, err = e.TCP(ccTestAddr("a", "blocked.example", 80))
	assert.ErrorIs(t, err, errRejected)
}

func TestCCACLEngineInvalidWebhook(t *testing.T) {
	for _, u := range []string{"", "ftp://x/y", "127.0.0.1:9000/x", "http://", "http://[::1"} {
		_, err := NewACLEngineCC([]acl.Rule{{Outbound: "reject", Match: `protocol == "bittorrent"`, Source: "rules[0]",
			Webhook: &acl.RuleWebhook{URL: u}}}, nil, nil, ACLEngineOptions{})
		assert.Error(t, err, u)
	}
	_, err := NewACLEngineCC([]acl.Rule{{Outbound: "nope", Match: `protocol == "x"`}}, nil, nil, ACLEngineOptions{})
	assert.ErrorContains(t, err, "outbound nope not found")
}

func ccTestWriteChunks(t *testing.T, conn net.Conn, data []byte, chunk int) error {
	t.Helper()
	for len(data) > 0 {
		n := min(chunk, len(data))
		if _, err := conn.Write(data[:n]); err != nil {
			return err
		}
		data = data[n:]
	}
	return nil
}

func TestCCACLTCPProtocolReject(t *testing.T) {
	var matches []ProtocolMatch
	e, ob := newCCTestEngine(t, []acl.Rule{
		{Outbound: "reject", Match: `protocol == "bittorrent"`},
	}, ACLEngineOptions{OnProtocolMatch: func(m ProtocolMatch) { matches = append(matches, m) }})
	require.NotNil(t, e.cc)

	for name, stream := range map[string][]byte{
		"handshake": ccTestHandshake(),
		"announce":  []byte(ccTestHTTPAnnounces()["qbittorrent announce"]),
		"scrape":    []byte(ccTestHTTPScrapes()["scrape"]),
	} {
		for _, chunk := range []int{1, 3, 7, 4096} {
			conn, err := e.TCP(ccTestAddr("alice", "203.0.113.5", 6881))
			require.NoError(t, err)
			target := ob.tcp[len(ob.tcp)-1]
			err = ccTestWriteChunks(t, conn, stream, chunk)
			assert.ErrorIs(t, err, errCCProtocolRejected, name)
			data, _, closed := target.received()
			assert.Empty(t, data, "%s/%d: nothing reaches the target", name, chunk)
			assert.True(t, closed, "%s/%d: target closed", name, chunk)
			_, err = conn.Write([]byte("more"))
			assert.ErrorIs(t, err, errCCProtocolRejected)
			assert.NoError(t, conn.Close())
		}
	}
	require.Len(t, matches, 12, "one report per stream")
	signatures := map[string]bool{}
	for _, m := range matches {
		signatures[m.Signature] = true
		m.Signature = ""
		assert.Equal(t, ProtocolMatch{AuthID: "alice", Network: "tcp", Source: "198.51.100.7:40000",
			Destination: "203.0.113.5:6881", Protocol: "bittorrent", Outbound: "reject", Rejected: true}, m)
	}
	assert.Equal(t, map[string]bool{"handshake": true, "announce": true, "scrape": true}, signatures)
}

func TestCCACLTCPProtocolPassNoDelay(t *testing.T) {
	e, ob := newCCTestEngine(t, []acl.Rule{
		{Outbound: "reject", Match: `protocol == "bittorrent"`},
	}, ACLEngineOptions{})
	for name, first := range map[string][]byte{
		"tls client hello": ccTestTLSClientHello(),
		"ssh banner":       []byte("SSH-2.0-OpenSSH_9.6\r\n"),
		"http":             []byte("GET /announce HTTP/1.1\r\nHost: news.example\r\n\r\n"),
	} {
		conn, err := e.TCP(ccTestAddr("alice", "203.0.113.5", 443))
		require.NoError(t, err)
		target := ob.tcp[len(ob.tcp)-1]
		n, err := conn.Write(first)
		require.NoError(t, err)
		assert.Equal(t, len(first), n)
		data, writes, _ := target.received()
		assert.Equal(t, first, data, "%s: written through on the first write", name)
		assert.Equal(t, 1, writes, name)
		_, err = conn.Write([]byte("next"))
		require.NoError(t, err)
		data, _, _ = target.received()
		assert.Equal(t, append(append([]byte{}, first...), "next"...), data, name)
		require.NoError(t, conn.Close())
	}

	// Server-first protocol: the client writes nothing; the connection was
	// dialled at once and closing it writes nothing.
	conn, err := e.TCP(ccTestAddr("alice", "203.0.113.5", 25))
	require.NoError(t, err)
	target := ob.tcp[len(ob.tcp)-1]
	require.NoError(t, conn.Close())
	data, writes, closed := target.received()
	assert.Empty(t, data)
	assert.Zero(t, writes)
	assert.True(t, closed)

	// An undecided start is held, and released on close (not BitTorrent).
	conn, err = e.TCP(ccTestAddr("alice", "203.0.113.5", 80))
	require.NoError(t, err)
	target = ob.tcp[len(ob.tcp)-1]
	n, err := conn.Write([]byte("GET /x"))
	require.NoError(t, err)
	assert.Equal(t, 6, n)
	data, _, _ = target.received()
	assert.Empty(t, data, "held")
	require.NoError(t, conn.Close())
	data, _, _ = target.received()
	assert.Equal(t, []byte("GET /x"), data)

	// An undecided start completed by later writes is released in one piece.
	conn, err = e.TCP(ccTestAddr("alice", "203.0.113.5", 80))
	require.NoError(t, err)
	target = ob.tcp[len(ob.tcp)-1]
	require.NoError(t, ccTestWriteChunks(t, conn, []byte("GET /index.html HTTP/1.1\r\n\r\nbody"), 5))
	data, _, closed = target.received()
	assert.Equal(t, []byte("GET /index.html HTTP/1.1\r\n\r\nbody"), data)
	assert.False(t, closed)

	// The wrapper does not expose ReadFrom (ccTestConn panics on it).
	_, ok := conn.(io.ReaderFrom)
	assert.False(t, ok)
}

func TestCCACLTCPCountModeWebhook(t *testing.T) {
	wh := newCCTestWebhook(t)
	e, ob := newCCTestEngine(t, []acl.Rule{
		{Outbound: "default", Match: `protocol == "bittorrent"`, Webhook: &acl.RuleWebhook{URL: wh.srv.URL + "/hy2", Deduplication: time.Hour}},
	}, ACLEngineOptions{})
	conn, err := e.TCP(ccTestAddr("alice", "203.0.113.5", 6881))
	require.NoError(t, err)
	wh.none(t) // no event for the request itself (protocol unknown yet)
	target := ob.tcp[0]
	require.NoError(t, ccTestWriteChunks(t, conn, ccTestHandshake(), 4))
	data, _, closed := target.received()
	assert.Equal(t, ccTestHandshake(), data, "count mode passes the stream")
	assert.False(t, closed)

	ev := wh.next(t)
	ts, ok := ev["ts"].(float64)
	assert.True(t, ok)
	assert.InDelta(t, float64(time.Now().Unix()), ts, 5)
	delete(ev, "ts")
	assert.Equal(t, map[string]any{
		"email":          "alice",
		"level":          nil,
		"protocol":       "bittorrent",
		"network":        "tcp",
		"source":         "198.51.100.7:40000",
		"destination":    "203.0.113.5:6881",
		"originalTarget": nil,
		"routeTarget":    nil,
		"inboundTag":     nil,
		"inboundName":    nil,
		"inboundLocal":   nil,
		"outboundTag":    "default",
	}, ev)

	// De-duplicated per auth id: a second stream of alice sends nothing, bob's does.
	for _, id := range []string{"alice", "bob"} {
		conn, err := e.TCP(ccTestAddr(id, "203.0.113.5", 6881))
		require.NoError(t, err)
		require.NoError(t, ccTestWriteChunks(t, conn, ccTestHandshake(), 100))
	}
	assert.Equal(t, "bob", wh.next(t)["email"])
	wh.none(t)
}

func TestCCACLTCPTags(t *testing.T) {
	clock := &ccTestClock{}
	clock.unix.Store(1000)
	tags := acl.NewUserTagsWithClock(clock.now)
	require.NoError(t, tags.Replace("torrent", map[string]int64{"alice": 2000}))
	e, _ := newCCTestEngine(t, []acl.Rule{
		{Outbound: "reject", Match: `"torrent" in auth.tags && !(dst.port in [53, 80, 443])`},
	}, ACLEngineOptions{UserTags: tags})
	assert.True(t, ACLEngineUsesTags(e))
	for range 2 { // the second round comes from the match cache
		_, err := e.TCP(ccTestAddr("alice", "203.0.113.5", 8080))
		assert.ErrorIs(t, err, errRejected, "tagged, port 8080")
		_, err = e.TCP(ccTestAddr("alice", "203.0.113.5", 443))
		assert.NoError(t, err, "tagged, port 443")
		_, err = e.TCP(ccTestAddr("bob", "203.0.113.5", 8080))
		assert.NoError(t, err, "untagged")
	}
	clock.unix.Store(2000)
	_, err := e.TCP(ccTestAddr("alice", "203.0.113.5", 8080))
	assert.NoError(t, err, "tag expired")
	// Protocol is not referenced: TCP connections are not wrapped.
	conn, err := e.TCP(ccTestAddr("bob", "203.0.113.5", 8080))
	require.NoError(t, err)
	_, wrapped := conn.(*ccProtocolConn)
	assert.False(t, wrapped)
}

func TestCCACLUDPProtocolDrop(t *testing.T) {
	e, ob := newCCTestEngine(t, []acl.Rule{
		{Outbound: "reject", Match: `protocol == "bittorrent"`},
	}, ACLEngineOptions{})
	first := ccTestAddr("alice", "203.0.113.9", 6881)
	conn, err := e.UDP(first)
	require.NoError(t, err)
	inner := ob.udp[0]
	require.IsType(t, &ccUDPConn{}, conn)

	krpc := []byte(ccTestKRPCMessages()["announce_peer query"])
	quic := ccTestQUICShort(0x41)
	send := func(b []byte, host string, port uint16) {
		n, err := conn.WriteTo(b, &AddrEx{Host: host, Port: port}) // as udpConnAdapter passes it: no Info
		require.NoError(t, err, "a drop never fails the session")
		assert.Equal(t, len(b), n)
	}
	send(quic, "203.0.113.9", 6881)
	assert.Equal(t, 1, inner.count)
	send(krpc, "203.0.113.9", 6881) // DHT on a later datagram of the flow
	assert.Equal(t, 1, inner.count, "dropped")
	send(quic, "203.0.113.9", 6881)
	assert.Equal(t, 2, inner.count, "the flow goes on")

	// Other destinations of the same session; CheckUDP passes them, WriteTo decides.
	require.NoError(t, e.CheckUDP(ccTestAddr("alice", "192.0.2.1", 6969)))
	send(ccTestUDPTrackerConnect(), "192.0.2.1", 6969)
	send(krpc, "192.0.2.2", 51413)
	send(ccTestUTP(ccUTPTypeSyn, 7, 9, 0, nil, nil), "192.0.2.3", 51413)
	assert.Equal(t, 2, inner.count, "tracker, DHT and uTP SYN dropped")
	for _, d := range []struct {
		b    []byte
		host string
		port uint16
	}{
		{ccTestQUICLong(), "142.250.1.1", 443},
		{ccTestQUICShort(0x41), "142.250.1.1", 443},
		{ccTestDNSQuery(), "1.1.1.1", 53},
		{ccTestSTUNBinding(), "74.125.250.129", 19302},
		{ccTestWireGuardInit(), "203.0.113.20", 51820},
	} {
		send(d.b, d.host, d.port)
	}
	assert.Equal(t, 7, inner.count, "QUIC, DNS, STUN, WireGuard pass")
	assert.False(t, inner.closed)
}

func TestCCACLUDPTagsRunningFlow(t *testing.T) {
	clock := &ccTestClock{}
	clock.unix.Store(1000)
	tags := acl.NewUserTagsWithClock(clock.now)
	wh := newCCTestWebhook(t)
	e, ob := newCCTestEngine(t, []acl.Rule{
		{Outbound: "reject", Match: `"torrent" in auth.tags && !(dst.port in [53, 80, 443])`,
			Webhook: &acl.RuleWebhook{URL: wh.srv.URL}},
	}, ACLEngineOptions{UserTags: tags})

	conn, err := e.UDP(ccTestAddr("alice", "74.125.250.129", 19302))
	require.NoError(t, err)
	inner := ob.udp[0]
	stun := ccTestSTUNBinding()
	send := func(host string, port uint16) {
		n, err := conn.WriteTo(stun, &AddrEx{Host: host, Port: port})
		require.NoError(t, err)
		assert.Equal(t, len(stun), n)
	}
	send("74.125.250.129", 19302)
	assert.Equal(t, 1, inner.count)

	require.NoError(t, tags.Replace("torrent", map[string]int64{"alice": 2000}))
	send("74.125.250.129", 19302)
	assert.Equal(t, 1, inner.count, "tag added during the flow: next datagram dropped")
	ev := wh.next(t)
	assert.Equal(t, "reject", ev["outboundTag"])
	assert.Equal(t, "udp", ev["network"])
	assert.Equal(t, "", ev["protocol"])
	assert.Equal(t, "74.125.250.129:19302", ev["destination"])
	send("1.1.1.1", 53)
	assert.Equal(t, 2, inner.count, "allowed port of a tagged user")

	require.NoError(t, tags.Replace("torrent", nil))
	send("74.125.250.129", 19302)
	assert.Equal(t, 3, inner.count, "tag removed: the flow is restored")

	// Expiry alone restores the flow, without any API call.
	require.NoError(t, tags.Replace("torrent", map[string]int64{"alice": 1500}))
	send("74.125.250.129", 19302)
	assert.Equal(t, 3, inner.count)
	clock.unix.Store(1500)
	send("74.125.250.129", 19302)
	assert.Equal(t, 4, inner.count, "tag expired")

	// A tag of another user changes the generation but not alice's decision.
	require.NoError(t, tags.Replace("torrent", map[string]int64{"bob": 9999}))
	send("74.125.250.129", 19302)
	assert.Equal(t, 5, inner.count)

	// First datagram of a new session of a tagged user: rejected (the session closes).
	_, err = e.UDP(ccTestAddr("bob", "74.125.250.129", 19302))
	assert.ErrorIs(t, err, errRejected)
	assert.False(t, inner.closed)
}

func TestCCACLUDPDomainResolve(t *testing.T) {
	tags := acl.NewUserTags()
	require.NoError(t, tags.Replace("t", map[string]int64{"alice": math.MaxInt64}))
	var resolved []string
	e, ob := newCCTestEngine(t, []acl.Rule{
		{Outbound: "reject", Match: `"t" in auth.tags && cidr("10.0.0.0/8")`},
	}, ACLEngineOptions{UserTags: tags, ResolveUDP: func(a *AddrEx) {
		resolved = append(resolved, a.Host)
		a.ResolveInfo = &ResolveInfo{IPv4: net.ParseIP("10.1.2.3").To4()}
	}})
	conn, err := e.UDP(ccTestAddr("alice", "192.0.2.1", 5000))
	require.NoError(t, err)
	for range 3 {
		_, err = conn.WriteTo([]byte("x"), &AddrEx{Host: "internal.example", Port: 5000})
		require.NoError(t, err)
		_, err = conn.WriteTo([]byte("x"), &AddrEx{Host: "192.0.2.1", Port: 5000})
		require.NoError(t, err)
	}
	assert.Equal(t, 3, ob.udp[0].count, "the domain resolving into 10/8 is dropped")
	assert.Equal(t, []string{"internal.example"}, resolved, "resolved once per destination, IP literals never")
}

func TestCCACLHijackRematchUsesRequestedAddress(t *testing.T) {
	wh := newCCTestWebhook(t)
	e, ob := newCCTestEngine(t, []acl.Rule{
		{Outbound: "reject", Match: `protocol == "bittorrent" && dst.port == 6881`, Webhook: &acl.RuleWebhook{URL: wh.srv.URL}},
		{Outbound: "default", Match: `dst.port == 6881`, Hijack: "192.0.2.99"},
	}, ACLEngineOptions{})
	conn, err := e.TCP(ccTestAddr("alice", "203.0.113.5", 6881))
	require.NoError(t, err)
	assert.ErrorIs(t, ccTestWriteChunks(t, conn, ccTestHandshake(), 100), errCCProtocolRejected)
	_, _, closed := ob.tcp[0].received()
	assert.True(t, closed)
	assert.Equal(t, "203.0.113.5:6881", wh.next(t)["destination"])
}

func TestCCACLRuleWebhookDedup(t *testing.T) {
	clock := &ccTestClock{}
	clock.unix.Store(1000)
	s := newCCWebhookSender(16, time.Second, nil)
	defer s.close()
	w := &ccRuleWebhook{url: "http://127.0.0.1:1/x", dedup: 10 * time.Second, sender: s, now: clock.now, seen: map[string]time.Time{}}
	w.fire("a", &ccWebhookEvent{})
	assert.True(t, w.suppressed("a"))
	assert.False(t, w.suppressed("b"))
	clock.unix.Store(1010)
	assert.False(t, w.suppressed("a"))
}

// A stuck receiver never blocks forwarding: the queue is bounded, extra
// events are dropped and a dropped event does not open the window.
func TestCCWebhookSenderNeverBlocks(t *testing.T) {
	block := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-block }))
	defer srv.Close()
	defer close(block)
	s := newCCWebhookSender(4, 10*time.Second, nil)
	defer s.close()
	w := &ccRuleWebhook{url: srv.URL, dedup: time.Hour, sender: s, now: time.Now, seen: map[string]time.Time{}}
	start := time.Now()
	for i := range 10000 {
		w.fire(string(rune('a'+i%26))+time.Duration(i).String(), &ccWebhookEvent{})
	}
	assert.Less(t, time.Since(start), time.Second)
	assert.Less(t, len(w.seen), 10000, "dropped events did not open the window")
}

func BenchmarkCCUDPWriteTo(b *testing.B) {
	quic := ccTestQUICShort(0x41)
	dht := []byte(ccTestKRPCMessages()["announce_peer query"])
	tags := acl.NewUserTags()
	_ = tags.Replace("torrent", map[string]int64{"tagged": math.MaxInt64 - 1})
	run := func(b *testing.B, id string, port uint16, rules []acl.Rule, data []byte) {
		ob := &ccTestOutbound{}
		e, err := NewACLEngineCC(rules, []OutboundEntry{{Name: "default", Outbound: ob}}, nil, ACLEngineOptions{UserTags: tags})
		if err != nil {
			b.Fatal(err)
		}
		defer CloseACLEngine(e)
		conn, err := e.UDP(ccTestAddr(id, "203.0.113.9", port))
		if err != nil {
			b.Fatal(err)
		}
		ob.udp[0].sent = nil
		addr := &AddrEx{Host: "203.0.113.9", Port: port}
		b.ReportAllocs()
		b.ResetTimer()
		for range b.N {
			_, _ = conn.WriteTo(data, addr)
		}
	}
	plain := []acl.Rule{{Outbound: "reject", Match: `dst.port == 25`}}
	protocol := []acl.Rule{{Outbound: "reject", Match: `protocol == "bittorrent"`}}
	tagged := []acl.Rule{{Outbound: "reject", Match: `"torrent" in auth.tags && !(dst.port in [53, 80, 443])`}}
	both := append(append([]acl.Rule{}, tagged...), protocol...)
	b.Run("upstream (no new keys), QUIC", func(b *testing.B) { run(b, "alice", 51413, plain, quic) })
	b.Run("protocol rule, QUIC", func(b *testing.B) { run(b, "alice", 51413, protocol, quic) })
	b.Run("tags rule, untagged user, QUIC", func(b *testing.B) { run(b, "alice", 51413, tagged, quic) })
	b.Run("tags rule, tagged user, allowed port, QUIC", func(b *testing.B) { run(b, "tagged", 443, tagged, quic) })
	b.Run("tags + protocol, QUIC", func(b *testing.B) { run(b, "alice", 51413, both, quic) })
	b.Run("tags + protocol, DHT dropped", func(b *testing.B) { run(b, "alice", 51413, both, dht) })
}

// Concurrent requests, tag replaces, webhooks and Close racing Write (-race).
func TestCCACLConcurrent(t *testing.T) {
	wh := newCCTestWebhook(t)
	go func() { // drain
		for range wh.events {
		}
	}()
	tags := acl.NewUserTags()
	e, err := NewACLEngineCC([]acl.Rule{
		{Outbound: "reject", Match: `"torrent" in auth.tags && dst.port == 8080`},
		{Outbound: "reject", Match: `protocol == "bittorrent"`, Webhook: &acl.RuleWebhook{URL: wh.srv.URL}},
	}, []OutboundEntry{{Name: "default", Outbound: &ccTestConcurrentOutbound{}}}, nil, ACLEngineOptions{UserTags: tags})
	require.NoError(t, err)
	defer CloseACLEngine(e)

	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			users := map[string]int64{}
			if i%2 == 0 {
				users["u1"] = math.MaxInt64
			}
			_ = tags.Replace("torrent", users)
		}
	}()
	var workers sync.WaitGroup
	for i := range 16 {
		workers.Add(1)
		go func() {
			defer workers.Done()
			id := "u" + string(rune('0'+i%4))
			for j := range 200 {
				port := uint16(6881)
				if j%3 == 0 {
					port = 8080
				}
				conn, err := e.TCP(ccTestAddr(id, "203.0.113.5", port))
				if err != nil {
					continue
				}
				done := make(chan struct{})
				go func() { // Close racing Write
					defer close(done)
					if j%2 == 0 {
						_ = conn.Close()
					}
				}()
				_ = ccTestWriteChunks(t, conn, ccTestHandshake(), 1+j%7)
				<-done
				_ = conn.Close()
			}
		}()
	}
	workers.Wait()
	close(stop)
	wg.Wait()
}

// ccTestConcurrentOutbound hands out independent ccTestConns from many goroutines.
type ccTestConcurrentOutbound struct{}

func (ccTestConcurrentOutbound) TCP(*AddrEx) (net.Conn, error) { return &ccTestConn{}, nil }
func (ccTestConcurrentOutbound) UDP(*AddrEx) (UDPConn, error)  { return &ccTestUDPConn{}, nil }
func (ccTestConcurrentOutbound) CheckUDP(*AddrEx) error        { return nil }
