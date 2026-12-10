package server

// FORK (cc): tests of the per-datagram check used by udpIOImpl.ReceiveMessage.

import (
	"net"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"github.com/apernet/hysteria/core/v2/internal/protocol"
)

type ccRecordingReporter struct {
	mu     sync.Mutex
	events []CCTorrentEvent
}

func (r *ccRecordingReporter) ReportTorrent(ev CCTorrentEvent) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, ev)
}

var ccTestClient = &net.UDPAddr{IP: net.IPv4(198, 51, 100, 7), Port: 51234}

func TestCCDropDatagramOff(t *testing.T) {
	msg := &protocol.UDPMessage{Addr: "router.example:6881", Data: []byte(ccTestKRPCMessages()["ping query"])}
	assert.False(t, ccDropDatagram(nil, "u", ccTestClient, msg), "no CC config: upstream behaviour")
	assert.False(t, ccDropDatagram(&CCConfig{}, "u", ccTestClient, msg), "detection disabled")
}

func TestCCDropDatagramTorrent(t *testing.T) {
	rep := &ccRecordingReporter{}
	cc := &CCConfig{TorrentDetection: true, TorrentReporter: rep}

	dht := &protocol.UDPMessage{Addr: "router.example:6881", Data: []byte(ccTestKRPCMessages()["get_peers query"])}
	assert.True(t, ccDropDatagram(cc, "u1", ccTestClient, dht))
	tracker := &protocol.UDPMessage{Addr: "tracker.example:1337", Data: ccTestUDPTrackerConnect()}
	assert.True(t, ccDropDatagram(cc, "u2", ccTestClient, tracker))

	frag := &protocol.UDPMessage{Addr: "router.example:6881", FragCount: 2, Data: dht.Data}
	assert.False(t, ccDropDatagram(cc, "u1", ccTestClient, frag), "fragments are not inspected")
	quic := &protocol.UDPMessage{Addr: "example.com:443", Data: ccTestQUICShort(0x41)}
	assert.False(t, ccDropDatagram(cc, "u1", ccTestClient, quic))

	assert.Len(t, rep.events, 2)
	ev := rep.events[0]
	assert.Equal(t, "u1", ev.ID)
	assert.Equal(t, "198.51.100.7:51234", ev.Client)
	assert.Equal(t, "dht", ev.Kind)
	assert.Equal(t, "udp", ev.Network)
	assert.Equal(t, "router.example:6881", ev.Destination)
	assert.InDelta(t, time.Now().Unix(), ev.Timestamp, 5)
	assert.Equal(t, "udp_tracker", rep.events[1].Kind)
}

func TestCCDropDatagramNoReporter(t *testing.T) {
	cc := &CCConfig{TorrentDetection: true}
	dht := &protocol.UDPMessage{Addr: "router.example:6881", Data: []byte(ccTestKRPCMessages()["ping response"])}
	assert.True(t, ccDropDatagram(cc, "u", nil, dht), "detection cuts even without a reporter")
}

func TestCCDropDatagramPortRestriction(t *testing.T) {
	r := NewCCPortRestrictions()
	cc := &CCConfig{PortRestrictions: r}
	quic := ccTestQUICShort(0x41)
	m443 := &protocol.UDPMessage{Addr: "example.com:443", Data: quic}
	m6881 := &protocol.UDPMessage{Addr: "1.2.3.4:6881", Data: quic}
	frag := &protocol.UDPMessage{Addr: "1.2.3.4:6881", FragCount: 3, Data: quic}

	assert.False(t, ccDropDatagram(cc, "u", ccTestClient, m6881))
	assert.NoError(t, r.Replace(CCPortRestrictionSet{AllowedPorts: []int{53, 443}, Users: map[string]int64{"u": time.Now().Add(time.Hour).Unix()}}))
	assert.False(t, ccDropDatagram(cc, "u", ccTestClient, m443))
	assert.True(t, ccDropDatagram(cc, "u", ccTestClient, m6881))
	assert.True(t, ccDropDatagram(cc, "u", ccTestClient, frag), "the restriction applies to fragments too")
	assert.False(t, ccDropDatagram(cc, "other", ccTestClient, m6881))

	// Lifting the restriction applies to the next datagram (no per-session cache).
	assert.NoError(t, r.Replace(CCPortRestrictionSet{}))
	assert.False(t, ccDropDatagram(cc, "u", ccTestClient, m6881))
}

func TestCCDropDatagramAllocs(t *testing.T) {
	r := NewCCPortRestrictions()
	_ = r.Replace(CCPortRestrictionSet{AllowedPorts: []int{53, 443}, Users: map[string]int64{"bad": time.Now().Add(time.Hour).Unix()}})
	cc := &CCConfig{TorrentDetection: true, PortRestrictions: r, TorrentReporter: &ccRecordingReporter{}}
	quic := &protocol.UDPMessage{Addr: "example.com:443", Data: ccTestQUICShort(0x41)}
	quicD := &protocol.UDPMessage{Addr: "example.com:443", Data: ccTestQUICShort('d')}
	dns := &protocol.UDPMessage{Addr: "8.8.8.8:53", Data: ccTestDNSQuery()}
	allocs := testing.AllocsPerRun(1000, func() {
		_ = ccDropDatagram(cc, "good", ccTestClient, quic)
		_ = ccDropDatagram(cc, "bad", ccTestClient, quic)
		_ = ccDropDatagram(cc, "bad", ccTestClient, quicD)
		_ = ccDropDatagram(cc, "good", ccTestClient, dns)
	})
	assert.Zero(t, allocs, "the per-datagram check must not allocate for normal traffic")
}

func BenchmarkCCDropDatagram(b *testing.B) {
	r := NewCCPortRestrictions()
	_ = r.Replace(CCPortRestrictionSet{AllowedPorts: []int{53, 80, 443}, Users: map[string]int64{"bad": time.Now().Add(time.Hour).Unix()}})
	cases := []struct {
		name string
		cc   *CCConfig
		id   string
		msg  *protocol.UDPMessage
	}{
		{"off", nil, "good", &protocol.UDPMessage{Addr: "example.com:443", Data: ccTestQUICShort(0x41)}},
		{"quic", &CCConfig{TorrentDetection: true}, "good", &protocol.UDPMessage{Addr: "example.com:443", Data: ccTestQUICShort(0x41)}},
		{"quic_d_first_byte", &CCConfig{TorrentDetection: true}, "good", &protocol.UDPMessage{Addr: "example.com:443", Data: ccTestQUICShort('d')}},
		{"quic_restricted_user", &CCConfig{TorrentDetection: true, PortRestrictions: r}, "bad", &protocol.UDPMessage{Addr: "example.com:443", Data: ccTestQUICShort(0x41)}},
		{"quic_unrestricted_user", &CCConfig{TorrentDetection: true, PortRestrictions: r}, "good", &protocol.UDPMessage{Addr: "example.com:443", Data: ccTestQUICShort(0x41)}},
		{"dht_query", &CCConfig{TorrentDetection: true}, "good", &protocol.UDPMessage{Addr: "router.example:6881", Data: []byte(ccTestKRPCMessages()["announce_peer query"])}},
	}
	for _, c := range cases {
		b.Run(c.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				_ = ccDropDatagram(c.cc, c.id, ccTestClient, c.msg)
			}
		})
	}
}
