package server

// FORK (cc): configuration and event types of the cc fork (CC-FORK.md, patches 1 and 2).

import (
	"net"
	"time"
)

// CCConfig holds the settings of the cc fork. A nil *CCConfig in Config.CC
// means the server behaves exactly like upstream.
type CCConfig struct {
	// TorrentDetection enables BitTorrent detection by content: a matching TCP
	// stream is closed before the matching bytes reach the target, a matching
	// UDP datagram is dropped.
	TorrentDetection bool
	// TorrentReporter, if set, receives an event for every detection.
	// ReportTorrent is called on the forwarding path and must never block.
	TorrentReporter CCTorrentReporter
	// PortRestrictions, if set, limits the users it lists to the allowed
	// destination ports. It is checked on every TCP request and every UDP datagram.
	PortRestrictions *CCPortRestrictions
}

// CCTorrentReporter receives BitTorrent detection events.
// Implementations must be thread-safe and must not block.
type CCTorrentReporter interface {
	ReportTorrent(ev CCTorrentEvent)
}

// CCTorrentEvent describes one BitTorrent detection.
type CCTorrentEvent struct {
	ID          string `json:"id"`          // auth id of the user
	Client      string `json:"client"`      // client address (ip:port) of the QUIC connection
	Kind        string `json:"kind"`        // handshake | announce | udp_tracker | dht
	Network     string `json:"network"`     // tcp | udp
	Destination string `json:"destination"` // requested target address
	Timestamp   int64  `json:"ts"`          // unix seconds
}

// CCTorrentKind is the BitTorrent signature that matched.
type CCTorrentKind uint8

const (
	ccTorrentNone CCTorrentKind = iota
	CCTorrentHandshake
	CCTorrentAnnounce
	CCTorrentUDPTracker
	CCTorrentDHT
)

func (k CCTorrentKind) String() string {
	switch k {
	case CCTorrentHandshake:
		return "handshake"
	case CCTorrentAnnounce:
		return "announce"
	case CCTorrentUDPTracker:
		return "udp_tracker"
	case CCTorrentDHT:
		return "dht"
	default:
		return "none"
	}
}

// reportTorrent sends a detection event to the reporter, if any.
func (c *CCConfig) reportTorrent(id string, client net.Addr, kind CCTorrentKind, network, destination string) {
	if c.TorrentReporter == nil {
		return
	}
	var clientAddr string
	if client != nil {
		clientAddr = client.String()
	}
	c.TorrentReporter.ReportTorrent(CCTorrentEvent{
		ID:          id,
		Client:      clientAddr,
		Kind:        kind.String(),
		Network:     network,
		Destination: destination,
		Timestamp:   time.Now().Unix(),
	})
}
