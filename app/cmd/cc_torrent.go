package cmd

// FORK (cc): the ccTorrent config key (CC-FORK.md, patches 1 and 2).
//
//	ccTorrent:
//	  webhook: http://127.0.0.1:9000/hy2/torrent  # optional, event receiver
//	  deduplication: 60                           # seconds per auth id, 0 = off
//
// Absent key: both patches are off and the server behaves like upstream.
// Present key: BitTorrent detection is on (cut + event if webhook is set);
// the port restriction set and its API (PUT/GET /cc/restrictions on the
// Traffic Stats API server) are on when trafficStats.listen is set as well.

import (
	"net/http"
	"time"

	"go.uber.org/zap"

	"github.com/apernet/hysteria/core/v2/server"
	"github.com/apernet/hysteria/extras/v2/trafficlogger"
)

type serverConfigCCTorrent struct {
	Webhook       string `mapstructure:"webhook"`
	Deduplication uint32 `mapstructure:"deduplication"` // seconds
}

func (c *serverConfig) fillCCTorrent(hyConfig *server.Config) error {
	if c.CCTorrent == nil {
		return nil
	}
	cc := &server.CCConfig{TorrentDetection: true}
	if c.CCTorrent.Webhook != "" {
		wh, err := server.NewCCTorrentWebhook(server.CCTorrentWebhookConfig{
			URL:           c.CCTorrent.Webhook,
			Deduplication: time.Duration(c.CCTorrent.Deduplication) * time.Second,
			OnError: func(err error) {
				logger.Warn("ccTorrent webhook request failed", zap.Error(err))
			},
		})
		if err != nil {
			return configError{Field: "ccTorrent.webhook", Err: err}
		}
		cc.TorrentReporter = wh
	}
	if c.TrafficStats.Listen != "" {
		cc.PortRestrictions = server.NewCCPortRestrictions()
	}
	hyConfig.CC = cc
	return nil
}

// ccTrafficStatsHandler adds the restriction API in front of the Traffic Stats
// API handler when the restriction set is enabled.
func ccTrafficStatsHandler(hyConfig *server.Config, secret string, tss http.Handler) http.Handler {
	if hyConfig.CC == nil || hyConfig.CC.PortRestrictions == nil {
		return tss
	}
	return trafficlogger.NewCCRestrictionsHandler(secret, hyConfig.CC.PortRestrictions, tss)
}
