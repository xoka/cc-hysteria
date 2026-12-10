package cmd

// FORK (cc): config of the cc parts of the ACL (CC-FORK.md): rule webhooks,
// the auth.tags store and its API on the Traffic Stats API server.
//
//	acl:
//	  rules:
//	    - outbound: reject
//	      match: '"torrent" in auth.tags && !(dst.port in [53, 80, 443])'
//	    - outbound: reject
//	      match: protocol == "bittorrent"
//	      webhook: { url: "http://127.0.0.1:9000/hy2/acl", deduplication: 1800 }
//
// A config using none of protocol, auth.tags and webhook runs the upstream
// ACL engine and has no /cc/tags API.

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"time"

	"go.uber.org/zap"

	"github.com/apernet/hysteria/extras/v2/outbounds"
	"github.com/apernet/hysteria/extras/v2/outbounds/acl"
	"github.com/apernet/hysteria/extras/v2/trafficlogger"
)

// ccUserTagStore lets server.go hold the store without importing acl.
type ccUserTagStore = acl.UserTags

// serverConfigACLRuleWebhook is acl.rules[].webhook.
type serverConfigACLRuleWebhook struct {
	URL           string `mapstructure:"url" yaml:"url"`
	Deduplication uint32 `mapstructure:"deduplication" yaml:"deduplication,omitempty"` // seconds per auth id, 0 = off
}

// ccWebhook converts and checks the webhook of a rule entry. It is only
// allowed on rules with an outbound, not on legacy entries.
func (e *serverConfigACLRule) ccWebhook(src string, isRule bool) (*acl.RuleWebhook, error) {
	if e.Webhook == nil {
		return nil, nil
	}
	if !isRule {
		return nil, fmt.Errorf("%s: webhook is only allowed on rules with an outbound", src)
	}
	w := &acl.RuleWebhook{
		URL:           e.Webhook.URL,
		Deduplication: time.Duration(e.Webhook.Deduplication) * time.Second,
	}
	if err := outbounds.ValidateACLWebhook(w); err != nil {
		return nil, fmt.Errorf("%s: %w", src, err)
	}
	return w, nil
}

// ccResolveSink ends the resolver chain used by the ACL engine to resolve
// domain destinations of running UDP flows: it only lets the resolver fill
// ResolveInfo.
type ccResolveSink struct{}

func (ccResolveSink) TCP(*outbounds.AddrEx) (net.Conn, error) {
	return nil, errors.New("not an outbound")
}

func (ccResolveSink) UDP(*outbounds.AddrEx) (outbounds.UDPConn, error) {
	return nil, errors.New("not an outbound")
}

func (ccResolveSink) CheckUDP(*outbounds.AddrEx) error { return nil }

// ccNewACLEngine creates the ACL engine with the cc options.
func (c *serverConfig) ccNewACLEngine(rules []acl.Rule, obs []outbounds.OutboundEntry) (outbounds.PluggableOutbound, error) {
	tags := acl.NewUserTags()
	var resolveUDP func(*outbounds.AddrEx)
	// A resolver config error is left to upstream's own wrapResolver call in
	// fillOutboundConfig, which reports it under the right field.
	if resolver, err := c.wrapResolver(ccResolveSink{}, true); err == nil {
		resolveUDP = func(a *outbounds.AddrEx) { _ = resolver.CheckUDP(a) }
	}
	engine, err := outbounds.NewACLEngineCC(rules, obs, c.geoLoader(), outbounds.ACLEngineOptions{
		UserTags:   tags,
		ResolveUDP: resolveUDP,
		OnWebhookError: func(err error) {
			logger.Warn("ACL webhook request failed", zap.Error(err))
		},
		OnProtocolMatch: func(m outbounds.ProtocolMatch) {
			logger.Debug("ACL protocol match",
				zap.String("id", m.AuthID),
				zap.String("network", m.Network),
				zap.String("source", m.Source),
				zap.String("destination", m.Destination),
				zap.String("protocol", m.Protocol),
				zap.String("signature", m.Signature),
				zap.String("outbound", m.Outbound),
				zap.Bool("rejected", m.Rejected))
		},
	})
	if err != nil {
		return nil, err
	}
	if outbounds.ACLEngineUsesTags(engine) {
		if c.TrafficStats.Listen == "" {
			outbounds.CloseACLEngine(engine)
			return nil, errors.New("rules use auth.tags, which are set through the Traffic Stats API: trafficStats.listen is required")
		}
		c.ccUserTags = tags
	}
	return engine, nil
}

// ccTrafficStatsHandler adds the tags API in front of the Traffic Stats API
// handler when the ACL rules use auth.tags.
func (c *serverConfig) ccTrafficStatsHandler(tss http.Handler) http.Handler {
	if c.ccUserTags == nil {
		return tss
	}
	return trafficlogger.NewCCTagsHandler(c.TrafficStats.Secret, c.ccUserTags, tss)
}
