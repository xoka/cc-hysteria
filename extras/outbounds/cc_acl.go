package outbounds

// FORK (cc): the cc parts of the ACL engine (CC-FORK.md): the protocol and
// auth.tags env fields and rule webhooks. Upstream acl.go only branches here
// when aclEngine.cc is set, which NewACLEngineCC does only if the rules use
// one of these; otherwise the engine is exactly upstream's.

import (
	"errors"
	"fmt"
	"math"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/apernet/hysteria/extras/v2/outbounds/acl"
)

// ACLEngineOptions configures the cc parts of the ACL engine.
type ACLEngineOptions struct {
	// UserTags is the store read by auth.tags. nil: auth.tags is always empty.
	UserTags *acl.UserTags
	// ResolveUDP resolves a domain destination of a running UDP flow in place
	// (sets ResolveInfo), the same way the resolver in front of the engine
	// does, for rules that are re-checked per datagram. nil: such
	// destinations are re-checked without IP addresses.
	ResolveUDP func(reqAddr *AddrEx)
	// OnWebhookError is called by the webhook sender on failed requests.
	OnWebhookError func(error)
	// OnProtocolMatch is called when content is recognised as a protocol and
	// the rules are re-checked with it: once per TCP stream, once per UDP
	// destination of a flow (until the rules are re-checked). Must not block.
	OnProtocolMatch func(ProtocolMatch)
}

// ProtocolMatch describes content recognised as a protocol (for logs).
type ProtocolMatch struct {
	AuthID      string
	Network     string // tcp | udp
	Source      string // client address, "" if unknown
	Destination string // requested host:port
	Protocol    string // e.g. "bittorrent"
	Signature   string // which signature matched, e.g. "handshake", "dht_announce", "utp"
	Outbound    string // outbound of the rule that matched with the protocol, "" = none (default)
	Rejected    bool   // the traffic is cut / dropped
}

// ccACL is the state of the cc parts of an ACL engine.
type ccACL struct {
	rules      acl.CompiledRuleSet[*ccRuleTarget]
	usage      acl.Usage
	tags       *acl.UserTags
	resolveUDP func(*AddrEx)
	onMatch    func(ProtocolMatch)
	sender     *ccWebhookSender // nil if no rule has a webhook
	now        func() time.Time
}

// NewACLEngineCC creates an ACL engine like NewACLEngine that also supports
// the protocol and auth.tags env fields and rule webhooks. If the rules use
// none of them, the result is the upstream engine.
func NewACLEngineCC(rules []acl.Rule, outbounds []OutboundEntry, geoLoader acl.GeoLoader, opts ACLEngineOptions) (PluggableOutbound, error) {
	hasWebhook := false
	for _, r := range rules {
		if r.Webhook != nil {
			if err := ValidateACLWebhook(r.Webhook); err != nil {
				return nil, &acl.CompilationError{Source: r.Source, Message: err.Error()}
			}
			hasWebhook = true
		}
	}
	upstream, err := NewACLEngine(rules, outbounds, geoLoader)
	if err != nil {
		return nil, err
	}
	usage := acl.RulesUsage(rules)
	if !hasWebhook && !usage.Protocol && !usage.AuthTags {
		return upstream, nil
	}

	obMap := outboundsToMap(outbounds)
	c := &ccACL{
		usage:      usage,
		tags:       opts.UserTags,
		resolveUDP: opts.ResolveUDP,
		onMatch:    opts.OnProtocolMatch,
		now:        time.Now,
	}
	if hasWebhook {
		c.sender = newCCWebhookSender(ccWebhookQueueSize, ccWebhookTimeout, opts.OnWebhookError)
	}
	// One target per rule (keyed by the rule index), so that a match tells
	// which rule matched. Outbound names were checked by NewACLEngine.
	indexRules := make([]acl.Rule, len(rules))
	targets := make(map[string]*ccRuleTarget, len(rules))
	for i, r := range rules {
		t := &ccRuleTarget{Outbound: obMap[strings.ToLower(r.Outbound)], Name: r.Outbound}
		if r.Webhook != nil {
			t.Webhook = &ccRuleWebhook{
				url:    r.Webhook.URL,
				dedup:  r.Webhook.Deduplication,
				sender: c.sender,
				now:    c.now,
				seen:   make(map[string]time.Time),
			}
		}
		key := strconv.Itoa(i)
		targets[key] = t
		r.Outbound = key
		indexRules[i] = r
	}
	c.rules, err = acl.Compile[*ccRuleTarget](indexRules, targets, aclCacheSize, geoLoader)
	if err != nil {
		if c.sender != nil {
			c.sender.close()
		}
		return nil, err
	}
	return &aclEngine{Default: obMap["default"], cc: c}, nil
}

// ValidateACLWebhook checks the webhook of a rule.
func ValidateACLWebhook(w *acl.RuleWebhook) error {
	u, err := url.Parse(w.URL)
	if err != nil {
		return fmt.Errorf("invalid webhook url: %w", err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("webhook url must be an absolute http(s) URL, got %q", w.URL)
	}
	if w.Deduplication < 0 {
		return errors.New("webhook deduplication must not be negative")
	}
	return nil
}

// CloseACLEngine stops the webhook sender of an engine created by
// NewACLEngineCC, if any. Other outbounds are ignored.
func CloseACLEngine(ob PluggableOutbound) {
	if a, ok := ob.(*aclEngine); ok && a.cc != nil && a.cc.sender != nil {
		a.cc.sender.close()
	}
}

// udpDynamic reports whether UDP decisions can change during a flow, so that
// they are made per datagram by ccUDPConn instead of once per destination.
func (c *ccACL) udpDynamic() bool {
	return c.usage.Protocol || c.usage.AuthTags
}

// tagCheck returns the validity of a decision depending on the tags of id
// (see acl.UserTags.Check).
func (c *ccACL) tagCheck(id string) (gen uint64, recheckAt int64) {
	if !c.usage.AuthTags || c.tags == nil {
		return 0, math.MaxInt64
	}
	return c.tags.Check(id)
}

// tagsValid reports whether a decision taken with (gen, recheckAt) is still valid.
func (c *ccACL) tagsValid(gen uint64, recheckAt int64) bool {
	if !c.usage.AuthTags || c.tags == nil {
		return true
	}
	if c.tags.Generation() != gen {
		return false
	}
	return recheckAt == math.MaxInt64 || c.tags.Now() < recheckAt
}

// ccHandle is aclEngine.handle with the cc env fields; it also returns the
// matched rule (nil if none).
func (a *aclEngine) ccHandle(reqAddr *AddrEx, proto acl.Protocol, protocol string) (PluggableOutbound, *ccRuleTarget) {
	req := acl.Request{
		Proto:    proto,
		Host:     reqAddr.Host,
		Port:     reqAddr.Port,
		Protocol: protocol,
		UserTags: a.cc.tags,
	}
	if reqAddr.ResolveInfo != nil {
		req.IPv4 = reqAddr.ResolveInfo.IPv4
		req.IPv6 = reqAddr.ResolveInfo.IPv6
	}
	if reqAddr.Info != nil {
		req.AuthID = reqAddr.Info.AuthID
		req.ClientAddr = reqAddr.Info.ClientAddr
	}
	t, hijackIP := a.cc.rules.Match(&req)
	if t == nil {
		return a.Default, nil
	}
	if hijackIP != nil {
		// Same as handle: rewrite both Host & ResolveInfo.
		reqAddr.Host = hijackIP.String()
		if ip4 := hijackIP.To4(); ip4 != nil {
			reqAddr.ResolveInfo = &ResolveInfo{IPv4: ip4}
		} else {
			reqAddr.ResolveInfo = &ResolveInfo{IPv6: hijackIP}
		}
	}
	return t.Outbound, t
}

func ccAuthID(addr *AddrEx) string {
	if addr.Info == nil {
		return ""
	}
	return addr.Info.AuthID
}

func ccSource(addr *AddrEx) string {
	if addr.Info == nil || addr.Info.ClientAddr == nil {
		return ""
	}
	return addr.Info.ClientAddr.String()
}

// fire sends the webhook event of the matched rule t, if it has a webhook.
// addr is the request as received (before hijack).
func (c *ccACL) fire(t *ccRuleTarget, addr *AddrEx, network, protocol string) {
	if t == nil || t.Webhook == nil {
		return
	}
	id := ccAuthID(addr)
	if t.Webhook.suppressed(id) {
		return
	}
	ev := &ccWebhookEvent{
		Protocol:    &protocol,
		Network:     &network,
		Destination: ptrTo(net.JoinHostPort(addr.Host, strconv.Itoa(int(addr.Port)))),
		OutboundTag: ptrTo(t.Name),
		Timestamp:   c.now().Unix(),
	}
	if id != "" {
		ev.Email = &id
	}
	if src := ccSource(addr); src != "" {
		ev.Source = &src
	}
	t.Webhook.fire(id, ev)
}

func ptrTo[T any](v T) *T { return &v }

// report calls OnProtocolMatch, if set.
func (c *ccACL) report(addr *AddrEx, network string, sig ccTorrentSignature, t *ccRuleTarget, rejected bool) {
	if c.onMatch == nil {
		return
	}
	m := ProtocolMatch{
		AuthID:      ccAuthID(addr),
		Network:     network,
		Source:      ccSource(addr),
		Destination: net.JoinHostPort(addr.Host, strconv.Itoa(int(addr.Port))),
		Protocol:    ccProtocolBitTorrent,
		Signature:   sig.String(),
		Rejected:    rejected,
	}
	if t != nil {
		m.Outbound = t.Name
	}
	c.onMatch(m)
}

// rematch re-evaluates the rules for addr (as received) with a recognised
// protocol. It returns the matched rule and whether the traffic is cut: the
// outbound is the built-in reject. Any other outbound passes the traffic as
// it is: an established connection cannot be moved to another outbound.
func (a *aclEngine) rematch(addr *AddrEx, proto acl.Protocol, protocol string) (*ccRuleTarget, bool) {
	r := *addr
	ob, t := a.ccHandle(&r, proto, protocol)
	_, cut := ob.(*aclRejectOutbound)
	return t, cut
}

func (a *aclEngine) ccTCP(reqAddr *AddrEx) (net.Conn, error) {
	orig := *reqAddr
	ob, t := a.ccHandle(reqAddr, acl.ProtocolTCP, "")
	a.cc.fire(t, &orig, "tcp", "")
	conn, err := ob.TCP(reqAddr)
	if err != nil || conn == nil || !a.cc.usage.Protocol {
		return conn, err
	}
	return newCCProtocolConn(conn, func(sig ccTorrentSignature) bool {
		t, cut := a.rematch(&orig, acl.ProtocolTCP, ccProtocolBitTorrent)
		a.cc.fire(t, &orig, "tcp", ccProtocolBitTorrent)
		a.cc.report(&orig, "tcp", sig, t, cut)
		return cut
	}), nil
}

func (a *aclEngine) ccUDP(reqAddr *AddrEx) (UDPConn, error) {
	orig := *reqAddr
	gen, recheckAt := a.cc.tagCheck(ccAuthID(reqAddr)) // before the decision, see acl.UserTags.Check
	ob, t := a.ccHandle(reqAddr, acl.ProtocolUDP, "")
	a.cc.fire(t, &orig, "udp", "")
	conn, err := ob.UDP(reqAddr)
	if err != nil || conn == nil || !a.cc.udpDynamic() {
		return conn, err
	}
	return newCCUDPConn(a, conn, &orig, gen, recheckAt), nil
}

func (a *aclEngine) ccCheckUDP(reqAddr *AddrEx) error {
	if a.cc.udpDynamic() {
		// The decision may change during the flow (tags, protocol), but the
		// session caches what CheckUDP returns for each destination. So it is
		// made per datagram by the session's ccUDPConn, which applies the
		// same rules (outbound + its CheckUDP) and re-checks on changes.
		return nil
	}
	orig := *reqAddr
	ob, t := a.ccHandle(reqAddr, acl.ProtocolUDP, "")
	a.cc.fire(t, &orig, "udp", "")
	return ob.CheckUDP(reqAddr)
}

// ACLEngineUsesTags reports whether ob is an ACL engine whose rules read
// auth.tags.
func ACLEngineUsesTags(ob PluggableOutbound) bool {
	a, ok := ob.(*aclEngine)
	return ok && a.cc != nil && a.cc.usage.AuthTags
}
