package outbounds

// FORK (cc): what one ACL rule resolves to in the cc engine (CC-FORK.md).

// ccRuleTarget is the compiled "outbound" of one rule in the cc engine: the
// rules are compiled with one target per rule, so a match (cached or not)
// also tells which rule matched and thus which webhook to fire.
type ccRuleTarget struct {
	Outbound PluggableOutbound
	Name     string         // outbound name as written in the rule
	Webhook  *ccRuleWebhook // nil if the rule has none
}

// rejects reports whether the rule cuts the traffic: its outbound is the
// built-in reject outbound (a user outbound named "reject" forwards).
func (t *ccRuleTarget) rejects() bool {
	_, ok := t.Outbound.(*aclRejectOutbound)
	return ok
}
