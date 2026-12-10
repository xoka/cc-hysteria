package acl

// FORK (cc): the webhook of a rule (CC-FORK.md, patch 3). The acl package only
// carries it; the ACL engine in extras/outbounds sends the events.

import "time"

// RuleWebhook is the event receiver of a rule: an HTTP POST with a JSON event
// is sent whenever the rule matches.
type RuleWebhook struct {
	URL string // absolute http(s) URL
	// Deduplication suppresses further events of the same rule for the same
	// auth id for this long after one was queued. 0 disables de-duplication.
	Deduplication time.Duration
}
