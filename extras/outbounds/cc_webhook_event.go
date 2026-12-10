package outbounds

// FORK (cc): the JSON event of a rule webhook (CC-FORK.md, patch 3).

// ccWebhookEvent has the same JSON shape as the event of Xray's router
// webhook (app/router/webhook.go: every key always present, absent values are
// null), so that one parser handles both cores. Mapping:
//
//	email       auth id of the user (null if empty)
//	protocol    "bittorrent" on a protocol re-match, "" otherwise
//	network     "tcp" | "udp"
//	source      client address ip:port of the QUIC connection (null if unknown)
//	destination requested host:port (before hijack)
//	outboundTag outbound of the matched rule, as written in the config
//	ts          unix seconds
//
// level, originalTarget, routeTarget, inboundTag, inboundName and inboundLocal
// have no Hysteria counterpart and are always null.
type ccWebhookEvent struct {
	Email          *string `json:"email"`
	Level          *uint32 `json:"level"`
	Protocol       *string `json:"protocol"`
	Network        *string `json:"network"`
	Source         *string `json:"source"`
	Destination    *string `json:"destination"`
	OriginalTarget *string `json:"originalTarget"`
	RouteTarget    *string `json:"routeTarget"`
	InboundTag     *string `json:"inboundTag"`
	InboundName    *string `json:"inboundName"`
	InboundLocal   *string `json:"inboundLocal"`
	OutboundTag    *string `json:"outboundTag"`
	Timestamp      int64   `json:"ts"`
}
