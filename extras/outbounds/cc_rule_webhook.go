package outbounds

// FORK (cc): the webhook of one ACL rule, with de-duplication per auth id
// (CC-FORK.md, patch 3).

import (
	"sync"
	"time"
)

type ccRuleWebhook struct {
	url    string
	dedup  time.Duration
	sender *ccWebhookSender
	now    func() time.Time

	mu        sync.Mutex
	seen      map[string]time.Time // auth id -> last queued event
	lastSweep time.Time
}

// fire queues ev unless an event of the same auth id was queued within the
// de-duplication window. Only a queued event opens the window: one dropped
// because the queue was full does not suppress the next attempt.
func (w *ccRuleWebhook) fire(id string, ev *ccWebhookEvent) {
	if w.dedup <= 0 {
		w.sender.enqueue(w.url, ev)
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	now := w.now()
	w.sweep(now)
	if last, ok := w.seen[id]; ok && now.Sub(last) < w.dedup {
		return
	}
	if w.sender.enqueue(w.url, ev) {
		w.seen[id] = now
	}
}

// suppressed reports whether an event of auth id would be de-duplicated now.
// It lets callers skip building the event on the hot path.
func (w *ccRuleWebhook) suppressed(id string) bool {
	if w.dedup <= 0 {
		return false
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	last, ok := w.seen[id]
	return ok && w.now().Sub(last) < w.dedup
}

// sweep forgets expired ids at most once per window. w.mu must be held.
func (w *ccRuleWebhook) sweep(now time.Time) {
	if now.Sub(w.lastSweep) < w.dedup {
		return
	}
	w.lastSweep = now
	for id, last := range w.seen {
		if now.Sub(last) >= w.dedup {
			delete(w.seen, id)
		}
	}
}
