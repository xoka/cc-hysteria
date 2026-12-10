package server

// FORK (cc): BitTorrent detection events sent as HTTP POST JSON (CC-FORK.md,
// patch 1). Modelled on the router webhook of Xray, but with a bounded queue
// and a single sender instead of one goroutine per event.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sync"
	"time"
)

const (
	ccTorrentWebhookDefaultQueueSize = 256
	ccTorrentWebhookDefaultTimeout   = 5 * time.Second
)

// CCTorrentWebhookConfig configures CCTorrentWebhook.
type CCTorrentWebhookConfig struct {
	URL string // http(s) URL to POST events to
	// Deduplication suppresses further events of the same auth id for this long
	// after one was queued. 0 disables de-duplication.
	Deduplication time.Duration
	QueueSize     int           // events waiting to be sent; more are dropped (default 256)
	Timeout       time.Duration // per request (default 5s)
	OnError       func(error)   // optional, called by the sender on failed requests
}

// CCTorrentWebhook is a CCTorrentReporter that POSTs events as JSON.
// ReportTorrent never blocks: events are queued and sent by one background
// sender; when the queue is full the event is dropped.
type CCTorrentWebhook struct {
	url     string
	dedup   time.Duration
	client  *http.Client
	onError func(error)
	queue   chan CCTorrentEvent

	mu        sync.Mutex
	seen      map[string]time.Time // auth id -> last queued event
	lastSweep time.Time

	ctx       context.Context
	cancel    context.CancelFunc
	wg        sync.WaitGroup
	closeOnce sync.Once
}

func NewCCTorrentWebhook(cfg CCTorrentWebhookConfig) (*CCTorrentWebhook, error) {
	u, err := url.Parse(cfg.URL)
	if err != nil {
		return nil, err
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("webhook URL must be an absolute http(s) URL, got %q", cfg.URL)
	}
	if cfg.Deduplication < 0 {
		return nil, errors.New("webhook deduplication must not be negative")
	}
	queueSize := cfg.QueueSize
	if queueSize <= 0 {
		queueSize = ccTorrentWebhookDefaultQueueSize
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = ccTorrentWebhookDefaultTimeout
	}
	ctx, cancel := context.WithCancel(context.Background())
	w := &CCTorrentWebhook{
		url:     cfg.URL,
		dedup:   cfg.Deduplication,
		client:  &http.Client{Timeout: timeout},
		onError: cfg.OnError,
		queue:   make(chan CCTorrentEvent, queueSize),
		seen:    make(map[string]time.Time),
		ctx:     ctx,
		cancel:  cancel,
	}
	w.wg.Add(1)
	go w.send()
	return w, nil
}

// ReportTorrent implements CCTorrentReporter.
func (w *CCTorrentWebhook) ReportTorrent(ev CCTorrentEvent) {
	w.mu.Lock()
	defer w.mu.Unlock()
	now := time.Now()
	if w.dedup > 0 {
		w.sweep(now)
		if last, ok := w.seen[ev.ID]; ok && now.Sub(last) < w.dedup {
			return
		}
	}
	select {
	case w.queue <- ev:
		// Only a queued event opens the window: a dropped one must not
		// suppress the next attempt.
		if w.dedup > 0 {
			w.seen[ev.ID] = now
		}
	default:
		// Queue full: drop, never block forwarding.
	}
}

// sweep forgets expired ids at most once per window. w.mu must be held.
func (w *CCTorrentWebhook) sweep(now time.Time) {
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

func (w *CCTorrentWebhook) send() {
	defer w.wg.Done()
	for {
		select {
		case <-w.ctx.Done():
			return
		case ev := <-w.queue:
			if err := w.post(ev); err != nil && w.onError != nil && w.ctx.Err() == nil {
				w.onError(err)
			}
		}
	}
}

func (w *CCTorrentWebhook) post(ev CCTorrentEvent) error {
	body, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(w.ctx, http.MethodPost, w.url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := w.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
	if resp.StatusCode >= 400 {
		return fmt.Errorf("webhook returned status %d", resp.StatusCode)
	}
	return nil
}

// Close stops the sender. Events still queued are discarded; a request in
// flight is cancelled.
func (w *CCTorrentWebhook) Close() error {
	w.closeOnce.Do(func() {
		w.cancel()
		w.wg.Wait()
		w.client.CloseIdleConnections()
	})
	return nil
}
