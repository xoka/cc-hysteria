package outbounds

// FORK (cc): sends rule webhook events (CC-FORK.md, patch 3). One bounded
// queue and one sender for all rules of an ACL engine; the forwarding path
// never waits for it.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"
)

const (
	ccWebhookQueueSize = 256
	ccWebhookTimeout   = 5 * time.Second
)

type ccWebhookPost struct {
	url string
	ev  *ccWebhookEvent
}

type ccWebhookSender struct {
	client  *http.Client
	onError func(error)
	queue   chan ccWebhookPost

	ctx       context.Context
	cancel    context.CancelFunc
	wg        sync.WaitGroup
	closeOnce sync.Once
}

func newCCWebhookSender(queueSize int, timeout time.Duration, onError func(error)) *ccWebhookSender {
	ctx, cancel := context.WithCancel(context.Background())
	s := &ccWebhookSender{
		client:  &http.Client{Timeout: timeout},
		onError: onError,
		queue:   make(chan ccWebhookPost, queueSize),
		ctx:     ctx,
		cancel:  cancel,
	}
	s.wg.Add(1)
	go s.run()
	return s
}

// enqueue queues an event without blocking. It returns false if the queue is
// full or the sender is closed (the event is dropped).
func (s *ccWebhookSender) enqueue(url string, ev *ccWebhookEvent) bool {
	if s.ctx.Err() != nil {
		return false
	}
	select {
	case s.queue <- ccWebhookPost{url, ev}:
		return true
	default:
		return false
	}
}

func (s *ccWebhookSender) run() {
	defer s.wg.Done()
	for {
		select {
		case <-s.ctx.Done():
			return
		case p := <-s.queue:
			if err := s.post(p); err != nil && s.onError != nil && s.ctx.Err() == nil {
				s.onError(err)
			}
		}
	}
}

func (s *ccWebhookSender) post(p ccWebhookPost) error {
	body, err := json.Marshal(p.ev)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(s.ctx, http.MethodPost, p.url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
	if resp.StatusCode >= 400 {
		return fmt.Errorf("webhook %s returned status %d", p.url, resp.StatusCode)
	}
	return nil
}

// close stops the sender. Queued events are discarded, a request in flight is
// cancelled.
func (s *ccWebhookSender) close() {
	s.closeOnce.Do(func() {
		s.cancel()
		s.wg.Wait()
		s.client.CloseIdleConnections()
	})
}
