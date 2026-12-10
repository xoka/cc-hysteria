package server

// FORK (cc): tests of the detection event webhook.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type ccWebhookReceiver struct {
	mu     sync.Mutex
	events []CCTorrentEvent
	got    chan struct{}
}

func newCCWebhookReceiver(t *testing.T, block <-chan struct{}) (*ccWebhookReceiver, *httptest.Server) {
	rcv := &ccWebhookReceiver{got: make(chan struct{}, 1024)}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var ev CCTorrentEvent
		assert.Equal(t, http.MethodPost, r.Method)
		assert.Equal(t, "application/json", r.Header.Get("Content-Type"))
		assert.NoError(t, json.NewDecoder(r.Body).Decode(&ev))
		rcv.mu.Lock()
		rcv.events = append(rcv.events, ev)
		rcv.mu.Unlock()
		rcv.got <- struct{}{}
		if block != nil {
			<-block
		}
	}))
	t.Cleanup(srv.Close)
	return rcv, srv
}

func (r *ccWebhookReceiver) wait(t *testing.T, n int) []CCTorrentEvent {
	t.Helper()
	for range n {
		select {
		case <-r.got:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for webhook events")
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]CCTorrentEvent{}, r.events...)
}

func (r *ccWebhookReceiver) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.events)
}

func TestCCTorrentWebhookConfig(t *testing.T) {
	for _, u := range []string{"", "127.0.0.1:9000", "ftp://x/y", "http://", "://x"} {
		_, err := NewCCTorrentWebhook(CCTorrentWebhookConfig{URL: u})
		assert.Error(t, err, u)
	}
	_, err := NewCCTorrentWebhook(CCTorrentWebhookConfig{URL: "http://127.0.0.1:1/x", Deduplication: -1})
	assert.Error(t, err)
}

func TestCCTorrentWebhookEvent(t *testing.T) {
	rcv, srv := newCCWebhookReceiver(t, nil)
	wh, err := NewCCTorrentWebhook(CCTorrentWebhookConfig{URL: srv.URL})
	require.NoError(t, err)
	defer wh.Close()

	ev := CCTorrentEvent{ID: "u1", Client: "198.51.100.7:51234", Kind: "dht", Network: "udp", Destination: "router.example:6881", Timestamp: 1700000000}
	wh.ReportTorrent(ev)
	assert.Equal(t, []CCTorrentEvent{ev}, rcv.wait(t, 1))
}

func TestCCTorrentWebhookJSONShape(t *testing.T) {
	jb, err := json.Marshal(CCTorrentEvent{ID: "u", Client: "c", Kind: "k", Network: "n", Destination: "d", Timestamp: 1})
	require.NoError(t, err)
	assert.JSONEq(t, `{"id":"u","client":"c","kind":"k","network":"n","destination":"d","ts":1}`, string(jb))
}

func TestCCTorrentWebhookDeduplication(t *testing.T) {
	rcv, srv := newCCWebhookReceiver(t, nil)
	wh, err := NewCCTorrentWebhook(CCTorrentWebhookConfig{URL: srv.URL, Deduplication: time.Hour})
	require.NoError(t, err)
	defer wh.Close()

	for range 10 {
		wh.ReportTorrent(CCTorrentEvent{ID: "a", Kind: "dht"})
		wh.ReportTorrent(CCTorrentEvent{ID: "b", Kind: "handshake"})
	}
	events := rcv.wait(t, 2)
	time.Sleep(100 * time.Millisecond)
	assert.Equal(t, 2, rcv.count(), "one event per id within the window")
	ids := []string{events[0].ID, events[1].ID}
	assert.ElementsMatch(t, []string{"a", "b"}, ids)

	// The window expires.
	wh2, err := NewCCTorrentWebhook(CCTorrentWebhookConfig{URL: srv.URL, Deduplication: 500 * time.Millisecond})
	require.NoError(t, err)
	defer wh2.Close()
	wh2.ReportTorrent(CCTorrentEvent{ID: "c"})
	wh2.ReportTorrent(CCTorrentEvent{ID: "c"}) // inside the window
	rcv.wait(t, 1)
	time.Sleep(700 * time.Millisecond)
	wh2.ReportTorrent(CCTorrentEvent{ID: "c"})
	rcv.wait(t, 1)
	time.Sleep(100 * time.Millisecond)
	assert.Equal(t, 4, rcv.count())
}

func TestCCTorrentWebhookNoDeduplication(t *testing.T) {
	rcv, srv := newCCWebhookReceiver(t, nil)
	wh, err := NewCCTorrentWebhook(CCTorrentWebhookConfig{URL: srv.URL})
	require.NoError(t, err)
	defer wh.Close()
	for range 5 {
		wh.ReportTorrent(CCTorrentEvent{ID: "a"})
		rcv.wait(t, 1) // keep the queue from overflowing
	}
	assert.Equal(t, 5, rcv.count())
}

func TestCCTorrentWebhookSlowReceiverNonBlocking(t *testing.T) {
	block := make(chan struct{})
	rcv, srv := newCCWebhookReceiver(t, block)
	defer close(block)
	wh, err := NewCCTorrentWebhook(CCTorrentWebhookConfig{URL: srv.URL, QueueSize: 2, Timeout: 10 * time.Second})
	require.NoError(t, err)
	defer wh.Close()

	start := time.Now()
	for range 10000 {
		wh.ReportTorrent(CCTorrentEvent{ID: "a"})
	}
	assert.Less(t, time.Since(start), time.Second, "ReportTorrent must not block on a slow receiver")
	rcv.wait(t, 1)
	assert.Equal(t, 1, rcv.count(), "the sender is stuck in the first request")
}

func TestCCTorrentWebhookDroppedEventDoesNotOpenWindow(t *testing.T) {
	block := make(chan struct{})
	rcv, srv := newCCWebhookReceiver(t, block)
	wh, err := NewCCTorrentWebhook(CCTorrentWebhookConfig{URL: srv.URL, QueueSize: 1, Deduplication: time.Hour})
	require.NoError(t, err)
	defer wh.Close()

	wh.ReportTorrent(CCTorrentEvent{ID: "x"})
	rcv.wait(t, 1)                            // the sender is now blocked in the request for x
	wh.ReportTorrent(CCTorrentEvent{ID: "y"}) // queued
	wh.ReportTorrent(CCTorrentEvent{ID: "z"}) // queue full: dropped
	close(block)
	rcv.wait(t, 1)                            // y
	wh.ReportTorrent(CCTorrentEvent{ID: "z"}) // must not be suppressed
	events := rcv.wait(t, 1)
	assert.Equal(t, "z", events[len(events)-1].ID)
}

func TestCCTorrentWebhookErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	errs := make(chan error, 1)
	wh, err := NewCCTorrentWebhook(CCTorrentWebhookConfig{URL: srv.URL, OnError: func(err error) { errs <- err }})
	require.NoError(t, err)
	defer wh.Close()
	wh.ReportTorrent(CCTorrentEvent{ID: "a"})
	select {
	case err := <-errs:
		assert.ErrorContains(t, err, "500")
	case <-time.After(5 * time.Second):
		t.Fatal("no error reported")
	}
}

func TestCCTorrentWebhookCloseCancelsInFlight(t *testing.T) {
	block := make(chan struct{})
	defer close(block)
	rcv, srv := newCCWebhookReceiver(t, block)
	wh, err := NewCCTorrentWebhook(CCTorrentWebhookConfig{URL: srv.URL, Timeout: time.Minute})
	require.NoError(t, err)
	wh.ReportTorrent(CCTorrentEvent{ID: "a"})
	rcv.wait(t, 1)
	start := time.Now()
	assert.NoError(t, wh.Close())
	assert.Less(t, time.Since(start), 5*time.Second)
	wh.ReportTorrent(CCTorrentEvent{ID: "b"}) // after Close: must not block or panic
}
