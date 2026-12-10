package trafficlogger

// FORK (cc): tests of the tags API.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/apernet/hysteria/extras/v2/outbounds/acl"
)

func ccTagsRequest(t *testing.T, h http.Handler, method, path, secret, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if secret != "" {
		req.Header.Set("Authorization", secret)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestCCTagsAPI(t *testing.T) {
	tags := acl.NewUserTags()
	upstream := NewTrafficStatsServer("s3cret")
	h := NewCCTagsHandler("s3cret", tags, upstream)

	// Secret
	assert.Equal(t, http.StatusUnauthorized, ccTagsRequest(t, h, http.MethodGet, "/cc/tags", "", "").Code)
	assert.Equal(t, http.StatusUnauthorized, ccTagsRequest(t, h, http.MethodPut, "/cc/tags/torrent", "wrong", `{"users":{"a":1}}`).Code)
	assert.Empty(t, tags.All())

	// PUT -> GET
	rec := ccTagsRequest(t, h, http.MethodPut, "/cc/tags/torrent", "s3cret", `{"users":{"alice":4102444800,"bob":1}}`)
	assert.Equal(t, http.StatusNoContent, rec.Code)
	rec = ccTagsRequest(t, h, http.MethodPut, "/cc/tags/spam-2", "s3cret", `{"users":{"carol":4102444800}}`)
	assert.Equal(t, http.StatusNoContent, rec.Code)
	rec = ccTagsRequest(t, h, http.MethodGet, "/cc/tags", "s3cret", "")
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "application/json; charset=utf-8", rec.Header().Get("Content-Type"))
	var got map[string]map[string]map[string]int64
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
	assert.Equal(t, map[string]map[string]map[string]int64{
		"torrent": {"users": {"alice": 4102444800, "bob": 1}},
		"spam-2":  {"users": {"carol": 4102444800}},
	}, got)
	assert.Equal(t, []string{"torrent"}, tags.Active("alice"))
	assert.Nil(t, tags.Active("bob"), "expired")

	// Idempotent, replaces the whole set
	gen := tags.Generation()
	assert.Equal(t, http.StatusNoContent, ccTagsRequest(t, h, http.MethodPut, "/cc/tags/torrent", "s3cret", `{"users":{"bob":4102444800}}`).Code)
	assert.Equal(t, http.StatusNoContent, ccTagsRequest(t, h, http.MethodPut, "/cc/tags/torrent", "s3cret", `{"users":{"bob":4102444800}}`).Code)
	assert.Equal(t, map[string]int64{"bob": 4102444800}, tags.All()["torrent"])
	assert.Equal(t, gen+2, tags.Generation())

	// Empty users removes the tag
	assert.Equal(t, http.StatusNoContent, ccTagsRequest(t, h, http.MethodPut, "/cc/tags/spam-2", "s3cret", `{"users":{}}`).Code)
	assert.Equal(t, http.StatusNoContent, ccTagsRequest(t, h, http.MethodPut, "/cc/tags/never", "s3cret", `{}`).Code)
	assert.Equal(t, map[string]map[string]int64{"torrent": {"bob": 4102444800}}, tags.All())

	// Bad input: 400 and the store is unchanged
	before, beforeGen := tags.All(), tags.Generation()
	for _, c := range []struct{ path, body string }{
		{"/cc/tags/torrent", ``},
		{"/cc/tags/torrent", `not json`},
		{"/cc/tags/torrent", `{"users":{"a":"soon"}}`},
		{"/cc/tags/torrent", `{"users":{"a":1.5}}`},
		{"/cc/tags/torrent", `{"users":{"":1}}`},
		{"/cc/tags/torrent", `{"users":{"a":1},"allowed_ports":[53]}`},
		{"/cc/tags/torrent", `{"users":{"a":1}} {}`},
		{"/cc/tags/torrent", `[]`},
		{"/cc/tags/bad.name", `{"users":{"a":1}}`},
		{"/cc/tags/" + strings.Repeat("x", 65), `{"users":{"a":1}}`},
		{"/cc/tags/", `{"users":{"a":1}}`},
		{"/cc/tags/a/b", `{"users":{"a":1}}`},
	} {
		rec := ccTagsRequest(t, h, http.MethodPut, c.path, "s3cret", c.body)
		assert.Equal(t, http.StatusBadRequest, rec.Code, "%s %s", c.path, c.body)
	}
	assert.Equal(t, before, tags.All())
	assert.Equal(t, beforeGen, tags.Generation())

	// Methods
	assert.Equal(t, http.StatusMethodNotAllowed, ccTagsRequest(t, h, http.MethodPost, "/cc/tags", "s3cret", "").Code)
	assert.Equal(t, http.StatusMethodNotAllowed, ccTagsRequest(t, h, http.MethodGet, "/cc/tags/torrent", "s3cret", "").Code)
	assert.Equal(t, http.StatusMethodNotAllowed, ccTagsRequest(t, h, http.MethodDelete, "/cc/tags/torrent", "s3cret", "").Code)

	// Other paths go to the upstream handler
	rec = ccTagsRequest(t, h, http.MethodGet, "/traffic", "s3cret", "")
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, http.StatusNotFound, ccTagsRequest(t, h, http.MethodGet, "/cc/tagsx", "s3cret", "").Code)
	assert.Equal(t, http.StatusNotFound, ccTagsRequest(t, h, http.MethodGet, "/cc/restrictions", "s3cret", "").Code)
}

func TestCCTagsAPINoSecret(t *testing.T) {
	tags := acl.NewUserTags()
	h := NewCCTagsHandler("", tags, NewTrafficStatsServer(""))
	assert.Equal(t, http.StatusNoContent, ccTagsRequest(t, h, http.MethodPut, "/cc/tags/x", "", `{"users":{"a":4102444800}}`).Code)
	assert.Equal(t, http.StatusOK, ccTagsRequest(t, h, http.MethodGet, "/cc/tags", "", "").Code)
}
