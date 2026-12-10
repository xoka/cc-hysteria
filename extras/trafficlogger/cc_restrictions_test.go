package trafficlogger

// FORK (cc): tests of the restriction API.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/apernet/hysteria/core/v2/server"
)

func ccDo(h http.Handler, method, path, secret, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if secret != "" {
		req.Header.Set("Authorization", secret)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func newCCTestHandler() (http.Handler, *server.CCPortRestrictions) {
	r := server.NewCCPortRestrictions()
	return NewCCRestrictionsHandler("s3cret", r, NewTrafficStatsServer("s3cret")), r
}

func TestCCRestrictionsSecret(t *testing.T) {
	h, _ := newCCTestHandler()
	assert.Equal(t, http.StatusUnauthorized, ccDo(h, http.MethodGet, CCRestrictionsPath, "", "").Code)
	assert.Equal(t, http.StatusUnauthorized, ccDo(h, http.MethodGet, CCRestrictionsPath, "wrong", "").Code)
	assert.Equal(t, http.StatusUnauthorized, ccDo(h, http.MethodPut, CCRestrictionsPath, "s3cret!", `{}`).Code)
	assert.Equal(t, http.StatusOK, ccDo(h, http.MethodGet, CCRestrictionsPath, "s3cret", "").Code)

	// Empty secret = no check, like the upstream API.
	open := NewCCRestrictionsHandler("", server.NewCCPortRestrictions(), NewTrafficStatsServer(""))
	assert.Equal(t, http.StatusOK, ccDo(open, http.MethodGet, CCRestrictionsPath, "", "").Code)
}

func TestCCRestrictionsReplaceAndGet(t *testing.T) {
	h, r := newCCTestHandler()
	future := time.Now().Add(time.Hour).Unix()

	rec := ccDo(h, http.MethodGet, CCRestrictionsPath, "s3cret", "")
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.JSONEq(t, `{"allowed_ports":[],"users":{}}`, rec.Body.String())

	body := `{"allowed_ports":[443,53,80],"users":{"bad":` + jsonInt(future) + `}}`
	assert.Equal(t, http.StatusNoContent, ccDo(h, http.MethodPut, CCRestrictionsPath, "s3cret", body).Code)
	assert.False(t, r.Allowed("bad", 6881, time.Now()))
	assert.True(t, r.Allowed("bad", 443, time.Now()))

	rec = ccDo(h, http.MethodGet, CCRestrictionsPath, "s3cret", "")
	assert.Equal(t, "application/json; charset=utf-8", rec.Header().Get("Content-Type"))
	var got server.CCPortRestrictionSet
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
	assert.Equal(t, server.CCPortRestrictionSet{AllowedPorts: []int{53, 80, 443}, Users: map[string]int64{"bad": future}}, got)

	// Idempotent: the same PUT again leaves the same set.
	assert.Equal(t, http.StatusNoContent, ccDo(h, http.MethodPut, CCRestrictionsPath, "s3cret", body).Code)
	assert.Equal(t, got, r.Get())

	// Whole-set replacement.
	assert.Equal(t, http.StatusNoContent, ccDo(h, http.MethodPut, CCRestrictionsPath, "s3cret", `{"allowed_ports":[443]}`).Code)
	assert.True(t, r.Allowed("bad", 6881, time.Now()))
	assert.Equal(t, server.CCPortRestrictionSet{AllowedPorts: []int{443}, Users: map[string]int64{}}, r.Get())
}

func TestCCRestrictionsBadBody(t *testing.T) {
	h, r := newCCTestHandler()
	future := jsonInt(time.Now().Add(time.Hour).Unix())
	require.Equal(t, http.StatusNoContent, ccDo(h, http.MethodPut, CCRestrictionsPath, "s3cret", `{"allowed_ports":[443],"users":{"a":`+future+`}}`).Code)
	before := r.Get()
	for _, body := range []string{
		``,
		`not json`,
		`[]`,
		`{"allowed_ports":[0]}`,
		`{"allowed_ports":[65536]}`,
		`{"allowed_ports":[-1]}`,
		`{"allowed_ports":["443"]}`,
		`{"allowed_ports":[443],"users":{"a":"soon"}}`,
		`{"allowed_ports":[443],"user":{}}`,
		`{"allowed_ports":[443]} {"allowed_ports":[80]}`,
	} {
		assert.Equal(t, http.StatusBadRequest, ccDo(h, http.MethodPut, CCRestrictionsPath, "s3cret", body).Code, body)
	}
	assert.Equal(t, before, r.Get(), "a rejected PUT keeps the current set")
}

func TestCCRestrictionsMethodAndDelegation(t *testing.T) {
	h, _ := newCCTestHandler()
	rec := ccDo(h, http.MethodPost, CCRestrictionsPath, "s3cret", `{}`)
	assert.Equal(t, http.StatusMethodNotAllowed, rec.Code)
	assert.Equal(t, "GET, PUT", rec.Header().Get("Allow"))

	// Every other path is served by the upstream Traffic Stats API.
	rec = ccDo(h, http.MethodGet, "/traffic", "s3cret", "")
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.JSONEq(t, `{}`, rec.Body.String())
	assert.Equal(t, http.StatusUnauthorized, ccDo(h, http.MethodGet, "/traffic", "", "").Code)
	assert.Equal(t, http.StatusNotFound, ccDo(h, http.MethodGet, "/cc/other", "s3cret", "").Code)
}

func jsonInt(v int64) string {
	b, _ := json.Marshal(v)
	return string(b)
}
