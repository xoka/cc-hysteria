package trafficlogger

// FORK (cc): runtime API for per-user port restrictions on the Traffic Stats
// API server (CC-FORK.md, patch 2).

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/apernet/hysteria/core/v2/server"
)

const (
	// CCRestrictionsPath is the API path of the restriction set.
	// GET returns the current set, PUT replaces it as a whole.
	CCRestrictionsPath = "/cc/restrictions"

	ccRestrictionsMaxBody = 16 << 20
)

// NewCCRestrictionsHandler serves CCRestrictionsPath with the same secret check
// as the Traffic Stats API and passes every other request on to next.
func NewCCRestrictionsHandler(secret string, restrictions *server.CCPortRestrictions, next http.Handler) http.Handler {
	return &ccRestrictionsHandler{
		secret:       secret,
		restrictions: restrictions,
		next:         next,
	}
}

type ccRestrictionsHandler struct {
	secret       string
	restrictions *server.CCPortRestrictions
	next         http.Handler
}

func (h *ccRestrictionsHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != CCRestrictionsPath {
		h.next.ServeHTTP(w, r)
		return
	}
	// Same rule as trafficStatsServerImpl.ServeHTTP (empty secret = no check),
	// compared in constant time.
	if h.secret != "" && subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte(h.secret)) != 1 {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	switch r.Method {
	case http.MethodGet:
		h.get(w)
	case http.MethodPut:
		h.put(w, r)
	default:
		w.Header().Set("Allow", "GET, PUT")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (h *ccRestrictionsHandler) get(w http.ResponseWriter) {
	jb, err := json.Marshal(h.restrictions.Get())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_, _ = w.Write(jb)
}

func (h *ccRestrictionsHandler) put(w http.ResponseWriter, r *http.Request) {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, ccRestrictionsMaxBody))
	dec.DisallowUnknownFields()
	var set server.CCPortRestrictionSet
	if err := dec.Decode(&set); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		http.Error(w, "request body must contain a single JSON object", http.StatusBadRequest)
		return
	}
	if err := h.restrictions.Replace(set); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
