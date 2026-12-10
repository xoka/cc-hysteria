package trafficlogger

// FORK (cc): runtime API for the per-user tags read by auth.tags in ACL rules
// (CC-FORK.md, patch 2), on the Traffic Stats API server.

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/apernet/hysteria/extras/v2/outbounds/acl"
)

const (
	// CCTagsPath is the API path of the tag store: GET CCTagsPath lists all
	// tags, PUT CCTagsPath + "/{tag}" replaces the users of one tag.
	CCTagsPath = "/cc/tags"

	ccTagsMaxBody = 16 << 20
)

// ccTagUsers is the body of PUT /cc/tags/{tag}: auth id -> until (unix seconds).
type ccTagUsers struct {
	Users map[string]int64 `json:"users"`
}

// NewCCTagsHandler serves CCTagsPath with the same secret check as the
// Traffic Stats API and passes every other request on to next.
func NewCCTagsHandler(secret string, tags *acl.UserTags, next http.Handler) http.Handler {
	return &ccTagsHandler{secret: secret, tags: tags, next: next}
}

type ccTagsHandler struct {
	secret string
	tags   *acl.UserTags
	next   http.Handler
}

func (h *ccTagsHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	tag, isTag := strings.CutPrefix(r.URL.Path, CCTagsPath+"/")
	if r.URL.Path != CCTagsPath && !isTag {
		h.next.ServeHTTP(w, r)
		return
	}
	// Same rule as trafficStatsServerImpl.ServeHTTP (empty secret = no check),
	// compared in constant time.
	if h.secret != "" && subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte(h.secret)) != 1 {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	switch {
	case !isTag && r.Method == http.MethodGet:
		h.list(w)
	case !isTag:
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	case r.Method == http.MethodPut:
		h.put(w, r, tag)
	default:
		w.Header().Set("Allow", http.MethodPut)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// list writes {"<tag>": {"users": {"<id>": <until>}}} (entries as given,
// including expired ones).
func (h *ccTagsHandler) list(w http.ResponseWriter) {
	all := h.tags.All()
	out := make(map[string]ccTagUsers, len(all))
	for tag, users := range all {
		out[tag] = ccTagUsers{Users: users}
	}
	jb, err := json.Marshal(out)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_, _ = w.Write(jb)
}

func (h *ccTagsHandler) put(w http.ResponseWriter, r *http.Request, tag string) {
	if !acl.ValidUserTagName(tag) {
		http.Error(w, "invalid tag name", http.StatusBadRequest)
		return
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, ccTagsMaxBody))
	dec.DisallowUnknownFields()
	var body ccTagUsers
	if err := dec.Decode(&body); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		http.Error(w, "request body must contain a single JSON object", http.StatusBadRequest)
		return
	}
	if err := h.tags.Replace(tag, body.Users); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
