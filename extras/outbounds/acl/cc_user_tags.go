package acl

// FORK (cc): per-user tags with expiry, read by auth.tags in rule expressions
// (CC-FORK.md, patch 2). Set at runtime (see extras/trafficlogger/cc_tags.go),
// no restart and no constants: tag names are whatever the config's rules use.

import (
	"errors"
	"fmt"
	"maps"
	"math"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// MaxUserTags is the maximum number of distinct tags in a UserTags store.
// The active tags of a user are a bit mask in the match cache key.
const MaxUserTags = 64

// maxUserTagNameLen is the maximum length of a tag name.
const maxUserTagNameLen = 64

// UserTags stores tag -> {auth id -> until (unix seconds)}. A tag is active for
// a user while now < until; expired entries are simply ignored when checked,
// no timers are involved.
//
// Reads are lock-free: the whole store is an immutable snapshot behind an
// atomic pointer. Writers build a new snapshot under a mutex (copy-on-write)
// and swap it in, so a reader always sees one consistent generation.
type UserTags struct {
	mu   sync.Mutex // serializes writers
	snap atomic.Pointer[userTagsSnapshot]
	now  func() time.Time
}

// userTagsSnapshot is one immutable generation of the store.
type userTagsSnapshot struct {
	gen   uint64
	sets  map[string]map[string]int64 // tag -> auth id -> until, as given
	users map[string][]userTagEntry   // auth id -> its entries
}

type userTagEntry struct {
	bit   uint64 // 1 << index of the tag in the sorted tag names
	until int64
	name  string
}

// NewUserTags returns an empty store using the system clock.
func NewUserTags() *UserTags {
	return NewUserTagsWithClock(time.Now)
}

// NewUserTagsWithClock returns an empty store using the given clock (tests).
func NewUserTagsWithClock(now func() time.Time) *UserTags {
	t := &UserTags{now: now}
	t.snap.Store(&userTagsSnapshot{})
	return t
}

// ValidUserTagName reports whether name is a valid tag name: 1 to 64 of
// A-Z, a-z, 0-9, '_' and '-'.
func ValidUserTagName(name string) bool {
	if len(name) == 0 || len(name) > maxUserTagNameLen {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// Replace replaces the whole user set of tag (idempotent). An empty users map
// removes the tag. On error the store is unchanged.
func (t *UserTags) Replace(tag string, users map[string]int64) error {
	if !ValidUserTagName(tag) {
		return fmt.Errorf("invalid tag name %q (want 1 to %d of A-Z a-z 0-9 _ -)", tag, maxUserTagNameLen)
	}
	for id := range users {
		if id == "" {
			return errors.New("empty user id")
		}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	old := t.snap.Load()
	sets := maps.Clone(old.sets)
	if sets == nil {
		sets = make(map[string]map[string]int64)
	}
	if len(users) == 0 {
		delete(sets, tag)
	} else {
		sets[tag] = maps.Clone(users)
	}
	if len(sets) > MaxUserTags {
		return fmt.Errorf("too many tags (max %d)", MaxUserTags)
	}
	t.snap.Store(newUserTagsSnapshot(old.gen+1, sets))
	return nil
}

func newUserTagsSnapshot(gen uint64, sets map[string]map[string]int64) *userTagsSnapshot {
	names := slices.Sorted(maps.Keys(sets))
	users := make(map[string][]userTagEntry)
	for i, name := range names {
		for id, until := range sets[name] {
			users[id] = append(users[id], userTagEntry{bit: 1 << i, until: until, name: name})
		}
	}
	return &userTagsSnapshot{gen: gen, sets: sets, users: users}
}

// All returns a copy of every tag with its users (entries as given, including
// expired ones).
func (t *UserTags) All() map[string]map[string]int64 {
	s := t.snap.Load()
	out := make(map[string]map[string]int64, len(s.sets))
	for tag, users := range s.sets {
		out[tag] = maps.Clone(users)
	}
	return out
}

// Generation returns the generation of the current snapshot. It changes on
// every successful Replace.
func (t *UserTags) Generation() uint64 {
	return t.snap.Load().gen
}

// Active returns the active tags of a user right now (sorted).
func (t *UserTags) Active(id string) []string {
	return t.resolve().activeNames(id)
}

// Check returns what a decision depending on the tags of user id must be
// keyed on: the snapshot generation, and the unix time from which on the
// active set of the user changes by expiry (math.MaxInt64 if never). A
// decision taken after Check stays valid while Generation() == gen and
// now < recheckAt. Taking gen before the decision is the safe order: a swap
// in between only causes one extra re-check.
func (t *UserTags) Check(id string) (gen uint64, recheckAt int64) {
	s := t.snap.Load()
	now := t.now().Unix()
	recheckAt = math.MaxInt64
	for _, e := range s.users[id] {
		if e.until > now && e.until < recheckAt {
			recheckAt = e.until
		}
	}
	return s.gen, recheckAt
}

// Now returns the store's clock in unix seconds.
func (t *UserTags) Now() int64 {
	return t.now().Unix()
}

// resolve takes the current snapshot and the current time once, so that the
// match cache key and the expression env of one Match agree. A nil store
// resolves to "no tags".
func (t *UserTags) resolve() ccTagState {
	if t == nil {
		return ccTagState{}
	}
	return ccTagState{snap: t.snap.Load(), now: t.now().Unix()}
}
