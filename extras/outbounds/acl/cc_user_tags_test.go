package acl

// FORK (cc): tests of the tag store, the protocol / auth.tags env fields and
// their part of the match cache key.

import (
	"fmt"
	"math"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ccTestClock is a settable clock.
type ccTestClock struct{ unix atomic.Int64 }

func newCCTestClock(unix int64) *ccTestClock {
	c := &ccTestClock{}
	c.unix.Store(unix)
	return c
}

func (c *ccTestClock) now() time.Time { return time.Unix(c.unix.Load(), 0) }

func TestCCUserTagsReplace(t *testing.T) {
	clock := newCCTestClock(1000)
	s := NewUserTagsWithClock(clock.now)
	assert.Empty(t, s.All())
	assert.Equal(t, uint64(0), s.Generation())

	require.NoError(t, s.Replace("torrent", map[string]int64{"alice": 2000, "bob": 500}))
	assert.Equal(t, map[string]map[string]int64{"torrent": {"alice": 2000, "bob": 500}}, s.All())
	assert.Equal(t, uint64(1), s.Generation())
	assert.Equal(t, []string{"torrent"}, s.Active("alice"))
	assert.Nil(t, s.Active("bob"), "expired entry is ignored")
	assert.Nil(t, s.Active("carol"))

	// Idempotent replace of the whole set
	require.NoError(t, s.Replace("torrent", map[string]int64{"alice": 2000, "bob": 500}))
	assert.Equal(t, map[string]map[string]int64{"torrent": {"alice": 2000, "bob": 500}}, s.All())
	require.NoError(t, s.Replace("torrent", map[string]int64{"carol": 3000}))
	assert.Equal(t, map[string]map[string]int64{"torrent": {"carol": 3000}}, s.All())
	require.NoError(t, s.Replace("spam", map[string]int64{"carol": 1500}))
	assert.Equal(t, []string{"spam", "torrent"}, s.Active("carol"))

	// Empty set removes the tag
	require.NoError(t, s.Replace("torrent", nil))
	require.NoError(t, s.Replace("absent", map[string]int64{}))
	assert.Equal(t, map[string]map[string]int64{"spam": {"carol": 1500}}, s.All())

	// The store does not keep the caller's map
	m := map[string]int64{"dave": 5000}
	require.NoError(t, s.Replace("x", m))
	m["eve"] = 5000
	assert.Equal(t, map[string]int64{"dave": 5000}, s.All()["x"])
	// nor hand out its own
	s.All()["x"]["mallory"] = 1
	assert.Equal(t, map[string]int64{"dave": 5000}, s.All()["x"])
}

func TestCCUserTagsInvalid(t *testing.T) {
	s := NewUserTags()
	require.NoError(t, s.Replace("ok_tag-1", map[string]int64{"a": math.MaxInt64}))
	before, gen := s.All(), s.Generation()
	for _, name := range []string{"", "with space", "slash/x", "dot.x", "ümlaut", string(make([]byte, 65))} {
		assert.Error(t, s.Replace(name, map[string]int64{"a": 1}), "%q", name)
	}
	assert.Error(t, s.Replace("good", map[string]int64{"": 1}), "empty id")
	assert.True(t, ValidUserTagName("A-z_09"))
	for i := range MaxUserTags - 1 {
		require.NoError(t, s.Replace(fmt.Sprintf("t%d", i), map[string]int64{"a": 1}))
	}
	assert.Error(t, s.Replace("one-too-many", map[string]int64{"a": 1}))
	assert.Len(t, s.All(), MaxUserTags)
	// Failed replaces left the store as it was (apart from the successful ones)
	assert.Equal(t, before["ok_tag-1"], s.All()["ok_tag-1"])
	assert.Equal(t, gen+MaxUserTags-1, s.Generation())
}

func TestCCUserTagsCheck(t *testing.T) {
	clock := newCCTestClock(1000)
	s := NewUserTagsWithClock(clock.now)
	require.NoError(t, s.Replace("a", map[string]int64{"alice": 1500}))
	require.NoError(t, s.Replace("b", map[string]int64{"alice": 1200, "bob": 900}))
	gen, recheckAt := s.Check("alice")
	assert.Equal(t, uint64(2), gen)
	assert.Equal(t, int64(1200), recheckAt)
	clock.unix.Store(1200)
	_, recheckAt = s.Check("alice")
	assert.Equal(t, int64(1500), recheckAt)
	_, recheckAt = s.Check("bob")
	assert.Equal(t, int64(math.MaxInt64), recheckAt)
}

// Concurrent writers to different tags never lose an update.
func TestCCUserTagsConcurrentReplace(t *testing.T) {
	s := NewUserTags()
	var wg sync.WaitGroup
	for i := range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range 50 {
				_ = s.Replace(fmt.Sprintf("t%d", i), map[string]int64{fmt.Sprintf("u%d", j): math.MaxInt64})
				_ = s.Active(fmt.Sprintf("u%d", j))
				_ = s.All()
			}
		}()
	}
	wg.Wait()
	assert.Len(t, s.All(), 32)
	assert.Equal(t, uint64(32*50), s.Generation())
}

func TestCCExprCacheKeyFields(t *testing.T) {
	tests := []struct {
		match string
		want  keyFields
	}{
		{`protocol == "bittorrent"`, keyProtocol},
		{`"torrent" in auth.tags`, keyAuthTags},
		{`"torrent" in auth.tags && auth.id == "a"`, keyAuthTags | keyAuthID},
		{`auth.id == "a"`, keyAuthID},
		{`let a = auth; a.id == "x"`, keyAuthID | keyAuthTags},
		{`"torrent" in auth.tags && !(dst.port in [53, 80, 443])`, keyAuthTags},
		{`dst.port == 1`, 0},
	}
	for _, tt := range tests {
		rs, err := Compile[int]([]Rule{{Outbound: "ob", Match: tt.match}}, map[string]int{"ob": 1}, 100, nil)
		if assert.NoError(t, err, tt.match) {
			assert.Equal(t, tt.want, rs.(*compiledRuleSetImpl[int]).Fields, tt.match)
		}
	}
}

// Only explicit references switch the cc parts on: $env and a bare auth widen
// the cache key (harmless) but are not usage.
func TestCCRulesUsage(t *testing.T) {
	for match, want := range map[string]Usage{
		`protocol == "bittorrent"`:             {Protocol: true},
		`"torrent" in auth.tags`:               {AuthTags: true},
		`"t" in auth?.tags && protocol == "x"`: {Protocol: true, AuthTags: true},
		`auth.id == "a"`:                       {},
		`$env.auth.id == "x"`:                  {},
		`let a = auth; a.id == "x"`:            {},
		`dst.port == 1 && legacy("geoip:cn")`:  {},
		`true`:                                 {},
		``:                                     {},
		`this is not ( an expression`:          {},
	} {
		assert.Equal(t, want, RulesUsage([]Rule{{Outbound: "x", Match: match}}), match)
	}
	assert.Equal(t, Usage{Protocol: true, AuthTags: true}, RulesUsage([]Rule{
		{Outbound: "x", Match: `protocol == "x"`}, {Outbound: "x"}, {Outbound: "x", Match: `"a" in auth.tags`},
	}))
}

// The match cache never returns a decision taken for another protocol or
// another set of active tags for the same host:port.
func TestCCExprCacheIsolation(t *testing.T) {
	clock := newCCTestClock(1000)
	tags := NewUserTagsWithClock(clock.now)
	rs, err := Compile[int]([]Rule{
		{Outbound: "reject", Match: `"torrent" in auth.tags && !(dst.port in [53, 80, 443])`},
		{Outbound: "reject", Match: `protocol == "bittorrent"`},
	}, map[string]int{"reject": 1}, 100, nil)
	require.NoError(t, err)
	req := func(id string, port uint16, protocol string) *Request {
		return &Request{Proto: ProtocolTCP, Host: "203.0.113.5", Port: port, AuthID: id, Protocol: protocol, UserTags: tags}
	}
	match := func(r *Request) int {
		ob, _ := rs.Match(r)
		return ob
	}
	for range 2 { // second round is served from the cache
		assert.Equal(t, 0, match(req("alice", 8080, "")))
		assert.Equal(t, 1, match(req("alice", 8080, "bittorrent")))
		assert.Equal(t, 0, match(req("alice", 8080, "")))
	}
	require.NoError(t, tags.Replace("torrent", map[string]int64{"alice": 2000}))
	for range 2 {
		assert.Equal(t, 1, match(req("alice", 8080, "")), "tagged")
		assert.Equal(t, 0, match(req("alice", 443, "")), "tagged, allowed port")
		assert.Equal(t, 0, match(req("bob", 8080, "")), "untagged")
	}
	// Expiry alone (no replace) changes the decision, the cached one is not reused.
	clock.unix.Store(2000)
	assert.Equal(t, 0, match(req("alice", 8080, "")), "expired")
	clock.unix.Store(1999)
	assert.Equal(t, 1, match(req("alice", 8080, "")))
	// Removing the tag
	require.NoError(t, tags.Replace("torrent", nil))
	assert.Equal(t, 0, match(req("alice", 8080, "")))
	// A nil store means no tags
	r := req("alice", 8080, "")
	r.UserTags = nil
	assert.Equal(t, 0, match(r))
}

// auth.tags in expressions holds the active tags.
func TestCCExprAuthTags(t *testing.T) {
	clock := newCCTestClock(1000)
	tags := NewUserTagsWithClock(clock.now)
	require.NoError(t, tags.Replace("b", map[string]int64{"alice": 1500}))
	require.NoError(t, tags.Replace("a", map[string]int64{"alice": 900}))
	rs, err := Compile[int]([]Rule{
		{Outbound: "x", Match: `auth.tags == ["b"]`},
	}, map[string]int{"x": 1}, 100, nil)
	require.NoError(t, err)
	ob, _ := rs.Match(&Request{Proto: ProtocolUDP, Host: "h", Port: 1, AuthID: "alice", UserTags: tags})
	assert.Equal(t, 1, ob)
}
