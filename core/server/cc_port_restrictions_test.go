package server

// FORK (cc): tests of the per-user port restriction set.

import (
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestCCPortRestrictionsEmpty(t *testing.T) {
	r := NewCCPortRestrictions()
	assert.True(t, r.Allowed("u", 6881, time.Now()))
	assert.True(t, r.allowsAddr("u", "1.2.3.4:6881"))
	got := r.Get()
	assert.NotNil(t, got.AllowedPorts)
	assert.NotNil(t, got.Users)
	assert.Empty(t, got.AllowedPorts)
	assert.Empty(t, got.Users)
}

func TestCCPortRestrictionsReplace(t *testing.T) {
	r := NewCCPortRestrictions()
	future := time.Now().Add(time.Hour).Unix()
	assert.NoError(t, r.Replace(CCPortRestrictionSet{
		AllowedPorts: []int{443, 53, 80, 443},
		Users:        map[string]int64{"bad": future},
	}))
	assert.Equal(t, CCPortRestrictionSet{AllowedPorts: []int{53, 80, 443}, Users: map[string]int64{"bad": future}}, r.Get())

	now := time.Now()
	assert.True(t, r.Allowed("bad", 443, now))
	assert.True(t, r.Allowed("bad", 53, now))
	assert.False(t, r.Allowed("bad", 6881, now))
	assert.False(t, r.Allowed("bad", 0, now))
	assert.True(t, r.Allowed("other", 6881, now), "unknown id is not restricted")

	// Replacing drops users not in the new set.
	assert.NoError(t, r.Replace(CCPortRestrictionSet{AllowedPorts: []int{443}, Users: map[string]int64{"next": future}}))
	assert.True(t, r.Allowed("bad", 6881, now))
	assert.False(t, r.Allowed("next", 53, now))

	// Replacing with the same set is idempotent.
	before := r.Get()
	assert.NoError(t, r.Replace(before))
	assert.Equal(t, before, r.Get())

	// Get returns a copy.
	got := r.Get()
	got.Users["x"] = future
	got.AllowedPorts[0] = 1
	assert.Equal(t, before, r.Get())
}

func TestCCPortRestrictionsInvalidKeepsCurrent(t *testing.T) {
	r := NewCCPortRestrictions()
	future := time.Now().Add(time.Hour).Unix()
	assert.NoError(t, r.Replace(CCPortRestrictionSet{AllowedPorts: []int{443}, Users: map[string]int64{"a": future}}))
	before := r.Get()
	for _, p := range []int{0, -1, 65536} {
		assert.Error(t, r.Replace(CCPortRestrictionSet{AllowedPorts: []int{80, p}}), "port %d", p)
	}
	assert.Equal(t, before, r.Get())
	assert.NoError(t, r.Replace(CCPortRestrictionSet{AllowedPorts: []int{1, 65535}}))
}

func TestCCPortRestrictionsExpiry(t *testing.T) {
	r := NewCCPortRestrictions()
	now := time.Now()
	assert.NoError(t, r.Replace(CCPortRestrictionSet{
		AllowedPorts: []int{443},
		Users: map[string]int64{
			"expired": now.Add(-time.Second).Unix(),
			"ends":    now.Unix() + 10,
		},
	}))
	assert.True(t, r.Allowed("expired", 6881, now))
	assert.True(t, r.allowsAddr("expired", "1.2.3.4:6881"))
	assert.False(t, r.Allowed("ends", 6881, now))
	assert.True(t, r.Allowed("ends", 6881, now.Add(10*time.Second)), "restriction ends at until")
}

func TestCCPortRestrictionsAddr(t *testing.T) {
	r := NewCCPortRestrictions()
	future := time.Now().Add(time.Hour).Unix()
	assert.NoError(t, r.Replace(CCPortRestrictionSet{AllowedPorts: []int{53, 443}, Users: map[string]int64{"u": future}}))
	assert.True(t, r.allowsAddr("u", "example.com:443"))
	assert.True(t, r.allowsAddr("u", "[2001:db8::1]:53"))
	assert.False(t, r.allowsAddr("u", "[2001:db8::1]:6881"))
	assert.False(t, r.allowsAddr("u", "example.com"), "no port: denied for a restricted user")
	assert.False(t, r.allowsAddr("u", "example.com:"))
	assert.False(t, r.allowsAddr("u", "example.com:99999"))
	assert.False(t, r.allowsAddr("u", "example.com:44x"))
	assert.True(t, r.allowsAddr("v", "example.com"))
}

func TestCCPortRestrictionsConcurrent(t *testing.T) {
	r := NewCCPortRestrictions()
	future := time.Now().Add(time.Hour).Unix()
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for range 4 {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
					_ = r.allowsAddr("u", "1.2.3.4:6881")
					_ = r.Get()
				}
			}
		})
	}
	for i := range 1000 {
		_ = r.Replace(CCPortRestrictionSet{AllowedPorts: []int{443, 1 + i%1000}, Users: map[string]int64{"u": future}})
	}
	close(stop)
	wg.Wait()
}
