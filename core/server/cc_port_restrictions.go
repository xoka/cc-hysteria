package server

// FORK (cc): per-user destination port restrictions, replaceable at runtime
// (CC-FORK.md, patch 2).

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync/atomic"
	"time"
)

// CCPortRestrictionSet is the whole restriction set as exchanged over the API.
// Users maps an auth id to the unix time (seconds) its restriction ends;
// entries whose time has passed are ignored by the check.
type CCPortRestrictionSet struct {
	AllowedPorts []int            `json:"allowed_ports"`
	Users        map[string]int64 `json:"users"`
}

// CCPortRestrictions holds the current restriction set. Replace swaps the whole
// set atomically; checks read an immutable snapshot without locking.
type CCPortRestrictions struct {
	cur atomic.Pointer[ccPortRestrictionsState]
}

type ccPortRestrictionsState struct {
	set   CCPortRestrictionSet // normalized: sorted unique ports, non-nil map
	ports [65536 / 64]uint64   // bitset of allowed ports
}

// NewCCPortRestrictions returns an empty set: nobody is restricted.
func NewCCPortRestrictions() *CCPortRestrictions {
	r := &CCPortRestrictions{}
	r.cur.Store(&ccPortRestrictionsState{set: CCPortRestrictionSet{AllowedPorts: []int{}, Users: map[string]int64{}}})
	return r
}

// Replace validates set and makes it the current one. On error the current set
// is kept.
func (r *CCPortRestrictions) Replace(set CCPortRestrictionSet) error {
	st := &ccPortRestrictionsState{}
	ports := make([]int, 0, len(set.AllowedPorts))
	for _, p := range set.AllowedPorts {
		if p < 1 || p > 65535 {
			return fmt.Errorf("allowed port %d out of range 1-65535", p)
		}
		ports = append(ports, p)
		st.ports[p/64] |= 1 << (p % 64)
	}
	slices.Sort(ports)
	st.set.AllowedPorts = slices.Compact(ports)
	st.set.Users = make(map[string]int64, len(set.Users))
	maps.Copy(st.set.Users, set.Users)
	r.cur.Store(st)
	return nil
}

// Get returns a copy of the current set.
func (r *CCPortRestrictions) Get() CCPortRestrictionSet {
	st := r.cur.Load()
	return CCPortRestrictionSet{
		AllowedPorts: slices.Clone(st.set.AllowedPorts),
		Users:        maps.Clone(st.set.Users),
	}
}

// Allowed reports whether user id may reach destination port at time now.
// Users without an entry, or whose entry has expired, are not restricted.
func (r *CCPortRestrictions) Allowed(id string, port uint16, now time.Time) bool {
	st := r.cur.Load()
	until, ok := st.set.Users[id]
	if !ok || now.Unix() >= until {
		return true
	}
	return st.ports[port/64]&(1<<(port%64)) != 0
}

// allowsAddr is the hot-path check by "host:port" address. It touches the
// clock and parses the port only for listed users. A listed, unexpired user
// with an unparsable port is denied.
func (r *CCPortRestrictions) allowsAddr(id, addr string) bool {
	st := r.cur.Load()
	if len(st.set.Users) == 0 {
		return true
	}
	until, ok := st.set.Users[id]
	if !ok || time.Now().Unix() >= until {
		return true
	}
	port, ok := ccAddrPort(addr)
	if !ok {
		return false
	}
	return st.ports[port/64]&(1<<(port%64)) != 0
}

// ccAddrPort returns the port of a "host:port" or "[v6]:port" address.
func ccAddrPort(addr string) (uint16, bool) {
	i := strings.LastIndexByte(addr, ':')
	if i < 0 || i == len(addr)-1 {
		return 0, false
	}
	var p uint32
	for j := i + 1; j < len(addr); j++ {
		c := addr[j]
		if c < '0' || c > '9' {
			return 0, false
		}
		p = p*10 + uint32(c-'0')
		if p > 65535 {
			return 0, false
		}
	}
	return uint16(p), true
}
