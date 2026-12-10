package acl

// FORK (cc): the tag snapshot and time one Match works with (see cc_user_tags.go).

// ccTagState is resolved once per Match. The zero value means "no tags".
type ccTagState struct {
	snap *userTagsSnapshot
	now  int64 // unix seconds
}

// key returns the match cache key part for the tags of user id: the snapshot
// generation and the mask of the user's active tags in that snapshot. Expired
// entries are not in the mask, so a tag expiring changes the key by itself.
func (s ccTagState) key(id string) (gen, mask uint64) {
	if s.snap == nil {
		return 0, 0
	}
	for _, e := range s.snap.users[id] {
		if s.now < e.until {
			mask |= e.bit
		}
	}
	return s.snap.gen, mask
}

// activeNames returns the active tags of user id, sorted (nil if none).
func (s ccTagState) activeNames(id string) []string {
	if s.snap == nil {
		return nil
	}
	var names []string
	for _, e := range s.snap.users[id] {
		if s.now < e.until {
			names = append(names, e.name)
		}
	}
	return names
}
