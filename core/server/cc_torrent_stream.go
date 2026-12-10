package server

// FORK (cc): inline BitTorrent inspection of the client->target direction of a
// TCP stream (CC-FORK.md, patch 1).

import (
	"errors"
	"io"
)

var errCCTorrentDetected = errors.New("bittorrent traffic detected")

// ccTorrentStream wraps the client side of a proxied TCP stream. Its Read
// inspects the first bytes the client sends before they are handed to the
// copier (and thus written to the target). Bytes of an undecided stream start
// are held back, never forwarded; once the start is decided "not BitTorrent",
// the held bytes are released and every further Read goes straight to the
// underlying stream. On a match Read returns errCCTorrentDetected, which ends
// the copy and makes handleTCPRequest close both sides.
//
// Write is a plain pass-through (target->client direction). The type
// deliberately does not embed the stream, so that io.Copy cannot bypass Read
// through a promoted WriterTo.
type ccTorrentStream struct {
	rw      io.ReadWriter
	onMatch func(CCTorrentKind)

	decided bool
	held    []byte // undecided stream start, not forwarded yet
	release []byte // decided "not BitTorrent", still to be returned by Read
	err     error  // error to return once release is drained
}

// newCCTorrentStream returns the inspecting wrapper. seed holds bytes already
// read from the stream (the RequestHook putback) for which no decision could
// be made yet; it is treated as the start of the stream.
func newCCTorrentStream(rw io.ReadWriter, seed []byte, onMatch func(CCTorrentKind)) *ccTorrentStream {
	s := &ccTorrentStream{rw: rw, onMatch: onMatch}
	if len(seed) > 0 {
		s.held = append(make([]byte, 0, max(len(seed), 64)), seed...)
	}
	return s
}

func (s *ccTorrentStream) Write(p []byte) (int, error) {
	return s.rw.Write(p)
}

func (s *ccTorrentStream) Read(p []byte) (int, error) {
	if s.decided {
		if len(s.release) > 0 {
			n := copy(p, s.release)
			s.release = s.release[n:]
			return n, nil
		}
		if s.err != nil {
			return 0, s.err
		}
		return s.rw.Read(p)
	}
	for {
		n, err := s.rw.Read(p)
		if n > 0 {
			data := p[:n]
			if len(s.held) > 0 {
				s.held = append(s.held, data...)
				data = s.held
			}
			kind, decided := ccTorrentTCPVerdict(data)
			switch {
			case decided && kind != ccTorrentNone:
				s.decided = true
				s.held = nil
				s.err = errCCTorrentDetected
				if s.onMatch != nil {
					s.onMatch(kind)
				}
				return 0, errCCTorrentDetected
			case decided:
				s.decided = true
				if len(s.held) == 0 {
					// Common case: decided on the first read, nothing held.
					return n, err
				}
				return s.releaseHeld(p, err), nil
			case len(s.held) == 0:
				// Undecided: hold a copy, p belongs to the caller.
				s.held = append(make([]byte, 0, max(n, 64)), data...)
			}
		}
		if err != nil {
			// The client stopped sending (EOF) or the stream failed before a
			// decision: what was held is not BitTorrent, pass it on first.
			s.decided = true
			if len(s.held) > 0 {
				return s.releaseHeld(p, err), nil
			}
			return 0, err
		}
	}
}

// releaseHeld switches the held bytes to the release buffer, copies as much as
// fits into p and remembers err for after the release is drained.
func (s *ccTorrentStream) releaseHeld(p []byte, err error) int {
	s.release, s.held, s.err = s.held, nil, err
	n := copy(p, s.release)
	s.release = s.release[n:]
	return n
}
