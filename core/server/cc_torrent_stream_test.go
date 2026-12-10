package server

// FORK (cc): tests of the inline TCP inspection.

import (
	"bytes"
	"errors"
	"io"
	"testing"

	"github.com/stretchr/testify/assert"
)

// ccChunkStream returns the given chunks one per Read, then io.EOF.
// Writes are recorded.
type ccChunkStream struct {
	chunks  [][]byte
	written bytes.Buffer
}

func ccSplit(b []byte, size int) [][]byte {
	var chunks [][]byte
	for len(b) > 0 {
		n := min(size, len(b))
		chunks = append(chunks, b[:n])
		b = b[n:]
	}
	return chunks
}

func (s *ccChunkStream) Read(p []byte) (int, error) {
	if len(s.chunks) == 0 {
		return 0, io.EOF
	}
	n := copy(p, s.chunks[0])
	s.chunks[0] = s.chunks[0][n:]
	if len(s.chunks[0]) == 0 {
		s.chunks = s.chunks[1:]
	}
	return n, nil
}

func (s *ccChunkStream) Write(p []byte) (int, error) {
	return s.written.Write(p)
}

type ccMatchRecorder struct{ kinds []CCTorrentKind }

func (r *ccMatchRecorder) report(k CCTorrentKind) { r.kinds = append(r.kinds, k) }

// ccCopyThrough proxies the stream like copyBufferLog does and returns what
// reached the "target".
func ccCopyThrough(t *testing.T, rw io.ReadWriter) ([]byte, error) {
	t.Helper()
	var target bytes.Buffer
	err := copyBufferLog(&target, rw, func(uint64) bool { return true })
	return target.Bytes(), err
}

func TestCCTorrentStreamMatchByteByByte(t *testing.T) {
	for name, data := range map[string][]byte{
		"handshake": ccTestHandshake(),
		"announce":  []byte("GET /announce?info_hash=%12 HTTP/1.1\r\nHost: t\r\n\r\n"),
		"info_hash": []byte("GET /x/y?a=1&info_hash=%12 HTTP/1.1\r\nHost: t\r\n\r\n"),
	} {
		rec := &ccMatchRecorder{}
		src := &ccChunkStream{chunks: ccSplit(data, 1)}
		out, err := ccCopyThrough(t, newCCTorrentStream(src, nil, rec.report))
		assert.ErrorIs(t, err, errCCTorrentDetected, name)
		assert.Empty(t, out, "%s: no byte may reach the target", name)
		assert.Len(t, rec.kinds, 1, name)
	}
}

func TestCCTorrentStreamMatchOneRead(t *testing.T) {
	rec := &ccMatchRecorder{}
	src := &ccChunkStream{chunks: [][]byte{ccTestHandshake()}}
	out, err := ccCopyThrough(t, newCCTorrentStream(src, nil, rec.report))
	assert.ErrorIs(t, err, errCCTorrentDetected)
	assert.Empty(t, out)
	assert.Equal(t, []CCTorrentKind{CCTorrentHandshake}, rec.kinds)
}

func TestCCTorrentStreamPassthrough(t *testing.T) {
	long := append([]byte("GET /"), bytes.Repeat([]byte("a"), 3000)...)
	for name, data := range map[string][]byte{
		"tls":           ccTestTLSClientHello(),
		"http":          []byte("GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\nGET /next HTTP/1.1\r\n\r\n"),
		"0x13 not bt":   append([]byte("\x13BitTorrent protocoX"), ccTestRandom(9, 100)...),
		"long get line": long,
		"later bt":      append([]byte("SSH-2.0-x\r\n"), ccTestHandshake()...),
	} {
		for _, size := range []int{1, 3, 7, 4096} {
			rec := &ccMatchRecorder{}
			src := &ccChunkStream{chunks: ccSplit(append([]byte{}, data...), size)}
			out, err := ccCopyThrough(t, newCCTorrentStream(src, nil, rec.report))
			assert.NoError(t, err, name)
			assert.Equal(t, data, out, "%s/%d", name, size)
			assert.Empty(t, rec.kinds, name)
		}
	}
}

func TestCCTorrentStreamUndecidedThenEOF(t *testing.T) {
	data := []byte("GET /partial")
	rec := &ccMatchRecorder{}
	src := &ccChunkStream{chunks: ccSplit(append([]byte{}, data...), 2)}
	out, err := ccCopyThrough(t, newCCTorrentStream(src, nil, rec.report))
	assert.NoError(t, err)
	assert.Equal(t, data, out)
	assert.Empty(t, rec.kinds)
}

type ccErrStream struct {
	ccChunkStream
	err error
}

func (s *ccErrStream) Read(p []byte) (int, error) {
	if len(s.chunks) == 0 {
		return 0, s.err
	}
	return s.ccChunkStream.Read(p)
}

func TestCCTorrentStreamUndecidedThenError(t *testing.T) {
	boom := errors.New("boom")
	src := &ccErrStream{ccChunkStream: ccChunkStream{chunks: [][]byte{[]byte("\x13Bit")}}, err: boom}
	s := newCCTorrentStream(src, nil, nil)
	p := make([]byte, 2)
	var got []byte
	var err error
	for err == nil {
		var n int
		n, err = s.Read(p)
		got = append(got, p[:n]...)
	}
	assert.ErrorIs(t, err, boom)
	assert.Equal(t, []byte("\x13Bit"), got, "held bytes are released before the error, in small reads")
}

func TestCCTorrentStreamWritePassthrough(t *testing.T) {
	src := &ccChunkStream{}
	s := newCCTorrentStream(src, nil, nil)
	n, err := s.Write([]byte("hello"))
	assert.NoError(t, err)
	assert.Equal(t, 5, n)
	assert.Equal(t, "hello", src.written.String())
}

func TestCCWrapTorrentStreamPutback(t *testing.T) {
	// Putback decided "not": unchanged, stream not wrapped.
	src := &ccChunkStream{chunks: [][]byte{[]byte("rest")}}
	rec := &ccMatchRecorder{}
	rw, pb, matched := ccWrapTorrentStream(src, []byte("\x16\x03\x01"), rec.report)
	assert.False(t, matched)
	assert.Equal(t, []byte("\x16\x03\x01"), pb)
	assert.Same(t, src, rw)

	// Putback matches on its own.
	rw, pb, matched = ccWrapTorrentStream(&ccChunkStream{}, ccTestHandshake(), rec.report)
	assert.True(t, matched)
	assert.Nil(t, rw)
	assert.Nil(t, pb)
	assert.Equal(t, []CCTorrentKind{CCTorrentHandshake}, rec.kinds)

	// Putback undecided, the stream completes a match.
	hs := ccTestHandshake()
	rec = &ccMatchRecorder{}
	rw, pb, matched = ccWrapTorrentStream(&ccChunkStream{chunks: ccSplit(hs[5:], 1)}, hs[:5], rec.report)
	assert.False(t, matched)
	assert.Nil(t, pb)
	out, err := ccCopyThrough(t, rw)
	assert.ErrorIs(t, err, errCCTorrentDetected)
	assert.Empty(t, out)
	assert.Equal(t, []CCTorrentKind{CCTorrentHandshake}, rec.kinds)

	// Putback undecided, the stream decides "not": putback goes first.
	rec = &ccMatchRecorder{}
	rw, pb, matched = ccWrapTorrentStream(&ccChunkStream{chunks: [][]byte{[]byte("TP/1.1\r\n\r\n")}}, []byte("GET / HT"), rec.report)
	assert.False(t, matched)
	assert.Nil(t, pb)
	out, err = ccCopyThrough(t, rw)
	assert.NoError(t, err)
	assert.Equal(t, "GET / HTTP/1.1\r\n\r\n", string(out))
	assert.Empty(t, rec.kinds)

	// No putback: always wrapped.
	rw, pb, matched = ccWrapTorrentStream(src, nil, rec.report)
	assert.False(t, matched)
	assert.Nil(t, pb)
	assert.IsType(t, &ccTorrentStream{}, rw)
}

func TestCCTorrentStreamCopyTwoWay(t *testing.T) {
	// The fast path (io.Copy) must go through Read as well.
	rec := &ccMatchRecorder{}
	src := &ccChunkStream{chunks: ccSplit(ccTestHandshake(), 4)}
	var target bytes.Buffer
	_, err := io.Copy(&target, newCCTorrentStream(src, nil, rec.report))
	assert.ErrorIs(t, err, errCCTorrentDetected)
	assert.Zero(t, target.Len())
	assert.Len(t, rec.kinds, 1)
}
