package vless

import (
	"bytes"
	"crypto/rand"
	"testing"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"
)

func newTestVisionConn(t *testing.T) (*VisionConn, [16]byte) {
	t.Helper()
	var userUUID [16]byte
	if _, err := rand.Read(userUUID[:]); err != nil {
		t.Fatal(err)
	}
	return &VisionConn{
		logger:                 logger.NOP(),
		userUUID:               userUUID,
		numberOfPacketToFilter: 8,
		remainingServerHello:   -1,
		isPadding:              true,
		writeUUID:              true,
		withinPaddingBuffers:   true,
		remainingContent:       -1,
		remainingPadding:       -1,
	}, userUUID
}

// TestFilterTLSMalformedSessionID covers an oversized session id length byte
// (buffer[43] = 200) on a short 80-byte buffer: it must not panic.
func TestFilterTLSMalformedSessionID(t *testing.T) {
	conn, _ := newTestVisionConn(t)
	conn.numberOfPacketToFilter = 1
	payload := make([]byte, 80)
	payload[0] = 22
	payload[1] = 3
	payload[2] = 3
	payload[3] = 0
	payload[4] = 80
	payload[5] = 2
	payload[43] = 200
	// Must not panic.
	conn.filterTLS([][]byte{payload})
	if conn.cipher != 0 {
		t.Fatalf("expected cipher to stay unset, got %d", conn.cipher)
	}
}

type paddingBlock struct {
	command byte
	content []byte
	padding int
}

func buildPaddingStream(uuid [16]byte, blocks []paddingBlock) []byte {
	var stream bytes.Buffer
	stream.Write(uuid[:])
	for _, block := range blocks {
		contentLen := len(block.content)
		stream.WriteByte(block.command)
		stream.WriteByte(byte(contentLen >> 8))
		stream.WriteByte(byte(contentLen))
		stream.WriteByte(byte(block.padding >> 8))
		stream.WriteByte(byte(block.padding))
		stream.Write(block.content)
		stream.Write(make([]byte, block.padding))
	}
	return stream.Bytes()
}

func collectBuffers(buffers []*buf.Buffer) []byte {
	var payload []byte
	for _, buffer := range buffers {
		payload = append(payload, buffer.Bytes()...)
		buffer.Release()
	}
	return payload
}

// TestUnPaddingSplitHeader feeds a padding stream split at every possible
// boundary, including 1+4, 2+3 and 4+1 splits of the 5-byte padding header.
func TestUnPaddingSplitHeader(t *testing.T) {
	blocks := []paddingBlock{
		{command: commandPaddingContinue, content: []byte("first-continue-payload"), padding: 7},
		{command: commandPaddingContinue, content: []byte("second-continue-payload"), padding: 3},
		{command: commandPaddingEnd, content: []byte("final-end-payload"), padding: 0},
	}
	var expected []byte
	for _, block := range blocks {
		expected = append(expected, block.content...)
	}
	// The UUID is only recognized together with the first block header, so the
	// first read always delivers stream[:21].
	probe, uuid := newTestVisionConn(t)
	streamLen := len(buildPaddingStream(uuid, blocks))
	_ = probe
	for split := 21; split < streamLen; split++ {
		conn, _ := newTestVisionConn(t)
		stream := buildPaddingStream(conn.userUUID, blocks)
		var payload []byte
		payload = append(payload, collectBuffers(conn.unPadding(stream[:21]))...)
		payload = append(payload, collectBuffers(conn.unPadding(stream[21:split]))...)
		payload = append(payload, collectBuffers(conn.unPadding(stream[split:]))...)
		if !bytes.Equal(payload, expected) {
			t.Fatalf("split at %d: payload mismatch\nexpected %q\ngot      %q", split, expected, payload)
		}
	}
	// Also feed the stream in three chunks to exercise consecutive partial
	// headers across reads.
	for first := 22; first < streamLen; first += 7 {
		for second := first + 1; second < streamLen; second += 11 {
			conn, _ := newTestVisionConn(t)
			stream := buildPaddingStream(conn.userUUID, blocks)
			var payload []byte
			payload = append(payload, collectBuffers(conn.unPadding(stream[:21]))...)
			payload = append(payload, collectBuffers(conn.unPadding(stream[21:first]))...)
			payload = append(payload, collectBuffers(conn.unPadding(stream[first:second]))...)
			payload = append(payload, collectBuffers(conn.unPadding(stream[second:]))...)
			if !bytes.Equal(payload, expected) {
				t.Fatalf("3-way split at %d/%d: payload mismatch\nexpected %q\ngot      %q", first, second, expected, payload)
			}
		}
	}
}

// TestUnPaddingSplitHeaderSingleByteFeeds feeds the stream one byte at a time
// after the UUID, forcing the partial header path for every header.
func TestUnPaddingSplitHeaderSingleByteFeeds(t *testing.T) {
	blocks := []paddingBlock{
		{command: commandPaddingContinue, content: []byte("abc"), padding: 2},
		{command: commandPaddingEnd, content: []byte("def"), padding: 0},
	}
	conn, uuid := newTestVisionConn(t)
	stream := buildPaddingStream(uuid, blocks)
	var payload []byte
	payload = append(payload, collectBuffers(conn.unPadding(stream[:21]))...)
	for index := 21; index < len(stream); index++ {
		payload = append(payload, collectBuffers(conn.unPadding(stream[index:index+1]))...)
	}
	if !bytes.Equal(payload, []byte("abcdef")) {
		t.Fatalf("expected abcdef, got %q", payload)
	}
}

// TestUnPaddingDirectTrailingBytes ensures raw bytes after commandPaddingDirect
// are passed through instead of being parsed as a padding header.
func TestUnPaddingDirectTrailingBytes(t *testing.T) {
	conn, uuid := newTestVisionConn(t)
	trailing := []byte("raw-trailing-bytes-not-a-header")
	stream := buildPaddingStream(uuid, []paddingBlock{
		{command: commandPaddingDirect, content: []byte("plain"), padding: 0},
	})
	stream = append(stream, trailing...)
	var payload []byte
	// Feed UUID + header + direct content first, then trailing bytes, then the
	// content itself split away from the trailing bytes.
	payload = append(payload, collectBuffers(conn.unPadding(stream[:21]))...)
	payload = append(payload, collectBuffers(conn.unPadding(stream[21:26]))...)
	payload = append(payload, collectBuffers(conn.unPadding(stream[26:]))...)
	expected := append([]byte("plain"), trailing...)
	if !bytes.Equal(payload, expected) {
		t.Fatalf("expected %q, got %q", expected, payload)
	}
}
