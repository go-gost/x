package sniffing

import (
	"bufio"
	"strconv"
	"strings"
	"testing"
	"testing/iotest"

	xrecorder "github.com/go-gost/x/recorder"
)

func TestParseRedisMetadataRejectsMaxIntBulkLength(t *testing.T) {
	ro := &xrecorder.HandlerRecorderObject{}
	if err := ParseRedisMetadata(strings.NewReader("$9223372036854775807\r\n"), ro); err == nil {
		t.Fatal("ParseRedisMetadata() = nil, want error")
	}
	if ro.Redis != nil {
		t.Fatalf("Redis = %+v, want nil", ro.Redis)
	}
}

func TestParseRedisMetadataRejectsMaxIntBulkLengthInArray(t *testing.T) {
	ro := &xrecorder.HandlerRecorderObject{}
	payload := "*2\r\n$3\r\nGET\r\n$9223372036854775807\r\n"
	if err := ParseRedisMetadata(strings.NewReader(payload), ro); err == nil {
		t.Fatal("ParseRedisMetadata() = nil, want error")
	}
}

func TestParseRedisMetadataDrainsLargeBulkString(t *testing.T) {
	const bulkLen = 128 * 1024

	payload := "$" + strconv.Itoa(bulkLen) + "\r\n" +
		strings.Repeat("v", bulkLen) + "\r\n" +
		"$3\r\nGET\r\n"

	br := bufio.NewReader(iotest.OneByteReader(strings.NewReader(payload)))
	if b, err := br.ReadByte(); err != nil || b != '$' {
		t.Fatalf("type byte = %q, %v, want '$'", b, err)
	}
	s, err := readBulkStringPayload(br)
	if err != nil {
		t.Fatal(err)
	}
	if len(s) >= bulkLen {
		t.Fatalf("retained %d bytes of a %d-byte value, want the value capped", len(s), bulkLen)
	}

	// The rest of the message must still be aligned for replay.
	if b, err := br.ReadByte(); err != nil || b != '$' {
		t.Fatalf("next byte = %q, %v, want '$'", b, err)
	}
}
