package mmh3

// Derived from Lscan's pkg/mmh3/mmh3_test.go (MIT License, Copyright (c)
// 2026 Lscan contributors).

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
)

// Public MurmurHash3 x86_32 vectors.
//
// These were not read off this implementation; they come from an independent
// reference (the Python murmur3 package). Agreement with it is the whole point:
// it is what makes a hash produced here comparable to one Shodan or favicon-hash
// published for the same favicon.
func TestHash32Vectors(t *testing.T) {
	cases := []struct {
		in   string
		seed uint32
		want uint32
	}{
		{"", 0, 0x00000000},
		{"", 0x9747b28c, 0xebb6c228},
		{"a", 0x9747b28c, 0x7fa09ea6},
		{"aa", 0x9747b28c, 0x5d211726},
		{"aaa", 0x9747b28c, 0x283e0130},
		{"aaaa", 0x9747b28c, 0x5a97808a},
		{"abc", 0x9747b28c, 0xc84a62dd},
		{"abcd", 0x9747b28c, 0xf0478627},
		{"test", 0, 0xba6bd213},
		{"Hello, world!", 0x9747b28c, 0x24884cba},
		{"The quick brown fox jumps over the lazy dog", 0x9747b28c, 0x2fa826cd},
	}
	for _, c := range cases {
		if got := Hash32([]byte(c.in), c.seed); got != c.want {
			t.Errorf("Hash32(%q, %#x) = %#x, want %#x", c.in, c.seed, got, c.want)
		}
	}
}

// Lengths 0-3 exercise the tail switch and lengths that are multiples of 4
// exercise the no-tail path; a suite that only covers one leaves a branch dark.
func TestHash32CoversTailAndBlocks(t *testing.T) {
	seen := map[uint32]bool{}
	for n := 0; n <= 17; n++ {
		h := Hash32(bytes.Repeat([]byte{'x'}, n), 0)
		if seen[h] {
			t.Fatalf("length %d collides with a shorter input; the tail branch may be ignoring data", n)
		}
		seen[h] = true
	}
}

func TestFaviconBase64Wrapping(t *testing.T) {
	data := bytes.Repeat([]byte{0x00, 0x01, 0x02, 0x03}, 100) // 400 bytes base64 to 536 characters
	got := string(faviconBase64(data))

	if !strings.HasSuffix(got, "\n") {
		t.Fatal("expected a trailing newline")
	}
	lines := strings.Split(strings.TrimSuffix(got, "\n"), "\n")
	if len(lines) != 8 { // 7 full rows of 76 plus one row of the 4 remainder
		t.Fatalf("wrapped into %d lines, want 8 (536 characters at 76 per line)", len(lines))
	}
	for i, l := range lines {
		if i == len(lines)-1 {
			if len(l) != 536%76 {
				t.Fatalf("last line has %d characters, want %d", len(l), 536%76)
			}
			continue
		}
		if len(l) != 76 {
			t.Fatalf("line %d has %d characters, want 76", i+1, len(l))
		}
	}
	if joined := strings.ReplaceAll(got, "\n", ""); joined != base64.StdEncoding.EncodeToString(data) {
		t.Fatal("wrapping corrupted the base64 payload")
	}
}

// Shodan's http.favicon.hash is signed, so the top bit must land as a negative
// number. Emitting the uint32 instead produces a value that never matches.
func TestFaviconHashIsSignedInt32(t *testing.T) {
	found := false
	for i := 0; i < 512; i++ {
		data := bytes.Repeat([]byte{byte(i), byte(i / 2), byte(i / 3)}, 40)
		h := FaviconHash(data)
		if h < -(1<<31) || h > (1<<31)-1 {
			t.Fatalf("FaviconHash outside int32 range: %d", h)
		}
		if h < 0 {
			found = true
		}
	}
	if !found {
		t.Fatal("no negative result across 512 inputs; the value is probably being emitted as uint32")
	}
}

// An empty favicon must not panic, and it must still agree with the reference
// tools: empty content base64-encodes to "", the algorithm appends one newline,
// so the result is Hash32("\n", 0) rather than 0. Computed independently;
// changing the framing breaks cross-tool alignment immediately.
func TestFaviconHashEmpty(t *testing.T) {
	const want int64 = -1840324437 // Hash32("\n", 0) read as int32
	if got := FaviconHash(nil); got != want {
		t.Fatalf("empty favicon hash = %d, want %d", got, want)
	}
	if got, want2 := FaviconHash(nil), int64(int32(Hash32([]byte("\n"), 0))); got != want2 {
		t.Fatalf("disagrees with Hash32(newline): %d vs %d", got, want2)
	}
}
