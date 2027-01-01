// Package mmh3 implements MurmurHash3 x86 32-bit for favicon fingerprinting.
//
// Derived from Lscan's pkg/mmh3 (MIT License, Copyright (c) 2026 Lscan
// contributors).
//
// The point of this particular construction is cross-tool agreement. Shodan and
// the favicon-hash tools compute:
//
//	data = base64.StdEncoding(favicon)
//	insert '\n' every 76 characters, then append a final '\n'
//	hash = mmh3_x86_32(data), read as a signed decimal int32
//
// A hash that disagrees with those tools is worse than no hash: the value is
// stored in the asset graph and compared against intelligence gathered
// elsewhere, so a locally-defined variant silently never matches anything.
package mmh3

import "encoding/base64"

const (
	c1 uint32 = 0xcc9e2d51
	c2 uint32 = 0x1b873593
)

// Hash32 returns the MurmurHash3 x86 32-bit digest of data under seed.
func Hash32(data []byte, seed uint32) uint32 {
	h := seed
	nblocks := len(data) / 4
	for i := 0; i < nblocks; i++ {
		k := uint32(data[i*4]) | uint32(data[i*4+1])<<8 | uint32(data[i*4+2])<<16 | uint32(data[i*4+3])<<24
		k *= c1
		k = (k << 15) | (k >> 17)
		k *= c2

		h ^= k
		h = (h << 13) | (h >> 19)
		h = h*5 + 0xe6546b64
	}

	var k uint32
	tail := data[nblocks*4:]
	switch len(tail) {
	case 3:
		k ^= uint32(tail[2]) << 16
		fallthrough
	case 2:
		k ^= uint32(tail[1]) << 8
		fallthrough
	case 1:
		k ^= uint32(tail[0])
		k *= c1
		k = (k << 15) | (k >> 17)
		k *= c2
		h ^= k
	}

	h ^= uint32(len(data))
	h ^= h >> 16
	h *= 0x85ebca6b
	h ^= h >> 13
	h *= 0xc2b2ae35
	h ^= h >> 16
	return h
}

// FaviconHash returns the signed mmh3 hash of a favicon, the value Shodan
// publishes as http.favicon.hash and that the webtech rule set matches against.
func FaviconHash(data []byte) int64 {
	return int64(int32(Hash32(faviconBase64(data), 0)))
}

// faviconBase64 reproduces Shodan's base64 framing: a newline every 76
// characters plus a trailing one. Changing the framing changes the hash.
func faviconBase64(data []byte) []byte {
	enc := base64.StdEncoding.EncodeToString(data)
	out := make([]byte, 0, len(enc)+len(enc)/76+2)
	for i, c := range []byte(enc) {
		if i > 0 && i%76 == 0 {
			out = append(out, '\n')
		}
		out = append(out, c)
	}
	out = append(out, '\n')
	return out
}
