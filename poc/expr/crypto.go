package expr

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"fmt"
)

// Encryption primitives.
//
// Why this layer must exist: for a large number of real vulnerabilities the decision requires
// building an encrypted payload first, not sending a plaintext request. Shiro is the clearest case:
// the only way to tell whether the default key is in use is to encrypt a serialized object with that
// key into a rememberMe cookie, send it, and see whether the server answers with deleteMe. Without
// an AES primitive that path simply cannot be written in a template -- the consequence is not "one
// PoC is missing" but "this whole family of PoCs cannot be written at all".
//
// The same layer also covers WebLogic T3 encrypted payloads, JWT HS256 signatures, and business
// systems that carry tickets encrypted with their own AES key.
//
// Design trade-off: only the two most commonly needed building blocks, AES-CBC and AES-GCM, are
// provided; no full crypto suite is pulled in. Reason: what a scanner actually needs is "encrypt a
// fixed plaintext with a known key", not a general-purpose encrypt/decrypt framework.

// aesCBCEncrypt AES-CBC encrypts plaintext with key and returns base64.
//
// Arguments: aesCBC(key, plaintext) or aesCBC(key, plaintext, iv)
//   - key accepts a raw byte string as well as base64 (Shiro keys are always base64; when
//     keyBase64=true it is decoded directly, otherwise the default is to use it raw first and
//     retry as base64 when the length does not fit);
//   - when iv is omitted a random 16 bytes are used (neither GCM nor CBC should use a fixed IV,
//     but it can be pinned when required).
//
// Output is base64 (the Shiro rememberMe value is base64 ciphertext).
func aesCBCEncrypt(args []any) (any, error) {
	if len(args) < 2 {
		return nil, fmt.Errorf("aesCBC requires arguments (key, plaintext[, iv])")
	}
	key, err := argBytes(args, 0)
	if err != nil {
		return nil, err
	}
	plain, err := argBytes(args, 1)
	if err != nil {
		return nil, err
	}
	key = normalizeAESKey(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("aesCBC: invalid key (length %d): %w", len(key), err)
	}
	bs := block.BlockSize()
	var iv []byte
	if len(args) >= 3 {
		iv, err = argBytes(args, 2)
		if err != nil {
			return nil, err
		}
		if len(iv) != bs {
			return nil, fmt.Errorf("aesCBC: iv length should be %d (got %d)", bs, len(iv))
		}
	} else {
		iv = make([]byte, bs)
		if _, err := rand.Read(iv); err != nil {
			return nil, err
		}
	}
	padded := pkcs7Pad(plain, bs)
	out := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(out, padded)
	// same as Shiro: the IV is prepended to the ciphertext and the whole thing is base64
	return base64.StdEncoding.EncodeToString(append(iv, out...)), nil
}

// aesGCMEncrypt AES-GCM encrypts plaintext with key and returns base64.
//
// Arguments: aesGCM(key, plaintext[, nonce])
func aesGCMEncrypt(args []any) (any, error) {
	if len(args) < 2 {
		return nil, fmt.Errorf("aesGCM requires arguments (key, plaintext[, nonce])")
	}
	key, err := argBytes(args, 0)
	if err != nil {
		return nil, err
	}
	plain, err := argBytes(args, 1)
	if err != nil {
		return nil, err
	}
	key = normalizeAESKey(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("aesGCM: invalid key (length %d): %w", len(key), err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	var nonce []byte
	if len(args) >= 3 {
		nonce, err = argBytes(args, 2)
		if err != nil {
			return nil, err
		}
		if len(nonce) != gcm.NonceSize() {
			return nil, fmt.Errorf("aesGCM: nonce length should be %d (got %d)", gcm.NonceSize(), len(nonce))
		}
	} else {
		nonce = make([]byte, gcm.NonceSize())
		if _, err := rand.Read(nonce); err != nil {
			return nil, err
		}
	}
	return base64.StdEncoding.EncodeToString(gcm.Seal(nil, nonce, plain, nil)), nil
}

// aesCBCDecrypt decrypts the output of aesCBC (useful while debugging a template, and for
// "reflected encryption" style decisions)
func aesCBCDecrypt(args []any) (any, error) {
	if len(args) < 2 {
		return nil, fmt.Errorf("aesCBCDecrypt requires arguments (key, base64ciphertext)")
	}
	key, err := argBytes(args, 0)
	if err != nil {
		return nil, err
	}
	raw, err := argBytes(args, 1)
	if err != nil {
		return nil, err
	}
	data, err := base64.StdEncoding.DecodeString(string(bytes.TrimSpace(raw)))
	if err != nil {
		return nil, fmt.Errorf("aesCBCDecrypt: base64 decode failed: %w", err)
	}
	key = normalizeAESKey(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	bs := block.BlockSize()
	if len(data) < 2*bs {
		return nil, fmt.Errorf("aesCBCDecrypt: ciphertext too short")
	}
	iv, ct := data[:bs], data[bs:]
	if len(ct)%bs != 0 {
		return nil, fmt.Errorf("aesCBCDecrypt: ciphertext length is not a multiple of the block size")
	}
	out := make([]byte, len(ct))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(out, ct)
	out, err = pkcs7Unpad(out, bs)
	if err != nil {
		return nil, err
	}
	return string(out), nil
}

// shiroKey builds the rememberMe cookie value for a Shiro key candidate.
//
// Arguments: shiroKey(key) or shiroKey(key, mode), where mode is one of "cbc", "gcm"; defaults to cbc.
//
// The fixed plaintext is the SimplePrincipalCollection serialized object Shiro uses for the
// liveness check: if the server can deserialize it the key is right, if it answers deleteMe the key
// is wrong. That is the only reliable way to decide "Shiro default key in use", and the entire
// reason this primitive exists.
func shiroKey(args []any) (any, error) {
	if len(args) < 1 {
		return nil, fmt.Errorf("shiroKey requires arguments (key[, mode])")
	}
	raw, err := argBytes(args, 0)
	if err != nil {
		return nil, err
	}
	mode := "cbc"
	if len(args) >= 2 {
		if m, err := argString(args, 1); err == nil && m != "" {
			mode = m
		}
	}
	key, err := decodeB64Key(raw)
	if err != nil {
		return nil, err
	}
	switch mode {
	case "gcm":
		return aesGCMEncrypt([]any{key, shiroProbePlain})
	case "cbc":
		return aesCBCEncrypt([]any{key, shiroProbePlain})
	default:
		// The mode decides which cipher protects the cookie, so a value this switch
		// does not know cannot be rounded to cbc: the server would reject a
		// correctly-keyed but wrongly-ciphered cookie and the template would report
		// "default key not in use". That is a false negative nobody would trace back
		// here.
		return nil, fmt.Errorf("shiroKey: unknown mode %q (want \"cbc\" or \"gcm\")", mode)
	}
}

// shiroProbePlain is the serialized payload used for the Shiro liveness check.
//
// It is an empty instance of org.apache.shiro.subject.SimplePrincipalCollection, the same bytes
// every public Shiro key checker uses.
var shiroProbePlain = mustB64Decode("rO0ABXNyADJvcmcuYXBhY2hlLnNoaXJvLnN1YmplY3QuU2ltcGxlUHJpbmNpcGFsQ29sbGVjdGlvbqh/WCXGowhKAwABTAAPcmVhbG1QcmluY2lwYWxzdAAPTGphdmEvdXRpbC9NYXA7eHBwdwEAeA==")

// mustB64Decode decodes a built-in constant and panics on failure (a wrong constant is a
// compile-time-level bug)
func mustB64Decode(s string) []byte {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		panic("expr: invalid built-in base64 constant: " + err.Error())
	}
	return b
}

// decodeB64Key turns a base64 key into raw bytes
func decodeB64Key(raw []byte) ([]byte, error) {
	s := string(bytes.TrimSpace(raw))
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		// URL-safe and unpadded spellings are accepted too
		if b2, err2 := base64.RawStdEncoding.DecodeString(s); err2 == nil {
			return b2, nil
		}
		return nil, fmt.Errorf("shiroKey: key is not valid base64: %q", s)
	}
	return b, nil
}

// normalizeAESKey brings a key to a legal AES length (16/24/32).
//
// **Decoding as base64 takes priority**: the overwhelming majority of AES keys that appear in PoCs
// are in base64 form (all Shiro keys are, and so are the WebLogic ones), while a "24-byte ASCII text"
// that happens to also be valid base64 is rare. Doing the opposite and using raw bytes first means
// the 24 characters `kPH+bIxk5D2deZiIxcaaaA==` are taken as-is as an AES-192 key, which is nothing
// like the real key -- and it does not even report an error, it just makes every key fail the check,
// the hardest class of bug to track down.
//
// Only when the base64-decoded length is not 16/24/32 does it fall back to raw. A raw
// key of an illegal length is passed through unchanged rather than repaired here, so
// aes.NewCipher reports it; inventing a length would only hide which key was wrong.
func normalizeAESKey(key []byte) []byte {
	trimmed := bytes.TrimSpace(key)
	if b, err := base64.StdEncoding.DecodeString(string(trimmed)); err == nil {
		switch len(b) {
		case 16, 24, 32:
			return b
		}
	}
	return key
}

// pkcs7Pad applies PKCS#7 padding
func pkcs7Pad(data []byte, blockSize int) []byte {
	pad := blockSize - len(data)%blockSize
	return append(data, bytes.Repeat([]byte{byte(pad)}, pad)...)
}

// pkcs7Unpad strips PKCS#7 padding. Validation is strict and an invalid pad is an error --
// which is itself a signal about whether the key was right
func pkcs7Unpad(data []byte, blockSize int) ([]byte, error) {
	if len(data) == 0 || len(data)%blockSize != 0 {
		return nil, fmt.Errorf("pkcs7: invalid data length")
	}
	pad := int(data[len(data)-1])
	if pad == 0 || pad > blockSize || pad > len(data) {
		return nil, fmt.Errorf("pkcs7: invalid padding value")
	}
	for _, b := range data[len(data)-pad:] {
		if int(b) != pad {
			return nil, fmt.Errorf("pkcs7: inconsistent padding bytes")
		}
	}
	return data[:len(data)-pad], nil
}
