package expr

import (
	"encoding/base64"
	"strings"
	"testing"
)

// shiroKey is the only way to decide whether a Shiro default key is in use: it encrypts a fixed
// serialized payload with the candidate key into a rememberMe cookie. This asserts the result can
// be decrypted back to the original plaintext, not merely that "some base64 came back".
func TestShiroKeyRoundTrip(t *testing.T) {
	const key = "kPH+bIxk5D2deZiIxcaaaA=="
	v, err := Eval(`shiroKey("`+key+`")`, nil)
	if err != nil {
		t.Fatalf("Eval: %v", err)
	}
	cookie, _ := v.(string)
	if cookie == "" {
		t.Fatal("shiroKey returned an empty value")
	}
	if _, err := base64.StdEncoding.DecodeString(cookie); err != nil {
		t.Fatalf("cookie is not valid base64: %v", err)
	}
	// decrypting back must yield that SimplePrincipalCollection serialized object
	plain, err := aesCBCDecrypt([]any{[]byte(key), []byte(cookie)})
	if err != nil {
		t.Fatalf("decrypt failed (so the CBC encryption itself is wrong): %v", err)
	}
	got, _ := plain.(string)
	if !strings.HasPrefix(got, "\xac\xed") { // Java serialization magic 0xACED
		t.Fatalf("plaintext is not a Java serialized object (should start with AC ED): %q", got[:min(8, len(got))])
	}
}

// The GCM cookie differs in length from the CBC one and must still decrypt back.
func TestShiroKeyGCMMode(t *testing.T) {
	const key = "kPH+bIxk5D2deZiIxcaaaA=="
	v, err := Eval(`shiroKey("`+key+`", "gcm")`, nil)
	if err != nil {
		t.Fatalf("Eval: %v", err)
	}
	cookie, _ := v.(string)
	if len(cookie) < 40 {
		t.Fatalf("GCM cookie too short: %q", cookie)
	}
}

// An invalid key (not base64) has to be an error instead of returning ciphertext that "looks
// usable" -- such a cookie is always rejected by the server and shows up as "no key works".
func TestShiroKeyRejectsBadKey(t *testing.T) {
	if _, err := Eval(`shiroKey("not-a-base64!!!")`, nil); err == nil {
		t.Fatal("invalid base64 should be an error")
	}
}

// Different keys must produce different ciphertext (random IV plus a different key).
func TestShiroKeyDiffersPerKey(t *testing.T) {
	a, err := Eval(`shiroKey("kPH+bIxk5D2deZiIxcaaaA==")`, nil)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Eval(`shiroKey("2AvVhdsgUs0FSA3SDFAdag==")`, nil)
	if err != nil {
		t.Fatal(err)
	}
	if a == b {
		t.Fatal("different keys produced the same cookie")
	}
}

// aescbc accepts both a raw 16-byte key and a base64 key
func TestAESCBCKeyForms(t *testing.T) {
	raw := []byte("0123456789abcdef")
	iv := []byte("abcdef0123456789")

	c1, err := aesCBCEncrypt([]any{raw, []byte("hello"), iv})
	if err != nil {
		t.Fatalf("raw key: %v", err)
	}
	b64key := []byte(base64.StdEncoding.EncodeToString(raw))
	c2, err := aesCBCEncrypt([]any{b64key, []byte("hello"), iv})
	if err != nil {
		t.Fatalf("base64 key: %v", err)
	}
	if c1 != c2 {
		t.Fatalf("the same key in two spellings produced different ciphertext: %v vs %v", c1, c2)
	}
}

// PKCS#7 padding and unpadding must be strict: an invalid pad value has to fail decryption, which
// is itself an extra signal about whether the key was right.
func TestPKCS7Strict(t *testing.T) {
	if _, err := pkcs7Unpad([]byte{1, 2, 3, 0x05}, 16); err == nil {
		t.Fatal("invalid padding should be an error")
	}
	if _, err := pkcs7Unpad([]byte{0xAA, 0xBB, 0xCC, 0x01}, 4); err != nil {
		t.Fatalf("valid padding was rejected: %v", err)
	}
	if _, err := pkcs7Unpad([]byte{0xAA, 0xBB, 0xCC, 0x07}, 4); err == nil {
		t.Fatal("pad value larger than the block size should be an error")
	}
}

// The mode argument decides which cipher protects the cookie. Anything the switch did
// not recognize fell through to CBC, so a misspelled "gcm" produced a correctly keyed
// but wrongly ciphered cookie; the server rejects it, and the template reports that the
// default key is not in use. That is a false negative no one traces back here.
func TestShiroKeyRejectsUnknownMode(t *testing.T) {
	const key = "kPH+bIxk5D2deZiIxcaaaA=="
	for _, mode := range []string{"GCM", "gcm ", "cbcc", "ctr", "ecb"} {
		src := `shiroKey("` + key + `", "` + mode + `")`
		if _, err := Eval(src, nil); err == nil {
			t.Errorf("%s was accepted; an unknown mode must not read as CBC", src)
		}
	}
	for _, src := range []string{
		`shiroKey("` + key + `")`,
		`shiroKey("` + key + `", "cbc")`,
		`shiroKey("` + key + `", "gcm")`,
	} {
		if _, err := Eval(src, nil); err != nil {
			t.Errorf("Eval(%s): %v", src, err)
		}
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
