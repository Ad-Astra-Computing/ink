package ink

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"testing"
)

const b64urlAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

// dirtyTrailingBits sets the lowest unused bit of the final character. The
// decoded bytes do not change, so only a canonical-encoding check refuses it.
func dirtyTrailingBits(t *testing.T, s string) string {
	t.Helper()
	if len(s)%4 == 0 {
		t.Fatalf("no unused bits in a length that is 0 mod 4: %d", len(s))
	}
	last := strings.IndexByte(b64urlAlphabet, s[len(s)-1])
	return s[:len(s)-1] + string(b64urlAlphabet[last^1])
}

func TestDecodeBase64URLCanonical(t *testing.T) {
	for _, n := range []int{0, 1, 2, 3, 32, 64} {
		b := make([]byte, n)
		for i := range b {
			b[i] = byte(i*37 + 11)
		}
		enc := base64.RawURLEncoding.EncodeToString(b)
		got, err := decodeBase64URL(enc)
		if err != nil || string(got) != string(b) {
			t.Errorf("canonical %q did not round-trip: %v", enc, err)
		}
	}
	sig := base64.RawURLEncoding.EncodeToString(make([]byte, 64))
	key := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	bad := []string{
		dirtyTrailingBits(t, sig),
		dirtyTrailingBits(t, key),
		"AAAAA",
		key + "\r",
		key + "\n",
		key[:10] + "\r\n" + key[10:],
		key + " ",
		key + "=",
		key[:42] + "+",
		key[:42] + "/",
	}
	for _, s := range bad {
		if _, err := decodeBase64URL(s); err == nil {
			t.Errorf("decodeBase64URL accepted %q", s)
		}
	}
}

func TestReceiptSignatureRejectsNonCanonical(t *testing.T) {
	seed := sha256.Sum256([]byte("canonical-b64-receipt"))
	priv := ed25519.NewKeyFromSeed(seed[:])
	pub := priv.Public().(ed25519.PublicKey)
	leaf := strings.Repeat("ab", 32)
	r, err := SignInclusionReceipt([]string{leaf}, 0, "evt-1", "2026-06-10T00:00:00.000Z", priv)
	if err != nil {
		t.Fatal(err)
	}
	if ok, step := VerifyInclusionReceiptStep(r, pub, ReceiptVerifyOptions{}); !ok {
		t.Fatalf("canonical receipt rejected at %q", step)
	}
	sig := r.ServiceSignature
	for _, bad := range []string{
		sig[:40] + "\r\n" + sig[40:],
		sig[:40] + "\n" + sig[40:],
		sig + "\r",
		dirtyTrailingBits(t, sig),
	} {
		rr := r
		rr.ServiceSignature = bad
		ok, step := VerifyInclusionReceiptStep(rr, pub, ReceiptVerifyOptions{})
		if ok || step != ReceiptStepSignature {
			t.Errorf("receipt with signature %q: ok=%v step=%q, want reject at signature", bad, ok, step)
		}
	}
}

func TestCheckpointSignatureRejectsNonCanonical(t *testing.T) {
	seed := sha256.Sum256([]byte("canonical-b64-checkpoint"))
	priv := ed25519.NewKeyFromSeed(seed[:])
	pub := priv.Public().(ed25519.PublicKey)
	const origin = "witness.test"
	signed, err := SignCheckpoint(origin, 2, strings.Repeat("22", 32), priv)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := VerifyCheckpoint(signed, pub, origin); !ok {
		t.Fatal("canonical checkpoint rejected")
	}
	if !strings.HasSuffix(signed, "\n") {
		t.Fatal("signed checkpoint has no trailing newline")
	}
	line := signed[strings.LastIndex(signed, " ")+1 : len(signed)-1]
	head := signed[:strings.LastIndex(signed, " ")+1]
	for _, bad := range []string{
		head + line + "\r\n",
		head + line[:30] + "\r" + line[30:] + "\n",
		head + dirtyTrailingBits(t, line) + "\n",
	} {
		if _, ok := VerifyCheckpoint(bad, pub, origin); ok {
			t.Errorf("checkpoint accepted: %q", bad)
		}
	}
}

func TestEncryptedEnvelopeRejectsNonCanonical(t *testing.T) {
	const from = "did:web:sender.example"
	const to = "did:web:recipient.example"
	pubHex, privHex := recipientKeypair(t)
	env, err := EncryptInkPayload(map[string]any{"from": from, "to": to, "body": "hello"}, from, pubHex, "2026-07-11T12:00:00.000Z", "0123456789abcdef0123456789abcdef", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecryptInkPayload(env, privHex, to); err != nil {
		t.Fatalf("canonical envelope rejected: %v", err)
	}
	with := func(field, value string) map[string]any {
		out := make(map[string]any, len(env))
		for k, v := range env {
			out[k] = v
		}
		out[field] = value
		return out
	}
	ct := env["ciphertext"].(string)
	eph := env["ephemeralKey"].(string)
	nonce := env["nonce"].(string)
	cases := map[string]map[string]any{
		"ciphertext CRLF":    with("ciphertext", ct[:8]+"\r\n"+ct[8:]),
		"ciphertext LF":      with("ciphertext", ct+"\n"),
		"ephemeralKey CR":    with("ephemeralKey", eph[:10]+"\r"+eph[10:]),
		"ephemeralKey LF":    with("ephemeralKey", eph+"\n"),
		"nonce CRLF":         with("nonce", nonce[:4]+"\r\n"+nonce[4:]),
		"ephemeralKey dirty": with("ephemeralKey", dirtyTrailingBits(t, eph)),
	}
	if len(ct)%4 != 0 {
		cases["ciphertext dirty"] = with("ciphertext", dirtyTrailingBits(t, ct))
	}
	for name, e := range cases {
		if _, err := DecryptInkPayload(e, privHex, to); err == nil {
			t.Errorf("%s: decrypt accepted a non-canonical encoding", name)
		}
	}
}

func TestInkSignatureRejectsDirtyTrailingBits(t *testing.T) {
	seed := sha256.Sum256([]byte("canonical-b64-transport"))
	priv := ed25519.NewKeyFromSeed(seed[:])
	pub := priv.Public().(ed25519.PublicKey)
	in := InkSignInput{
		Method:       "POST",
		Path:         "/ink/v1/x/intent",
		RecipientDid: "did:web:r.example",
		Body:         map[string]interface{}{"a": float64(1)},
		Timestamp:    "2026-06-11T00:00:00.000Z",
	}
	sig, err := SignInkMessage(in, priv)
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyInkSignature(in, sig, pub) {
		t.Fatal("canonical signature rejected")
	}
	if VerifyInkSignature(in, dirtyTrailingBits(t, sig), pub) {
		t.Error("signature with dirty trailing bits accepted")
	}
}
