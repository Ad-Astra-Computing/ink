// These public seeds and deterministic encapsulations are for test fixtures only.
package pqvectors

import (
	"bytes"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"maps"
	"strings"
	"testing"
	"testing/cryptotest"

	"github.com/Ad-Astra-Computing/ink/go/ink"
)

const suite = "ink-pq-p384-mlkem1024-aes256gcm-v1"
const now = "2027-01-12T00:00:00.000Z"
const from = "did:web:sender.example.com"
const to = "did:web:recipient.example.com"

type obj = map[string]any

var encode = base64.RawURLEncoding.EncodeToString

func change(m obj, k string, v any) obj {
	out := maps.Clone(m)
	out[k] = v
	return out
}

func generate(t *testing.T, category string) []byte {
	cryptotest.SetGlobalRandom(t, 2201)
	seed := bytes.Repeat([]byte{1}, 32)
	sk, err := hpke.MLKEM1024P384().NewPrivateKey(seed)
	if err != nil {
		t.Fatal(err)
	}
	pub := sk.PublicKey().Bytes()
	if len(pub) != 1665 {
		t.Fatal("unexpected suite key length")
	}
	var cases []obj
	add := func(id, desc string, input, expect obj) {
		cases = append(cases, obj{"caseId": id, "description": desc, "input": input, "expect": expect})
	}
	switch category {
	case "payload-encryption-pq":
		add("derive", "Expand the recipient seed.", obj{"seed": encode(seed)}, obj{"result": "accept", "publicKey": encode(pub)})
		keys := func(seed []byte, status string) obj { return obj{"pq1": obj{"seed": encode(seed), "status": status}} }
		base := obj{"protocol": "ink/0.1", "type": "network.ink.encrypted", "from": from, "suite": suite, "keyId": "pq1", "timestamp": now, "messageNonce": "01HENCRYPTNONCE0000000000AA"}
		inner := obj{"protocol": "ink/0.1", "from": from, "to": to, "intent": "ping", "payload": obj{"note": "hello"}}
		canonical := func(m obj) string {
			s, err := ink.JCSCanonicalize(m)
			if err != nil {
				t.Fatal(err)
			}
			return s
		}
		sealForDigest := func(header obj, plaintext string, digest [32]byte) obj {
			aad := []byte("ink/0.1:envelope-pq-v1\n" + canonical(change(header, "recipientKey", encode(digest[:]))))
			info := []byte("ink/encrypt/" + suite)
			enc, s, err := hpke.NewSender(sk.PublicKey(), hpke.HKDFSHA256(), hpke.AES256GCM(), info)
			if err != nil {
				t.Fatal(err)
			}
			ct, err := s.Seal(aad, []byte(plaintext))
			if err != nil {
				t.Fatal(err)
			}
			r, err := hpke.NewRecipient(enc, sk, hpke.HKDFSHA256(), hpke.AES256GCM(), info)
			if err != nil {
				t.Fatal(err)
			}
			opened, err := r.Open(aad, ct)
			if err != nil || string(opened) != plaintext {
				t.Fatal("HPKE round trip failed", err)
			}
			return change(change(header, "enc", encode(enc)), "ciphertext", encode(ct))
		}
		seal := func(header obj, plaintext string) obj {
			return sealForDigest(header, plaintext, sha256.Sum256(pub))
		}
		plain := canonical(inner)
		env := seal(base, plain)
		in := obj{"envelope": env, "recipientDid": to, "keys": keys(seed, "active")}
		accept := obj{"result": "accept", "canonicalString": plain}
		reject := obj{"result": "reject"}
		add("decrypt", "Open the active key.", in, accept)
		add("legacy-type", "Open the original type spelling.", change(in, "envelope", seal(change(base, "type", "network.tulpa.encrypted"), plain)), accept)
		add("retired", "Open with a retained retired key.", change(in, "keys", keys(seed, "retired")), accept)
		add("extra", "Ignore unfamiliar outer members.", change(in, "envelope", change(env, "extra", true)), accept)
		add("wrong-key", "Use another seed.", change(in, "keys", keys(bytes.Repeat([]byte{2}, 32), "active")), reject)
		add("unknown", "No matching key.", change(in, "keys", obj{}), reject)
		add("revoked", "Refuse a revoked key.", change(in, "keys", keys(seed, "revoked")), reject)
		add("recipient", "Require the bound recipient.", change(in, "recipientDid", "did:web:other.example"), reject)
		add("missing-recipient", "Require a recipient.", obj{"keys": in["keys"], "envelope": env}, reject)
		for _, field := range []string{"from", "to"} {
			add("inner-"+field, "Check the inner "+field+" after successful HPKE open.", change(in, "envelope", seal(base, canonical(change(inner, field, "did:web:other.example")))), reject)
		}
		enc, err := base64.RawURLEncoding.DecodeString(env["enc"].(string))
		if err != nil {
			t.Fatal(err)
		}
		invalidPoint := bytes.Clone(enc)
		clear(invalidPoint[1569:])
		enc[0] ^= 1
		for _, m := range []struct {
			id, k string
			v     any
		}{
			{"protocol", "protocol", "ink/0.2"}, {"type", "type", "network.tulpa.encrypted"}, {"from", "from", "did:web:other.example"},
			{"suite", "suite", "unknown"}, {"timestamp", "timestamp", "2027-01-12T00:00:01.000Z"}, {"message-nonce", "messageNonce", "other"},
			{"short-enc", "enc", encode(enc[:1664])}, {"point", "enc", encode(invalidPoint)}, {"kem", "enc", encode(enc)},
			{"tag", "ciphertext", "AAAA" + env["ciphertext"].(string)[4:]}, {"base-key", "ephemeralKey", nil}, {"base-nonce", "nonce", ""},
		} {
			add(m.id, "Change "+m.k+" after sealing.", change(in, "envelope", change(env, m.k, m.v)), reject)
		}
		add("key-id", "Relabel the same key.", obj{"recipientDid": to, "envelope": change(env, "keyId", "pq2"), "keys": obj{"pq2": keys(seed, "active")["pq1"]}}, reject)
		add("recipient-key", "Seal with the right key but the wrong public key digest in AAD.",
			change(in, "envelope", sealForDigest(base, plain, [32]byte{})), reject)
		add("escaped-member", "Reject escaped inner member names after opening.",
			change(in, "envelope", seal(base, `{"fr\u006fm":"`+from+`","to":"`+to+`"}`)), reject)
		add("scalar-boundary", "Count supplementary characters as two UTF-16 units.",
			change(in, "envelope", seal(change(base, "messageNonce", strings.Repeat("😀", 128)), plain)), accept)
		add("scalar-overflow", "Reject an authenticated nonce longer than 256 UTF-16 units.",
			change(in, "envelope", seal(change(base, "messageNonce", strings.Repeat("😀", 129)), plain)), reject)
	case "suite-advertisement", "suite-selection":
		cardCases(t, category, pub, add)
	default:
		t.Fatal(category)
	}
	out, err := json.MarshalIndent(obj{"format": "ink.conformance.v1", "category": category, "cases": cases}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return append(out, '\n')
}

func cardCases(t *testing.T, category string, pub []byte, add func(string, string, obj, obj)) {
	key := obj{"keyId": "pq1", "publicKey": encode(pub), "status": "active", "validFrom": now}
	entry := func(keys ...any) obj { return obj{"suite": suite, "keys": keys} }
	valid := entry(key)
	card := func(suites any) obj {
		c := obj{"protocol": "ink/0.1", "agentId": to, "handle": "alice", "displayName": "Alice", "endpoint": "https://recipient.example.com/ink/inbox", "publicKeyMultibase": "z6MkgosDnsjFCTf73Ms7S4Nzwe78GD7Bzn94hTU462M4GirX", "capabilities": obj{"intentsAccepted": []any{"ask", "ping"}, "intentsSent": []any{"ask"}}, "availability": obj{"timezone": "America/Los_Angeles"}, "suites": suites}
		if !ink.ValidateAgentCard(c) {
			t.Fatal("suite data invalidated base card")
		}
		return c
	}
	if category == "suite-selection" {
		remembered := obj{"keySetVersion": 2, "unusableKeyIds": []any{}}
		for _, v := range []struct {
			id       string
			suites   []any
			signed   bool
			version  int
			memory   obj
			decision string
		}{
			{"first", []any{valid}, false, 0, nil, "pq"},
			{"base", []any{}, false, 0, nil, "base"},
			{"invalid", []any{entry()}, true, 3, nil, "refuse"},
			{"remembered", []any{valid}, true, 2, remembered, "pq"},
			{"unsigned-key", []any{valid}, false, 3, remembered, "refuse"},
			{"unsigned-drop", []any{}, false, 3, remembered, "refuse"},
			{"unversioned", []any{}, true, 0, remembered, "refuse"},
			{"same-version", []any{}, true, 2, remembered, "refuse"},
			{"signed-drop", []any{}, true, 3, remembered, "base"},
			{"invalid-update", []any{entry()}, true, 3, remembered, "refuse"},
			{"prior-retirement", []any{valid}, true, 3, change(remembered, "unusableKeyIds", []any{"pq1"}), "refuse"},
		} {
			c := card(v.suites)
			if v.version > 0 {
				c["keySetVersion"] = v.version
			}
			result := "accept"
			if v.decision == "refuse" {
				result = "reject"
			}
			add(v.id, "Select encryption for a confidential intent ("+v.id+").", obj{"now": now, "card": c, "validlySigned": v.signed, "remembered": v.memory}, obj{"result": result, "decision": v.decision})
		}
		return
	}
	ad := func(id string, suites any, state string) {
		result := "accept"
		if state == "invalid" {
			result = "reject"
		}
		add(id, "Read the suite advertisement ("+id+").", obj{"now": now, "card": card(suites)}, obj{"result": result, "advertisement": state, "baseCardValid": true})
	}
	ad("valid", []any{valid}, "valid")
	ad("inclusive", []any{entry(change(key, "validUntil", now))}, "valid")
	ad("unknown", []any{nil, 42, obj{"suite": "future"}}, "absent")
	ad("not-array", true, "absent")
	ad("limit", append(make([]any, 16), valid), "absent")
	ad("sixteenth", append(make([]any, 15), valid, valid), "valid")
	ad("duplicate", []any{valid, valid}, "invalid")
	ad("empty", []any{entry([]any{}...)}, "invalid")
	ad("non-object-key", []any{entry(nil)}, "invalid")
	ad("ignored-fields", []any{change(entry(change(key, "future", true)), "future", true)}, "valid")
	ad("id-boundary", []any{entry(change(key, "keyId", strings.Repeat("😀", 64)))}, "valid")
	ad("revoked-only", []any{entry(change(key, "status", "revoked"))}, "invalid")
	ad("mixed", []any{obj{"suite": "unknown"}, valid}, "valid")
	for _, field := range []string{"keyId", "publicKey", "status", "validFrom"} {
		missing := maps.Clone(key)
		delete(missing, field)
		ad("missing-"+field, []any{entry(missing)}, "invalid")
	}
	ad("keys-type", []any{change(valid, "keys", true)}, "invalid")
	ad("duplicate-key", []any{entry(key, change(key, "status", "retired"))}, "invalid")
	ad("two-active", []any{entry(key, change(key, "keyId", "other"))}, "invalid")
	group := []any{key}
	for _, id := range []string{"b", "c", "d", "e"} {
		group = append(group, change(change(key, "keyId", id), "status", "retired"))
	}
	ad("four", []any{entry(group[:4]...)}, "valid")
	ad("five", []any{entry(group...)}, "invalid")
	badPQ := bytes.Clone(pub)
	badPQ[0] = 255
	badPQ[1] = 255
	badPoint := bytes.Clone(pub)
	clear(badPoint[1569:])
	for _, m := range []struct {
		id, k string
		v     any
	}{
		{"empty-id", "keyId", ""}, {"long-id", "keyId", strings.Repeat("😀", 65)}, {"inactive", "status", "retired"}, {"status", "status", "disabled"},
		{"future", "validFrom", "2027-01-13T00:00:00.000Z"}, {"expired", "validUntil", "2027-01-11T00:00:00.000Z"},
		{"bad-date", "validFrom", "today"}, {"bad-end", "validUntil", "tomorrow"}, {"short", "publicKey", "AA"}, {"padding", "publicKey", encode(pub) + "="},
		{"mlkem", "publicKey", encode(badPQ)}, {"point", "publicKey", encode(badPoint)},
	} {
		ad(m.id, []any{entry(change(key, m.k, m.v))}, "invalid")
	}
}
