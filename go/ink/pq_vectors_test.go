package ink

import (
	"crypto/hpke"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"os"
	"slices"
	"testing"
)

// Read the staged files independently of their generator. No experimental
// suite is enabled in the public API by this test.
func TestExperimentalPayloadVectors(t *testing.T) {
	for _, category := range []string{"payload-encryption-pq", "suite-advertisement", "suite-selection"} {
		raw, err := os.ReadFile("../../conformance/experimental/" + category + ".json")
		if err != nil {
			t.Fatal(err)
		}
		var file struct {
			Category string
			Cases    []struct {
				CaseID string
				Input  map[string]any
				Expect map[string]any
			}
		}
		if err = json.Unmarshal(raw, &file); err != nil || file.Category != category || len(file.Cases) == 0 {
			t.Fatal(category, err)
		}
		seen := map[string]bool{}
		for _, v := range file.Cases {
			if v.CaseID == "" || seen[v.CaseID] {
				t.Fatal("missing or repeated case ID", v.CaseID)
			}
			seen[v.CaseID] = true
			t.Run(category+"/"+v.CaseID, func(t *testing.T) {
				in := v.Input
				var got string
				switch category {
				case "payload-encryption-pq":
					if seed, ok := in["seed"].(string); ok {
						b, err := decodeBase64URL(seed)
						if err != nil {
							t.Fatal(err)
						}
						k, err := hpke.MLKEM1024P384().NewPrivateKey(b)
						if err != nil {
							t.Fatal(err)
						}
						if base64.RawURLEncoding.EncodeToString(k.PublicKey().Bytes()) != v.Expect["publicKey"] {
							t.Fatal("unexpected public key")
						}
						got = "accept"
					} else {
						plain, ok := openPQFixture(in)
						got = "reject"
						if ok {
							got = "accept"
							if string(plain) != v.Expect["canonicalString"] {
								t.Fatal("unexpected plaintext")
							}
						}
					}
				default:
					card := in["card"].(map[string]any)
					if !ValidateAgentCard(card) {
						t.Fatal("base card rejected")
					}
					now, ok := ParseInkTimestampMs(in["now"].(string))
					if !ok {
						t.Fatal("invalid fixture clock")
					}
					state, keyID := readPQFixtureCard(card, now)
					got = "accept"
					if category == "suite-advertisement" {
						if state != v.Expect["advertisement"] || v.Expect["baseCardValid"] != true {
							t.Fatal("advertisement", state)
						}
						if state == "invalid" {
							got = "reject"
						}
					} else {
						decision := selectPQFixture(in, state, keyID)
						if decision != v.Expect["decision"] {
							t.Fatal("selection", decision)
						}
						if decision == "refuse" {
							got = "reject"
						}
					}
				}
				if got != v.Expect["result"] {
					t.Fatalf("got %s, want %s", got, v.Expect["result"])
				}
			})
		}
	}
}

const fixtureSuite = "ink-pq-p384-mlkem1024-aes256gcm-v1"

func openPQFixture(in map[string]any) ([]byte, bool) {
	e := in["envelope"].(map[string]any)
	if e["protocol"] != "ink/0.1" || e["suite"] != fixtureSuite || (e["type"] != "network.ink.encrypted" && e["type"] != "network.tulpa.encrypted") {
		return nil, false
	}
	for _, k := range []string{"nonce", "ephemeralKey"} {
		if _, present := e[k]; present {
			return nil, false
		}
	}
	for k, cap := range map[string]int{"keyId": 128, "from": 512, "timestamp": 64, "messageNonce": 256} {
		v, ok := envString(e, k)
		if !ok || v == "" || utf16LenExceeds(v, cap) {
			return nil, false
		}
	}
	id := e["keyId"].(string)
	keys := in["keys"].(map[string]any)
	k, ok := keys[id].(map[string]any)
	if !ok || (k["status"] != "active" && k["status"] != "retired") {
		return nil, false
	}
	seed, err := decodeBase64URL(k["seed"].(string))
	if err != nil {
		return nil, false
	}
	priv, err := hpke.MLKEM1024P384().NewPrivateKey(seed)
	if err != nil {
		return nil, false
	}
	encStr, ok := envString(e, "enc")
	if !ok || len(encStr) != 2220 {
		return nil, false
	}
	enc, err := decodeBase64URL(encStr)
	if err != nil || len(enc) != 1665 {
		return nil, false
	}
	ctStr, ok := envString(e, "ciphertext")
	if !ok || len(ctStr) > 1400000 {
		return nil, false
	}
	ct, err := decodeBase64URL(ctStr)
	if err != nil {
		return nil, false
	}
	digest := sha256.Sum256(priv.PublicKey().Bytes())
	fields := map[string]any{"recipientKey": base64.RawURLEncoding.EncodeToString(digest[:])}
	for _, name := range []string{"protocol", "type", "from", "suite", "keyId", "timestamp", "messageNonce"} {
		fields[name] = e[name]
	}
	canon, err := JCSCanonicalize(fields)
	if err != nil {
		return nil, false
	}
	recipient, err := hpke.NewRecipient(enc, priv, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte("ink/encrypt/"+fixtureSuite))
	if err != nil {
		return nil, false
	}
	plain, err := recipient.Open([]byte("ink/0.1:envelope-pq-v1\n"+canon), ct)
	if err != nil {
		return nil, false
	}
	inner, ok := ParseSignedObject(plain)
	did, _ := in["recipientDid"].(string)
	return plain, ok && inner["from"] == e["from"] && did != "" && inner["to"] == did
}

func readPQFixtureCard(card map[string]any, now int64) (string, string) {
	suites, _ := card["suites"].([]any)
	var found map[string]any
	for _, v := range suites[:min(len(suites), 16)] {
		entry, _ := v.(map[string]any)
		if entry["suite"] != fixtureSuite {
			continue
		}
		if found != nil {
			return "invalid", ""
		}
		found = entry
	}
	if found == nil {
		return "absent", ""
	}
	keys, _ := found["keys"].([]any)
	if len(keys) < 1 || len(keys) > 4 {
		return "invalid", ""
	}
	seen := map[string]bool{}
	active := ""
	for _, v := range keys {
		k, _ := v.(map[string]any)
		id, _ := envString(k, "keyId")
		if id == "" || utf16LenExceeds(id, 128) || seen[id] {
			return "invalid", ""
		}
		seen[id] = true
		encoded, _ := envString(k, "publicKey")
		if len(encoded) != 2220 {
			return "invalid", ""
		}
		raw, err := decodeBase64URL(encoded)
		if err != nil || len(raw) != 1665 {
			return "invalid", ""
		}
		start, _ := envString(k, "validFrom")
		begin, ok := ParseInkTimestampMs(start)
		if !ok {
			return "invalid", ""
		}
		if _, present := k["validUntil"]; present {
			end, _ := envString(k, "validUntil")
			last, ok := ParseInkTimestampMs(end)
			if !ok || (k["status"] == "active" && now > last) {
				return "invalid", ""
			}
		}
		switch k["status"] {
		case "retired", "revoked":
			continue
		case "active":
			if active != "" || now < begin {
				return "invalid", ""
			}
			if _, err := hpke.MLKEM1024P384().NewPublicKey(raw); err != nil {
				return "invalid", ""
			}
			active = id
		default:
			return "invalid", ""
		}
	}
	if active == "" {
		return "invalid", ""
	}
	return "valid", active
}

func selectPQFixture(in map[string]any, state, id string) string {
	if state == "invalid" {
		return "refuse"
	}
	if memory, ok := in["remembered"].(map[string]any); ok {
		if in["validlySigned"] != true {
			return "refuse"
		}
		version, _ := in["card"].(map[string]any)["keySetVersion"].(float64)
		if state == "absent" && version <= memory["keySetVersion"].(float64) {
			return "refuse"
		}
		if slices.Contains(memory["unusableKeyIds"].([]any), any(id)) {
			return "refuse"
		}
	}
	if state == "absent" {
		return "base"
	}
	return "pq"
}
