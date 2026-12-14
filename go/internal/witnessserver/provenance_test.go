package witnessserver

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/Ad-Astra-Computing/ink/go/ink"
)

const provMessageID = "msg-1"
const provAlice = "did:web:alice.example"
const provBob = "did:web:bob.example"
const provMallory = "did:web:mallory.example"

func provAgentKey(name string) (ed25519.PrivateKey, ed25519.PublicKey) {
	seed := sha256.Sum256([]byte("witnessserver-provenance-" + name))
	priv := ed25519.NewKeyFromSeed(seed[:])
	return priv, priv.Public().(ed25519.PublicKey)
}

func provKeys() map[string]AgentKeySet {
	_, a := provAgentKey("alice")
	_, b := provAgentKey("bob")
	_, m := provAgentKey("mallory")
	return map[string]AgentKeySet{provAlice: {Key: a}, provBob: {Key: b}, provMallory: {Key: m}}
}

func provSignedEvent(t *testing.T, id, agent, agentID, counterpartyID string) string {
	t.Helper()
	return provSignedEventWith(t, id, agent, agentID, counterpartyID, map[string]interface{}{})
}

// provSignedEventWith signs an event carrying extra fields, such as a timestamp
// for rotation-aware verification or a note that makes two events differ.
func provSignedEventWith(t *testing.T, id, agent, agentID, counterpartyID string, extra map[string]interface{}) string {
	t.Helper()
	priv, _ := provAgentKey(agent)
	m := map[string]interface{}{
		"id":             id,
		"type":           "connection_request",
		"messageId":      provMessageID,
		"agentId":        agentID,
		"counterpartyId": counterpartyID,
	}
	for k, v := range extra {
		m[k] = v
	}
	canonical, err := ink.JCSCanonicalize(m)
	if err != nil {
		t.Fatal(err)
	}
	m["agentSignature"] = base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, []byte("ink/audit-event\n"+canonical)))
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

const provJunkEvent = `{"id":"evt-junk","type":"connection_request","messageId":"msg-1","agentId":"did:web:mallory.example","counterpartyId":"did:web:alice.example","agentSignature":"x"}`

func provQuery(t *testing.T, h http.Handler, pub ed25519.PublicKey, opts ...reqOpt) (map[string]interface{}, []string) {
	t.Helper()
	q := fmt.Sprintf(`{"requester":%q,"messageId":%q}`, provAlice, provMessageID)
	rec, _ := do(h, http.MethodPost, "/audit-query", q, opts...)
	if rec.Code != http.StatusOK {
		t.Fatalf("audit-query status = %d (%s)", rec.Code, rec.Body.String())
	}
	var response map[string]interface{}
	if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	verifyOpts := ink.AuditQueryVerifyOptions{
		ExpectedRequester:    provAlice,
		ExpectedMessageID:    provMessageID,
		ExpectedServiceDid:   testServiceDid,
		VerifyEventSignature: AgentKeyVerifier(provKeys()),
	}
	if !ink.VerifyInkAuditQueryResponse(response, pub, verifyOpts) {
		t.Fatal("audit-query response did not verify end to end")
	}
	ids := []string{}
	evs, _ := response["events"].([]interface{})
	for _, e := range evs {
		id, _ := e.(map[string]interface{})["id"].(string)
		ids = append(ids, id)
	}
	return response, ids
}

func TestSubmitRefusesUnverifiedEvent(t *testing.T) {
	h, pub := newServer(t, Config{VerifyEventSignature: AgentKeyVerifier(provKeys())})
	good := provSignedEvent(t, "evt-good", "alice", provAlice, provBob)
	if rec, _ := do(h, http.MethodPost, "/submit", good, withToken(testToken)); rec.Code != http.StatusOK {
		t.Fatalf("legitimate submit status %d (%s)", rec.Code, rec.Body.String())
	}
	forged := provSignedEvent(t, "evt-forged", "mallory", provAlice, provBob)
	for name, body := range map[string]string{"junk": provJunkEvent, "forged": forged} {
		if rec, _ := do(h, http.MethodPost, "/submit", body, withToken(testToken)); rec.Code != http.StatusBadRequest {
			t.Errorf("%s submit status = %d, want 400", name, rec.Code)
		}
	}
	if data := checkpoint(t, h, pub); data.TreeSize != 1 {
		t.Errorf("tree size = %d, want 1 (refused events are not appended)", data.TreeSize)
	}
	if _, ids := provQuery(t, h, pub, withToken(testToken)); !reflect.DeepEqual(ids, []string{"evt-good"}) {
		t.Errorf("returned events %v, want [evt-good]", ids)
	}
}

// TestDurablePoisonedLogStillAnswersQueries writes a record file with junk
// events, as a witness without admission checks would have, then restarts with
// a verifier. The tree is rebuilt unchanged and the query leaves out the junk.
func TestDurablePoisonedLogStillAnswersQueries(t *testing.T) {
	dir := t.TempDir()
	h1, close1, pub := newDurable(t, durableConfig(t, dir))
	bodies := []string{
		provSignedEvent(t, "evt-1", "alice", provAlice, provBob),
		provJunkEvent,
		provSignedEvent(t, "evt-2", "bob", provBob, provAlice),
	}
	for i, body := range bodies {
		if rec, _ := do(h1, http.MethodPost, "/submit", body); rec.Code != http.StatusOK {
			t.Fatalf("pre-fix submit %d status %d (%s)", i, rec.Code, rec.Body.String())
		}
	}
	before := checkpoint(t, h1, pub)
	beforeProofs := make([][]string, len(bodies))
	for i := range bodies {
		_, res := do(h1, http.MethodGet, fmt.Sprintf("/inclusion?index=%d", i), "")
		beforeProofs[i] = toStrings(res["proof"])
	}
	close1()

	cfg := durableConfig(t, dir)
	cfg.VerifyEventSignature = AgentKeyVerifier(provKeys())
	h2, close2, _ := newDurable(t, cfg)
	defer close2()

	after := checkpoint(t, h2, pub)
	if after.TreeSize != before.TreeSize || after.RootHash != before.RootHash {
		t.Fatalf("replayed head (%d,%s) != original (%d,%s)", after.TreeSize, after.RootHash, before.TreeSize, before.RootHash)
	}
	for i := range bodies {
		_, res := do(h2, http.MethodGet, fmt.Sprintf("/inclusion?index=%d", i), "")
		if got := toStrings(res["proof"]); !reflect.DeepEqual(got, beforeProofs[i]) {
			t.Errorf("inclusion proof %d changed after replay", i)
		}
	}
	if _, ids := provQuery(t, h2, pub); !reflect.DeepEqual(ids, []string{"evt-1", "evt-2"}) {
		t.Errorf("returned events %v, want [evt-1 evt-2]", ids)
	}
	if rec, _ := do(h2, http.MethodPost, "/submit", provJunkEvent); rec.Code != http.StatusBadRequest {
		t.Errorf("post-restart junk submit status = %d, want 400", rec.Code)
	}
}

func TestAgentKeyVerifierFailsClosed(t *testing.T) {
	verify := AgentKeyVerifier(provKeys())
	var good map[string]interface{}
	if err := json.Unmarshal([]byte(provSignedEvent(t, "evt-1", "alice", provAlice, provBob)), &good); err != nil {
		t.Fatal(err)
	}
	if !verify(good) {
		t.Fatal("legitimate event did not verify")
	}
	for name, ev := range map[string]map[string]interface{}{
		"missing agentId": {"id": "e", "agentSignature": good["agentSignature"]},
		"unknown agent":   {"id": "e", "agentId": "did:web:carol.example", "agentSignature": good["agentSignature"]},
		"non-string":      {"id": "e", "agentId": 7, "agentSignature": good["agentSignature"]},
	} {
		if verify(ev) {
			t.Errorf("%s verified", name)
		}
	}
}

func TestLoadAgentKeys(t *testing.T) {
	dir := t.TempDir()
	_, a := provAgentKey("alice")
	good := filepath.Join(dir, "keys.json")
	if err := os.WriteFile(good, []byte(fmt.Sprintf(`{%q:%q}`, provAlice, hex.EncodeToString(a))), 0o600); err != nil {
		t.Fatal(err)
	}
	keys, err := LoadAgentKeys(good)
	if err != nil {
		t.Fatalf("LoadAgentKeys: %v", err)
	}
	if !keys[provAlice].Key.Equal(a) || len(keys) != 1 {
		t.Errorf("loaded keys = %v", keys)
	}
	for name, body := range map[string]string{
		"not json":   `{`,
		"bad hex":    `{"did:web:a.example":"zz"}`,
		"short key":  `{"did:web:a.example":"abcd"}`,
		"empty id":   fmt.Sprintf(`{"":%q}`, hex.EncodeToString(a)),
		"not object": `["x"]`,
		"empty list": `{"did:web:a.example":[]}`,
		"bad status": fmt.Sprintf(`{"did:web:a.example":[{"publicKey":%q,"status":"current"}]}`, hex.EncodeToString(a)),
		"no status":  fmt.Sprintf(`{"did:web:a.example":[{"publicKey":%q}]}`, hex.EncodeToString(a)),
		"unknown":    fmt.Sprintf(`{"did:web:a.example":[{"publicKey":%q,"status":"active","extra":1}]}`, hex.EncodeToString(a)),
		"short item": `{"did:web:a.example":["abcd"]}`,
		"number":     `{"did:web:a.example":7}`,
		"null file":  `null`,
		"no agents":  `{}`,
		"null value": `{"did:web:a.example":null}`,
		"null item":  fmt.Sprintf(`{"did:web:a.example":[%q,null]}`, hex.EncodeToString(a)),
		"bool item":  `{"did:web:a.example":[true]}`,
	} {
		p := filepath.Join(dir, "bad.json")
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadAgentKeys(p); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := LoadAgentKeys(filepath.Join(dir, "missing.json")); err == nil {
		t.Error("missing file accepted")
	}
}

func TestSubmitRefusesConflictingID(t *testing.T) {
	h, pub := newServer(t, Config{VerifyEventSignature: AgentKeyVerifier(provKeys())})
	first := provSignedEventWith(t, "evt-1", "alice", provAlice, provBob, map[string]interface{}{"note": "a"})
	if rec, _ := do(h, http.MethodPost, "/submit", first, withToken(testToken)); rec.Code != http.StatusOK {
		t.Fatalf("first submit status %d (%s)", rec.Code, rec.Body.String())
	}
	conflict := provSignedEventWith(t, "evt-1", "bob", provBob, provAlice, map[string]interface{}{"note": "b"})
	if rec, _ := do(h, http.MethodPost, "/submit", conflict, withToken(testToken)); rec.Code != http.StatusConflict {
		t.Errorf("conflicting submit status = %d, want 409", rec.Code)
	}
	if rec, _ := do(h, http.MethodPost, "/submit", first, withToken(testToken)); rec.Code != http.StatusOK {
		t.Errorf("identical resubmission status = %d, want 200", rec.Code)
	}
	if _, ids := provQuery(t, h, pub, withToken(testToken)); !reflect.DeepEqual(ids, []string{"evt-1"}) {
		t.Errorf("returned events %v, want [evt-1]", ids)
	}
}

// TestDurableIDConflictRefusesQuery replays a record file holding two different
// verified events under one id. The query answers 409 unsigned rather than sign
// a response that leaves one of them out.
func TestDurableIDConflictRefusesQuery(t *testing.T) {
	dir := t.TempDir()
	h1, close1, pub := newDurable(t, durableConfig(t, dir))
	for i, body := range []string{
		provSignedEventWith(t, "evt-1", "alice", provAlice, provBob, map[string]interface{}{"note": "a"}),
		provSignedEventWith(t, "evt-1", "bob", provBob, provAlice, map[string]interface{}{"note": "b"}),
	} {
		if rec, _ := do(h1, http.MethodPost, "/submit", body); rec.Code != http.StatusOK {
			t.Fatalf("pre-fix submit %d status %d", i, rec.Code)
		}
	}
	before := checkpoint(t, h1, pub)
	close1()

	cfg := durableConfig(t, dir)
	cfg.VerifyEventSignature = AgentKeyVerifier(provKeys())
	h2, close2, _ := newDurable(t, cfg)
	defer close2()
	if after := checkpoint(t, h2, pub); after.RootHash != before.RootHash || after.TreeSize != before.TreeSize {
		t.Fatal("replayed head changed")
	}
	q := fmt.Sprintf(`{"requester":%q,"messageId":%q}`, provAlice, provMessageID)
	rec, res := do(h2, http.MethodPost, "/audit-query", q)
	if rec.Code != http.StatusConflict {
		t.Fatalf("audit-query status = %d, want 409", rec.Code)
	}
	if _, signed := res["serviceSignature"]; signed {
		t.Error("conflict response carries a service signature")
	}
}

// TestAgentKeysRotation loads a rotated key set from a file and checks that a
// query spanning the rotation returns events signed under both keys.
func TestAgentKeysRotation(t *testing.T) {
	_, oldPub := provAgentKey("alice")
	_, newPub := provAgentKey("alice-new")
	_, bobPub := provAgentKey("bob")
	const rotatedAt = "2026-07-01T00:00:00.000Z"
	body := fmt.Sprintf(`{
		%q: [
			{"keyId": "k1", "publicKey": %q, "status": "retired", "validUntil": %q},
			{"keyId": "k2", "publicKey": %q, "status": "active", "validFrom": %q}
		],
		%q: %q
	}`, provAlice, hex.EncodeToString(oldPub), rotatedAt, hex.EncodeToString(newPub), rotatedAt, provBob, hex.EncodeToString(bobPub))
	path := filepath.Join(t.TempDir(), "keys.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	keys, err := LoadAgentKeys(path)
	if err != nil {
		t.Fatalf("LoadAgentKeys: %v", err)
	}
	verify := AgentKeyVerifier(keys)
	h, pub := newServer(t, Config{VerifyEventSignature: verify})

	before := provSignedEventWith(t, "evt-old", "alice", provAlice, provBob, map[string]interface{}{"timestamp": "2026-06-01T00:00:00.000Z", "signingKeyId": "k1"})
	after := provSignedEventWith(t, "evt-new", "alice-new", provAlice, provBob, map[string]interface{}{"timestamp": "2026-08-01T00:00:00.000Z", "signingKeyId": "k2"})
	stale := provSignedEventWith(t, "evt-stale", "alice", provAlice, provBob, map[string]interface{}{"timestamp": "2026-08-01T00:00:00.000Z"})
	untimed := provSignedEventWith(t, "evt-untimed", "alice-new", provAlice, provBob, nil)
	bobs := provSignedEvent(t, "evt-bob", "bob", provBob, provAlice)
	// A slice, not a map: leaf order, and so response order, follows submit order.
	for i, body := range []string{before, after, bobs} {
		if rec, _ := do(h, http.MethodPost, "/submit", body, withToken(testToken)); rec.Code != http.StatusOK {
			t.Fatalf("submit %d status %d (%s)", i, rec.Code, rec.Body.String())
		}
	}
	for name, body := range map[string]string{"retired key after rotation": stale, "no timestamp": untimed} {
		if rec, _ := do(h, http.MethodPost, "/submit", body, withToken(testToken)); rec.Code != http.StatusBadRequest {
			t.Errorf("%s submit status = %d, want 400", name, rec.Code)
		}
	}

	q := fmt.Sprintf(`{"requester":%q,"messageId":%q}`, provAlice, provMessageID)
	rec, _ := do(h, http.MethodPost, "/audit-query", q, withToken(testToken))
	var response map[string]interface{}
	if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	candidates := keys[provAlice].Candidates
	opts := ink.AuditQueryVerifyOptions{
		ExpectedRequester: provAlice,
		ExpectedMessageID: provMessageID,
		VerifyEventSignature: func(ev map[string]interface{}) bool {
			if ev["agentId"] == provBob {
				return ink.VerifyAuditEventSignature(ev, bobPub)
			}
			return ink.VerifyAuditEventSignatureWithKeys(ev, candidates, "").Verified
		},
	}
	if !ink.VerifyInkAuditQueryResponse(response, pub, opts) {
		t.Fatal("query spanning the rotation did not verify")
	}
	var ids []string
	for _, e := range response["events"].([]interface{}) {
		ids = append(ids, e.(map[string]interface{})["id"].(string))
	}
	if !reflect.DeepEqual(ids, []string{"evt-old", "evt-new", "evt-bob"}) {
		t.Errorf("returned events %v, want [evt-old evt-new evt-bob]", ids)
	}
}

func TestAgentKeysPlainList(t *testing.T) {
	_, oldPub := provAgentKey("alice")
	_, newPub := provAgentKey("alice-new")
	path := filepath.Join(t.TempDir(), "keys.json")
	body := fmt.Sprintf(`{%q:[%q,%q]}`, provAlice, hex.EncodeToString(oldPub), hex.EncodeToString(newPub))
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	keys, err := LoadAgentKeys(path)
	if err != nil {
		t.Fatalf("LoadAgentKeys: %v", err)
	}
	verify := AgentKeyVerifier(keys)
	for _, signer := range []string{"alice", "alice-new"} {
		var ev map[string]interface{}
		raw := provSignedEventWith(t, "evt-"+signer, signer, provAlice, provBob, map[string]interface{}{"timestamp": "2026-08-01T00:00:00.000Z"})
		if err := json.Unmarshal([]byte(raw), &ev); err != nil {
			t.Fatal(err)
		}
		if !verify(ev) {
			t.Errorf("event signed by listed key %s did not verify", signer)
		}
	}
	var forged map[string]interface{}
	raw := provSignedEventWith(t, "evt-m", "mallory", provAlice, provBob, map[string]interface{}{"timestamp": "2026-08-01T00:00:00.000Z"})
	if err := json.Unmarshal([]byte(raw), &forged); err != nil {
		t.Fatal(err)
	}
	if verify(forged) {
		t.Error("event signed by an unlisted key verified")
	}
}
