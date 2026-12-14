package ink

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"sync"
	"testing"
)

const provServiceDid = "did:web:witness.example"
const provMessageID = "msg-1"
const provAlice = "did:web:alice.example"
const provBob = "did:web:bob.example"
const provMallory = "did:web:mallory.example"

func provAgentKey(name string) (ed25519.PrivateKey, ed25519.PublicKey) {
	seed := sha256.Sum256([]byte("witness-provenance-" + name))
	priv := ed25519.NewKeyFromSeed(seed[:])
	return priv, priv.Public().(ed25519.PublicKey)
}

// provKeys maps each test agent to its key, standing in for the resolver walk a
// real witness or verifier runs.
func provKeys() map[string]ed25519.PublicKey {
	_, a := provAgentKey("alice")
	_, b := provAgentKey("bob")
	_, m := provAgentKey("mallory")
	return map[string]ed25519.PublicKey{provAlice: a, provBob: b, provMallory: m}
}

func provVerifier(keys map[string]ed25519.PublicKey) func(map[string]interface{}) bool {
	return func(ev map[string]interface{}) bool {
		agentID, _ := ev["agentId"].(string)
		key, ok := keys[agentID]
		if !ok {
			return false
		}
		return VerifyAuditEventSignature(ev, key)
	}
}

// signedAuditEvent returns a raw audit event signed by agent's key.
func signedAuditEvent(t *testing.T, id, agent, agentID, counterpartyID string) []byte {
	t.Helper()
	priv, _ := provAgentKey(agent)
	m := map[string]interface{}{
		"id":             id,
		"type":           "connection_request",
		"messageId":      provMessageID,
		"agentId":        agentID,
		"counterpartyId": counterpartyID,
		"timestamp":      testLogTimestamp,
	}
	m["agentSignature"] = signAuditEvent(t, priv, m)
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// junkAuditEvent is an in-scope event for alice whose agentSignature is not a
// signature at all. Before the fix one of these denied every audit query for the
// scope, because the verifier rejects the whole response on one bad event.
const junkAuditEvent = `{"id":"evt-junk","type":"connection_request","messageId":"msg-1","agentId":"did:web:mallory.example","counterpartyId":"did:web:alice.example","agentSignature":"x"}`

// forgedAuditEvent carries a well-formed signature by the wrong key.
func forgedAuditEvent(t *testing.T) []byte {
	return signedAuditEvent(t, "evt-forged", "mallory", provAlice, provBob)
}

func provQueryVerifies(t *testing.T, log *WitnessLog, pub []byte) map[string]interface{} {
	t.Helper()
	response, err := log.AuditQueryResponse(provServiceDid, provAlice, provMessageID, testLogTimestamp)
	if err != nil {
		t.Fatalf("AuditQueryResponse: %v", err)
	}
	opts := AuditQueryVerifyOptions{
		ExpectedRequester:    provAlice,
		ExpectedMessageID:    provMessageID,
		ExpectedServiceDid:   provServiceDid,
		VerifyEventSignature: provVerifier(provKeys()),
	}
	if !VerifyInkAuditQueryResponse(response, pub, opts) {
		t.Fatal("audit-query response did not verify end to end")
	}
	return response
}

func provEventIDs(response map[string]interface{}) []string {
	ids := []string{}
	evs, _ := response["events"].([]interface{})
	for _, e := range evs {
		id, _ := e.(map[string]interface{})["id"].(string)
		ids = append(ids, id)
	}
	return ids
}

func TestWitnessLogRefusesUnverifiedSubmission(t *testing.T) {
	log, pub := newTestLog(t)
	log.SetEventVerifier(provVerifier(provKeys()))

	if _, err := log.Submit(signedAuditEvent(t, "evt-good", "alice", provAlice, provBob), testLogTimestamp); err != nil {
		t.Fatalf("legitimate submit: %v", err)
	}
	for name, raw := range map[string][]byte{
		"junk":     []byte(junkAuditEvent),
		"forged":   forgedAuditEvent(t),
		"unknown":  signedAuditEvent(t, "evt-unknown", "carol", "did:web:carol.example", provAlice),
		"unsigned": []byte(`{"id":"evt-u","messageId":"msg-1","agentId":"did:web:alice.example","counterpartyId":"did:web:bob.example"}`),
	} {
		if _, err := log.Submit(raw, testLogTimestamp); !errors.Is(err, ErrEventSignature) {
			t.Errorf("%s submit err = %v, want ErrEventSignature", name, err)
		}
	}
	if log.Size() != 1 {
		t.Errorf("refused submissions grew the log: size %d, want 1", log.Size())
	}
	if ids := provEventIDs(provQueryVerifies(t, log, pub)); !reflect.DeepEqual(ids, []string{"evt-good"}) {
		t.Errorf("returned events %v, want [evt-good]", ids)
	}
}

func TestWitnessLogVerifierPanicRefusesSubmission(t *testing.T) {
	log, _ := newTestLog(t)
	log.SetEventVerifier(func(map[string]interface{}) bool { panic("resolver blew up") })
	if _, err := log.Submit(signedAuditEvent(t, "evt-good", "alice", provAlice, provBob), testLogTimestamp); !errors.Is(err, ErrEventSignature) {
		t.Errorf("submit with panicking verifier err = %v, want ErrEventSignature", err)
	}
}

// TestWitnessLogQueryExcludesPoisonedReplay rebuilds a log that took junk
// submissions before admission checks existed. The replayed tree keeps every
// leaf, so tree heads and inclusion proofs are unchanged, while the query leaves
// out the events whose signatures fail and still verifies.
func TestWitnessLogQueryExcludesPoisonedReplay(t *testing.T) {
	old, pub := newTestLog(t)
	raws := [][]byte{
		signedAuditEvent(t, "evt-1", "alice", provAlice, provBob),
		[]byte(junkAuditEvent),
		forgedAuditEvent(t),
		signedAuditEvent(t, "evt-2", "bob", provBob, provAlice),
	}
	for i, raw := range raws {
		if _, err := old.Submit(raw, testLogTimestamp); err != nil {
			t.Fatalf("pre-fix submit %d: %v", i, err)
		}
	}
	oldCP, err := old.Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	oldProofs := make([][]string, len(raws))
	for i := range raws {
		if oldProofs[i], _, err = old.InclusionProof(i); err != nil {
			t.Fatal(err)
		}
	}

	priv, _ := conformanceWitnessKey()
	rebuilt, err := NewWitnessLog(testLogOrigin, priv)
	if err != nil {
		t.Fatal(err)
	}
	for i, raw := range raws {
		if err := rebuilt.ReplayAppend(raw, testLogTimestamp, 0); err != nil {
			t.Fatalf("replay %d: %v", i, err)
		}
	}
	rebuilt.SetEventVerifier(provVerifier(provKeys()))

	newCP, err := rebuilt.Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	if newCP != oldCP {
		t.Errorf("replayed checkpoint differs:\n%s\nvs\n%s", newCP, oldCP)
	}
	for i := range raws {
		p, size, err := rebuilt.InclusionProof(i)
		if err != nil || size != len(raws) || !reflect.DeepEqual(p, oldProofs[i]) {
			t.Errorf("inclusion proof %d changed after replay", i)
		}
	}

	response := provQueryVerifies(t, rebuilt, pub)
	if ids := provEventIDs(response); !reflect.DeepEqual(ids, []string{"evt-1", "evt-2"}) {
		t.Errorf("returned events %v, want [evt-1 evt-2]", ids)
	}
	if ts := int(response["treeSize"].(float64)); ts != len(raws) {
		t.Errorf("treeSize = %d, want %d (excluded leaves stay in the tree)", ts, len(raws))
	}
	proofs, _ := response["proofs"].([]interface{})
	if li := int(proofs[1].(map[string]interface{})["leafIndex"].(float64)); li != 3 {
		t.Errorf("evt-2 leafIndex = %d, want 3", li)
	}
}

// TestWitnessLogQueryWithoutVerifierReturnsNoEvents pins the fail-closed default:
// a log that cannot check agent signatures signs an empty event set rather than
// one a verifier would reject.
func TestWitnessLogQueryWithoutVerifierReturnsNoEvents(t *testing.T) {
	log, pub := newTestLog(t)
	for i, raw := range [][]byte{
		signedAuditEvent(t, "evt-1", "alice", provAlice, provBob),
		[]byte(junkAuditEvent),
	} {
		if _, err := log.Submit(raw, testLogTimestamp); err != nil {
			t.Fatalf("submit %d: %v", i, err)
		}
	}
	response := provQueryVerifies(t, log, pub)
	if ids := provEventIDs(response); len(ids) != 0 {
		t.Errorf("log without a verifier returned events %v, want none", ids)
	}
	if ts := int(response["treeSize"].(float64)); ts != 2 {
		t.Errorf("treeSize = %d, want 2", ts)
	}
}

// signedAuditEventNote is signedAuditEvent with a note field, so two events can
// share an id while differing in content.
func signedAuditEventNote(t *testing.T, id, agent, agentID, counterpartyID, note string) []byte {
	t.Helper()
	priv, _ := provAgentKey(agent)
	m := map[string]interface{}{
		"id":             id,
		"type":           "connection_request",
		"messageId":      provMessageID,
		"agentId":        agentID,
		"counterpartyId": counterpartyID,
		"timestamp":      testLogTimestamp,
		"note":           note,
	}
	m["agentSignature"] = signAuditEvent(t, priv, m)
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestWitnessLogRefusesConflictingIDAtAdmission(t *testing.T) {
	log, pub := newTestLog(t)
	log.SetEventVerifier(provVerifier(provKeys()))
	first := signedAuditEventNote(t, "evt-1", "alice", provAlice, provBob, "a")
	if _, err := log.Submit(first, testLogTimestamp); err != nil {
		t.Fatalf("first submit: %v", err)
	}
	conflict := signedAuditEventNote(t, "evt-1", "bob", provBob, provAlice, "b")
	if _, err := log.Submit(conflict, testLogTimestamp); !errors.Is(err, ErrEventIDConflict) {
		t.Fatalf("conflicting submit err = %v, want ErrEventIDConflict", err)
	}
	if log.Size() != 1 {
		t.Fatalf("conflicting submit grew the log: size %d", log.Size())
	}
	// An identical resubmission is a retry, not a conflict: it is appended and
	// the query still returns the event once.
	if _, err := log.Submit(first, testLogTimestamp); err != nil {
		t.Fatalf("identical resubmission: %v", err)
	}
	if log.Size() != 2 {
		t.Fatalf("size = %d, want 2", log.Size())
	}
	if ids := provEventIDs(provQueryVerifies(t, log, pub)); !reflect.DeepEqual(ids, []string{"evt-1"}) {
		t.Errorf("returned events %v, want [evt-1]", ids)
	}
}

// TestWitnessLogUnverifiedEventDoesNotClaimID shows a junk event cannot reserve
// an id: only an event that verifies counts as a prior holder.
func TestWitnessLogUnverifiedEventDoesNotClaimID(t *testing.T) {
	log, pub := newTestLog(t)
	if err := log.ReplayAppend([]byte(`{"id":"evt-1","messageId":"msg-1","agentId":"did:web:mallory.example","counterpartyId":"did:web:alice.example","agentSignature":"x"}`), testLogTimestamp, 0); err != nil {
		t.Fatal(err)
	}
	log.SetEventVerifier(provVerifier(provKeys()))
	if _, err := log.Submit(signedAuditEventNote(t, "evt-1", "alice", provAlice, provBob, "a"), testLogTimestamp); err != nil {
		t.Fatalf("legitimate submit after junk with the same id: %v", err)
	}
	if ids := provEventIDs(provQueryVerifies(t, log, pub)); !reflect.DeepEqual(ids, []string{"evt-1"}) {
		t.Errorf("returned events %v, want [evt-1]", ids)
	}
}

// TestWitnessLogQueryRefusesReplayedIDConflict covers a log written before
// admission checks that holds two different verified events under one id. The
// query must not sign a response that claims to be complete.
func TestWitnessLogQueryRefusesReplayedIDConflict(t *testing.T) {
	log, _ := newTestLog(t)
	for i, raw := range [][]byte{
		signedAuditEventNote(t, "evt-1", "alice", provAlice, provBob, "a"),
		signedAuditEventNote(t, "evt-1", "bob", provBob, provAlice, "b"),
	} {
		if err := log.ReplayAppend(raw, testLogTimestamp, 0); err != nil {
			t.Fatalf("replay %d: %v", i, err)
		}
	}
	log.SetEventVerifier(provVerifier(provKeys()))
	if _, err := log.AuditQueryResponse(provServiceDid, provAlice, provMessageID, testLogTimestamp); !errors.Is(err, ErrEventIDConflict) {
		t.Errorf("query over a conflicting id err = %v, want ErrEventIDConflict", err)
	}
	if _, err := log.Checkpoint(); err != nil {
		t.Errorf("checkpoint after conflict: %v", err)
	}
}

func TestWitnessLogQueryVerifierPanicFailsClosed(t *testing.T) {
	log, pub := newTestLog(t)
	for i, raw := range [][]byte{
		signedAuditEventNote(t, "evt-1", "alice", provAlice, provBob, "a"),
		signedAuditEventNote(t, "evt-2", "bob", provBob, provAlice, "b"),
	} {
		if err := log.ReplayAppend(raw, testLogTimestamp, 0); err != nil {
			t.Fatalf("replay %d: %v", i, err)
		}
	}
	inner := provVerifier(provKeys())
	log.SetEventVerifier(func(ev map[string]interface{}) bool {
		if ev["id"] == "evt-2" {
			panic("resolver blew up")
		}
		return inner(ev)
	})
	if ids := provEventIDs(provQueryVerifies(t, log, pub)); !reflect.DeepEqual(ids, []string{"evt-1"}) {
		t.Errorf("returned events %v, want [evt-1]", ids)
	}
}

// TestWitnessLogConcurrentSubmitAndQuery runs submits and queries together so
// the race detector sees the verifier and id index paths.
func TestWitnessLogConcurrentSubmitAndQuery(t *testing.T) {
	log, pub := newTestLog(t)
	log.SetEventVerifier(provVerifier(provKeys()))
	const n = 20
	raws := make([][]byte, n)
	for i := range raws {
		raws[i] = signedAuditEventNote(t, fmt.Sprintf("evt-%d", i), "alice", provAlice, provBob, "n")
	}
	var wg sync.WaitGroup
	errs := make(chan error, 2*n)
	for i := 0; i < n; i++ {
		wg.Add(2)
		go func(i int) {
			defer wg.Done()
			if _, err := log.Submit(raws[i], testLogTimestamp); err != nil {
				errs <- err
			}
		}(i)
		go func() {
			defer wg.Done()
			resp, err := log.AuditQueryResponse(provServiceDid, provAlice, provMessageID, testLogTimestamp)
			if err != nil {
				errs <- err
				return
			}
			if !VerifyInkAuditQueryResponse(resp, pub, AuditQueryVerifyOptions{
				ExpectedRequester:    provAlice,
				ExpectedMessageID:    provMessageID,
				VerifyEventSignature: provVerifier(provKeys()),
			}) {
				errs <- errors.New("concurrent query did not verify")
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	if ids := provEventIDs(provQueryVerifies(t, log, pub)); len(ids) != n {
		t.Errorf("returned %d events, want %d", len(ids), n)
	}
}
