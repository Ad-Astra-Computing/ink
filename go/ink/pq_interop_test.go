package ink

import (
	"encoding/json"
	"os"
	"os/exec"
	"testing"
)

// Only the fresh enc and ciphertext come from TypeScript. The recipient,
// metadata, and expected bytes all come from the checked-in Go corpus.
func TestExperimentalTypeScriptToGo(t *testing.T) {
	if os.Getenv("INK_PQ_INTEROP") != "1" {
		t.Skip("run npm run test:pq-interop with Go 1.26 and npm dependencies installed")
	}
	cmd := exec.Command("node", "--import", "tsx", "scripts/seal-pq-fixtures.ts")
	cmd.Dir = "../.."
	cmd.Stderr = os.Stderr
	output, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	var messages map[string]struct{ Enc, Ciphertext string }
	if err := json.Unmarshal(output, &messages); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("../../conformance/experimental/payload-encryption-pq.json")
	if err != nil {
		t.Fatal(err)
	}
	var corpus struct {
		Cases []struct {
			CaseID string
			Input  map[string]any
			Expect map[string]any
		}
	}
	if err := json.Unmarshal(raw, &corpus); err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, v := range corpus.Cases {
		envelope, ok := v.Input["envelope"].(map[string]any)
		if !ok || v.Expect["result"] != "accept" {
			continue
		}
		m, found := messages[v.CaseID]
		if !found || m.Enc == "" || m.Ciphertext == "" || m.Enc == envelope["enc"] || m.Ciphertext == envelope["ciphertext"] {
			t.Fatalf("%s: missing or reused output", v.CaseID)
		}
		delete(messages, v.CaseID)
		count++
		t.Run(v.CaseID, func(t *testing.T) {
			envelope["enc"], envelope["ciphertext"] = m.Enc, m.Ciphertext
			plain, opened := openPQFixture(v.Input)
			if !opened || string(plain) != v.Expect["canonicalString"] {
				t.Fatal("Go did not recover the exact fixture plaintext")
			}
		})
	}
	if count == 0 || len(messages) != 0 {
		t.Fatal("empty or unmatched TypeScript output")
	}
}
