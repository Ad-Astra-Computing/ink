// Test-only producer for TestExperimentalTypeScriptToGo. Consume public data
// from the corpus without updating it or printing keys or message bodies.
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { ml_kem1024_p384 } from "@noble/post-quantum/hybrid.js";
import { KEM_MLKEM1024_P384 } from "@panva/hpke-noble";
import { CipherSuite, KDF_HKDF_SHA256, AEAD_AES_256_GCM } from "hpke";
import { base64urlDecode, base64urlEncode, jcsCanonicalize } from "../src/index.js";

type Vector = {
  caseId: string;
  input: { envelope?: Record<string, string> & { keyId: string }; keys: Record<string, { seed: string }> };
  expect: { result: string; canonicalString?: string };
};

const hpke = new CipherSuite(KEM_MLKEM1024_P384, KDF_HKDF_SHA256, AEAD_AES_256_GCM);
const utf8 = new TextEncoder();
const { cases }: { cases: Vector[] } = JSON.parse(
  readFileSync("conformance/experimental/payload-encryption-pq.json", "utf8"),
);
const messages = new Map<string, { enc: string; ciphertext: string }>();
for (const { caseId, input, expect } of cases) {
  if (!input.envelope || expect.result !== "accept") continue;
  const { protocol, type, from, suite, keyId, timestamp, messageNonce } = input.envelope;
  const key = input.keys[keyId];
  if (!key || suite !== "ink-pq-p384-mlkem1024-aes256gcm-v1" ||
      typeof expect.canonicalString !== "string" || messages.has(caseId)) {
    throw new Error("Malformed payload fixture: " + caseId);
  }
  const bytes = ml_kem1024_p384.getPublicKey(base64urlDecode(key.seed));
  const recipientKey = base64urlEncode(createHash("sha256").update(bytes).digest());
  const header = jcsCanonicalize({ protocol, type, from, suite, keyId, timestamp, messageNonce, recipientKey });
  const result = await hpke.Seal(await hpke.DeserializePublicKey(bytes),
    utf8.encode(expect.canonicalString), {
      info: utf8.encode("ink/encrypt/" + suite),
      aad: utf8.encode("ink/0.1:envelope-pq-v1\n" + header),
    });
  messages.set(caseId, {
    enc: base64urlEncode(result.encapsulatedSecret),
    ciphertext: base64urlEncode(result.ciphertext),
  });
}
process.stdout.write(JSON.stringify(Object.fromEntries(messages)));
