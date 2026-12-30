// Test-only reader. No runtime suite registration or changes to v1 conformance.
import { URL } from "node:url";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { ml_kem1024_p384 } from "@noble/post-quantum/hybrid.js";
import { KEM_MLKEM1024_P384 } from "@panva/hpke-noble";
import { CipherSuite, KDF_HKDF_SHA256, AEAD_AES_256_GCM, DecapError, OpenError, ValidationError } from "hpke";
import { expect, test } from "vitest";
import {
  AgentCardSchema, base64urlDecode, base64urlEncode, jcsCanonicalize,
  parseInkTimestampMs, parseSignedBodyBytes, ParseSignedBodyError,
} from "../src/index.js";

const suite = "ink-pq-p384-mlkem1024-aes256gcm-v1";
const hpke = new CipherSuite(KEM_MLKEM1024_P384, KDF_HKDF_SHA256, AEAD_AES_256_GCM);
const utf8 = new TextEncoder();
type Fields = Record<string, unknown>;
type Vector = { caseId: string; input: Fields; expect: Fields };

function object(value: unknown): value is Fields {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function bounded(value: unknown, max: number): value is string {
  return typeof value === "string" && value.length > 0 && value.length <= max;
}

async function open(input: Fields) {
  const { envelope: e, keys, recipientDid } = input;
  if (!object(e) || !object(keys) || !recipientDid) return;
  const { protocol, type, from, keyId, timestamp, messageNonce, enc, ciphertext } = e;
  if (protocol !== "ink/0.1" || e.suite !== suite || "nonce" in e || "ephemeralKey" in e ||
      (type !== "network.ink.encrypted" && type !== "network.tulpa.encrypted")) return;
  if (!bounded(keyId, 128) || !bounded(from, 512) || !bounded(timestamp, 64) ||
      !bounded(messageNonce, 256) || typeof enc !== "string" || enc.length !== 2220 ||
      !bounded(ciphertext, 1_400_000)) return;
  const key = keys[keyId];
  if (!object(key) || typeof key.seed !== "string" ||
      (key.status !== "active" && key.status !== "retired")) return;
  const seed = base64urlDecode(key.seed);
  const pub = ml_kem1024_p384.getPublicKey(seed);
  const recipientKey = base64urlEncode(createHash("sha256").update(pub).digest());
  const header = jcsCanonicalize({ protocol, type, from, suite, keyId, timestamp, messageNonce, recipientKey });
  try {
    const plain = await hpke.Open(await hpke.DeserializePrivateKey(seed),
      base64urlDecode(enc), base64urlDecode(ciphertext), {
        info: utf8.encode("ink/encrypt/" + suite),
        aad: utf8.encode("ink/0.1:envelope-pq-v1\n" + header),
      });
    const inner = parseSignedBodyBytes(plain);
    if (object(inner) && inner.from === from && inner.to === recipientDid) return plain;
  } catch (error) {
    if (error instanceof OpenError || error instanceof DecapError ||
        error instanceof ValidationError || error instanceof ParseSignedBodyError ||
        (error instanceof Error && error.message.startsWith("base64urlDecode:"))) return;
    throw error;
  }
}

type Advertisement = { state: "invalid" | "absent" } | { state: "valid"; id: string };
function readCard(card: Fields, now: number): Advertisement {
  const invalid = { state: "invalid" } as const;
  const entries = Array.isArray(card.suites) ? card.suites.slice(0, 16) : [];
  const matches = entries.filter(entry => object(entry) && entry.suite === suite);
  if (!matches.length) return { state: "absent" };
  const keys: unknown = matches[0].keys;
  if (matches.length !== 1 || !Array.isArray(keys) || !keys.length || keys.length > 4) return invalid;
  const ids = new Set<string>();
  let active: string | undefined;
  for (const k of keys) {
    if (!object(k) || !bounded(k.keyId, 128) || ids.has(k.keyId)) return invalid;
    ids.add(k.keyId);
    if (typeof k.publicKey !== "string" || k.publicKey.length !== 2220) return invalid;
    const start = parseInkTimestampMs(k.validFrom);
    const end = "validUntil" in k ? parseInkTimestampMs(k.validUntil) : Infinity;
    if (start === null || end === null) return invalid;
    try {
      const raw = base64urlDecode(k.publicKey);
      if (k.status === "retired" || k.status === "revoked") continue;
      if (active || k.status !== "active" || now < start || now > end) return invalid;
      // Exercise the library's public key checks before accepting an active key.
      ml_kem1024_p384.encapsulate(raw);
      active = k.keyId;
    } catch {
      return invalid;
    }
  }
  return active ? { state: "valid", id: active } : invalid;
}

function select(input: Fields, card: Fields, ad: Advertisement) {
  if (ad.state === "invalid") return "refuse";
  const memory = input.remembered;
  if (object(memory)) {
    if (input.validlySigned !== true) return "refuse";
    if (ad.state === "absent" && (typeof card.keySetVersion !== "number" ||
        typeof memory.keySetVersion !== "number" || card.keySetVersion <= memory.keySetVersion)) return "refuse";
    if (ad.state === "valid" && Array.isArray(memory.unusableKeyIds) &&
        memory.unusableKeyIds.includes(ad.id)) return "refuse";
  }
  return ad.state === "valid" ? "pq" : "base";
}

for (const category of ["payload-encryption-pq", "suite-advertisement", "suite-selection"]) {
  const file = new URL("../conformance/experimental/" + category + ".json", import.meta.url);
  const corpus: { category: string; cases: Vector[] } = JSON.parse(readFileSync(file, "utf8"));
  if (corpus.category !== category) throw new Error("Unexpected category in " + category);
  const { cases } = corpus;
  const ids = new Set<string>();
  if (!cases.length) throw new Error("Empty " + category);
  for (const { caseId, input, expect: expected } of cases) {
    if (!caseId || ids.has(caseId)) throw new Error("Missing or repeated case ID in " + category);
    ids.add(caseId);
    test(category + "/" + caseId, async () => {
      if (category === "payload-encryption-pq") {
        if (typeof input.seed === "string") {
          const key = ml_kem1024_p384.getPublicKey(base64urlDecode(input.seed));
          expect(base64urlEncode(key)).toBe(expected.publicKey);
          expect(expected.result).toBe("accept");
          return;
        }
        const plain = await open(input);
        expect(plain !== undefined ? "accept" : "reject").toBe(expected.result);
        if (plain) {
          expect(typeof expected.canonicalString).toBe("string");
          expect(Buffer.compare(plain, utf8.encode(String(expected.canonicalString)))).toBe(0);
        }
        return;
      }
      const now = parseInkTimestampMs(input.now);
      const { card } = input;
      if (now === null || !object(card)) throw new Error("Invalid card fixture");
      expect(AgentCardSchema.safeParse(card).success).toBe(true);
      const ad = readCard(card, now);
      if (category === "suite-advertisement") {
        expect(expected.baseCardValid).toBe(true);
        expect(ad.state).toBe(expected.advertisement);
        expect(ad.state === "invalid" ? "reject" : "accept").toBe(expected.result);
      } else {
        const decision = select(input, card, ad);
        expect(decision).toBe(expected.decision);
        expect(decision === "refuse" ? "reject" : "accept").toBe(expected.result);
      }
    });
  }
}
