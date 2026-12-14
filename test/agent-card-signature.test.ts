/**
 * Self-authenticating Agent Card (ink-agent-card-signature.md, Phase A slice 1).
 *
 * Covers the accept paths and the forgery-rejection cases the spec enumerates
 * (§8 vectors), including the chain-extension fork whose honest residual is a
 * COLD accept and a WARM reject. Keypairs are fixed 32-byte seeds so the vectors
 * are deterministic.
 */
import { describe, it, expect, beforeAll } from "vitest";
import * as ed from "@noble/ed25519";
import {
  deriveAgentId,
  encodePublicKeyMultibase,
  encodeEncryptionKeyMultibase,
  jcsCanonicalize,
  signAgentCard,
  signRotationLink,
  verifyAgentCardSignature,
  type AgentCard,
  type AgentCardVerifyOptions,
} from "../src/index.js";

interface KP {
  priv: Uint8Array;
  pub: Uint8Array;
  multibase: string;
}

async function fixedKeypair(seed: number): Promise<KP> {
  const priv = new Uint8Array(32).fill(seed);
  const pub = await ed.getPublicKeyAsync(priv);
  return { priv, pub, multibase: encodePublicKeyMultibase(pub) };
}

function base64url(bytes: Uint8Array): string {
  const bin = Array.from(bytes, (b) => String.fromCharCode(b)).join("");
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

const VALID_FROM = "2026-01-01T00:00:00Z";
const UPDATED_AT = "2026-07-20T00:00:00Z";

function baseCard(agentId: string, topKeyMultibase: string): AgentCard {
  return {
    protocol: "ink/0.1",
    agentId,
    handle: "agent",
    displayName: "Agent",
    endpoint: "https://example.com/ink",
    publicKeyMultibase: topKeyMultibase,
    capabilities: { intentsAccepted: [], intentsSent: [] },
    availability: { timezone: "UTC" },
  } as AgentCard;
}

function signingEntry(keyId: string, kp: KP, status: "active" | "retired" | "revoked") {
  return { keyId, algorithm: "Ed25519" as const, publicKeyMultibase: kp.multibase, status, validFrom: VALID_FROM };
}

async function attachCardSignature(card: AgentCard, keyId: string, priv: Uint8Array): Promise<AgentCard> {
  const signature = await signAgentCard(card as unknown as Record<string, unknown>, priv);
  return { ...card, cardSignature: { keyId, signature } };
}

const PROFILE_A: AgentCardVerifyOptions = { profile: "pre-1.0" };
const PROFILE_10: AgentCardVerifyOptions = { profile: "1.0" };

// Fixed key material shared across vectors.
let G: KP; // genesis
let A: KP; // rotated / leaked historical key
let B: KP; // genuine current key after rotation
let X: KP; // attacker key
let H: KP; // second active key
let D: KP; // did:web key
let OTHER: KP; // an unrelated key

beforeAll(async () => {
  [G, A, B, X, H, D, OTHER] = await Promise.all([
    fixedKeypair(1),
    fixedKeypair(2),
    fixedKeypair(3),
    fixedKeypair(4),
    fixedKeypair(5),
    fixedKeypair(6),
    fixedKeypair(7),
  ]);
});

describe("verifyAgentCardSignature — accept paths", () => {
  it("signed key-derived, no chain, accept", async () => {
    const agentId = deriveAgentId(G.pub);
    const card = baseCard(agentId, G.multibase);
    card.keys = { signing: [signingEntry("g1", G, "active")], encryption: [] };
    card.currentSigningKeyId = "g1";
    card.keySetVersion = 1;
    card.updatedAt = UPDATED_AT;
    const signed = await attachCardSignature(card, "g1", G.priv);

    const result = await verifyAgentCardSignature(signed, agentId, PROFILE_10);
    expect(result.authenticated).toBe(true);
    expect(result.rejected).toBe(false);
    expect(result.reason).toBe("signed_authenticated");
    expect(result.auditEvents).toEqual([]);
  });

  it("rotated signer, valid two-link chain, accept", async () => {
    const agentId = deriveAgentId(G.pub);
    const link1Body = { keySetVersion: 1, signing: [signingEntry("kA", A, "active")], prevKeyId: "g" };
    const link1 = { ...link1Body, signature: await signRotationLink(link1Body, G.priv) };
    const link2Body = {
      keySetVersion: 2,
      signing: [signingEntry("kA", A, "retired"), signingEntry("kB", B, "active")],
      prevKeyId: "kA",
    };
    const link2 = { ...link2Body, signature: await signRotationLink(link2Body, A.priv) };

    const card = baseCard(agentId, G.multibase);
    card.keys = { signing: [signingEntry("kA", A, "retired"), signingEntry("kB", B, "active")], encryption: [] };
    card.currentSigningKeyId = "kB";
    card.keySetVersion = 2;
    card.rotationChain = [link1, link2];
    const signed = await attachCardSignature(card, "kB", B.priv);

    const result = await verifyAgentCardSignature(signed, agentId, PROFILE_10);
    expect(result.authenticated).toBe(true);
    expect(result.reason).toBe("signed_authenticated");
  });

  // §4.1 preimage: the link signature covers JCS(link minus `signature`) with
  // NOTHING else stripped. A verifier that rebuilt it from the three named
  // members would leave every other member of a received link unsigned in
  // effect, and would exclude the `algorithm` member §4.1 reserves for a later
  // additive minor from ever being covered.
  it("covers an unrecognised link member, and rejects its mutation", async () => {
    const agentId = deriveAgentId(G.pub);
    const link1Body = { keySetVersion: 1, signing: [signingEntry("kA", A, "active")], prevKeyId: "g" };
    const link1 = { ...link1Body, signature: await signRotationLink(link1Body, G.priv) };
    // The reserved extension shape: a link carrying a per-entry `algorithm`.
    const link2Body = {
      keySetVersion: 2,
      signing: [signingEntry("kA", A, "retired"), signingEntry("kB", B, "active")],
      prevKeyId: "kA",
      algorithm: "Ed25519",
    };
    const link2 = { ...link2Body, signature: await signRotationLink(link2Body, A.priv) };

    const mkCard = async (chain: unknown[]) => {
      // The whole point of these fixtures is a link the schema type does not
      // describe, so the chain is built untyped and cast at the card boundary.
      const card = baseCard(agentId, G.multibase);
      card.keys = { signing: [signingEntry("kA", A, "retired"), signingEntry("kB", B, "active")], encryption: [] };
      card.currentSigningKeyId = "kB";
      card.keySetVersion = 2;
      card.rotationChain = chain as AgentCard["rotationChain"];
      return attachCardSignature(card, "kB", B.priv);
    };

    // Signer and verifier agree on the full-link preimage, so the link with the
    // unknown member verifies as signed.
    const accepted = await verifyAgentCardSignature(await mkCard([link1, link2]), agentId, PROFILE_10);
    expect(accepted.authenticated).toBe(true);
    expect(accepted.reason).toBe("signed_authenticated");

    // Mutating the unknown member breaks the signature. Under a three-field
    // reconstruction this forgery would still have verified.
    const mutated = { ...link2, algorithm: "Ed448" };
    const rejected = await verifyAgentCardSignature(await mkCard([link1, mutated]), agentId, PROFILE_10);
    expect(rejected.rejected).toBe(true);
    expect(rejected.reason).toBe("chain_link_invalid_signature");

    // Same on link 1, whose signer is a root candidate rather than a prior
    // link's committed entry.
    const rootBody = { keySetVersion: 1, signing: [signingEntry("g1", G, "active")], prevKeyId: "g", algorithm: "Ed25519" };
    const rootLink = { ...rootBody, signature: await signRotationLink(rootBody, G.priv) };
    const mkRootCard = async (link: unknown) => {
      const card = baseCard(agentId, G.multibase);
      card.keys = { signing: [signingEntry("g1", G, "active")], encryption: [] };
      card.currentSigningKeyId = "g1";
      card.keySetVersion = 1;
      card.rotationChain = [link] as AgentCard["rotationChain"];
      return attachCardSignature(card, "g1", G.priv);
    };
    const rootAccepted = await verifyAgentCardSignature(await mkRootCard(rootLink), agentId, PROFILE_10);
    expect(rootAccepted.authenticated).toBe(true);
    const rootRejected = await verifyAgentCardSignature(
      await mkRootCard({ ...rootLink, algorithm: "Ed448" }),
      agentId,
      PROFILE_10,
    );
    expect(rootRejected.rejected).toBe(true);
    expect(rootRejected.reason).toBe("chain_link_invalid_signature");
  });

  it("legacy bootstrap-keyId card, accept", async () => {
    const agentId = deriveAgentId(G.pub);
    // No keys.signing set → legacy single-key card. keyId MUST be `bootstrap`
    // and the top-level publicKeyMultibase is the genesis key.
    const card = baseCard(agentId, G.multibase);
    card.keySetVersion = 1;
    const signed = await attachCardSignature(card, "bootstrap", G.priv);

    const result = await verifyAgentCardSignature(signed, agentId, PROFILE_A);
    expect(result.authenticated).toBe(true);
    expect(result.reason).toBe("signed_authenticated");
  });
});

describe("verifyAgentCardSignature — a malformed member never reads as absent", () => {
  // Reading it as absent selects a weaker path: no key set means the legacy
  // single key, no chain means the genesis root.
  for (const signing of [{ bad: true }, null, false, 0, "", "x", 7]) {
    it(`refuses keys.signing ${JSON.stringify(signing)} rather than falling back to the legacy key`, async () => {
      const agentId = deriveAgentId(G.pub);
      const card = baseCard(agentId, G.multibase);
      card.keys = { signing, encryption: [] } as unknown as typeof card.keys;
      card.keySetVersion = 1;
      card.updatedAt = UPDATED_AT;
      const signed = await attachCardSignature(card, "bootstrap", G.priv);

      const result = await verifyAgentCardSignature(signed, agentId, PROFILE_10);
      expect(result.authenticated).toBe(false);
      expect(result.rejected).toBe(true);
      expect(result.reason).toBe("invalid_card");
    });
  }

  for (const keys of [null, "x", 7, [], false]) {
    it(`refuses keys ${JSON.stringify(keys)} rather than falling back to the legacy key`, async () => {
      const agentId = deriveAgentId(G.pub);
      const card = baseCard(agentId, G.multibase);
      card.keys = keys as unknown as typeof card.keys;
      card.keySetVersion = 1;
      card.updatedAt = UPDATED_AT;
      const signed = await attachCardSignature(card, "bootstrap", G.priv);

      const result = await verifyAgentCardSignature(signed, agentId, PROFILE_10);
      expect(result.rejected).toBe(true);
      expect(result.reason).toBe("invalid_card");
    });
  }

  for (const value of [null, 7, [], {}, false, ["g1"]]) {
    it(`refuses currentSigningKeyId ${JSON.stringify(value)} rather than comparing it`, async () => {
      const agentId = deriveAgentId(G.pub);
      const card = baseCard(agentId, G.multibase);
      card.keys = { signing: [signingEntry("g1", G, "active")], encryption: [] };
      card.currentSigningKeyId = value as unknown as string;
      card.keySetVersion = 1;
      card.updatedAt = UPDATED_AT;
      const signed = await attachCardSignature(card, "g1", G.priv);

      const result = await verifyAgentCardSignature(signed, agentId, PROFILE_10);
      expect(result.rejected).toBe(true);
      expect(result.reason).toBe("invalid_card");
    });
  }

  // A link that is not a link is a malformed card, not a key that failed to
  // decode: reading it through to the decode step reports the wrong thing.
  for (const link of [{}, null, "x", 7, [], { signing: "x" }]) {
    it(`refuses a rotation chain link ${JSON.stringify(link)} as a malformed card`, async () => {
      const agentId = deriveAgentId(G.pub);
      const card = baseCard(agentId, G.multibase);
      card.keys = { signing: [signingEntry("g1", G, "active")], encryption: [] };
      card.currentSigningKeyId = "g1";
      card.keySetVersion = 1;
      card.updatedAt = UPDATED_AT;
      card.rotationChain = [link] as unknown as typeof card.rotationChain;
      const signed = await attachCardSignature(card, "g1", G.priv);

      const result = await verifyAgentCardSignature(signed, agentId, PROFILE_10);
      expect(result.rejected).toBe(true);
      expect(result.reason).toBe("invalid_card");
    });
  }

  // The same collapse one level down, inside a rotation link's committed set.
  for (const keyId of [7, null, [], false]) {
    it(`refuses a chain link entry whose keyId is ${JSON.stringify(keyId)}`, async () => {
      const agentId = deriveAgentId(G.pub);
      const card = baseCard(agentId, G.multibase);
      const good = signingEntry("g1", G, "active");
      card.keys = { signing: [good], encryption: [] };
      card.currentSigningKeyId = "g1";
      card.keySetVersion = 1;
      card.updatedAt = UPDATED_AT;
      card.rotationChain = [
        { keySetVersion: 1, signing: [{ ...good, keyId }], prevKeyId: "g1", signature: "A".repeat(86) },
      ] as unknown as typeof card.rotationChain;
      const signed = await attachCardSignature(card, "g1", G.priv);

      const result = await verifyAgentCardSignature(signed, agentId, PROFILE_10);
      expect(result.rejected).toBe(true);
      expect(result.reason).toBe("invalid_card");
    });
  }

  // 3.4 makes keyId and signature a MUST. An absent keyId read as undefined
  // here and as the empty string in Go, where it matched an empty entry id.
  for (const missing of ["keyId", "signature"] as const) {
    it(`refuses a cardSignature with no ${missing}`, async () => {
      const agentId = deriveAgentId(G.pub);
      const card = baseCard(agentId, G.multibase);
      card.keys = { signing: [signingEntry("g1", G, "active")], encryption: [] };
      card.currentSigningKeyId = "g1";
      card.keySetVersion = 1;
      card.updatedAt = UPDATED_AT;
      const signed = await attachCardSignature(card, "g1", G.priv);
      const sig = { ...(signed.cardSignature as Record<string, unknown>) };
      delete sig[missing];
      const withoutMember = { ...signed, cardSignature: sig } as unknown as Parameters<typeof verifyAgentCardSignature>[0];

      const result = await verifyAgentCardSignature(withoutMember, agentId, PROFILE_10);
      expect(result.rejected).toBe(true);
      expect(result.reason).toBe("invalid_card");
    });
  }

  // A Go type assertion collapses every non-string to the empty string, so two
  // wrong-typed entry ids looked like duplicates there and distinct here.
  for (const keyId of [7, null, [], {}, false]) {
    it(`refuses a signing entry whose keyId is ${JSON.stringify(keyId)}`, async () => {
      const agentId = deriveAgentId(G.pub);
      const card = baseCard(agentId, G.multibase);
      const good = signingEntry("g1", G, "active");
      card.keys = { signing: [good, { ...good, keyId }], encryption: [] } as unknown as typeof card.keys;
      card.currentSigningKeyId = "g1";
      card.keySetVersion = 1;
      card.updatedAt = UPDATED_AT;
      const signed = await attachCardSignature(card, "g1", G.priv);

      const result = await verifyAgentCardSignature(signed, agentId, PROFILE_10);
      expect(result.rejected).toBe(true);
      expect(result.reason).toBe("invalid_card");
    });
  }

  // 3.4: the only unsigned card carries no member at all, so a present member
  // that is not a signature must not reach the more permissive unsigned path.
  for (const sig of [null, false, 0, "", "x", []]) {
    it(`refuses cardSignature ${JSON.stringify(sig)} rather than treating it as unsigned`, async () => {
      const agentId = deriveAgentId(G.pub);
      const card = baseCard(agentId, G.multibase);
      card.keys = { signing: [signingEntry("g1", G, "active")], encryption: [] };
      card.currentSigningKeyId = "g1";
      card.keySetVersion = 1;
      card.updatedAt = UPDATED_AT;
      const withSig = { ...card, cardSignature: sig } as unknown as Parameters<typeof verifyAgentCardSignature>[0];

      const result = await verifyAgentCardSignature(withSig, agentId, PROFILE_10);
      expect(result.rejected).toBe(true);
      expect(result.reason).toBe("invalid_card");
    });
  }

  for (const chain of [{ bad: true }, null, false, 0, "", "x"]) {
    it(`refuses rotationChain ${JSON.stringify(chain)} rather than rooting at genesis`, async () => {
      const agentId = deriveAgentId(G.pub);
      const card = baseCard(agentId, G.multibase);
      card.keys = { signing: [signingEntry("g1", G, "active")], encryption: [] };
      card.currentSigningKeyId = "g1";
      card.keySetVersion = 1;
      card.updatedAt = UPDATED_AT;
      card.rotationChain = chain as unknown as typeof card.rotationChain;
      const signed = await attachCardSignature(card, "g1", G.priv);

      const result = await verifyAgentCardSignature(signed, agentId, PROFILE_10);
      expect(result.rejected).toBe(true);
      expect(result.reason).toBe("invalid_card");
    });
  }
});

describe("verifyAgentCardSignature — proof rejects", () => {
  async function keyDerivedSigned(mutate: (c: AgentCard) => void, signerKeyId: string, signerPriv: Uint8Array) {
    const agentId = deriveAgentId(G.pub);
    const card = baseCard(agentId, G.multibase);
    card.keys = { signing: [signingEntry("g1", G, "active")], encryption: [] };
    card.currentSigningKeyId = "g1";
    card.keySetVersion = 1;
    mutate(card);
    const signed = await attachCardSignature(card, signerKeyId, signerPriv);
    return { agentId, signed };
  }

  it("retired signer, reject", async () => {
    const { agentId, signed } = await keyDerivedSigned((c) => {
      c.keys = { signing: [signingEntry("g1", G, "retired")], encryption: [] };
    }, "g1", G.priv);
    const result = await verifyAgentCardSignature(signed, agentId, PROFILE_A);
    expect(result.rejected).toBe(true);
    expect(result.reason).toBe("signer_not_active");
  });

  it("revoked signer, reject", async () => {
    const { agentId, signed } = await keyDerivedSigned((c) => {
      c.keys = { signing: [signingEntry("g1", G, "revoked")], encryption: [] };
    }, "g1", G.priv);
    const result = await verifyAgentCardSignature(signed, agentId, PROFILE_A);
    expect(result.rejected).toBe(true);
    expect(result.reason).toBe("signer_not_active");
  });

  it("cardSignature.keyId not equal to currentSigningKeyId, reject", async () => {
    const agentId = deriveAgentId(G.pub);
    const card = baseCard(agentId, G.multibase);
    // Two active keys; the card is signed by the non-current one.
    card.keys = { signing: [signingEntry("g1", G, "active"), signingEntry("g2", H, "active")], encryption: [] };
    card.currentSigningKeyId = "g1";
    card.keySetVersion = 1;
    const signed = await attachCardSignature(card, "g2", H.priv);
    const result = await verifyAgentCardSignature(signed, agentId, PROFILE_A);
    expect(result.rejected).toBe(true);
    expect(result.reason).toBe("signer_not_current");
  });

  it("keyId absent from keys.signing, reject", async () => {
    const agentId = deriveAgentId(G.pub);
    const card = baseCard(agentId, G.multibase);
    card.keys = { signing: [signingEntry("g1", G, "active")], encryption: [] };
    card.currentSigningKeyId = "g1";
    card.keySetVersion = 1;
    const signed = await attachCardSignature(card, "nope", G.priv);
    const result = await verifyAgentCardSignature(signed, agentId, PROFILE_A);
    expect(result.rejected).toBe(true);
    expect(result.reason).toBe("signer_absent_from_signing");
  });

  it("wrong-domain signature, reject (never demoted to unsigned)", async () => {
    const agentId = deriveAgentId(G.pub);
    const card = baseCard(agentId, G.multibase);
    card.keys = { signing: [signingEntry("g1", G, "active")], encryption: [] };
    card.currentSigningKeyId = "g1";
    card.keySetVersion = 1;
    // Sign over the body domain `tulpa/sign\n` instead of `ink/agent-card\n`.
    const canonical = jcsCanonicalize(card as unknown as Record<string, unknown>);
    const bytes = new TextEncoder().encode("tulpa/sign\n" + canonical);
    const wrong = base64url(await ed.signAsync(bytes, G.priv));
    const signed = { ...card, cardSignature: { keyId: "g1", signature: wrong } } as AgentCard;

    const result = await verifyAgentCardSignature(signed, agentId, PROFILE_A);
    expect(result.rejected).toBe(true);
    expect(result.reason).toBe("invalid_signature");
    expect(result.authenticated).toBe(false);
  });

  it("active key material substituted after signing, reject", async () => {
    const agentId = deriveAgentId(G.pub);
    const card = baseCard(agentId, G.multibase);
    card.keys = { signing: [signingEntry("g1", G, "active")], encryption: [] };
    card.currentSigningKeyId = "g1";
    card.keySetVersion = 1;
    const signed = await attachCardSignature(card, "g1", G.priv);
    // Swap the signing key's public material after the signature was computed.
    signed.keys!.signing[0]!.publicKeyMultibase = H.multibase;
    const result = await verifyAgentCardSignature(signed, agentId, PROFILE_A);
    expect(result.rejected).toBe(true);
    expect(result.reason).toBe("invalid_signature");
  });
});

describe("verifyAgentCardSignature — rooting rejects", () => {
  it("head keySetVersion disagrees with card, reject", async () => {
    const agentId = deriveAgentId(G.pub);
    const link1Body = { keySetVersion: 1, signing: [signingEntry("kA", A, "active")], prevKeyId: "g" };
    const link1 = { ...link1Body, signature: await signRotationLink(link1Body, G.priv) };
    const card = baseCard(agentId, G.multibase);
    card.keys = { signing: [signingEntry("kA", A, "active")], encryption: [] };
    card.currentSigningKeyId = "kA";
    card.keySetVersion = 2; // head link commits version 1
    card.rotationChain = [link1];
    const signed = await attachCardSignature(card, "kA", A.priv);
    const result = await verifyAgentCardSignature(signed, agentId, PROFILE_A);
    expect(result.rejected).toBe(true);
    expect(result.reason).toBe("head_version_mismatch");
  });

  it("head set does not correspond to keys.signing, reject", async () => {
    const agentId = deriveAgentId(G.pub);
    const link1Body = { keySetVersion: 1, signing: [signingEntry("kA", A, "active")], prevKeyId: "g" };
    const link1 = { ...link1Body, signature: await signRotationLink(link1Body, G.priv) };
    const card = baseCard(agentId, G.multibase);
    // Card carries an extra signing entry the head link does not commit.
    card.keys = { signing: [signingEntry("kA", A, "active"), signingEntry("kC", H, "active")], encryption: [] };
    card.currentSigningKeyId = "kA";
    card.keySetVersion = 1;
    card.rotationChain = [link1];
    const signed = await attachCardSignature(card, "kA", A.priv);
    const result = await verifyAgentCardSignature(signed, agentId, PROFILE_A);
    expect(result.rejected).toBe(true);
    expect(result.reason).toBe("head_set_mismatch");
  });

  it("non-contiguous keySetVersion, reject", async () => {
    const agentId = deriveAgentId(G.pub);
    const link1Body = { keySetVersion: 1, signing: [signingEntry("kA", A, "active")], prevKeyId: "g" };
    const link1 = { ...link1Body, signature: await signRotationLink(link1Body, G.priv) };
    // Gap: link1 v1, link2 v3.
    const link2Body = { keySetVersion: 3, signing: [signingEntry("kB", B, "active")], prevKeyId: "kA" };
    const link2 = { ...link2Body, signature: await signRotationLink(link2Body, A.priv) };
    const card = baseCard(agentId, G.multibase);
    card.keys = { signing: [signingEntry("kB", B, "active")], encryption: [] };
    card.currentSigningKeyId = "kB";
    card.keySetVersion = 3;
    card.rotationChain = [link1, link2];
    const signed = await attachCardSignature(card, "kB", B.priv);
    const result = await verifyAgentCardSignature(signed, agentId, PROFILE_A);
    expect(result.rejected).toBe(true);
    expect(result.reason).toBe("chain_noncontiguous_version");
  });

  it("chain link signer not active in the prior set, reject", async () => {
    const agentId = deriveAgentId(G.pub);
    // link1 marks kA retired; link2 claims to be signed by kA.
    const link1Body = { keySetVersion: 1, signing: [signingEntry("kA", A, "retired")], prevKeyId: "g" };
    const link1 = { ...link1Body, signature: await signRotationLink(link1Body, G.priv) };
    const link2Body = { keySetVersion: 2, signing: [signingEntry("kB", B, "active")], prevKeyId: "kA" };
    const link2 = { ...link2Body, signature: await signRotationLink(link2Body, A.priv) };
    const card = baseCard(agentId, G.multibase);
    card.keys = { signing: [signingEntry("kB", B, "active")], encryption: [] };
    card.currentSigningKeyId = "kB";
    card.keySetVersion = 2;
    card.rotationChain = [link1, link2];
    const signed = await attachCardSignature(card, "kB", B.priv);
    const result = await verifyAgentCardSignature(signed, agentId, PROFILE_A);
    expect(result.rejected).toBe(true);
    expect(result.reason).toBe("chain_link_signer_not_active");
  });

  it("no-chain signer not byte-equal to the genesis key, reject", async () => {
    const agentId = deriveAgentId(G.pub);
    // Card is signed by A, but no chain roots A to the genesis key G.
    const card = baseCard(agentId, G.multibase);
    card.keys = { signing: [signingEntry("kA", A, "active")], encryption: [] };
    card.currentSigningKeyId = "kA";
    card.keySetVersion = 1;
    const signed = await attachCardSignature(card, "kA", A.priv);
    const result = await verifyAgentCardSignature(signed, agentId, PROFILE_A);
    expect(result.rejected).toBe(true);
    expect(result.reason).toBe("genesis_key_mismatch");
  });
});

describe("verifyAgentCardSignature — unsigned ratchet and profile", () => {
  it("unsigned after ratcheted observation, reject", async () => {
    const agentId = deriveAgentId(G.pub);
    const unsigned = baseCard(agentId, G.multibase);
    const cachedCard = baseCard(agentId, G.multibase);
    cachedCard.keys = { signing: [signingEntry("g1", G, "active")], encryption: [] };
    cachedCard.keySetVersion = 1;
    const result = await verifyAgentCardSignature(unsigned, agentId, { profile: "pre-1.0", cachedCard });
    expect(result.rejected).toBe(true);
    expect(result.reason).toBe("unsigned_after_authenticated");
  });

  it("unsigned first contact, pre-1.0 profile, accept", async () => {
    const agentId = "did:web:example.com";
    const unsigned = baseCard(agentId, G.multibase);
    const result = await verifyAgentCardSignature(unsigned, agentId, PROFILE_A);
    expect(result.authenticated).toBe(true);
    expect(result.reason).toBe("unsigned_first_contact_accepted");
  });

  it("unsigned first contact, 1.0 profile, reject", async () => {
    const agentId = "did:web:example.com";
    const unsigned = baseCard(agentId, G.multibase);
    const result = await verifyAgentCardSignature(unsigned, agentId, PROFILE_10);
    expect(result.rejected).toBe(true);
    expect(result.reason).toBe("unsigned_1_0_profile");
  });

  it("unsigned key-derived, 1.0 profile, reject even on first contact", async () => {
    const agentId = deriveAgentId(G.pub);
    const unsigned = baseCard(agentId, G.multibase);
    const result = await verifyAgentCardSignature(unsigned, agentId, PROFILE_10);
    expect(result.rejected).toBe(true);
    expect(result.reason).toBe("unsigned_key_derived_1_0");
  });
});

describe("verifyAgentCardSignature — continuity", () => {
  it("keySetVersion regression versus cached, reject with continuity audit", async () => {
    const agentId = deriveAgentId(G.pub);
    const card = baseCard(agentId, G.multibase);
    card.keys = { signing: [signingEntry("g1", G, "active")], encryption: [] };
    card.currentSigningKeyId = "g1";
    card.keySetVersion = 1;
    const signed = await attachCardSignature(card, "g1", G.priv);

    const cachedCard = baseCard(agentId, G.multibase);
    cachedCard.keys = { signing: [signingEntry("g1", G, "active")], encryption: [] };
    cachedCard.keySetVersion = 5;

    const result = await verifyAgentCardSignature(signed, agentId, { profile: "1.0", cachedCard });
    expect(result.rejected).toBe(true);
    expect(result.reason).toBe("continuity_version_regression");
    expect(result.auditEvents).toContain("card.continuity_violation");
  });
});

describe("verifyAgentCardSignature — chain-extension fork (honest residual)", () => {
  // Genuine history: link1 (v1) commits kA active, signed by genesis G. The
  // genuine link2 (v2) revokes kA and promotes kB, signed by kA. An attacker who
  // leaked kA presents genuine link1, OMITS the genuine revoking link2, and
  // appends a FORGED link2' signed by kA that commits an attacker key kX.
  async function forgedCard(): Promise<{ agentId: string; card: AgentCard }> {
    const agentId = deriveAgentId(G.pub);
    const link1Body = { keySetVersion: 1, signing: [signingEntry("kA", A, "active")], prevKeyId: "g" };
    const link1 = { ...link1Body, signature: await signRotationLink(link1Body, G.priv) };
    const forgedLink2Body = { keySetVersion: 2, signing: [signingEntry("kX", X, "active")], prevKeyId: "kA" };
    const forgedLink2 = { ...forgedLink2Body, signature: await signRotationLink(forgedLink2Body, A.priv) };
    const card = baseCard(agentId, G.multibase);
    card.keys = { signing: [signingEntry("kX", X, "active")], encryption: [] };
    card.currentSigningKeyId = "kX";
    card.keySetVersion = 2;
    card.rotationChain = [link1, forgedLink2];
    const signed = await attachCardSignature(card, "kX", X.priv);
    return { agentId, card: signed };
  }

  it("COLD verifier accepts the forged extension (documented residual)", async () => {
    const { agentId, card } = await forgedCard();
    // No cached state to constrain the chain: the leaked kA is active in link1,
    // so the forged link and its head bind cleanly. Cold accept is inherent.
    const result = await verifyAgentCardSignature(card, agentId, PROFILE_10);
    expect(result.authenticated).toBe(true);
    expect(result.rejected).toBe(false);
    expect(result.reason).toBe("signed_authenticated");
  });

  it("WARM verifier rejects the forged extension via continuity", async () => {
    const { agentId, card } = await forgedCard();
    // The cached authenticated card records the genuine v2: kA revoked, kB the
    // current key. The forged head branches from kA, which the cache records as
    // revoked, so continuity rejects and keeps the cached card.
    const cachedCard = baseCard(agentId, G.multibase);
    cachedCard.keys = {
      signing: [signingEntry("kA", A, "revoked"), signingEntry("kB", B, "active")],
      encryption: [],
    };
    cachedCard.currentSigningKeyId = "kB";
    cachedCard.keySetVersion = 2;

    const result = await verifyAgentCardSignature(card, agentId, { profile: "1.0", cachedCard });
    expect(result.rejected).toBe(true);
    expect(result.reason).toBe("continuity_unreachable_key");
    expect(result.auditEvents).toContain("card.continuity_violation");
  });

  it("WARM verifier rejects a committed-set-stuffing forgery via verified-signer continuity", async () => {
    // Committed-set stuffing: the attacker holds the leaked, now-revoked kA
    // (active in genuine link1). It forges link2' SIGNED BY kA that STUFFS the
    // genuine current key kB into its committed set alongside the attacker key
    // kX — kB signs NOTHING in the forged chain. The head binds to {kX, kB} and
    // the card is signed by kX. Continuity must NOT bridge through kB's mere
    // presence in a committed set: kB never exercised signing authority in this
    // chain, so the only verified signers are the genesis G, kA (leaked, revoked)
    // and the card signer kX, none of which is active in the cached set.
    const agentId = deriveAgentId(G.pub);
    const link1Body = { keySetVersion: 1, signing: [signingEntry("kA", A, "active")], prevKeyId: "g" };
    const link1 = { ...link1Body, signature: await signRotationLink(link1Body, G.priv) };
    const forgedLink2Body = {
      keySetVersion: 2,
      signing: [signingEntry("kX", X, "active"), signingEntry("kB", B, "active")],
      prevKeyId: "kA",
    };
    const forgedLink2 = { ...forgedLink2Body, signature: await signRotationLink(forgedLink2Body, A.priv) };
    const card = baseCard(agentId, G.multibase);
    card.keys = { signing: [signingEntry("kX", X, "active"), signingEntry("kB", B, "active")], encryption: [] };
    card.currentSigningKeyId = "kX";
    card.keySetVersion = 2;
    card.rotationChain = [link1, forgedLink2];
    const signed = await attachCardSignature(card, "kX", X.priv);

    // Cached genuine v2: kA revoked, kB the active current key.
    const cachedCard = baseCard(agentId, G.multibase);
    cachedCard.keys = {
      signing: [signingEntry("kA", A, "revoked"), signingEntry("kB", B, "active")],
      encryption: [],
    };
    cachedCard.currentSigningKeyId = "kB";
    cachedCard.keySetVersion = 2;

    const result = await verifyAgentCardSignature(signed, agentId, { profile: "1.0", cachedCard });
    expect(result.rejected).toBe(true);
    expect(result.reason).toBe("continuity_unreachable_key");
    expect(result.auditEvents).toContain("card.continuity_violation");
  });
});

describe("verifyAgentCardSignature — did:web anchoring", () => {
  function didCard() {
    const agentId = "did:web:example.com";
    const card = baseCard(agentId, D.multibase);
    card.keys = { signing: [signingEntry("d1", D, "active")], encryption: [] };
    card.currentSigningKeyId = "d1";
    card.keySetVersion = 1;
    return { agentId, card };
  }

  it("signer present in the DID document, accept", async () => {
    const { agentId, card } = didCard();
    const signed = await attachCardSignature(card, "d1", D.priv);
    const result = await verifyAgentCardSignature(signed, agentId, {
      profile: "1.0",
      didVerificationKeys: { status: "resolved", verificationKeys: [D.multibase] },
    });
    expect(result.authenticated).toBe(true);
    expect(result.reason).toBe("signed_authenticated");
  });

  it("signer absent from the DID document, reject", async () => {
    const { agentId, card } = didCard();
    const signed = await attachCardSignature(card, "d1", D.priv);
    const result = await verifyAgentCardSignature(signed, agentId, {
      profile: "1.0",
      didVerificationKeys: { status: "resolved", verificationKeys: [OTHER.multibase] },
    });
    expect(result.rejected).toBe(true);
    expect(result.reason).toBe("didweb_signer_not_anchored");
  });

  it("resolver unavailable, cold verifier, 1.0, fails closed", async () => {
    const { agentId, card } = didCard();
    const signed = await attachCardSignature(card, "d1", D.priv);
    const result = await verifyAgentCardSignature(signed, agentId, {
      profile: "1.0",
      didVerificationKeys: { status: "unavailable" },
    });
    expect(result.rejected).toBe(true);
    expect(result.reason).toBe("didweb_resolver_unavailable");
  });

  it("resolver unavailable, warm verifier, continues with anchor_unverified", async () => {
    const { agentId, card } = didCard();
    const signed = await attachCardSignature(card, "d1", D.priv);
    const cachedCard = baseCard(agentId, D.multibase);
    cachedCard.keys = { signing: [signingEntry("d1", D, "active")], encryption: [] };
    cachedCard.keySetVersion = 1;
    const result = await verifyAgentCardSignature(signed, agentId, {
      profile: "1.0",
      cachedCard,
      didVerificationKeys: { status: "unavailable" },
    });
    expect(result.authenticated).toBe(true);
    expect(result.auditEvents).toContain("card.anchor_unverified");
  });

  it("did:web card carrying a rotationChain re-rooted on a DID-document key, accept", async () => {
    const agentId = "did:web:example.com";
    // Link 1 is re-rooted on the DID-document key D (§4.2). It rotates to kB,
    // which is also a DID-document verification method so it anchors the card.
    const link1Body = { keySetVersion: 1, signing: [signingEntry("kA", A, "active")], prevKeyId: "did-root" };
    const link1 = { ...link1Body, signature: await signRotationLink(link1Body, D.priv) };
    const link2Body = {
      keySetVersion: 2,
      signing: [signingEntry("kA", A, "retired"), signingEntry("kB", B, "active")],
      prevKeyId: "kA",
    };
    const link2 = { ...link2Body, signature: await signRotationLink(link2Body, A.priv) };
    const card = baseCard(agentId, D.multibase);
    card.keys = { signing: [signingEntry("kA", A, "retired"), signingEntry("kB", B, "active")], encryption: [] };
    card.currentSigningKeyId = "kB";
    card.keySetVersion = 2;
    card.rotationChain = [link1, link2];
    const signed = await attachCardSignature(card, "kB", B.priv);

    const result = await verifyAgentCardSignature(signed, agentId, {
      profile: "1.0",
      didVerificationKeys: { status: "resolved", verificationKeys: [D.multibase, B.multibase] },
    });
    expect(result.authenticated).toBe(true);
    expect(result.reason).toBe("signed_authenticated");
  });

  it("did:web card carrying a rotationChain whose link 1 is not a DID-document key, reject", async () => {
    const agentId = "did:web:example.com";
    // The card signer kB is anchored, but link 1 is signed by G, which is NOT a
    // DID-document verification method, so link-1 re-rooting fails (§4.2).
    const link1Body = { keySetVersion: 1, signing: [signingEntry("kB", B, "active")], prevKeyId: "did-root" };
    const link1 = { ...link1Body, signature: await signRotationLink(link1Body, G.priv) };
    const card = baseCard(agentId, B.multibase);
    card.keys = { signing: [signingEntry("kB", B, "active")], encryption: [] };
    card.currentSigningKeyId = "kB";
    card.keySetVersion = 1;
    card.rotationChain = [link1];
    const signed = await attachCardSignature(card, "kB", B.priv);

    const result = await verifyAgentCardSignature(signed, agentId, {
      profile: "1.0",
      didVerificationKeys: { status: "resolved", verificationKeys: [B.multibase] },
    });
    expect(result.rejected).toBe(true);
    expect(result.reason).toBe("didweb_signer_not_anchored");
  });
});

describe("verifyAgentCardSignature — unrooted principal (forgery fix)", () => {
  it("did:key card self-signed by a key in its own keys.signing, reject", async () => {
    // A did:key principal is neither key-derived (tulpa:/ink:) nor did:web, so §4
    // defines no trust root for it. A valid self-signed cardSignature must NOT be
    // accepted with no anchor, and must NOT be demoted to unsigned (§3.4).
    const agentId = `did:key:${G.multibase}`;
    const card = baseCard(agentId, G.multibase);
    card.keys = { signing: [signingEntry("g1", G, "active")], encryption: [] };
    card.currentSigningKeyId = "g1";
    card.keySetVersion = 1;
    const signed = await attachCardSignature(card, "g1", G.priv);

    const result = await verifyAgentCardSignature(signed, agentId, PROFILE_A);
    expect(result.authenticated).toBe(false);
    expect(result.rejected).toBe(true);
    expect(result.reason).toBe("unrooted_principal");
  });
});

describe("verifyAgentCardSignature — keySetVersion enforcement (§6)", () => {
  it("signed card lacking keySetVersion, reject", async () => {
    const agentId = deriveAgentId(G.pub);
    const card = baseCard(agentId, G.multibase);
    card.keys = { signing: [signingEntry("g1", G, "active")], encryption: [] };
    card.currentSigningKeyId = "g1";
    // No keySetVersion: a signed card MUST carry it (the sole monotonic quantity).
    const signed = await attachCardSignature(card, "g1", G.priv);
    const result = await verifyAgentCardSignature(signed, agentId, PROFILE_A);
    expect(result.rejected).toBe(true);
    expect(result.reason).toBe("missing_key_set_version");
  });
});

describe("verifyAgentCardSignature — multi-hop continuity", () => {
  // The agent rotated TWICE between two warm fetches: cached v1 holds kB; the new
  // v3 card carries a genesis→kB→kC→kD chain. The new signer kD is not a cached
  // key and the head-link signer is kC, also not cached, so a one-hop check would
  // wrongly reject. Reachability holds because an INTERIOR link commits kB.
  async function twoHopCard() {
    const agentId = deriveAgentId(G.pub);
    const link1Body = { keySetVersion: 1, signing: [signingEntry("kB", B, "active")], prevKeyId: "g" };
    const link1 = { ...link1Body, signature: await signRotationLink(link1Body, G.priv) };
    const link2Body = {
      keySetVersion: 2,
      signing: [signingEntry("kB", B, "retired"), signingEntry("kC", H, "active")],
      prevKeyId: "kB",
    };
    const link2 = { ...link2Body, signature: await signRotationLink(link2Body, B.priv) };
    const link3Body = {
      keySetVersion: 3,
      signing: [signingEntry("kC", H, "retired"), signingEntry("kD", D, "active")],
      prevKeyId: "kC",
    };
    const link3 = { ...link3Body, signature: await signRotationLink(link3Body, H.priv) };
    const card = baseCard(agentId, G.multibase);
    card.keys = { signing: [signingEntry("kC", H, "retired"), signingEntry("kD", D, "active")], encryption: [] };
    card.currentSigningKeyId = "kD";
    card.keySetVersion = 3;
    card.rotationChain = [link1, link2, link3];
    const signed = await attachCardSignature(card, "kD", D.priv);
    return { agentId, card: signed };
  }

  it("multi-hop warm rotation reachable through an interior link, accept", async () => {
    const { agentId, card } = await twoHopCard();
    const cachedCard = baseCard(agentId, G.multibase);
    cachedCard.keys = { signing: [signingEntry("kB", B, "active")], encryption: [] };
    cachedCard.currentSigningKeyId = "kB";
    cachedCard.keySetVersion = 1;

    const result = await verifyAgentCardSignature(card, agentId, { profile: "1.0", cachedCard });
    expect(result.authenticated).toBe(true);
    expect(result.rejected).toBe(false);
    expect(result.reason).toBe("signed_authenticated");
  });
});

describe("verifyAgentCardSignature — additional rooting and proof coverage", () => {
  it("rotation chain longer than 32 links, reject", async () => {
    const agentId = deriveAgentId(G.pub);
    const card = baseCard(agentId, G.multibase);
    card.keys = { signing: [signingEntry("g1", G, "active")], encryption: [] };
    card.currentSigningKeyId = "g1";
    card.keySetVersion = 1;
    card.rotationChain = Array.from({ length: 33 }, (_, i) => ({
      keySetVersion: i + 1,
      signing: [signingEntry(`k${i}`, G, "active")],
      prevKeyId: "g",
      signature: "A".repeat(86),
    }));
    const signed = await attachCardSignature(card, "g1", G.priv);
    const result = await verifyAgentCardSignature(signed, agentId, PROFILE_A);
    expect(result.rejected).toBe(true);
    expect(result.reason).toBe("chain_too_long");
  });

  it("card-level duplicate keyId in keys.signing, reject", async () => {
    const agentId = deriveAgentId(G.pub);
    const card = baseCard(agentId, G.multibase);
    card.keys = { signing: [signingEntry("g1", G, "active"), signingEntry("g1", H, "active")], encryption: [] };
    card.currentSigningKeyId = "g1";
    card.keySetVersion = 1;
    const signed = await attachCardSignature(card, "g1", G.priv);
    const result = await verifyAgentCardSignature(signed, agentId, PROFILE_A);
    expect(result.rejected).toBe(true);
    expect(result.reason).toBe("duplicate_key_id");
  });

  it("link-level duplicate keyId in a rotation link, reject", async () => {
    const agentId = deriveAgentId(G.pub);
    const link1Body = {
      keySetVersion: 1,
      signing: [signingEntry("kA", A, "active"), signingEntry("kA", B, "active")],
      prevKeyId: "g",
    };
    const link1 = { ...link1Body, signature: await signRotationLink(link1Body, G.priv) };
    const card = baseCard(agentId, G.multibase);
    card.keys = { signing: [signingEntry("kA", A, "active")], encryption: [] };
    card.currentSigningKeyId = "kA";
    card.keySetVersion = 1;
    card.rotationChain = [link1];
    const signed = await attachCardSignature(card, "kA", A.priv);
    const result = await verifyAgentCardSignature(signed, agentId, PROFILE_A);
    expect(result.rejected).toBe(true);
    expect(result.reason).toBe("chain_duplicate_key_id");
  });

  it("invalid key encoding (wrong multicodec) on the signer entry, reject", async () => {
    const agentId = deriveAgentId(G.pub);
    const card = baseCard(agentId, G.multibase);
    // An X25519 (0xec01) multibase where an Ed25519 (0xed01) key is required.
    card.keys = {
      signing: [{ keyId: "g1", algorithm: "Ed25519", publicKeyMultibase: encodeEncryptionKeyMultibase(G.pub), status: "active", validFrom: VALID_FROM }],
      encryption: [],
    } as AgentCard["keys"];
    card.currentSigningKeyId = "g1";
    card.keySetVersion = 1;
    const signed = { ...card, cardSignature: { keyId: "g1", signature: "A".repeat(86) } } as AgentCard;
    const result = await verifyAgentCardSignature(signed, agentId, PROFILE_A);
    expect(result.rejected).toBe(true);
    expect(result.reason).toBe("invalid_key_encoding");
  });

  it("signed key-set card with no currentSigningKeyId, reject", async () => {
    const agentId = deriveAgentId(G.pub);
    const card = baseCard(agentId, G.multibase);
    card.keys = { signing: [signingEntry("g1", G, "active")], encryption: [] };
    card.keySetVersion = 1;
    // currentSigningKeyId omitted.
    const signed = await attachCardSignature(card, "g1", G.priv);
    const result = await verifyAgentCardSignature(signed, agentId, PROFILE_A);
    expect(result.rejected).toBe(true);
    expect(result.reason).toBe("missing_current_signing_key_id");
  });

  it("legacy single-key card whose keyId is not the literal bootstrap, reject", async () => {
    const agentId = deriveAgentId(G.pub);
    // No keys.signing → legacy single-key card; keyId MUST be `bootstrap` (§3.3).
    const card = baseCard(agentId, G.multibase);
    card.keySetVersion = 1;
    const signed = await attachCardSignature(card, "g1", G.priv);
    const result = await verifyAgentCardSignature(signed, agentId, PROFILE_A);
    expect(result.rejected).toBe(true);
    expect(result.reason).toBe("legacy_bootstrap_mismatch");
  });

  it("head-set status disagreement with keys.signing, reject", async () => {
    const agentId = deriveAgentId(G.pub);
    // Head link commits kB active; the card carries kB as retired, so the status
    // disagrees and the exact head correspondence (§4.1 step 3b) fails.
    const link1Body = {
      keySetVersion: 1,
      signing: [signingEntry("kA", A, "active"), signingEntry("kB", B, "active")],
      prevKeyId: "g",
    };
    const link1 = { ...link1Body, signature: await signRotationLink(link1Body, G.priv) };
    const card = baseCard(agentId, G.multibase);
    card.keys = { signing: [signingEntry("kA", A, "active"), signingEntry("kB", B, "retired")], encryption: [] };
    card.currentSigningKeyId = "kA";
    card.keySetVersion = 1;
    card.rotationChain = [link1];
    const signed = await attachCardSignature(card, "kA", A.priv);
    const result = await verifyAgentCardSignature(signed, agentId, PROFILE_A);
    expect(result.rejected).toBe(true);
    expect(result.reason).toBe("head_set_mismatch");
  });
});

// ── Staged Phase C flag (§10) ────────────────────────────────────────────────
//
// Phase C is built inert: an explicit, default-off boolean gates it, so the
// observation window can be banked before the rule is required. The flag is not
// inferred from a version string, and it overrides `profile` in both directions.
// These tests pin the two things the staging has to guarantee: that the flag OFF
// path is exactly the pre-flag behaviour, and that the flag ON path actually
// rejects.
describe("verifyAgentCardSignature — staged Phase C flag", () => {
  it("leaves the pre-flag decision unchanged when the flag is absent", async () => {
    const agentId = deriveAgentId(G.pub);
    const unsigned = baseCard(agentId, G.multibase);
    // These two are today's semantics, restated here so a regression in the flag
    // plumbing shows up as a failure of the DEFAULT path and not only of Phase C.
    expect((await verifyAgentCardSignature(unsigned, agentId, PROFILE_A)).reason).toBe(
      "unsigned_first_contact_accepted",
    );
    expect((await verifyAgentCardSignature(unsigned, agentId, PROFILE_10)).reason).toBe(
      "unsigned_key_derived_1_0",
    );
  });

  it("rejects an unsigned key-derived card when the flag is on, whatever the profile says", async () => {
    const agentId = deriveAgentId(G.pub);
    const unsigned = baseCard(agentId, G.multibase);
    for (const profile of ["pre-1.0", "1.0"] as const) {
      const result = await verifyAgentCardSignature(unsigned, agentId, { profile, enforcePhaseC: true });
      expect(result.rejected, profile).toBe(true);
      expect(result.reason, profile).toBe("unsigned_key_derived_1_0");
    }
  });

  it("rejects an unsigned did:web card when the flag is on", async () => {
    const agentId = "did:web:example.com";
    const unsigned = baseCard(agentId, D.multibase);
    const result = await verifyAgentCardSignature(unsigned, agentId, {
      profile: "pre-1.0",
      enforcePhaseC: true,
    });
    expect(result.rejected).toBe(true);
    expect(result.reason).toBe("unsigned_1_0_profile");
  });

  it("accepts an unsigned card when the flag is off, overriding a 1.0 profile", async () => {
    const agentId = deriveAgentId(G.pub);
    const unsigned = baseCard(agentId, G.multibase);
    for (const profile of ["pre-1.0", "1.0"] as const) {
      const result = await verifyAgentCardSignature(unsigned, agentId, { profile, enforcePhaseC: false });
      expect(result.authenticated, profile).toBe(true);
      expect(result.reason, profile).toBe("unsigned_first_contact_accepted");
    }
  });

  it("fails a cold did:web verifier closed on an unreachable resolver when the flag is on", async () => {
    const agentId = "did:web:example.com";
    const card = baseCard(agentId, D.multibase);
    card.keys = { signing: [signingEntry("d1", D, "active")], encryption: [] };
    card.currentSigningKeyId = "d1";
    card.keySetVersion = 1;
    const signed = await attachCardSignature(card, "d1", D.priv);
    const cold = await verifyAgentCardSignature(signed, agentId, {
      profile: "pre-1.0",
      enforcePhaseC: true,
      didVerificationKeys: { status: "unavailable" },
    });
    expect(cold.rejected).toBe(true);
    expect(cold.reason).toBe("didweb_resolver_unavailable");

    // Warm continues under signature-plus-continuity even with the flag on, and
    // the flag off restores the pre-Phase-C fail-open on a 1.0 profile.
    const warm = await verifyAgentCardSignature(signed, agentId, {
      profile: "pre-1.0",
      enforcePhaseC: true,
      cachedCard: signed,
      didVerificationKeys: { status: "unavailable" },
    });
    expect(warm.authenticated).toBe(true);
    expect(warm.auditEvents).toContain("card.anchor_unverified");

    const flagOff = await verifyAgentCardSignature(signed, agentId, {
      profile: "1.0",
      enforcePhaseC: false,
      didVerificationKeys: { status: "unavailable" },
    });
    expect(flagOff.authenticated).toBe(true);
    expect(flagOff.auditEvents).toContain("card.anchor_unverified");
  });

  it("rejects unsigned cards only: a signed card still authenticates with the flag on", async () => {
    const agentId = deriveAgentId(G.pub);
    const card = baseCard(agentId, G.multibase);
    card.keys = { signing: [signingEntry("g1", G, "active")], encryption: [] };
    card.currentSigningKeyId = "g1";
    card.keySetVersion = 1;
    card.updatedAt = UPDATED_AT;
    const signed = await attachCardSignature(card, "g1", G.priv);
    const result = await verifyAgentCardSignature(signed, agentId, {
      profile: "pre-1.0",
      enforcePhaseC: true,
    });
    expect(result.authenticated).toBe(true);
    expect(result.reason).toBe("signed_authenticated");
  });

  it("keeps the ratchet ahead of the Phase C rule", async () => {
    const agentId = deriveAgentId(G.pub);
    const unsigned = baseCard(agentId, G.multibase);
    const cachedCard = baseCard(agentId, G.multibase);
    cachedCard.keys = { signing: [signingEntry("g1", G, "active")], encryption: [] };
    cachedCard.keySetVersion = 1;
    const result = await verifyAgentCardSignature(unsigned, agentId, {
      profile: "pre-1.0",
      enforcePhaseC: true,
      cachedCard,
    });
    expect(result.rejected).toBe(true);
    expect(result.reason).toBe("unsigned_after_authenticated");
  });
});

describe("verifyAgentCardSignature: continuity through the links newer than the cache", () => {
  // Genuine history: v1 genesis commits k1, v2 k1 retires itself and adds k2,
  // v3 k2 is revoked and k3 added. A is k1, B is k2, H is k3, OTHER is k4.
  type Link = NonNullable<AgentCard["rotationChain"]>[number];
  async function link(
    keySetVersion: number,
    signing: ReturnType<typeof signingEntry>[],
    prevKeyId: string,
    priv: Uint8Array,
  ): Promise<Link> {
    const body = { keySetVersion, signing, prevKeyId };
    return { ...body, signature: await signRotationLink(body, priv) } as Link;
  }
  async function signedCard(
    agentId: string,
    signing: ReturnType<typeof signingEntry>[],
    keySetVersion: number,
    chain: Link[] | undefined,
    keyId: string,
    priv: Uint8Array,
  ): Promise<AgentCard> {
    const card = baseCard(agentId, G.multibase);
    card.keys = { signing, encryption: [] };
    card.currentSigningKeyId = keyId;
    card.keySetVersion = keySetVersion;
    card.updatedAt = UPDATED_AT;
    if (chain) card.rotationChain = chain;
    return attachCardSignature(card, keyId, priv);
  }
  async function history() {
    const agentId = deriveAgentId(G.pub);
    const v3Set = [signingEntry("k1", A, "retired"), signingEntry("k2", B, "revoked"), signingEntry("k3", H, "active")];
    const l1 = await link(1, [signingEntry("k1", A, "active")], "g", G.priv);
    const l2 = await link(2, [signingEntry("k1", A, "retired"), signingEntry("k2", B, "active")], "k1", A.priv);
    const l3 = await link(3, v3Set, "k2", B.priv);
    const cached = await signedCard(agentId, v3Set, 3, [l1, l2, l3], "k3", H.priv);
    return { agentId, v3Set, l1, l2, l3, cached };
  }

  it("rejects a fork made below the cached version by a key the cache revoked", async () => {
    const { agentId, l1, l2, cached } = await history();
    const f3 = await link(3, [signingEntry("x", X, "active")], "k2", B.priv);
    const f4 = await link(4, [signingEntry("x", X, "active")], "x", X.priv);
    const forged = await signedCard(agentId, [signingEntry("x", X, "active")], 4, [l1, l2, f3, f4], "x", X.priv);
    const result = await verifyAgentCardSignature(forged, agentId, { profile: "1.0", cachedCard: cached });
    expect(result.rejected).toBe(true);
    expect(result.reason).toBe("continuity_unreachable_key");
    expect(result.auditEvents).toContain("card.continuity_violation");
  });

  it("rejects a fork whose link at the cached version disagrees with the cached set", async () => {
    // The forged v3 marks the retired k1 active, so k1 can sign v4 and the card.
    const { agentId, l1, l2, cached } = await history();
    const f3 = await link(3, [signingEntry("k1", A, "active"), signingEntry("x", X, "active")], "k2", B.priv);
    const f4 = await link(4, [signingEntry("k1", A, "active")], "k1", A.priv);
    const forged = await signedCard(agentId, [signingEntry("k1", A, "active")], 4, [l1, l2, f3, f4], "k1", A.priv);
    const result = await verifyAgentCardSignature(forged, agentId, { profile: "1.0", cachedCard: cached });
    expect(result.rejected).toBe(true);
    expect(result.reason).toBe("continuity_unreachable_key");
  });

  it("rejects the fork when the cache carries no keySetVersion", async () => {
    const { agentId, l1, l2, v3Set } = await history();
    const cached = baseCard(agentId, G.multibase);
    cached.keys = { signing: v3Set, encryption: [] };
    cached.currentSigningKeyId = "k3";
    const f3 = await link(3, [signingEntry("x", X, "active")], "k2", B.priv);
    const forged = await signedCard(agentId, [signingEntry("x", X, "active")], 3, [l1, l2, f3], "x", X.priv);
    const result = await verifyAgentCardSignature(forged, agentId, { profile: "1.0", cachedCard: cached });
    expect(result.rejected).toBe(true);
    expect(result.reason).toBe("continuity_unreachable_key");
  });

  it("rejects a different key set at the cached keySetVersion", async () => {
    const agentId = deriveAgentId(G.pub);
    const cached = await signedCard(agentId, [signingEntry("g1", G, "active")], 1, undefined, "g1", G.priv);
    const variants = [
      [signingEntry("g1", G, "active"), signingEntry("h1", H, "active")],
      [signingEntry("g1", G, "active"), signingEntry("h1", H, "revoked")],
    ];
    for (const signing of variants) {
      const card = await signedCard(agentId, signing, 1, undefined, "g1", G.priv);
      const result = await verifyAgentCardSignature(card, agentId, { profile: "1.0", cachedCard: cached });
      expect(result.rejected).toBe(true);
      expect(result.reason).toBe("continuity_unreachable_key");
      expect(result.auditEvents).toContain("card.continuity_violation");
    }
  });

  it("rejects a same-version card that un-revokes a key or swaps its bytes", async () => {
    const agentId = deriveAgentId(G.pub);
    const cached = await signedCard(
      agentId,
      [signingEntry("g1", G, "active"), signingEntry("h1", H, "revoked")],
      1,
      undefined,
      "g1",
      G.priv,
    );
    for (const second of [signingEntry("h1", H, "active"), signingEntry("h1", X, "revoked")]) {
      const card = await signedCard(agentId, [signingEntry("g1", G, "active"), second], 1, undefined, "g1", G.priv);
      const result = await verifyAgentCardSignature(card, agentId, { profile: "1.0", cachedCard: cached });
      expect(result.rejected).toBe(true);
      expect(result.reason).toBe("continuity_unreachable_key");
    }
  });

  it("rejects when the cached card leaves no active key to anchor on", async () => {
    const agentId = deriveAgentId(G.pub);
    const card = await signedCard(agentId, [signingEntry("g1", G, "active")], 2, undefined, "g1", G.priv);
    for (const signing of [[signingEntry("g1", G, "revoked")], [signingEntry("g1", G, "retired")], []]) {
      const cachedCard = baseCard(agentId, G.multibase);
      cachedCard.keys = { signing, encryption: [] };
      cachedCard.keySetVersion = 1;
      const result = await verifyAgentCardSignature(card, agentId, { profile: "1.0", cachedCard });
      expect(result.rejected).toBe(true);
      expect(result.reason).toBe("continuity_unreachable_key");
      expect(result.auditEvents).toContain("card.continuity_violation");
    }
  });

  it("rejects a no-chain card signed by a key the cache holds as retired", async () => {
    // A warm did:web verifier whose resolver is unreachable walks no chain, so
    // only the direct path applies, and a retired key does not anchor it.
    const agentId = "did:web:example.com";
    const cachedCard = baseCard(agentId, D.multibase);
    cachedCard.keys = { signing: [signingEntry("d0", A, "retired"), signingEntry("d1", D, "active")], encryption: [] };
    cachedCard.currentSigningKeyId = "d1";
    cachedCard.keySetVersion = 1;
    const card = baseCard(agentId, D.multibase);
    card.keys = { signing: [signingEntry("d0", A, "active")], encryption: [] };
    card.currentSigningKeyId = "d0";
    card.keySetVersion = 2;
    card.updatedAt = UPDATED_AT;
    const signed = await attachCardSignature(card, "d0", A.priv);
    const result = await verifyAgentCardSignature(signed, agentId, {
      profile: "1.0",
      cachedCard,
      didVerificationKeys: { status: "unavailable" },
    });
    expect(result.rejected).toBe(true);
    expect(result.reason).toBe("continuity_unreachable_key");
    expect(result.auditEvents).toContain("card.continuity_violation");
  });

  it("rejects a chain whose first newer link a retired cached key signed", async () => {
    // The cache holds the genesis key retired; a compressed chain above the cache
    // is signed by genesis and so has no active cached key behind it.
    const agentId = deriveAgentId(G.pub);
    const cachedCard = baseCard(agentId, G.multibase);
    cachedCard.keys = { signing: [signingEntry("g1", G, "retired"), signingEntry("k3", H, "active")], encryption: [] };
    cachedCard.currentSigningKeyId = "k3";
    cachedCard.keySetVersion = 3;
    const v5Set = [signingEntry("k4", OTHER, "active")];
    const root = await link(5, v5Set, "g", G.priv);
    const card = await signedCard(agentId, v5Set, 5, [root], "k4", OTHER.priv);
    const result = await verifyAgentCardSignature(card, agentId, { profile: "1.0", cachedCard });
    expect(result.rejected).toBe(true);
    expect(result.reason).toBe("continuity_unreachable_key");
  });

  it("accepts the genuine card cold and a metadata-only update at the same version", async () => {
    const { agentId, v3Set, l1, l2, l3, cached } = await history();
    const cold = await verifyAgentCardSignature(cached, agentId, PROFILE_10);
    expect(cold.reason).toBe("signed_authenticated");

    const card = baseCard(agentId, G.multibase);
    card.keys = { signing: v3Set, encryption: [] };
    card.currentSigningKeyId = "k3";
    card.keySetVersion = 3;
    card.updatedAt = "2026-08-01T00:00:00Z";
    card.rotationChain = [l1, l2, l3];
    card.displayName = "Renamed";
    const updated = await attachCardSignature(card, "k3", H.priv);
    const warm = await verifyAgentCardSignature(updated, agentId, { profile: "1.0", cachedCard: cached });
    expect(warm.authenticated).toBe(true);
    expect(warm.reason).toBe("signed_authenticated");
  });

  it("accepts a retire-then-add rotation one version past the cache", async () => {
    const { agentId, v3Set, l1, l2, l3, cached } = await history();
    const v4Set = [...v3Set.slice(0, 2), signingEntry("k3", H, "retired"), signingEntry("k4", OTHER, "active")];
    const l4 = await link(4, v4Set, "k3", H.priv);
    const card = await signedCard(agentId, v4Set, 4, [l1, l2, l3, l4], "k4", OTHER.priv);
    const result = await verifyAgentCardSignature(card, agentId, { profile: "1.0", cachedCard: cached });
    expect(result.authenticated).toBe(true);
    expect(result.reason).toBe("signed_authenticated");
  });

  it("accepts several rotations past the cache", async () => {
    const { agentId, l1, l2, l3 } = await history();
    const cachedCard = await signedCard(
      agentId,
      [signingEntry("k1", A, "retired"), signingEntry("k2", B, "active")],
      2,
      [l1, l2],
      "k2",
      B.priv,
    );
    const v4Set = [signingEntry("k3", H, "retired"), signingEntry("k4", OTHER, "active")];
    const l4 = await link(4, v4Set, "k3", H.priv);
    const v5Set = [signingEntry("k4", OTHER, "retired"), signingEntry("x", X, "active")];
    const l5 = await link(5, v5Set, "k4", OTHER.priv);
    const card = await signedCard(agentId, v5Set, 5, [l1, l2, l3, l4, l5], "x", X.priv);
    const result = await verifyAgentCardSignature(card, agentId, { profile: "1.0", cachedCard });
    expect(result.authenticated).toBe(true);
    expect(result.reason).toBe("signed_authenticated");
  });

  it("accepts a compressed genesis chain whose card a cached key signed", async () => {
    const { agentId, cached } = await history();
    const v6Set = [signingEntry("k3", H, "active"), signingEntry("k4", OTHER, "active")];
    const root = await link(6, v6Set, "g", G.priv);
    const card = await signedCard(agentId, v6Set, 6, [root], "k3", H.priv);
    const result = await verifyAgentCardSignature(card, agentId, { profile: "1.0", cachedCard: cached });
    expect(result.authenticated).toBe(true);
    expect(result.reason).toBe("signed_authenticated");
  });

  it("anchors a cached legacy single-key card on its top-level key", async () => {
    const agentId = deriveAgentId(G.pub);
    const legacy = baseCard(agentId, G.multibase);
    legacy.keySetVersion = 1;
    legacy.updatedAt = UPDATED_AT;
    const cachedCard = await attachCardSignature(legacy, "bootstrap", G.priv);
    const same = await verifyAgentCardSignature(cachedCard, agentId, { profile: "1.0", cachedCard });
    expect(same.reason).toBe("signed_authenticated");

    const keyed = await signedCard(agentId, [signingEntry("g1", G, "active")], 2, undefined, "g1", G.priv);
    const upgraded = await verifyAgentCardSignature(keyed, agentId, { profile: "1.0", cachedCard });
    expect(upgraded.reason).toBe("signed_authenticated");

    const sameVersion = await signedCard(agentId, [signingEntry("g1", G, "active")], 1, undefined, "g1", G.priv);
    const equivocal = await verifyAgentCardSignature(sameVersion, agentId, { profile: "1.0", cachedCard });
    expect(equivocal.reason).toBe("continuity_unreachable_key");
  });
});
