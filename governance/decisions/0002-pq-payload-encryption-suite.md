# 0002. A hybrid post-quantum payload encryption suite

**Status:** Decided by the project owner on 2026-12-14.
**Applies to:** INK payload encryption, the Agent Card `suites` member and both reference implementations.
**Normative home of the suite:** [`specs/ink-payload-encryption-pq.md`](../../specs/ink-payload-encryption-pq.md).

This is a decision record. It states what was decided, why, what the decision
costs and what it forecloses. It defines no wire format and no requirement of
its own: where a rule is normative, the profile it cites owns it, and this
document points at that owner rather than restating it.

## Context

On 2026-12-02 the US Office of the National Cyber Director, NSA and CISA issued
a statement on recent cryptanalytic findings, and NSA guidance followed that
lists EdDSA and elliptic curves other than P-384 and P-521 among the algorithms
to inventory and replace or harden. The security note at the top of
[`docs/threat-model.md`](../../docs/threat-model.md) quotes the statements and
sets out what they mean for INK. This record relies on that note and adds
nothing to it.

INK encrypts payloads to static X25519 keys. The usual case for post-quantum
encryption is harvest now, decrypt later: an adversary records ciphertext
today and waits for a quantum computer. The guidance adds the possibility that
the wait is shorter and needs no quantum computer at all. Either way, traffic
already recorded cannot be protected after the fact, so confidentiality is the
part to move first. A forged signature matters only while its key is trusted,
but a key-derived identity trusts its Ed25519 genesis key for life, which is
why the signature work re-anchors identities early.

## Decision

INK adds one experimental, opt-in payload encryption suite,
`ink-pq-p384-mlkem1024-aes256gcm-v1`: HPKE base mode with the MLKEM1024-P384
hybrid KEM of draft-ietf-hpke-pq, HKDF-SHA256 and AES-256-GCM.

It ships as an additive minor change through the reserved `suites` seam
([`specs/ink-compatibility-policy.md`](../../specs/ink-compatibility-policy.md)
§2.4, §3.3). A receiver advertises suite keys in the top-level card member
`suites`, and a sender uses the suite only for a receiver that has advertised
it. The frozen base wire does not change and base decrypt behavior is
unchanged.

The traditional half is P-384 because it is one of the two curves the guidance
does not flag. The post-quantum half is ML-KEM-1024 because it is the
parameter set paired with P-384 in the draft and the one matching its security
level.

## Alternatives considered

**X-Wing (ML-KEM-768 with X25519).** Rejected. It is the most widely deployed
hybrid, but its traditional half is the curve the guidance flags. A hybrid is
only worth its cost if the traditional half is one we still trust on its own.

**ML-KEM-1024 with X25519.** Rejected. It is a non-standard pairing with no
HPKE KEM id and no draft behind it, and it keeps X25519 for the same reason
as above.

**ML-KEM-1024 alone.** Rejected. ML-KEM is young as deployed cryptography. A
hybrid keeps a traditional safety net if a flaw turns up in ML-KEM or in an
implementation of it, at a cost of 97 bytes per envelope.

**A pure-JavaScript ML-KEM library in the TypeScript implementation.**
Rejected. The candidate library is self-audited and does not claim
constant-time behavior. Native WebCrypto ML-KEM is available in Node 24 and in
Cloudflare Workers, so the TypeScript implementation uses platform ML-KEM and
adds no new dependency.

## Consequences

**The profile is experimental.** It carries no stability commitment. A change
to the construction, including one forced by a revision of the draft, ships as
a new suite id and never as a reinterpretation of v1. A v1 key stays
decryptable through its retirement window.

**Release.** The suite is planned for 0.23.0, cut on 2027-01-12, together with
the first step of the hybrid signature work if that step makes the 2027-01-08
scope freeze, and without it if not. 0.22.0 was cut earlier with the
intent-vocabulary and checkpoint-origin wire decisions and security fixes, so
this suite costs its own soak reset, accepted because no soak window is
accruing toward a 2026 1.0.

**Go stays on 1.26 for this suite.** The Go implementation uses the standard
library's HPKE and ML-KEM support. The conformance vectors are generated from
Go, so the TypeScript implementation never generates the vectors it is checked
against.

**TypeScript runtime floor.** The TypeScript implementation needs Node 24 or
later with WebCrypto ML-KEM or Cloudflare Workers with the
`webcrypto_modern_algorithms` compatibility flag. A runtime without native
ML-KEM does not get the suite. Browsers are out of scope for this suite.

**The exposure does not end by shipping.** The suite is opt-in. Until a
receiver advertises it and its peers use it, its traffic is on the base suite,
and until card signatures are enforced a first-contact card can be stripped of
its advertisement. The profile's security considerations state both limits.

## What comes next

Signatures are a separate decision. The planned direction is a hybrid of
ML-DSA-65 with ECDSA P-384, introduced by letting an identity publish an
ML-DSA key and log a link from its genesis key to it in the witness log, with
enforcement in a later release. As [0001](0001-key-derived-principals-are-the-identity-root.md)
records, a key-derived identity's genesis root stays classical, so that work
re-anchors an identity rather than re-rooting it. It will get its own record.
