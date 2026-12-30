# INK hybrid post-quantum payload encryption (`encryption-pq`)

**Status:** Experimental: no stability commitment; a construction change ships as a new suite id, never a reinterpretation.
**Authors:** Ad Astra Computing
**Last updated:** 2026-12-14

Requirement keywords **MUST**, **MUST NOT**, **SHOULD**, **SHOULD NOT** and
**MAY** are used per RFC 2119.

## 1. Purpose

This document defines `encryption-pq`, an opt-in profile that adds a second
payload encryption suite next to the base ECIES scheme of
[`ink-protocol.md`](ink-protocol.md) §3.4 and
[`ink-payload-encryption.md`](ink-payload-encryption.md). The suite pairs
ML-KEM-1024 with ECDH over P-384 inside HPKE, so a recorded payload stays
confidential unless both halves fall.

The motivation is the December 2026 guidance on elliptic curves described in
the security note at the top of [`../docs/threat-model.md`](../docs/threat-model.md).
That note is the only statement of the threat this profile answers, and this
document makes no claim about any curve beyond it.

The suite is added under the reserved `suites` seam of
[`ink-compatibility-policy.md`](ink-compatibility-policy.md) §2.4 and §3.3:
a new optional top-level Agent Card member, negotiated receiver-first. Nothing
in the frozen base wire changes. The base encrypted envelope, its AAD, its key
derivation and its decrypt decision are exactly as before, and a receiver that
does not implement this profile ignores the `suites` member and keeps working
on the base suite.

## 2. Suite

This profile defines one suite:

```
ink-pq-p384-mlkem1024-aes256gcm-v1
```

It is HPKE ([RFC 9180](https://www.rfc-editor.org/rfc/rfc9180)) in base mode,
single-shot, with:

| Component | Algorithm | HPKE id |
|---|---|---|
| KEM | MLKEM1024-P384 | `0x0051` |
| KDF | HKDF-SHA256 | `0x0001` |
| AEAD | AES-256-GCM | `0x0002` |

MLKEM1024-P384 is the hybrid KEM defined in the IETF draft
draft-ietf-hpke-pq ("Post-Quantum and Post-Quantum/Traditional Hybrid
Algorithms for HPKE"), which takes the construction from the CFRG hybrid KEM
drafts it cites. This profile pins draft-ietf-hpke-pq-05, the revision Go 1.26
`crypto/hpke` implements. Where the draft text and the conformance vectors
disagree, the vectors govern.

### 2.1 Construction

An implementation that does not have the KEM built in assembles it from
ML-KEM-1024 (FIPS 203), P-384 ECDH, SHAKE256 and SHA3-256 exactly as follows.
`||` is byte concatenation.

- **Public key.** `ek_PQ || ek_T`: the 1568-byte ML-KEM-1024 encapsulation key
  followed by the 97-byte uncompressed P-384 point, 1665 bytes in all.
- **Encapsulated key.** `enc = ct_PQ || ct_T`: the 1568-byte ML-KEM-1024
  ciphertext followed by the sender's 97-byte uncompressed ephemeral P-384
  point, 1665 bytes in all.
- **Key expansion.** Read SHAKE256 output over the 32-byte seed as one stream.
  The first 64 bytes are the ML-KEM-1024 seed `d || z`. The bytes after them
  are taken 48 at a time as P-384 scalar candidates, each read as a big-endian
  integer; the first candidate in the range 1 to n-1, where n is the order of
  the P-384 group, is the P-384 private key. Candidates outside that range are
  skipped. This follows Go's `crypto/hpke`. The construction the draft
  references reads a single 48-byte candidate and fails if it is out of range.
  The two agree except in that case. It has negligible probability, and the
  vectors pin this profile's reading.
- **Shared secret.**
  `SHA3-256(ss_PQ || ss_T || ct_T || ek_T || "MLKEM1024-P384")`, where `ss_PQ`
  is the 32-byte ML-KEM-1024 shared secret, `ss_T` the 48-byte P-384 ECDH
  shared secret (the x-coordinate), `ct_T` the sender's ephemeral P-384 point
  from `enc`, `ek_T` the recipient's P-384 point from its public key and the
  label the 14 ASCII bytes shown.

This KEM shared secret then enters the RFC 9180 key schedule with the KDF and
AEAD of the table above.

The draft is not yet an RFC. If a later revision changes the construction, the
change ships as a new suite id (`...-v2`), never as a reinterpretation of this
one. A receiver that advertised v1 keeps v1 decryptable through that key's
retirement window (§7), so a v1 envelope already in flight still opens.

## 3. Keys

A suite private key is the 32-byte seed. The implementation expands it into
the ML-KEM-1024 and P-384 private keys as §2.1 specifies. A receiver stores
the seed and nothing else.

The suite public key is the 1665-byte `ek_PQ || ek_T` of §2.1. On the card it
is base64url with no padding, which is exactly 2220 characters.

The seed MUST be generated fresh and independently. The P-384 half MUST NOT
reuse any `keys.encryption` or `keys.signing` material, and the seed MUST NOT
be derived from either. Suite key material MUST NOT appear in `keys.signing`
or `keys.encryption`, consistent with the major-1 invariant of
[`ink-compatibility-policy.md`](ink-compatibility-policy.md) §3.3.

## 4. Agent Card advertisement

A receiver advertises the suite with the optional top-level card member
`suites`, an array of objects:

```json
{
  "suites": [
    {
      "suite": "ink-pq-p384-mlkem1024-aes256gcm-v1",
      "keys": [
        {
          "keyId": "pq-2027-01",
          "publicKey": "<2220 base64url characters>",
          "status": "active",
          "validFrom": "2027-01-12T00:00:00.000Z"
        }
      ]
    }
  ]
}
```

Each key entry has:

- `keyId`: a non-empty string of at most 128 UTF-16 code units, unique within
  the suite's `keys` array.
- `publicKey`: the 1665-byte suite public key, base64url, no padding.
- `status`: one of `active`, `retired` or `revoked`.
- `validFrom`: required, a timestamp in the strict profile of
  [`ink-timestamp-grammar.md`](ink-timestamp-grammar.md).
- `validUntil`: optional, in the same grammar.

A suite entry carries at most 4 keys, and exactly one of them is `active`.

### 4.1 Validation

A sender reads `suites` as follows:

1. An entry whose `suite` is an id the sender does not implement is ignored.
   So are a `suites` member that is not an array and an array element that
   is not an object with a string `suite`. A sender reads at most the first
   16 elements of `suites` and ignores the rest.
2. An entry for a suite the sender does implement is the advertisement for
   that suite. It is invalid if any rule of this section fails: `keys` is not
   an array of 1 to 4 entries, a key entry is malformed under §4, a `keyId`
   repeats, the count of `active` keys is not exactly one, the active key's
   validity window does not contain the current time (`validFrom <= now`
   and, when `validUntil` is present, `now <= validUntil`), the same suite id
   appears in more than one of the elements read or the active `publicKey`
   does not pass the
   encapsulation-key checks the draft requires (the ML-KEM-1024 input check of
   FIPS 203 on the first 1568 bytes and a valid uncompressed P-384 point on
   the last 97).
3. An invalid advertisement for a known suite does not fall back to the base
   suite. The sender MUST refuse to send to that recipient any message §6
   would have sent under the suite.

Unknown members inside a suite entry or a key entry are ignored.

Base card validation is unchanged. A malformed `suites` member never makes an
otherwise valid card invalid, and a receiver that does not implement this
profile does not look at `suites` at all.

`cardSignature` already covers `suites`. The signed bytes are the full card
with only `cardSignature` removed
([`ink-agent-card-signature.md`](ink-agent-card-signature.md) §3.1, §3.2), so
a validly signed card authenticates its suite advertisement with no change to
that spec.

## 5. Encrypted envelope

A suite envelope is a JSON object with these members, all strings:

- `protocol`: exactly `ink/0.1`.
- `type`: `network.tulpa.encrypted` or `network.ink.encrypted`, with the same
  spellings and negotiation as the base envelope (Protocol §6).
- `from`: the sender DID.
- `suite`: the suite id, here `ink-pq-p384-mlkem1024-aes256gcm-v1`.
- `keyId`: the recipient suite key the sender encrypted to.
- `enc`: the HPKE encapsulated key, base64url, no padding. It decodes to
  exactly 1665 bytes (the 1568-byte ML-KEM-1024 ciphertext followed by the
  97-byte uncompressed P-384 point), which is exactly 2220 characters.
- `ciphertext`: the HPKE output (ciphertext followed by the 16-byte tag),
  base64url, no padding.
- `timestamp`: the message timestamp.
- `messageNonce`: the message replay nonce.

There is no `nonce` member. The AEAD nonce comes from the HPKE key schedule at
sequence number 0, which is the only sequence number a single-shot context
uses. There is no `ephemeralKey` member; `enc` replaces it.

The presence of `suite` is what selects this profile. An envelope that carries
`suite` together with `ephemeralKey` or `nonce` MUST be rejected. An envelope
whose `suite` names a suite the receiver does not implement MUST be rejected
and MUST NOT be tried as a base envelope. Other unknown outer members are
ignored and are not AAD-bound, as in the base profile.

### 5.1 HPKE info and AAD

The HPKE `info` is the UTF-8 bytes of:

```
ink/encrypt/ink-pq-p384-mlkem1024-aes256gcm-v1
```

The AEAD additional data is the UTF-8 bytes of:

```
ink/0.1:envelope-pq-v1\n<JCS(aadObject)>
```

where `aadObject` is the JSON object
`{ protocol, type, from, suite, keyId, recipientKey, timestamp, messageNonce }`
and `JCS` is the RFC 8785 canonicalization of Protocol §3.2, applied once.
All values except `recipientKey` are the envelope's own strings, bound as
received and never normalized. `recipientKey` is base64url of SHA-256 over
the recipient's 1665-byte suite public key. It is not carried in the envelope:
the receiver recomputes it from the public key it derives from its own seed,
so a ciphertext encrypted to a different key fails the tag. `enc` is not in
the AAD because HPKE already binds it into the key schedule.

### 5.2 Encryption

A sender encrypts to the single `active` key of a valid advertisement. It runs
HPKE SetupBaseS with the recipient public key and the §5.1 `info` and then
one Seal with the §5.1 AAD over the inner plaintext. The context is then
discarded and MUST NOT be reused for a second message.

The inner plaintext is the same signed inner envelope the base profile
encrypts. As in [`ink-payload-encryption.md`](ink-payload-encryption.md), a
conformant sealer MUST NOT emit an envelope its own decrypt rule would reject:
inner `from` equals the outer `from` and inner `to` is a non-empty recipient
DID equal to any recipient the caller asserts. The base scalar caps and
plaintext bounds apply too.

### 5.3 Decryption

Given the envelope, the receiver's suite seeds by `keyId` and the mandatory
bound recipient DID, an implementation:

1. Rejects unless `protocol` is `ink/0.1` and `type` is
   `network.tulpa.encrypted` or `network.ink.encrypted`.
2. Rejects unless `suite` is a string naming a suite it implements. There is
   no fallback to the base decrypt path.
3. Rejects if `ephemeralKey` or `nonce` is present.
4. Rejects unless `from` (1 to 512), `timestamp` (1 to 64), `messageNonce`
   (1 to 256) and `keyId` (1 to 128) are non-empty strings within those caps,
   measured in UTF-16 code units. The first three are the base caps.
5. Rejects unless `keyId` names a suite key it still holds with status
   `active` or `retired`. A `revoked` key decrypts nothing, and an unknown
   `keyId` rejects.
6. Rejects unless `enc` is exactly 2220 characters (checked before decoding)
   and decodes to exactly 1665 bytes.
7. Rejects unless the last 97 bytes of `enc` are an uncompressed P-384 point
   (leading byte `0x04`) that lies on the curve. An invalid point is a
   reject.
8. Applies the base cap on the encoded `ciphertext` length before decoding.
9. Computes `recipientKey` from its own public key and builds the §5.1 AAD.
10. Runs HPKE SetupBaseR with `enc`, the seed for `keyId` and the §5.1 `info`,
    then one Open with that AAD. Rejects on any failure. ML-KEM decapsulation
    does not signal a bad ciphertext on its own; a tampered ML-KEM ciphertext
    yields a different shared secret and fails here.
11. Applies steps 9 and 10 of the base decryption unchanged: the plaintext is
    parsed as a signed body under
    [`ink-signed-string-safety.md`](ink-signed-string-safety.md) and inner
    `from` MUST equal outer `from`. The recipient DID is mandatory and MUST
    equal inner `to`.

After decryption, intent handling is the base rule of Protocol §3.4: only the
`unsupported_intent` half runs on the decrypted inner envelope, and
`encryption_required` never applies to it.

## 6. Sender selection and downgrade

A sender that implements this profile decides per recipient:

- **(a) Valid advertisement.** If the recipient's card carries a valid
  advertisement for the suite, the sender MUST use the suite for every message
  it would send encrypted under Protocol §3.4. That is the protocol's
  confidential intents and any intent the sender encrypts by its own choice.
  The receiver still decides `unsupported_intent` before
  `encryption_required`, and a receiver MAY widen its confidential set as
  §3.4 allows; none of that changes here.
- **(b) Invalid advertisement.** If the advertisement for a known suite is
  invalid under §4.1, the sender MUST refuse rather than send under the base
  suite.
- **(c) Remembered advertisement.** Once a sender has seen a valid
  advertisement on a validly signed card, it SHOULD remember that per
  principal, together with the `keySetVersion` of that card. While it
  remembers:
  1. it refuses to send that principal a base encrypted envelope;
  2. it takes suite keys only from validly signed cards. An unsigned card
     neither clears the memory nor supplies a suite key;
  3. the memory is cleared only by a validly signed card that drops the suite
     and whose `keySetVersion` is greater than the remembered one. A card
     without `keySetVersion` counts as version 0 for this comparison;
  4. it MUST NOT encrypt to a suite key it has seen marked `retired` or
     `revoked` on a validly signed card of that principal.

  "Validly signed" means the full verifier algorithm of
  [`ink-agent-card-signature.md`](ink-agent-card-signature.md) §5, including
  the continuity and rollback rules of its §6 against any cached card.
- **(d) Binding.** The AAD binds the suite id, the `keyId` and the recipient
  key (through the `recipientKey` hash). The HPKE `info` binds the suite id a
  second time. Relabeling an envelope with another suite, key or recipient
  fails the tag.

A sender MUST NOT encrypt to a suite key taken from a card copy older than the
lifetime that card was served with; it refetches first.

A receiver flag that refuses base envelopes outright (a PQ-only receiver) is
out of scope for v1.

## 7. Rotation

To rotate, a receiver adds a new key with a new `keyId` as `active`, marks the
old key `retired` and re-signs the card. `keySetVersion` does not change;
it tracks the signing key set, not suite keys. The exception is dropping the
suite: an owner who removes the suite from its card MUST bump `keySetVersion`
in the same re-signed card, since a sender clears a remembered advertisement
only on a greater `keySetVersion` (§6 (c)). For a key-derived principal that
publishes a `rotationChain`, that means appending a link that commits the
unchanged signing set at the new version
([`ink-agent-card-signature.md`](ink-agent-card-signature.md) §4.1).

A receiver keeps a retired seed for the longest lifetime it allows a sender
to cache its card (the HTTP cache lifetime it serves the card with) plus 24
hours, then destroys it. When the card is served without a cache lifetime,
the lifetime is 24 hours. Envelopes encrypted to that key after that point no
longer open. A key marked `revoked` decrypts nothing from the moment it is
marked.

Suite key rotation is independent of `keys.encryption` rotation. Either may
rotate without the other.

## 8. Security considerations

**Confidentiality only.** The suite protects payload confidentiality. Request
signatures, body signatures and card signatures remain Ed25519, as does the
genesis key of a key-derived identity. Signatures are the subject of separate
hybrid signature work and this profile does not change them.

**No forward secrecy.** The recipient key is static, as in the base profile.
Compromise of a suite seed exposes every envelope encrypted to it that an
attacker recorded. Rotation (§7) limits the window but does not protect
traffic already captured.

**Downgrade before card-signature enforcement.** Until Phase C of
[`ink-agent-card-signature.md`](ink-agent-card-signature.md) §10 is enforced,
a first-contact card arrives over TLS and may be unsigned. An attacker able to
alter it can strip `suites` and push the sender onto the base suite. §6 (c)
closes this only for a sender that has already seen a signed advertisement.
§6 (c) is no stronger than the card-signature continuity check it relies on.

**Draft-standard risk.** MLKEM1024-P384 is specified in an Internet-Draft.
A revision may change the construction. §2 fixes how that is handled: a new
suite id, not a reinterpretation.

**Side channels.** ML-KEM-1024, P-384 ECDH and AES-GCM run on the platform:
native WebCrypto in TypeScript and the Go standard library in Go. The
TypeScript implementation also computes SHAKE256, SHA3-256 and the P-384
public point from the seed using JavaScript hash and curve code the package
already depends on, and it implements the combiner and HPKE key schedule
itself. These operations are checked against the Go standard library through
the conformance vectors.

## 9. Conformance

Three categories have [experimental fixtures](../conformance/experimental/README.md)
pending integration into the required corpus.

- `payload-encryption-pq`: the decrypt decision of §5.3. Accepted cases pin the
  exact decrypted plaintext; rejected cases cover tamper of every AAD-bound
  field, a wrong key, an unknown or revoked `keyId`, a wrong-length `enc`, an
  invalid P-384 point, `suite` with `ephemeralKey` or `nonce`, an unknown
  `suite` and the post-decrypt `from`/`to` bindings. Key-derivation cases pin
  seed to public key under §2.1.
- `suite-advertisement`: the §4.1 reading of a card's `suites` member. It pins
  that unknown suites are ignored, that each malformed case for a known suite
  makes the advertisement invalid and that the base card still validates
  either way. Each vector carries an explicit `now` input, so the validity
  window check does not depend on the clock.
- `suite-selection`: the §6 sender decision from a card and any remembered
  state. It pins use of the suite, refusal on an invalid advertisement and
  refusal of base after a remembered signed advertisement.

The vectors are generated with the Go standard library, using deterministic
randomness in tests, so the TypeScript implementation never generates the
vectors it is checked against.
