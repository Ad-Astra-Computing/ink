package ink

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"math"
	"strings"
)

// Self-authenticating Agent Card verifier (ink-agent-card-signature.md §5).
//
// This is an independent Go verifier at behavioral parity with the TypeScript
// reference in src/crypto/agent-card-signature.ts: it makes byte-for-byte the
// same accept/reject decisions with matching reason semantics on the same input.
// It reuses the repo's single crypto stack — JCS (Protocol §3.2, canonicalizeJSON),
// base64url no-padding (§3.3) and strict RFC 8032 Ed25519 via the same
// isStrongEd25519PublicKey gate the transport verifier uses — and introduces no
// second crypto path.
//
// VerifyAgentCardSignature is a PURE function of its inputs: the caller supplies
// any cached prior card and any resolved DID-document keys. The library never
// fetches and never manages a ratchet store; the typed result and its audit
// events are the only seam a consumer acts on. The card is a decoded
// map[string]interface{}, the same shape ValidateAgentCard consumes, so
// canonicalization covers every field.

const (
	// cardSignatureDomain is the domain-separation prefix for the card proof
	// (§3.2). Not version-keyed.
	cardSignatureDomain = "ink/agent-card\n"
	// cardRotationDomain is the domain-separation prefix for a rotation-chain
	// link (§4.1).
	cardRotationDomain = "ink/card-rotation\n"
	// legacyBootstrapKeyID is the literal keyId a legacy single-key card MUST use
	// (§3.3).
	legacyBootstrapKeyID = "bootstrap"
	// maxRotationChainLinks caps a rotation chain; a longer chain is rejected
	// (§4.1).
	maxRotationChainLinks = 32
)

type cardPrincipalKind int

const (
	kindKeyDerived cardPrincipalKind = iota
	kindDidWeb
	kindOther
)

// VerifyAgentCardSignature verifies a fetched Agent Card under §5 steps 2-4
// (proof, rooting, continuity) plus the unsigned-card ratchet of §7. It assumes
// the caller already ran the discovery fetch contract (§5 step 1); as a
// defensive backstop it re-checks that card["agentId"] equals the requested
// agentID.
//
// Pure: no I/O. The result's Authenticated/Rejected/Reason/AuditEvents is the
// whole seam a consumer acts on. It never panics out: a hostile card whose shape
// trips an internal invariant fails closed as invalid_card, and a present
// cardSignature is never demoted to unsigned (§3.4).
func VerifyAgentCardSignature(card map[string]interface{}, agentID string, options CardVerifyOptions) (result CardVerifyResult) {
	defer func() {
		if r := recover(); r != nil {
			result = rejectCard(ReasonInvalidCard)
		}
	}()

	if card == nil || agentID == "" {
		return rejectCard(ReasonInvalidCard)
	}
	// A member present but not the shape the schema declares is not absent.
	// Reading it as absent selects a weaker path, so fail closed here.
	if keysVal, present := card["keys"]; present {
		keys, ok := keysVal.(map[string]interface{})
		if !ok {
			return rejectCard(ReasonInvalidCard)
		}
		if signing, has := keys["signing"]; has {
			if _, isArray := signing.([]interface{}); !isArray {
				return rejectCard(ReasonInvalidCard)
			}
		}
	}
	if chain, present := card["rotationChain"]; present {
		if _, isArray := chain.([]interface{}); !isArray {
			return rejectCard(ReasonInvalidCard)
		}
	}
	// A present member of the wrong type is never treated as absent or as a
	// value. Without this the two implementations split on which reason they
	// give, because one tests truthiness and the other asserts a type.
	for _, name := range []string{"currentSigningKeyId", "publicKeyMultibase", "agentId"} {
		if value, present := card[name]; present {
			if _, isString := value.(string); !isString {
				return rejectCard(ReasonInvalidCard)
			}
		}
	}

	kind := cardPrincipalKindOf(agentID)
	cachedCard := options.CachedCard
	phaseC := options.PhaseCEnforced()

	// Unsigned path: the only cards this spec treats as unsigned are those with
	// no `cardSignature` at all (§3.4). A present-but-null member is not a card
	// signature; a present-but-malformed member fails closed rather than demoting.
	// The order below mirrors the reference: the signature member's SHAPE is
	// judged first, then identity, then whether the card is unsigned. A
	// malformed member is a malformed card whatever the agent id says, and an
	// unsigned card still has to be the card that was asked for.
	rawSig, sigPresent := card["cardSignature"]
	var sigMap map[string]interface{}
	if sigPresent {
		var ok bool
		sigMap, ok = rawSig.(map[string]interface{})
		if !ok {
			return rejectCard(ReasonInvalidCard)
		}
		// A wrong-typed keyId or signature is malformed too, and collapsing it
		// to the empty string would match an entry whose own keyId is missing.
		// Spec 3.4 makes both members a MUST, so absent is malformed rather
		// than a value to interpret. An absent keyId collapses to the empty
		// string here and matches an entry whose own keyId is empty, while the
		// reference sees undefined and matches nothing.
		for _, name := range []string{"keyId", "signature"} {
			value, present := sigMap[name]
			if !present {
				return rejectCard(ReasonInvalidCard)
			}
			if _, isString := value.(string); !isString {
				return rejectCard(ReasonInvalidCard)
			}
		}
	}

	// §5 step 1 backstop: identity binding.
	if cid, ok := card["agentId"].(string); !ok || cid != agentID {
		return rejectCard(ReasonIdentityMismatch)
	}

	// §3.4: the only unsigned card is one carrying no member at all.
	if !sigPresent {
		return verifyUnsignedCard(kind, cachedCard, phaseC)
	}

	keyID, _ := sigMap["keyId"].(string)
	signature, _ := sigMap["signature"].(string)

	// §6: when `cardSignature` is present, `keySetVersion` is a MUST. It is the
	// SOLE monotonic quantity the continuity rules compare, so a signed card that
	// omits it would silently skip the version-regression check. The schema keeps
	// it optional for backward-compat with unsigned cards; the enforcement is
	// verifier-side.
	if _, ok := cardNumber(card["keySetVersion"]); !ok {
		return rejectCard(ReasonMissingKeySetVersion)
	}

	// ── §5 step 2: proof ──
	proof := verifyCardProof(card, keyID, signature)
	if !proof.ok {
		return rejectCard(proof.reason)
	}

	// ── §5 step 3: rooting ──
	rooting := rootCardSigner(card, agentID, kind, proof.signerKey, cachedCard, options, phaseC)
	if rooting.rejected {
		return CardVerifyResult{Authenticated: false, Rejected: true, Reason: rooting.reason, AuditEvents: rooting.auditEvents}
	}

	// ── §5 step 4: continuity and rollback ──
	if cachedCard != nil {
		if rejected, reason := checkCardContinuity(card, cachedCard, proof.signerKey, rooting.verifiedLinks); rejected {
			events := append(append([]string{}, rooting.auditEvents...), "card.continuity_violation")
			return CardVerifyResult{Authenticated: false, Rejected: true, Reason: reason, AuditEvents: events}
		}
	}

	// ── §5 step 5: adopt ──
	return CardVerifyResult{Authenticated: true, Rejected: false, Reason: ReasonSignedAuthenticated, AuditEvents: rooting.auditEvents}
}

// verifyUnsignedCard handles the §7 ratchet, §8 first-contact and Phase C 1.0
// unsigned rules.
func verifyUnsignedCard(kind cardPrincipalKind, cachedCard map[string]interface{}, phaseC bool) CardVerifyResult {
	// Signature-stripping ratchet (§7): once a valid authenticated card has been
	// observed for a principal, any subsequent unsigned card is rejected forever.
	// The caller only caches authenticated cards, so a present cachedCard IS that
	// observation. Retain the cached card (the caller keeps it on a reject).
	if cachedCard != nil {
		return rejectCard(ReasonUnsignedAfterAuthenticated)
	}
	// First contact, no prior state.
	if phaseC {
		// Phase C: an unsigned card is rejected outright. A key-derived id
		// intrinsically carries its signing authority, so it is called out.
		if kind == kindKeyDerived {
			return rejectCard(ReasonUnsignedKeyDerived10)
		}
		return rejectCard(ReasonUnsigned10Profile)
	}
	// Phase A pre-1.0: an unsigned first-contact card still validates (§8).
	return CardVerifyResult{Authenticated: true, Rejected: false, Reason: ReasonUnsignedFirstContactAccept, AuditEvents: nil}
}

// ── §3.3 / §3.4: proof ──

type cardProofResult struct {
	ok        bool
	reason    CardVerifyReason
	signerKey []byte
}

func verifyCardProof(card map[string]interface{}, keyID, signature string) cardProofResult {
	signing, hasSigning, usable := cardSigningEntries(card)
	if hasSigning && !usable {
		return cardProofResult{reason: ReasonInvalidCard}
	}
	var signerKey []byte

	if hasSigning {
		// Key-set card (§3.3). Duplicate keyIds would make head-binding and signer
		// resolution ambiguous (§4.1); reject them.
		seen := make(map[string]bool, len(signing))
		for _, e := range signing {
			// A non-object entry, or a keyId that is not a string, is a
			// malformed card. Collapsing either to the empty string here makes
			// two malformed entries look like duplicates and makes the
			// reference, which compares the values, accept the same card.
			em, ok := e.(map[string]interface{})
			if !ok {
				return cardProofResult{reason: ReasonInvalidCard}
			}
			kid, ok := em["keyId"].(string)
			if !ok {
				return cardProofResult{reason: ReasonInvalidCard}
			}
			if seen[kid] {
				return cardProofResult{reason: ReasonDuplicateKeyID}
			}
			seen[kid] = true
		}
		currentID, ok := card["currentSigningKeyId"].(string)
		if !ok || currentID == "" {
			return cardProofResult{reason: ReasonMissingCurrentSigningKeyID}
		}
		entry := findSigningEntry(signing, keyID)
		if entry == nil {
			return cardProofResult{reason: ReasonSignerAbsentFromSigning}
		}
		// A card is a live statement re-signed on every update; a retired or
		// revoked signer contradicts that (§3.3). Active only.
		if status, _ := entry["status"].(string); status != "active" {
			return cardProofResult{reason: ReasonSignerNotActive}
		}
		// The active signer MUST be currentSigningKeyId, unconditionally (§3.3).
		if keyID != currentID {
			return cardProofResult{reason: ReasonSignerNotCurrent}
		}
		mb, _ := entry["publicKeyMultibase"].(string)
		key, err := DecodePublicKeyMultibase(mb)
		if err != nil {
			return cardProofResult{reason: ReasonInvalidKeyEncode}
		}
		signerKey = key
	} else {
		// Legacy single-key card (§3.3): keyId MUST be the literal `bootstrap` and
		// the verifying key is the top-level publicKeyMultibase.
		if keyID != legacyBootstrapKeyID {
			return cardProofResult{reason: ReasonLegacyBootstrapMismatch}
		}
		mb, _ := card["publicKeyMultibase"].(string)
		key, err := DecodePublicKeyMultibase(mb)
		if err != nil {
			return cardProofResult{reason: ReasonInvalidKeyEncode}
		}
		signerKey = key
	}

	if !verifyOverCardDomain(cardSignatureDomain, stripCardKey(card, "cardSignature"), signature, signerKey) {
		// An invalid signature REJECTS outright; never demote to unsigned (§3.4).
		return cardProofResult{reason: ReasonInvalidSignature}
	}
	return cardProofResult{ok: true, signerKey: signerKey}
}

// ── §4: rooting by principal kind ──

type rootCardResult struct {
	rejected    bool
	reason      CardVerifyReason
	auditEvents []string
	// verifiedLinks are every verified link genesis-to-head, each with the key
	// that ACTUALLY signed it: link 1's resolved root (the genesis key, or the
	// DID-document key it verified against) and every later link's resolved
	// prevKeyId key. A key that merely appears in some link's committed `signing`
	// set signed nothing and carries no authority. Empty when no chain was walked.
	verifiedLinks []verifiedLink
}

type verifiedLink struct {
	keySetVersion float64
	signer        []byte
	signing       []committedKey
}

func rootCardOk(auditEvents []string, verifiedLinks []verifiedLink) rootCardResult {
	return rootCardResult{rejected: false, reason: ReasonSignedAuthenticated, auditEvents: auditEvents, verifiedLinks: verifiedLinks}
}

func rootCardReject(reason CardVerifyReason, auditEvents []string) rootCardResult {
	return rootCardResult{rejected: true, reason: reason, auditEvents: auditEvents}
}

func rootCardSigner(card map[string]interface{}, agentID string, kind cardPrincipalKind, signerKey []byte, cachedCard map[string]interface{}, options CardVerifyOptions, phaseC bool) rootCardResult {
	chain, hasChain := rotationChainLinks(card)

	switch kind {
	case kindKeyDerived:
		genesis, err := extractPublicKeyFromAgentID(agentID)
		if err != nil {
			return rootCardReject(ReasonInvalidCard, nil)
		}
		if hasChain && len(chain) > 0 {
			return rootChainedCard(card, chain, [][]byte{genesis}, ReasonChainLinkInvalidSig)
		}
		// No chain: cardSignature key MUST be byte-equal to the genesis key (§4.1).
		if !bytesEqualCT(signerKey, genesis) {
			return rootCardReject(ReasonGenesisKeyMismatch, nil)
		}
		return rootCardOk(nil, nil)

	case kindDidWeb:
		unavailable, didKeys := normalizeDidResolution(options.DidVerificationKeys)
		if unavailable {
			// Resolver-unavailable rule (§4.2). Cold under Phase C fails closed;
			// otherwise (Phase C not enforced, or enforced but warm) continue under
			// signature-plus-continuity and record that the anchor was not checked.
			if phaseC && cachedCard == nil {
				return rootCardReject(ReasonDidwebResolverUnavail, nil)
			}
			return rootCardOk([]string{"card.anchor_unverified"}, nil)
		}
		// The cardSignature key MUST be anchored in the DID document (§4.2).
		if !anyBytesEqual(didKeys, signerKey) {
			return rootCardReject(ReasonDidwebSignerNotAnchored, nil)
		}
		if hasChain && len(chain) > 0 {
			// Link 1 re-roots on a DID-document key rather than a genesis key (§4.2).
			return rootChainedCard(card, chain, didKeys, ReasonDidwebSignerNotAnchored)
		}
		return rootCardOk(nil, nil)

	default:
		// Other principal kinds: §4 defines rooting for EXACTLY two principal kinds,
		// key-derived (§4.1) and did:web (§4.2). Anything else has no trust root. A
		// signed card whose proof verified against its own `keys.signing` is
		// otherwise self-asserting: the key set anchors nothing outside the card.
		// Such a card MUST be rejected with a dedicated reason, NOT accepted with no
		// anchor and NOT demoted to unsigned (§3.4).
		return rootCardReject(ReasonUnrootedPrincipal, nil)
	}
}

type committedKey struct {
	keyID  string
	key    []byte
	status string
}

// rootChainedCard walks a rotation chain genesis-to-head and binds the head to
// the card (§4.1 steps 2-3, reused verbatim for did:web §4.2). rootCandidates
// are the keys link 1's signer may be (the embedded genesis key, or the
// DID-document keys).
func rootChainedCard(card map[string]interface{}, chain []interface{}, rootCandidates [][]byte, link1FailureReason CardVerifyReason) rootCardResult {
	if len(chain) > maxRotationChainLinks {
		return rootCardReject(ReasonChainTooLong, nil)
	}

	var prevSet []committedKey
	var prevVersion float64
	// Each link with the key that actually verified its signature, collected
	// genesis-to-head. §6 continuity bridges through these signers, never through
	// committed-set members.
	verifiedLinks := []verifiedLink{}

	for i, raw := range chain {
		link, ok := raw.(map[string]interface{})
		if !ok {
			return rootCardReject(ReasonInvalidCard, nil)
		}
		signingRaw, ok := link["signing"].([]interface{})
		if !ok {
			return rootCardReject(ReasonInvalidCard, nil)
		}

		// Decode the complete committed signing set at this link.
		committed, err := decodeCommittedSet(signingRaw)
		if err != nil {
			if errors.Is(err, errMalformedCommittedEntry) {
				return rootCardReject(ReasonInvalidCard, nil)
			}
			return rootCardReject(ReasonInvalidKeyEncode, nil)
		}
		seen := make(map[string]bool, len(committed))
		for _, e := range committed {
			if seen[e.keyID] {
				return rootCardReject(ReasonChainDuplicateKeyID, nil)
			}
			seen[e.keyID] = true
		}

		version, ok := cardNumber(link["keySetVersion"])
		if !ok {
			return rootCardReject(ReasonInvalidCard, nil)
		}
		// keySetVersion strictly increasing and contiguous across CONSECUTIVE links;
		// the first link may commit any version (§4.1).
		if i > 0 && version != prevVersion+1 {
			return rootCardReject(ReasonChainNoncontiguous, nil)
		}

		// §4.1 preimage: JCS of the WHOLE link with `signature` removed and
		// nothing else stripped, the same house rule §3.2 sets for the card.
		// Reconstructing from a named-field subset would leave any other member
		// uncovered and freely mutable under a still-valid signature, and would
		// silently exclude the `algorithm` member §4.1 reserves for a later
		// additive minor.
		unsignedLink := stripCardKey(link, "signature")
		sigStr, _ := link["signature"].(string)

		if i == 0 {
			// Link 1's signer must be a root candidate (§4.1 / §4.2). Its signature
			// verifying under a candidate key IS the byte-equality to that root.
			var rootedKey []byte
			for _, cand := range rootCandidates {
				if verifyOverCardDomain(cardRotationDomain, unsignedLink, sigStr, cand) {
					rootedKey = cand
					break
				}
			}
			if rootedKey == nil {
				return rootCardReject(link1FailureReason, nil)
			}
			verifiedLinks = append(verifiedLinks, verifiedLink{keySetVersion: version, signer: rootedKey, signing: committed})
		} else {
			// Link-signer rule (§4.1): the signer named by prevKeyId MUST appear in
			// the prior link's committed set with status active.
			prevKeyID, _ := link["prevKeyId"].(string)
			signerEntry := findCommitted(prevSet, prevKeyID)
			if signerEntry == nil || signerEntry.status != "active" {
				return rootCardReject(ReasonChainLinkSignerNotActive, nil)
			}
			if !verifyOverCardDomain(cardRotationDomain, unsignedLink, sigStr, signerEntry.key) {
				return rootCardReject(ReasonChainLinkInvalidSig, nil)
			}
			// This link's verified signer is the prevKeyId key resolved (and now
			// signature-verified) from the PRIOR link's committed set.
			verifiedLinks = append(verifiedLinks, verifiedLink{keySetVersion: version, signer: signerEntry.key, signing: committed})
		}

		prevSet = committed
		prevVersion = version
	}

	// Head-binding (§4.1 step 3). Both must hold.
	// (a) head link keySetVersion EQUALS the card's top-level keySetVersion.
	cardVersion, _ := cardNumber(card["keySetVersion"])
	if cardVersion != prevVersion {
		return rootCardReject(ReasonHeadVersionMismatch, nil)
	}
	// (b) head signing set CORRESPONDS EXACTLY to the card's keys.signing, keyed
	// by keyId, with byte-equal decoded keys (§3.5) and equal status.
	cardSigning, _, _ := cardSigningEntries(card)
	if len(prevSet) != len(cardSigning) {
		return rootCardReject(ReasonHeadSetMismatch, nil)
	}
	for _, he := range prevSet {
		ce := findSigningEntry(cardSigning, he.keyID)
		if ce == nil {
			return rootCardReject(ReasonHeadSetMismatch, nil)
		}
		mb, _ := ce["publicKeyMultibase"].(string)
		ck, err := DecodePublicKeyMultibase(mb)
		if err != nil {
			return rootCardReject(ReasonInvalidKeyEncode, nil)
		}
		cstatus, _ := ce["status"].(string)
		if !bytesEqualCT(ck, he.key) || cstatus != he.status {
			return rootCardReject(ReasonHeadSetMismatch, nil)
		}
	}

	return rootCardOk(nil, verifiedLinks)
}

// ── §6: continuity and rollback ──

func checkCardContinuity(card, cachedCard map[string]interface{}, cardSignerKey []byte, verifiedLinks []verifiedLink) (bool, CardVerifyReason) {
	// Reject a new card whose keySetVersion is lower than the cached one (§6).
	cardVer, okCard := cardNumber(card["keySetVersion"])
	cachedVer, okCached := cardNumber(cachedCard["keySetVersion"])
	if okCard && okCached && cardVer < cachedVer {
		return true, ReasonContinuityVersionReg
	}

	// Reject a new card whose signing key is not reachable from the cached card's
	// non-revoked signing set, directly OR through the rotation-chain links that
	// connect the cached set to the new head (§6).
	cachedSet := signingSetOf(cachedCard)
	anchors := [][]byte{}
	for _, e := range cachedSet {
		if e.status != "revoked" && e.key != nil {
			anchors = append(anchors, e.key)
		}
	}
	// No non-revoked cached key means nothing can authorize the new card.
	if len(anchors) == 0 {
		return true, ReasonContinuityUnreachableKey
	}

	// keySetVersion names one key set. A second, different set at the cached
	// version, whether on the card or on a chain link, is equivocation: the chain
	// it sits on forked from the history the cache already authenticated.
	if okCached {
		if okCard && cardVer == cachedVer && !sameSigningSet(signingSetOf(card), cachedSet) {
			return true, ReasonContinuityUnreachableKey
		}
		for _, link := range verifiedLinks {
			if link.keySetVersion == cachedVer && !sameSigningSet(committedAsSet(link.signing), cachedSet) {
				return true, ReasonContinuityUnreachableKey
			}
		}
	}

	// Only links newer than the cache connect it to the new head, so the first
	// of them must be signed by a key the cache still holds non-revoked. An older
	// link's signer may since have been revoked. A cache with no keySetVersion
	// places no link, so the whole chain counts as newer.
	for _, link := range verifiedLinks {
		if okCached && link.keySetVersion <= cachedVer {
			continue
		}
		if anyBytesEqual(anchors, link.signer) {
			return false, ReasonSignedAuthenticated
		}
		break
	}
	// Directly: the card's own signer is a key the cache still holds non-revoked.
	if anyBytesEqual(anchors, cardSignerKey) {
		return false, ReasonSignedAuthenticated
	}
	return true, ReasonContinuityUnreachableKey
}

// signingSetEntry is one entry of a card's signing set, with its key decoded or
// nil when it does not decode. keyID and status are empty when the member is not
// a string.
type signingSetEntry struct {
	keyID    string
	keyIDOk  bool
	key      []byte
	status   string
	statusOk bool
}

// signingSetOf returns the signing set a card commits. A legacy single-key card
// commits its top-level key under the `bootstrap` keyId (§3.3); a `keys.signing`
// that is present but not an array commits nothing.
func signingSetOf(card map[string]interface{}) []signingSetEntry {
	signing, present, usable := cardSigningEntries(card)
	if !present {
		return []signingSetEntry{{keyID: legacyBootstrapKeyID, keyIDOk: true, key: tryDecodeKey(card["publicKeyMultibase"]), status: "active", statusOk: true}}
	}
	if !usable {
		return nil
	}
	out := make([]signingSetEntry, 0, len(signing))
	for _, e := range signing {
		em, ok := e.(map[string]interface{})
		if !ok {
			out = append(out, signingSetEntry{})
			continue
		}
		kid, kidOk := em["keyId"].(string)
		status, statusOk := em["status"].(string)
		out = append(out, signingSetEntry{keyID: kid, keyIDOk: kidOk, key: tryDecodeKey(em["publicKeyMultibase"]), status: status, statusOk: statusOk})
	}
	return out
}

func committedAsSet(set []committedKey) []signingSetEntry {
	out := make([]signingSetEntry, 0, len(set))
	for _, e := range set {
		out = append(out, signingSetEntry{keyID: e.keyID, keyIDOk: true, key: e.key, status: e.status, statusOk: true})
	}
	return out
}

func tryDecodeKey(v interface{}) []byte {
	mb, ok := v.(string)
	if !ok {
		return nil
	}
	key, err := DecodePublicKeyMultibase(mb)
	if err != nil {
		return nil
	}
	return key
}

// sameSigningSet reports whether each entry of either set has a counterpart in
// the other with the same keyId, byte-equal decoded key and equal status. An
// entry that does not decode matches nothing.
func sameSigningSet(a, b []signingSetEntry) bool {
	if len(a) != len(b) {
		return false
	}
	return signingSetCovered(a, b) && signingSetCovered(b, a)
}

func signingSetCovered(from, into []signingSetEntry) bool {
	for _, x := range from {
		found := false
		for _, y := range into {
			if x.keyIDOk && y.keyIDOk && x.keyID == y.keyID &&
				x.key != nil && y.key != nil && bytesEqualCT(x.key, y.key) &&
				x.statusOk && y.statusOk && x.status == y.status {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// ── Low-level primitives ──

// verifyOverCardDomain verifies an Ed25519 signature over domain + JCS(obj) under
// RFC 8032 strict, the single verify primitive both the card proof and every
// rotation link route through. It applies the same canonicalize-bounds and size
// caps the reference jcsCanonicalize enforces, and the same isStrongEd25519PublicKey
// gate the transport verifier uses (zip215:false parity). Returns false, never
// panics, for a malformed signature, an over-cap canonicalization or a bad key.
func verifyOverCardDomain(domain string, obj map[string]interface{}, signature string, publicKey []byte) bool {
	if !signatureRe.MatchString(signature) {
		return false
	}
	if !isWithinCanonicalizeBounds(obj) {
		return false
	}
	canonical, err := canonicalizeJSON(obj)
	if err != nil {
		return false
	}
	if utf16Len(canonical) > maxCanonicalBodyBytes {
		return false
	}
	prefixed := domain + canonical
	sig, err := base64.RawURLEncoding.DecodeString(signature)
	if err != nil {
		return false
	}
	if len(publicKey) != ed25519.PublicKeySize || !isStrongEd25519PublicKey(publicKey) {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(publicKey), []byte(prefixed), sig)
}

// stripCardKey returns a shallow copy of the card map with the named key removed.
func stripCardKey(card map[string]interface{}, key string) map[string]interface{} {
	out := make(map[string]interface{}, len(card))
	for k, v := range card {
		if k == key {
			continue
		}
		out[k] = v
	}
	return out
}

// cardSigningEntries returns card.keys.signing as a raw slice, matching the
// reference `card.keys?.signing`: a missing keys object or a non-array signing
// member yields the legacy (no-signing-set) path.
// cardSigningEntries reports the key set, whether one is present, and whether it
// is usable. Present but unusable must not read as absent: that demotes the card
// to the legacy single-key path and stops consulting the set that revoked a key.
func cardSigningEntries(card map[string]interface{}) (entries []interface{}, present bool, usable bool) {
	keys, ok := card["keys"].(map[string]interface{})
	if !ok {
		return nil, false, true
	}
	signingVal, ok := keys["signing"]
	if !ok {
		return nil, false, true
	}
	signing, ok := signingVal.([]interface{})
	if !ok {
		return nil, true, false
	}
	return signing, true, true
}

func rotationChainLinks(card map[string]interface{}) ([]interface{}, bool) {
	chain, ok := card["rotationChain"].([]interface{})
	return chain, ok
}

func findSigningEntry(signing []interface{}, keyID string) map[string]interface{} {
	for _, e := range signing {
		em, ok := e.(map[string]interface{})
		if !ok {
			continue
		}
		if kid, _ := em["keyId"].(string); kid == keyID {
			return em
		}
	}
	return nil
}

func findCommitted(set []committedKey, keyID string) *committedKey {
	for i := range set {
		if set[i].keyID == keyID {
			return &set[i]
		}
	}
	return nil
}

// decodeCommittedSet decodes a link's committed signing set. A non-object entry
// or a public key that is not a 0xed01 Ed25519 multibase yields an error, which
// the caller maps to invalid_key_encoding, matching the reference decode-throw.
// errMalformedCommittedEntry separates a malformed entry from a key that failed
// to decode. Collapsing a non-string keyId to the empty string would call two
// of them duplicates, where the reference keeps them distinct.
var errMalformedCommittedEntry = errors.New("rotation link signing entry is malformed")

func decodeCommittedSet(signing []interface{}) ([]committedKey, error) {
	out := make([]committedKey, 0, len(signing))
	for _, e := range signing {
		em, ok := e.(map[string]interface{})
		if !ok {
			return nil, errors.New("rotation link signing entry is not an object")
		}
		kid, ok := em["keyId"].(string)
		if !ok {
			return nil, errMalformedCommittedEntry
		}
		mb, _ := em["publicKeyMultibase"].(string)
		key, err := DecodePublicKeyMultibase(mb)
		if err != nil {
			return nil, err
		}
		status, _ := em["status"].(string)
		out = append(out, committedKey{keyID: kid, key: key, status: status})
	}
	return out, nil
}

// cardNumber reads a JSON number that may arrive as float64 (the wire form) or a
// native Go integer (an in-memory caller), returning its float64 value and
// whether it was numeric. A non-finite or non-integer value is not a valid
// keySetVersion, matching the JCS-safe-integer profile the rest of the stack
// enforces.
func cardNumber(v interface{}) (float64, bool) {
	var f float64
	switch n := v.(type) {
	case float64:
		f = n
	case int:
		f = float64(n)
	case int64:
		f = float64(n)
	case int32:
		f = float64(n)
	default:
		return 0, false
	}
	if math.IsInf(f, 0) || math.IsNaN(f) {
		return 0, false
	}
	return f, true
}

func cardPrincipalKindOf(agentID string) cardPrincipalKind {
	for _, p := range agentIDKeyPrefixes {
		if strings.HasPrefix(agentID, p) {
			return kindKeyDerived
		}
	}
	if strings.HasPrefix(agentID, "did:web:") {
		return kindDidWeb
	}
	return kindOther
}

// extractPublicKeyFromAgentID decodes the embedded Ed25519 key from a key-derived
// agentId (tulpa:/ink:), mirroring the reference extractPublicKeyFromAgentId.
func extractPublicKeyFromAgentID(agentID string) ([]byte, error) {
	if n := utf16Len(agentID); n == 0 || n > 512 {
		return nil, errors.New("invalid agent ID")
	}
	for _, p := range agentIDKeyPrefixes {
		if strings.HasPrefix(agentID, p) {
			return DecodePublicKeyMultibase(agentID[len(p):])
		}
	}
	return nil, errors.New("invalid agent ID format")
}

// normalizeDidResolution mirrors the reference: a nil pointer or an explicit
// "unavailable" status is unavailable; otherwise the multibase verification keys
// are decoded, skipping any that are not a 0xed01 Ed25519 key.
func normalizeDidResolution(r *DidResolution) (unavailable bool, keys [][]byte) {
	if r == nil || r.Status == DidUnavailable {
		return true, nil
	}
	out := make([][]byte, 0, len(r.VerificationKeys))
	for _, s := range r.VerificationKeys {
		if k, err := DecodePublicKeyMultibase(s); err == nil {
			out = append(out, k)
		}
	}
	return false, out
}

func anyBytesEqual(set [][]byte, target []byte) bool {
	for _, k := range set {
		if bytesEqualCT(k, target) {
			return true
		}
	}
	return false
}

// bytesEqualCT is a length-checked constant-time byte comparison of two keys.
func bytesEqualCT(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var diff byte
	for i := range a {
		diff |= a[i] ^ b[i]
	}
	return diff == 0
}

func rejectCard(reason CardVerifyReason) CardVerifyResult {
	return CardVerifyResult{Authenticated: false, Rejected: true, Reason: reason, AuditEvents: nil}
}
