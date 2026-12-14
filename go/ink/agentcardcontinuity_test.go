package ink

import "testing"

// Continuity through the links newer than the cache (ink-agent-card-signature.md
// §6). Ports the matching block of test/agent-card-signature.test.ts. Genuine
// history: v1 genesis commits k1, v2 k1 retires itself and adds k2, v3 k2 is
// revoked and k3 added.

type continuityKeys struct {
	g, k1, k2, k3, k4, x kp
}

func continuityFixture(t *testing.T) continuityKeys {
	return continuityKeys{
		g:  fixedKeypair(t, 1),
		k1: fixedKeypair(t, 2),
		k2: fixedKeypair(t, 3),
		x:  fixedKeypair(t, 4),
		k3: fixedKeypair(t, 5),
		k4: fixedKeypair(t, 7),
	}
}

func entries(es ...map[string]interface{}) []interface{} {
	out := make([]interface{}, 0, len(es))
	for _, e := range es {
		out = append(out, e)
	}
	return out
}

func continuityCard(t *testing.T, k continuityKeys, signing []map[string]interface{}, version int, chain []interface{}, keyID string, signer kp) map[string]interface{} {
	t.Helper()
	card := baseCard(deriveAgentID(k.g), k.g.multibase)
	card["keys"] = keySet(signing...)
	card["currentSigningKeyId"] = keyID
	card["keySetVersion"] = version
	card["updatedAt"] = testUpdatedAt
	if chain != nil {
		card["rotationChain"] = chain
	}
	return attachCardSignature(t, card, keyID, signer.priv)
}

type continuityHistory struct {
	v3Set      []map[string]interface{}
	l1, l2, l3 map[string]interface{}
	cached     map[string]interface{}
}

func genuineHistory(t *testing.T, k continuityKeys) continuityHistory {
	t.Helper()
	v3Set := []map[string]interface{}{signingEntry("k1", k.k1, "retired"), signingEntry("k2", k.k2, "revoked"), signingEntry("k3", k.k3, "active")}
	l1 := signedLink(t, 1, entries(signingEntry("k1", k.k1, "active")), "g", k.g.priv)
	l2 := signedLink(t, 2, entries(signingEntry("k1", k.k1, "retired"), signingEntry("k2", k.k2, "active")), "k1", k.k1.priv)
	l3 := signedLink(t, 3, entries(v3Set...), "k2", k.k2.priv)
	cached := continuityCard(t, k, v3Set, 3, []interface{}{l1, l2, l3}, "k3", k.k3)
	return continuityHistory{v3Set: v3Set, l1: l1, l2: l2, l3: l3, cached: cached}
}

func verifyWarm(t *testing.T, k continuityKeys, card, cached map[string]interface{}) CardVerifyResult {
	t.Helper()
	return VerifyAgentCardSignature(mustWire(t, card), deriveAgentID(k.g), CardVerifyOptions{Profile: Profile10, CachedCard: mustWire(t, cached)})
}

func expectContinuityReject(t *testing.T, res CardVerifyResult) {
	t.Helper()
	expectReject(t, res, ReasonContinuityUnreachableKey)
	if !containsEvent(res.AuditEvents, "card.continuity_violation") {
		t.Fatalf("expected card.continuity_violation, got %v", res.AuditEvents)
	}
}

func TestCardContinuity_ForkBelowCachedVersionReject(t *testing.T) {
	k := continuityFixture(t)
	h := genuineHistory(t, k)
	f3 := signedLink(t, 3, entries(signingEntry("x", k.x, "active")), "k2", k.k2.priv)
	f4 := signedLink(t, 4, entries(signingEntry("x", k.x, "active")), "x", k.x.priv)
	forged := continuityCard(t, k, []map[string]interface{}{signingEntry("x", k.x, "active")}, 4, []interface{}{h.l1, h.l2, f3, f4}, "x", k.x)
	expectContinuityReject(t, verifyWarm(t, k, forged, h.cached))
}

func TestCardContinuity_LinkAtCachedVersionDisagreesReject(t *testing.T) {
	k := continuityFixture(t)
	h := genuineHistory(t, k)
	// The forged v3 marks the retired k1 active, so k1 can sign v4 and the card.
	f3 := signedLink(t, 3, entries(signingEntry("k1", k.k1, "active"), signingEntry("x", k.x, "active")), "k2", k.k2.priv)
	f4 := signedLink(t, 4, entries(signingEntry("k1", k.k1, "active")), "k1", k.k1.priv)
	forged := continuityCard(t, k, []map[string]interface{}{signingEntry("k1", k.k1, "active")}, 4, []interface{}{h.l1, h.l2, f3, f4}, "k1", k.k1)
	expectContinuityReject(t, verifyWarm(t, k, forged, h.cached))
}

func TestCardContinuity_ForkAgainstUnversionedCacheReject(t *testing.T) {
	k := continuityFixture(t)
	h := genuineHistory(t, k)
	cached := baseCard(deriveAgentID(k.g), k.g.multibase)
	cached["keys"] = keySet(h.v3Set...)
	cached["currentSigningKeyId"] = "k3"
	f3 := signedLink(t, 3, entries(signingEntry("x", k.x, "active")), "k2", k.k2.priv)
	forged := continuityCard(t, k, []map[string]interface{}{signingEntry("x", k.x, "active")}, 3, []interface{}{h.l1, h.l2, f3}, "x", k.x)
	expectContinuityReject(t, verifyWarm(t, k, forged, cached))
}

func TestCardContinuity_DifferentSetAtCachedVersionReject(t *testing.T) {
	k := continuityFixture(t)
	cached := continuityCard(t, k, []map[string]interface{}{signingEntry("g1", k.g, "active")}, 1, nil, "g1", k.g)
	variants := [][]map[string]interface{}{
		{signingEntry("g1", k.g, "active"), signingEntry("h1", k.k3, "active")},
		{signingEntry("g1", k.g, "active"), signingEntry("h1", k.k3, "revoked")},
	}
	for _, signing := range variants {
		card := continuityCard(t, k, signing, 1, nil, "g1", k.g)
		expectContinuityReject(t, verifyWarm(t, k, card, cached))
	}
}

func TestCardContinuity_SameVersionUnrevokeOrKeySwapReject(t *testing.T) {
	k := continuityFixture(t)
	cached := continuityCard(t, k, []map[string]interface{}{signingEntry("g1", k.g, "active"), signingEntry("h1", k.k3, "revoked")}, 1, nil, "g1", k.g)
	for _, second := range []map[string]interface{}{signingEntry("h1", k.k3, "active"), signingEntry("h1", k.x, "revoked")} {
		card := continuityCard(t, k, []map[string]interface{}{signingEntry("g1", k.g, "active"), second}, 1, nil, "g1", k.g)
		expectContinuityReject(t, verifyWarm(t, k, card, cached))
	}
}

func TestCardContinuity_NoActiveAnchorReject(t *testing.T) {
	k := continuityFixture(t)
	card := continuityCard(t, k, []map[string]interface{}{signingEntry("g1", k.g, "active")}, 2, nil, "g1", k.g)
	for _, signing := range [][]map[string]interface{}{{signingEntry("g1", k.g, "revoked")}, {signingEntry("g1", k.g, "retired")}, {}} {
		cached := baseCard(deriveAgentID(k.g), k.g.multibase)
		cached["keys"] = keySet(signing...)
		cached["keySetVersion"] = 1
		expectContinuityReject(t, verifyWarm(t, k, card, cached))
	}
}

func TestCardContinuity_RetiredDirectSignerReject(t *testing.T) {
	// A warm did:web verifier whose resolver is unreachable walks no chain, so
	// only the direct path applies, and a retired key does not anchor it.
	a := fixedKeypair(t, 2)
	d := fixedKeypair(t, 6)
	agentID := "did:web:example.com"
	cached := baseCard(agentID, d.multibase)
	cached["keys"] = keySet(signingEntry("d0", a, "retired"), signingEntry("d1", d, "active"))
	cached["currentSigningKeyId"] = "d1"
	cached["keySetVersion"] = 1
	card := baseCard(agentID, d.multibase)
	card["keys"] = keySet(signingEntry("d0", a, "active"))
	card["currentSigningKeyId"] = "d0"
	card["keySetVersion"] = 2
	card["updatedAt"] = testUpdatedAt
	signed := attachCardSignature(t, card, "d0", a.priv)
	res := VerifyAgentCardSignature(mustWire(t, signed), agentID, CardVerifyOptions{
		Profile:             Profile10,
		CachedCard:          mustWire(t, cached),
		DidVerificationKeys: &DidResolution{Status: DidUnavailable},
	})
	expectContinuityReject(t, res)
}

func TestCardContinuity_RetiredChainSignerReject(t *testing.T) {
	// The cache holds the genesis key retired; a compressed chain above the cache
	// is signed by genesis and so has no active cached key behind it.
	k := continuityFixture(t)
	cached := baseCard(deriveAgentID(k.g), k.g.multibase)
	cached["keys"] = keySet(signingEntry("g1", k.g, "retired"), signingEntry("k3", k.k3, "active"))
	cached["currentSigningKeyId"] = "k3"
	cached["keySetVersion"] = 3
	v5Set := []map[string]interface{}{signingEntry("k4", k.k4, "active")}
	root := signedLink(t, 5, entries(v5Set...), "g", k.g.priv)
	card := continuityCard(t, k, v5Set, 5, []interface{}{root}, "k4", k.k4)
	expectContinuityReject(t, verifyWarm(t, k, card, cached))
}

func TestCardContinuity_ColdAndSameVersionMetadataUpdateAccept(t *testing.T) {
	k := continuityFixture(t)
	h := genuineHistory(t, k)
	cold := VerifyAgentCardSignature(mustWire(t, h.cached), deriveAgentID(k.g), CardVerifyOptions{Profile: Profile10})
	expectAccept(t, cold, ReasonSignedAuthenticated)

	card := baseCard(deriveAgentID(k.g), k.g.multibase)
	card["keys"] = keySet(h.v3Set...)
	card["currentSigningKeyId"] = "k3"
	card["keySetVersion"] = 3
	card["updatedAt"] = "2026-08-01T00:00:00Z"
	card["rotationChain"] = []interface{}{h.l1, h.l2, h.l3}
	card["displayName"] = "Renamed"
	updated := attachCardSignature(t, card, "k3", k.k3.priv)
	expectAccept(t, verifyWarm(t, k, updated, h.cached), ReasonSignedAuthenticated)
}

func TestCardContinuity_RetireThenAddPastCacheAccept(t *testing.T) {
	k := continuityFixture(t)
	h := genuineHistory(t, k)
	v4Set := []map[string]interface{}{h.v3Set[0], h.v3Set[1], signingEntry("k3", k.k3, "retired"), signingEntry("k4", k.k4, "active")}
	l4 := signedLink(t, 4, entries(v4Set...), "k3", k.k3.priv)
	card := continuityCard(t, k, v4Set, 4, []interface{}{h.l1, h.l2, h.l3, l4}, "k4", k.k4)
	expectAccept(t, verifyWarm(t, k, card, h.cached), ReasonSignedAuthenticated)
}

func TestCardContinuity_SeveralRotationsPastCacheAccept(t *testing.T) {
	k := continuityFixture(t)
	h := genuineHistory(t, k)
	cached := continuityCard(t, k, []map[string]interface{}{signingEntry("k1", k.k1, "retired"), signingEntry("k2", k.k2, "active")}, 2, []interface{}{h.l1, h.l2}, "k2", k.k2)
	v4Set := []map[string]interface{}{signingEntry("k3", k.k3, "retired"), signingEntry("k4", k.k4, "active")}
	l4 := signedLink(t, 4, entries(v4Set...), "k3", k.k3.priv)
	v5Set := []map[string]interface{}{signingEntry("k4", k.k4, "retired"), signingEntry("x", k.x, "active")}
	l5 := signedLink(t, 5, entries(v5Set...), "k4", k.k4.priv)
	card := continuityCard(t, k, v5Set, 5, []interface{}{h.l1, h.l2, h.l3, l4, l5}, "x", k.x)
	expectAccept(t, verifyWarm(t, k, card, cached), ReasonSignedAuthenticated)
}

func TestCardContinuity_CompressedChainSignedByCachedKeyAccept(t *testing.T) {
	k := continuityFixture(t)
	h := genuineHistory(t, k)
	v6Set := []map[string]interface{}{signingEntry("k3", k.k3, "active"), signingEntry("k4", k.k4, "active")}
	root := signedLink(t, 6, entries(v6Set...), "g", k.g.priv)
	card := continuityCard(t, k, v6Set, 6, []interface{}{root}, "k3", k.k3)
	expectAccept(t, verifyWarm(t, k, card, h.cached), ReasonSignedAuthenticated)
}

func TestCardContinuity_LegacyCachedCardAnchorsOnTopLevelKey(t *testing.T) {
	k := continuityFixture(t)
	legacy := baseCard(deriveAgentID(k.g), k.g.multibase)
	legacy["keySetVersion"] = 1
	legacy["updatedAt"] = testUpdatedAt
	cached := attachCardSignature(t, legacy, legacyBootstrapKeyID, k.g.priv)
	expectAccept(t, verifyWarm(t, k, cached, cached), ReasonSignedAuthenticated)

	keyed := continuityCard(t, k, []map[string]interface{}{signingEntry("g1", k.g, "active")}, 2, nil, "g1", k.g)
	expectAccept(t, verifyWarm(t, k, keyed, cached), ReasonSignedAuthenticated)

	sameVersion := continuityCard(t, k, []map[string]interface{}{signingEntry("g1", k.g, "active")}, 1, nil, "g1", k.g)
	expectContinuityReject(t, verifyWarm(t, k, sameVersion, cached))
}
