import { afterEach, describe, it, expect, vi } from "vitest";
import {
  MAX_FUTURE_TIMESTAMP_MS,
  MAX_TIMESTAMP_AGE_MS,
  buildAuthHeader,
  encodePublicKeyMultibase,
  generateKeypair,
  signInkMessage,
  verifyInkAuth,
} from "@adastracomputing/ink";
import { InMemoryNonceStore, NonceStoreClockBehindError, NonceStoreFullError } from "../src/nonce-store.js";

const RETENTION_MS = MAX_TIMESTAMP_AGE_MS + MAX_FUTURE_TIMESTAMP_MS;

function clocked(capacity: number) {
  const clock = { t: 1_700_000_000_000 };
  const store = new InMemoryNonceStore({ capacity, now: () => clock.t });
  return { store, clock };
}

describe("InMemoryNonceStore", () => {
  it("records a nonce once and reports the second use", () => {
    const { store } = clocked(64);
    expect(store.addIfAbsent("n1")).toBe(true);
    expect(store.addIfAbsent("n1")).toBe(false);
    expect(store.has("n1")).toBe(true);
    store.add("n1");
    expect(store.size).toBe(1);
  });

  it("keeps a live nonce through a flood and rejects its replay", () => {
    const { store, clock } = clocked(64);
    expect(store.addIfAbsent("victim-nonce-000000")).toBe(true);
    for (let i = 0; i < 64; i++) {
      clock.t += 1000;
      try {
        store.addIfAbsent(`attacker-nonce-${i}`);
      } catch {
        // a full store refusing the flood is the expected outcome
      }
    }
    expect(store.addIfAbsent("victim-nonce-000000")).toBe(false);
    expect(store.has("victim-nonce-000000")).toBe(true);
  });

  it("fails closed when every slot is still live", () => {
    const { store } = clocked(64);
    for (let i = 0; i < 64; i++) expect(store.addIfAbsent(`live-${i}`)).toBe(true);
    expect(() => store.addIfAbsent("one-more")).toThrow(NonceStoreFullError);
    expect(() => store.add("one-more")).toThrow(NonceStoreFullError);
    expect(store.size).toBe(64);
    expect(store.addIfAbsent("live-0")).toBe(false);
  });

  it("evicts expired entries and reuses their slots", () => {
    const { store, clock } = clocked(64);
    for (let i = 0; i < 64; i++) store.addIfAbsent(`old-${i}`);
    clock.t += RETENTION_MS;
    expect(() => store.addIfAbsent("too-early")).toThrow(NonceStoreFullError);
    expect(store.has("old-0")).toBe(true);
    clock.t += 1;
    for (let i = 0; i < 64; i++) expect(store.addIfAbsent(`new-${i}`)).toBe(true);
    expect(store.size).toBe(64);
    expect(store.has("old-0")).toBe(false);
    expect(store.addIfAbsent("new-0")).toBe(false);
  });

  it("applies the capacity floor and defaults to the wall clock", () => {
    const store = new InMemoryNonceStore({ capacity: 1 });
    for (let i = 0; i < 64; i++) expect(store.addIfAbsent(`n-${i}`)).toBe(true);
    expect(() => store.addIfAbsent("n-64")).toThrow(NonceStoreFullError);
  });

  it("keeps a recorded nonce and refuses new ones when the clock steps back", () => {
    const { store, clock } = clocked(64);
    const start = clock.t;
    expect(store.addIfAbsent("recorded")).toBe(true);
    clock.t = start - 10 * 60 * 1000;
    expect(store.addIfAbsent("recorded")).toBe(false);
    expect(() => store.addIfAbsent("fresh")).toThrow(NonceStoreClockBehindError);
    clock.t = start;
    expect(store.addIfAbsent("fresh")).toBe(true);
  });

  it("refuses to re-admit an evicted nonce after the clock steps back", () => {
    const { store, clock } = clocked(64);
    const start = clock.t;
    expect(store.addIfAbsent("recorded")).toBe(true);
    clock.t = start + RETENTION_MS + 1;
    expect(store.has("recorded")).toBe(false);
    clock.t = start;
    expect(() => store.addIfAbsent("recorded")).toThrow(NonceStoreClockBehindError);
    expect(() => store.add("recorded")).toThrow(NonceStoreClockBehindError);
  });
});

describe("InMemoryNonceStore behind verifyInkAuth", () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it("holds a nonce through the inclusive end of the freshness window", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    const start = 1_780_000_000_000;
    vi.setSystemTime(start);
    const kp = await generateKeypair();
    const from = `did:key:${encodePublicKeyMultibase(kp.publicKey)}`;
    const recipient = "did:web:receiver.example";
    const store = new InMemoryNonceStore({ capacity: 64 });
    const keys = [{ publicKey: kp.publicKey, status: "active" as const }];

    async function request(ts: number, nonce: string) {
      const body = { from, timestamp: new Date(ts).toISOString(), nonce, intent: "ping" };
      const sig = await signInkMessage(
        { method: "POST", path: "/ink/v1/inbound", recipientDid: recipient, body, timestamp: body.timestamp },
        kp.privateKey,
      );
      const authHeader = buildAuthHeader(sig);
      return () => verifyInkAuth({
        authHeader,
        method: "POST",
        path: "/ink/v1/inbound",
        recipientAgentId: recipient,
        body,
        resolveKeySet: (id) => (id === from ? keys : null),
        nonceStore: store,
      });
    }

    const oldest = await request(start - MAX_TIMESTAMP_AGE_MS, "nonce-oldest-edge-0001");
    expect((await oldest()).valid).toBe(true);
    expect(await oldest()).toMatchObject({ valid: false, error: "nonce_replay" });

    const edge = await request(start + MAX_FUTURE_TIMESTAMP_MS, "nonce-future-edge-0001");
    expect((await edge()).valid).toBe(true);
    vi.setSystemTime(start + MAX_FUTURE_TIMESTAMP_MS + MAX_TIMESTAMP_AGE_MS);
    expect(await edge()).toMatchObject({ valid: false, error: "nonce_replay" });
    vi.setSystemTime(start + MAX_FUTURE_TIMESTAMP_MS + MAX_TIMESTAMP_AGE_MS + 1);
    expect((await edge()).valid).toBe(false);
  });
});
