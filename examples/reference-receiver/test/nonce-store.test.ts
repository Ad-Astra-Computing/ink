import { describe, it, expect } from "vitest";
import { MAX_FUTURE_TIMESTAMP_MS, MAX_TIMESTAMP_AGE_MS } from "@adastracomputing/ink";
import { InMemoryNonceStore, NonceStoreFullError } from "../src/nonce-store.js";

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
    clock.t += RETENTION_MS - 1;
    expect(() => store.addIfAbsent("too-early")).toThrow(NonceStoreFullError);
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
});
