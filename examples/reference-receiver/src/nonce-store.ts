/**
 * In-memory single-use nonce store for the reference receiver.
 *
 * `verifyInkAuth` from @adastracomputing/ink fails closed when no nonce
 * store is supplied, so we wire up a small bounded store scoped to the
 * worker isolate. Adopters running multi-isolate or multi-region should
 * swap in a KV-backed implementation; the local store is adequate for a
 * single-isolate test target where the goal is to break obvious replays
 * inside the freshness window.
 *
 * Nonces stay until their acceptance interval has passed and only expired
 * entries are evicted. A store full of live entries throws, which
 * `verifyInkAuth` reports as `nonce_store_error`.
 */

import { MAX_FUTURE_TIMESTAMP_MS, MAX_TIMESTAMP_AGE_MS } from "@adastracomputing/ink";

const RETENTION_MS = MAX_TIMESTAMP_AGE_MS + MAX_FUTURE_TIMESTAMP_MS;

export class NonceStoreFullError extends Error {
  constructor() {
    super("nonce store full of unexpired entries");
    this.name = "NonceStoreFullError";
  }
}

export interface InMemoryNonceStoreOpts {
  capacity?: number;
  now?: () => number;
}

export class InMemoryNonceStore {
  private capacity: number;
  private now: () => number;
  private expiry: Map<string, number>;

  constructor(opts: InMemoryNonceStoreOpts = {}) {
    this.capacity = Math.max(64, opts.capacity ?? 1024);
    this.now = opts.now ?? Date.now;
    this.expiry = new Map();
  }

  get size(): number {
    this.evictExpired(this.now());
    return this.expiry.size;
  }

  has(nonce: string): boolean {
    this.evictExpired(this.now());
    return this.expiry.has(nonce);
  }

  add(nonce: string): void {
    const now = this.now();
    this.evictExpired(now);
    if (this.expiry.has(nonce)) return;
    if (this.expiry.size >= this.capacity) throw new NonceStoreFullError();
    this.expiry.set(nonce, now + RETENTION_MS);
  }

  /**
   * Atomic check-and-record. `verifyInkAuth` prefers this over has()+add() so
   * single-use enforcement has no check-then-act race. Inside one isolate it
   * runs synchronously, so the check and the record cannot interleave. A
   * KV/DO-backed replacement MUST keep this atomic (a conditional put), and
   * MUST retain a recorded nonce for the freshness window plus the future
   * skew. A nonce already present returns false even when the store is full.
   */
  addIfAbsent(nonce: string): boolean {
    this.evictExpired(this.now());
    if (this.expiry.has(nonce)) return false;
    this.add(nonce);
    return true;
  }

  // Map iteration follows insertion order, so the walk stops at the first
  // live entry. A clock that steps backwards can delay eviction but never
  // drops a nonce early.
  private evictExpired(now: number): void {
    for (const [nonce, exp] of this.expiry) {
      if (now < exp) break;
      this.expiry.delete(nonce);
    }
  }
}
