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
 * entries are evicted. A store full of live entries throws, as does a wall
 * clock reading behind the latest time the store has seen. `verifyInkAuth`
 * reports either as `nonce_store_error`.
 */

import { MAX_FUTURE_TIMESTAMP_MS, MAX_TIMESTAMP_AGE_MS } from "@adastracomputing/ink";

const RETENTION_MS = MAX_TIMESTAMP_AGE_MS + MAX_FUTURE_TIMESTAMP_MS;

export class NonceStoreFullError extends Error {
  constructor() {
    super("nonce store full of unexpired entries");
    this.name = "NonceStoreFullError";
  }
}

export class NonceStoreClockBehindError extends Error {
  constructor() {
    super("nonce store clock is behind its high-water mark");
    this.name = "NonceStoreClockBehindError";
  }
}

export interface InMemoryNonceStoreOpts {
  capacity?: number;
  /** Wall-clock milliseconds. Injected for tests. */
  now?: () => number;
}

export class InMemoryNonceStore {
  private capacity: number;
  private now: () => number;
  private high = 0;
  private expiry: Map<string, number>;

  constructor(opts: InMemoryNonceStoreOpts = {}) {
    this.capacity = Math.max(64, opts.capacity ?? 1024);
    this.now = opts.now ?? (() => Date.now());
    this.expiry = new Map();
  }

  get size(): number {
    this.tick();
    return this.expiry.size;
  }

  has(nonce: string): boolean {
    this.tick();
    return this.expiry.has(nonce);
  }

  add(nonce: string): void {
    this.insert(nonce, this.tick());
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
    const now = this.tick();
    if (this.expiry.has(nonce)) return false;
    this.insert(nonce, now);
    return true;
  }

  // Raise the high-water mark and evict against it, never a later time. A
  // reading behind the mark means the clock stepped back, and an evicted
  // nonce could look fresh again, so insert() admits nothing until it catches
  // up.
  private tick(): number {
    const now = this.now();
    if (now > this.high) this.high = now;
    for (const [nonce, exp] of this.expiry) {
      if (this.high <= exp) break;
      this.expiry.delete(nonce);
    }
    return now;
  }

  private insert(nonce: string, now: number): void {
    if (this.expiry.has(nonce)) return;
    if (now < this.high) throw new NonceStoreClockBehindError();
    if (this.expiry.size >= this.capacity) throw new NonceStoreFullError();
    this.expiry.set(nonce, now + RETENTION_MS);
  }
}
