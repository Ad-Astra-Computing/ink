/**
 * Every base64url field the package decodes has exactly one accepted spelling.
 * The decoder takes the URL-safe alphabet with no padding, refuses a length
 * that is 1 mod 4, and refuses an encoding whose unused trailing bits are not
 * zero. Without that last rule an 86-character Ed25519 signature has sixteen
 * spellings that decode to the same bytes, and anything that hashes the
 * literal string (a delegation parent hash, a dedupe key) splits on them.
 */
import { describe, it, expect } from "vitest";
import { spawn } from "node:child_process";
import { createServer } from "node:http";
import { fileURLToPath } from "node:url";
import * as ed from "@noble/ed25519";
import { x25519 } from "@noble/curves/ed25519.js";
import canonicalize from "canonicalize";
import {
  base64urlDecode,
  base64urlEncode,
  bytesToHex,
  decryptInkPayload,
  encodePublicKeyMultibase,
  encryptInkPayload,
  signInkMessage,
  signMessage,
  verifyCheckpoint,
  verifyInclusionReceipt,
  verifyInkSignature,
  verifyMessage,
} from "../src/index.js";

const ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

// Sets the lowest unused bit of the final character. The decoded bytes are
// unchanged, so only a canonical-encoding check can tell the two apart.
function dirtyTrailingBits(s: string): string {
  if (s.length % 4 === 0) throw new Error("no unused bits in a length that is 0 mod 4");
  const last = ALPHABET.indexOf(s[s.length - 1]!);
  return s.slice(0, -1) + ALPHABET[last ^ 1];
}

describe("base64urlDecode", () => {
  it("round-trips canonical encodings of every tail length", () => {
    for (const n of [0, 1, 2, 3, 32, 64]) {
      const bytes = Uint8Array.from({ length: n }, (_, i) => (i * 37 + 11) & 0xff);
      const enc = base64urlEncode(bytes);
      expect(base64urlDecode(enc)).toEqual(bytes);
    }
  });

  it("rejects non-zero unused trailing bits", () => {
    const sig = base64urlEncode(new Uint8Array(64).fill(0xab));
    const key = base64urlEncode(new Uint8Array(32).fill(0xcd));
    expect(sig).toHaveLength(86);
    expect(key).toHaveLength(43);
    expect(() => base64urlDecode(dirtyTrailingBits(sig))).toThrow();
    expect(() => base64urlDecode(dirtyTrailingBits(key))).toThrow();
  });

  it("rejects a length that is 1 mod 4", () => {
    expect(() => base64urlDecode("AAAAA")).toThrow();
    expect(() => base64urlDecode("A")).toThrow();
  });

  it("rejects CR, LF, whitespace, padding and standard-alphabet characters", () => {
    const key = base64urlEncode(new Uint8Array(32).fill(7));
    for (const bad of [`${key}\r`, `${key}\n`, `${key.slice(0, 10)}\r\n${key.slice(10)}`, `${key} `, `${key}=`, `${key.slice(0, -1)}+`, `${key.slice(0, -1)}/`]) {
      expect(() => base64urlDecode(bad)).toThrow();
    }
  });
});

describe("signature surfaces refuse a non-canonical spelling", () => {
  const seed = new Uint8Array(32).fill(3);

  it("transport signature", async () => {
    const pub = await ed.getPublicKeyAsync(seed);
    const input = { method: "POST", path: "/ink/v1/x/intent", recipientDid: "did:web:r.example", body: { a: 1 }, timestamp: "2026-06-11T00:00:00.000Z" };
    const sig = await signInkMessage(input, seed);
    expect(await verifyInkSignature(input, sig, pub)).toBe(true);
    expect(await verifyInkSignature(input, dirtyTrailingBits(sig), pub)).toBe(false);
  });

  it("body signature", async () => {
    const pub = await ed.getPublicKeyAsync(seed);
    const body = { protocol: "ink/0.1", id: "m-1", intent: "ping" };
    const sig = await signMessage(body, seed);
    expect(await verifyMessage({ ...body, signature: sig }, pub)).toBe(true);
    expect(await verifyMessage({ ...body, signature: dirtyTrailingBits(sig) }, pub)).toBe(false);
  });

  it("inclusion receipt serviceSignature, at the signature step", async () => {
    const pub = await ed.getPublicKeyAsync(seed);
    const core = { eventId: "evt-1", leafIndex: 0, treeSize: 1, rootHash: "11".repeat(32), timestamp: "2026-06-10T00:00:00.000Z" };
    const sig = base64urlEncode(await ed.signAsync(new TextEncoder().encode(`ink/audit-inclusion/v1\n${canonicalize(core)}`), seed));
    const run = async (serviceSignature: string) => {
      const r = await verifyInclusionReceipt({ receipt: { ...core, inclusionProof: [], serviceSignature }, witnessPublicKey: pub });
      return { valid: r.valid, step: r.steps.find((s) => !s.pass)?.name };
    };
    expect(await run(sig)).toEqual({ valid: true, step: undefined });
    for (const bad of [dirtyTrailingBits(sig), `${sig.slice(0, 40)}\r\n${sig.slice(40)}`, `${sig}\n`]) {
      expect(await run(bad)).toEqual({ valid: false, step: "signature" });
    }
  });

  it("checkpoint signature line, including a CRLF line ending", async () => {
    const pub = await ed.getPublicKeyAsync(seed);
    const origin = "witness.test";
    const body = `${origin}\n2\n${"22".repeat(32)}`;
    const sig = base64urlEncode(await ed.signAsync(new TextEncoder().encode(body), seed));
    expect(await verifyCheckpoint(`${body}\n\n-- ${origin} ${sig}\n`, pub, origin)).not.toBeNull();
    expect(await verifyCheckpoint(`${body}\n\n-- ${origin} ${sig}\r\n`, pub, origin)).toBeNull();
    expect(await verifyCheckpoint(`${body}\n\n-- ${origin} ${dirtyTrailingBits(sig)}\n`, pub, origin)).toBeNull();
  });
});

describe("encrypted envelope fields refuse a non-canonical spelling", () => {
  const recipientPriv = new Uint8Array(32).fill(9);
  const recipientPubHex = bytesToHex(x25519.getPublicKey(recipientPriv));
  const recipientPrivHex = bytesToHex(recipientPriv);
  const recipientDid = "did:web:r.example";
  const plaintext = { protocol: "ink/0.1", from: "did:web:s.example", to: recipientDid, intent: "ping", payload: { n: "abcde" } };

  it("ciphertext with CR/LF or dirty trailing bits", async () => {
    const { envelope } = await encryptInkPayload(plaintext, "did:web:s.example", recipientPubHex, "2026-01-01T00:00:00.000Z", "nonce-1");
    await expect(decryptInkPayload(envelope, recipientPrivHex, recipientDid)).resolves.toBeTruthy();
    const ct = envelope.ciphertext;
    const variants = [`${ct.slice(0, 8)}\r\n${ct.slice(8)}`, `${ct}\n`];
    if (ct.length % 4 !== 0) variants.push(dirtyTrailingBits(ct));
    for (const ciphertext of variants) {
      await expect(decryptInkPayload({ ...envelope, ciphertext }, recipientPrivHex, recipientDid)).rejects.toThrow();
    }
  });

  it("ephemeral key with dirty trailing bits", async () => {
    const { envelope } = await encryptInkPayload(plaintext, "did:web:s.example", recipientPubHex, "2026-01-01T00:00:00.000Z", "nonce-2");
    await expect(
      decryptInkPayload({ ...envelope, ephemeralKey: dirtyTrailingBits(envelope.ephemeralKey) }, recipientPrivHex, recipientDid),
    ).rejects.toThrow();
  });
});

describe("verify-inclusion CLI", () => {
  const CLI = fileURLToPath(new URL("../bin/verify-inclusion-impl.mjs", import.meta.url).href);

  function runCli(args: string[], stdin: string): Promise<{ code: number; out: string }> {
    return new Promise((resolve) => {
      const child = spawn("node", [CLI, ...args], { stdio: ["pipe", "pipe", "pipe"] });
      let out = "";
      child.stdout.on("data", (d) => (out += d));
      child.stderr.on("data", (d) => (out += d));
      child.on("close", (code) => resolve({ code: code ?? -1, out }));
      child.stdin.end(stdin);
    });
  }

  async function withWitness<T>(publicKey: Uint8Array, checkpoint: string | null, fn: (url: string) => Promise<T>): Promise<T> {
    const didDoc = JSON.stringify({ verificationMethod: [{ publicKeyMultibase: encodePublicKeyMultibase(publicKey) }] });
    const server = createServer((req, res) => {
      const path = (req.url ?? "").split("?")[0];
      if (path === "/.well-known/did.json") return void res.writeHead(200, { "content-type": "application/json" }).end(didDoc);
      if (checkpoint !== null && path === "/ink/v1/checkpoint") return void res.writeHead(200, { "content-type": "text/plain" }).end(checkpoint);
      res.writeHead(404).end("nope");
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    try {
      const addr = server.address();
      const port = typeof addr === "object" && addr ? addr.port : 0;
      return await fn(`http://127.0.0.1:${port}`);
    } finally {
      server.close();
    }
  }

  const seed = new Uint8Array(32).fill(5);
  const core = { eventId: "evt-1", leafIndex: 0, treeSize: 1, rootHash: "11".repeat(32), timestamp: "2026-06-10T00:00:00.000Z" };

  async function receiptWith(mutate: (sig: string) => string): Promise<string> {
    const sig = base64urlEncode(await ed.signAsync(new TextEncoder().encode(`ink/audit-inclusion/v1\n${canonicalize(core)}`), seed));
    return JSON.stringify({ ...core, inclusionProof: [], serviceSignature: mutate(sig) });
  }

  it("accepts a canonical receipt signature and rejects junk, CR/LF and dirty trailing bits", async () => {
    const pub = await ed.getPublicKeyAsync(seed);
    await withWitness(pub, null, async (url) => {
      const ok = await runCli(["--witness", url, "--allow-http"], await receiptWith((s) => s));
      expect(ok.out).toContain("[PASS] signature");
      expect(ok.code).toBe(0);
      const junk = [(s: string) => `${s.slice(0, 20)}!!${s.slice(20)}`, (s: string) => `${s.slice(0, 20)}\r\n${s.slice(20)}`, (s: string) => `${s}.`, dirtyTrailingBits];
      for (const mutate of junk) {
        const bad = await runCli(["--witness", url, "--allow-http"], await receiptWith(mutate));
        expect(bad.out).toContain("[FAIL] signature");
        expect(bad.code).toBe(1);
      }
    });
  });

  it("rejects a checkpoint signature carrying junk characters", async () => {
    const pub = await ed.getPublicKeyAsync(seed);
    const origin = "witness.test";
    const body = `${origin}\n1\n${"11".repeat(32)}`;
    const sig = base64urlEncode(await ed.signAsync(new TextEncoder().encode(body), seed));
    const receipt = await receiptWith((s) => s);
    const args = (url: string) => ["--witness", url, "--origin", origin, "--allow-http"];
    await withWitness(pub, `${body}\n\n-- ${origin} ${sig}\n`, async (url) => {
      const { out } = await runCli(args(url), receipt);
      expect(out).toContain("Current checkpoint (signature verified)");
    });
    for (const badSig of [`${sig.slice(0, 30)}!${sig.slice(30)}`, `${sig.slice(0, 30)}\t${sig.slice(30)}`, dirtyTrailingBits(sig)]) {
      await withWitness(pub, `${body}\n\n-- ${origin} ${badSig}\n`, async (url) => {
        const { out } = await runCli(args(url), receipt);
        expect(out).not.toContain("Current checkpoint (signature verified)");
      });
    }
  });
});

describe("single base64url decoder", () => {
  it("no source or CLI file decodes base64 outside bin/base64url.mjs", async () => {
    const { readdirSync, readFileSync, statSync } = await import("node:fs");
    const { join } = await import("node:path");
    const offenders: string[] = [];
    const walk = (dir: string): void => {
      for (const name of readdirSync(dir)) {
        const path = join(dir, name);
        if (statSync(path).isDirectory()) walk(path);
        else if ((path.endsWith(".ts") || path.endsWith(".mjs")) && !path.endsWith("base64url.mjs")) {
          const text = readFileSync(path, "utf-8");
          if (/\batob\s*\(/.test(text) || /Buffer\.from\([^)]*["']base64(url)?["']\s*\)/.test(text)) offenders.push(path);
        }
      }
    };
    walk(new URL("../src", import.meta.url).pathname);
    walk(new URL("../bin", import.meta.url).pathname);
    expect(offenders).toEqual([]);
  });
});
