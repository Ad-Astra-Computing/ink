/**
 * The one base64url codec for the whole package, canonical here for the same
 * reason as ed25519-strict.mjs: `bin/` runs from a git checkout with no
 * `dist/`, and `src/crypto/base64url.ts` re-exports this file rather than
 * carrying a second copy. `bin/base64url.d.mts` supplies the types.
 *
 * Decoding accepts exactly one spelling per byte string: the URL-safe
 * alphabet, no padding, a length that is not 1 mod 4, and zero bits in the
 * unused tail of the last character. The final check re-encodes the decoded
 * bytes and compares, so an encoding that differs from the canonical one in
 * any way is refused. Without it an 86-character Ed25519 signature has
 * sixteen spellings, and anything that hashes the literal string splits on
 * them. `Buffer.from(s, "base64")` is not used because it silently skips
 * characters outside its alphabet.
 */

const MAX_ENCODE_INPUT_BYTES = 2_000_000;
const MAX_BASE64URL_INPUT_LEN = 2_000_000;

export function base64urlEncode(bytes) {
  if (!(bytes instanceof Uint8Array)) {
    throw new Error("base64urlEncode: input must be a Uint8Array");
  }
  if (bytes.length > MAX_ENCODE_INPUT_BYTES) {
    throw new Error(`base64urlEncode: input exceeds maximum of ${MAX_ENCODE_INPUT_BYTES} bytes`);
  }
  const binString = Array.from(bytes, (b) => String.fromCharCode(b)).join("");
  const base64 = btoa(binString);
  return base64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function base64urlDecode(str) {
  if (typeof str !== "string") {
    throw new Error("base64urlDecode: input must be a string");
  }
  if (str.length > MAX_BASE64URL_INPUT_LEN) {
    throw new Error(`base64urlDecode: input exceeds maximum length of ${MAX_BASE64URL_INPUT_LEN}`);
  }
  if (!/^[A-Za-z0-9_-]*$/.test(str)) {
    throw new Error("base64urlDecode: invalid base64url character");
  }
  if (str.length % 4 === 1) {
    throw new Error("base64urlDecode: invalid base64url length");
  }
  const base64 = str.replace(/-/g, "+").replace(/_/g, "/");
  const padded = base64 + "=".repeat((4 - (base64.length % 4)) % 4);
  const binString = atob(padded);
  const bytes = Uint8Array.from(binString, (c) => c.charCodeAt(0));
  if (base64urlEncode(bytes) !== str) {
    throw new Error("base64urlDecode: non-canonical base64url encoding");
  }
  return bytes;
}
