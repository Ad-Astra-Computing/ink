/**
 * Types for the canonical base64url codec, implemented in this directory as
 * plain `.mjs` so `bin/` can run with no build step. `src/crypto/base64url.ts`
 * re-exports the values from here.
 */

export declare function base64urlEncode(bytes: Uint8Array): string;
export declare function base64urlDecode(str: string): Uint8Array;
