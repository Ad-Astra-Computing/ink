/**
 * The one base64url codec for the package, implemented in
 * `../../bin/base64url.mjs` so the CLI and the library share a single
 * decoder. See that file for the canonical-encoding rules.
 *
 * Every base64url decode in this package MUST go through `base64urlDecode`.
 */
export { base64urlEncode, base64urlDecode } from "../../bin/base64url.mjs";
