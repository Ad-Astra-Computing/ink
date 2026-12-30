# Experimental payload encryption cases

These fixtures follow [the experimental encryption profile](../../specs/ink-payload-encryption-pq.md#9-conformance).
They are separate from the required v1 manifest pending a separate decision to include them. Do not count them toward v1 conformance.

Run `cd go && go test -count=1 ./internal/pqvectors` from the repository root. To regenerate with Go 1.26, append `-update` and review the byte changes. All seeds are public test data. The Go generator checks each original ciphertext with the standard library before changing any fields. It also checks that the base card parser accepts every card. Run `go test ./ink -run TestExperimentalPayloadVectors` from the Go module to check all decisions with a separate test reader. It uses the same Go HPKE implementation as the generator. Run `npm test -- experimental-pq-vectors` from the repository root for an independent TypeScript reader of the same fixtures. It opens the Go ciphertexts with `hpke` and `@panva/hpke-noble` and expands the public test seeds with `@noble/post-quantum`. These are development dependencies only. This checks Go to TypeScript interoperability. The reverse direction and production protocol support remain outside this test.

- In `payload-encryption-pq`, a seed alone requests public key derivation. Otherwise open the envelope with the given key map and recipient DID. Seeds and public keys use unpadded base64url. Compare successful output byte for byte with UTF-8 `canonicalString`. As in the base corpus, message signature verification is a separate operation.
- In `suite-advertisement`, read the supplied card at `now`. A rejection applies only to the advertisement.
- In `suite-selection`, select encryption for a confidential message using a fresh card. The harness supplies the signature verification result as `validlySigned`. Memory belongs to the card principal and records any previously retired or revoked key IDs. A null value means no remembered advertisement.
