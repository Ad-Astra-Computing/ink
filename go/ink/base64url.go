package ink

import (
	"encoding/base64"
	"errors"
)

var errNonCanonicalBase64URL = errors.New("ink: invalid or non-canonical base64url")

// decodeBase64URL accepts one spelling per byte string, like base64urlDecode
// in the TypeScript reference. RawURLEncoding skips CR and LF even when Strict,
// and the re-encode check refuses non-zero unused trailing bits.
func decodeBase64URL(s string) ([]byte, error) {
	if len(s)%4 == 1 {
		return nil, errNonCanonicalBase64URL
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return nil, errNonCanonicalBase64URL
		}
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, errNonCanonicalBase64URL
	}
	if base64.RawURLEncoding.EncodeToString(b) != s {
		return nil, errNonCanonicalBase64URL
	}
	return b, nil
}
