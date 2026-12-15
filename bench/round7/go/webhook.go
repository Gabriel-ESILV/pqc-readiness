package webhook

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
)

// Verify checks the X-Hub-Signature headers sent by the provider.
// The SHA-1 header is kept for old installations.
func Verify(r *http.Request, body, secret []byte) bool {
	if sig := r.Header.Get("X-Hub-Signature-256"); sig != "" {
		mac := hmac.New(sha256.New, secret)
		mac.Write(body)
		return hmac.Equal([]byte(sig[7:]), []byte(hex.EncodeToString(mac.Sum(nil))))
	}
	mac := hmac.New(sha1.New, secret) // expect: SHA1
	mac.Write(body)
	return hmac.Equal([]byte(r.Header.Get("X-Hub-Signature")[5:]), []byte(hex.EncodeToString(mac.Sum(nil))))
}
