package auth

import (
	"crypto/ed25519"
	"os"

	"github.com/golang-jwt/jwt/v5"
)

func Parse(token string, edKey ed25519.PublicKey) (*jwt.Token, error) { // expect: ECDSA
	return jwt.Parse(token, func(t *jwt.Token) (any, error) {
		switch t.Method.(type) {
		case *jwt.SigningMethodEd25519: // expect: ECDSA
			return edKey, nil
		case *jwt.SigningMethodRSA: // expect: RSA
			pem, err := os.ReadFile(os.Getenv("JWT_PUBLIC_KEY_FILE"))
			if err != nil {
				return nil, err
			}
			return jwt.ParseRSAPublicKeyFromPEM(pem) // expect: RSA
		}
		return nil, jwt.ErrTokenUnverifiable
	}, jwt.WithValidMethods([]string{"EdDSA", "RS256"})) // expect: RSA
}
