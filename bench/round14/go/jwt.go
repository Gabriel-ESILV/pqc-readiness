package auth

import (
	"crypto/ecdsa"
	"crypto/rsa"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type Keys struct {
	Current *ecdsa.PrivateKey // expect: ECDSA
	Legacy  *rsa.PublicKey    // expect: RSA
}

func (k Keys) Issue(sub string) (string, error) {
	claims := jwt.RegisteredClaims{Subject: sub, ExpiresAt: jwt.NewNumericDate(time.Now().Add(15 * time.Minute))}
	return jwt.NewWithClaims(jwt.SigningMethodES384, claims).SignedString(k.Current) // expect: ECDSA
}

func (k Keys) ParseLegacy(token string) (*jwt.Token, error) {
	return jwt.Parse(token, func(t *jwt.Token) (any, error) { return k.Legacy, nil },
		jwt.WithValidMethods([]string{"RS256"})) // expect: RSA
}

func Description() string {
	return "tokens issued with ES384, RS256 still accepted until June"
}
