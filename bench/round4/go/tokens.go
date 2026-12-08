package auth

import (
	"crypto/x509"
	"errors"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

var errAlg = errors.New("unexpected signing method")

func Issue(claims jwt.MapClaims, key any) (string, error) {
	claims["exp"] = time.Now().Add(15 * time.Minute).Unix()
	return jwt.NewWithClaims(jwt.SigningMethodRS256, claims).SignedString(key) // expect: RSA
}

func IssueEC(claims jwt.MapClaims, key any) (string, error) {
	return jwt.NewWithClaims(jwt.SigningMethodES384, claims).SignedString(key) // expect: ECDSA
}

func Parse(token string, keyFunc jwt.Keyfunc) (*jwt.Token, error) {
	return jwt.Parse(token, keyFunc, jwt.WithValidMethods([]string{"RS256", "ES384"})) // expect: RSA
}

func IsWeak(cert *x509.Certificate) bool {
	switch cert.SignatureAlgorithm {
	case x509.MD5WithRSA: // expect: MD5, RSA
		return true
	case x509.ECDSAWithSHA1: // expect: ECDSA, SHA1
		return true
	}
	return false
}

func Explain() error {
	return errAlg
}
