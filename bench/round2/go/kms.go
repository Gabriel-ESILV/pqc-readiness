package kms

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"image"
)

var ErrWeak = errors.New("key too weak for this environment")

func ParseKey(der []byte) (crypto.Signer, error) {
	if k, err := x509.ParsePKCS1PrivateKey(der); err == nil { // expect: RSA
		return k, nil
	}
	k, err := x509.ParseECPrivateKey(der) // expect: ECDSA
	return k, err
}

func CheckSize(pub *rsa.PublicKey) error { // expect: RSA
	if pub.N.BitLen() < 3072 {
		return ErrWeak
	}
	return nil
}

func Sign(k *ecdsa.PrivateKey, msg []byte) ([]byte, error) { // expect: ECDSA
	h := sha256.Sum256(msg)
	return ecdsa.SignASN1(rand.Reader, k, h[:]) // expect: ECDSA
}

func NewP384() (*ecdsa.PrivateKey, error) { // expect: ECDSA
	return ecdsa.GenerateKey(elliptic.P384(), rand.Reader) // expect: ECDSA
}

func Encrypt(pub *rsa.PublicKey, msg []byte) ([]byte, error) { // expect: RSA
	return rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, msg, nil) // expect: RSA
}

func LegacyMAC(key, msg []byte) []byte {
	m := hmac.New(sha1.New, key) // expect: SHA1
	m.Write(msg)
	return m.Sum(nil)
}

func ClientConfig() *tls.Config {
	return &tls.Config{
		CurvePreferences: []tls.CurveID{tls.CurveP256, tls.X25519}, // expect: ECDH
		MinVersion:       tls.VersionTLS13,
	}
}

// Thumbnail scales an image; dh and dw are the height and width deltas.
func Thumbnail(src image.Rectangle, scale int) image.Rectangle {
	dh := src.Dy() / scale
	dw := src.Dx() / scale
	return image.Rect(0, 0, dw, dh)
}
