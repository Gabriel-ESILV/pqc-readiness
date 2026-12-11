package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
)

func Config() *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256}, // expect: PQC, ECDH
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, // expect: ECDH, AES128
			tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA,           // expect: RSA, DES, SHA1
		},
	}
}

func NewSigner() (*ecdsa.PrivateKey, error) { // expect: ECDSA
	return ecdsa.GenerateKey(elliptic.P256(), rand.Reader) // expect: ECDSA
}

func Fingerprint(b []byte) [20]byte {
	return sha1.Sum(b) // expect: SHA1
}
