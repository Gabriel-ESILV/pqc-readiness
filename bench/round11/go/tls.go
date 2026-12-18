package server

import (
	"crypto/tls"
	"crypto/x509"
)

func Config(pool *x509.CertPool) *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}, // expect: PQC
		ClientCAs:        pool,
		ClientAuth:       tls.RequireAndVerifyClientCert,
	}
}

func Legacy() *tls.Config {
	return &tls.Config{
		MinVersion:   tls.VersionTLS12,
		CipherSuites: []uint16{tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA}, // expect: RSA, DES, SHA1
	}
}

func Describe(c *tls.Config) string {
	if c.MinVersion == tls.VersionTLS13 {
		return "TLS 1.3 with the hybrid X25519 + ML-KEM key exchange"
	}
	return "TLS 1.2: RSA key exchange, no forward secrecy"
}
