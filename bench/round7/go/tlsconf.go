package server

import "crypto/tls"

func TLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256}, // expect: ECDH, PQC
		CipherSuites: []uint16{
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,   // expect: ECDH, AES128
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, // expect: ECDH
		},
	}
}
