package partner

import (
	"crypto/md5"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"net/http"
	"time"
)

// md5sum is kept for the partner's legacy file manifest.
func md5sum(b []byte) string {
	sum := md5.Sum(b) // expect: MD5
	return hex.EncodeToString(sum[:])
}

func LegacyClient(pool *x509.CertPool) *http.Client {
	cfg := &tls.Config{
		RootCAs:    pool,
		MinVersion: tls.VersionTLS12,
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, // expect: ECDH
			tls.TLS_RSA_WITH_AES_128_CBC_SHA,            // expect: RSA, AES128, SHA1
		},
	}
	return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: cfg}}
}

func Verify(cert *x509.Certificate) error {
	if cert.SignatureAlgorithm == x509.SHA1WithRSA { // expect: SHA1, RSA
		return x509.InsecureAlgorithmError(cert.SignatureAlgorithm)
	}
	return nil
}

func Retry(n int) time.Duration {
	return time.Duration(n*n) * 100 * time.Millisecond
}
