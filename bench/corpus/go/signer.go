package signer

import (
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"fmt"
)

// NewRSAKey creates the key used to sign webhooks (RSA-2048).
func NewRSAKey() (*rsa.PrivateKey, error) { // expect: RSA
	return rsa.GenerateKey(rand.Reader, 2048) // expect: RSA
}

func SignWebhook(key *rsa.PrivateKey, body []byte) ([]byte, error) { // expect: RSA
	h := sha256.Sum256(body)
	return rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, h[:]) // expect: RSA
}

func NewECKey() (*ecdsa.PrivateKey, error) { // expect: ECDSA
	return ecdsa.GenerateKey(elliptic.P256(), rand.Reader) // expect: ECDSA
}

func NewEdKey() (ed25519.PublicKey, ed25519.PrivateKey, error) { // expect: ECDSA
	return ed25519.GenerateKey(rand.Reader) // expect: ECDSA
}

func Agree(peer *ecdh.PublicKey) ([]byte, error) { // expect: ECDH
	priv, err := ecdh.X25519().GenerateKey(rand.Reader) // expect: ECDH
	if err != nil {
		return nil, err
	}
	return priv.ECDH(peer) // expect: ECDH
}

func ETag(body []byte) string {
	return fmt.Sprintf("%x", md5.Sum(body)) // expect: MD5
}

func LegacyID(s string) string {
	return fmt.Sprintf("%x", sha1.Sum([]byte(s))) // expect: SHA1
}

func Digest(b []byte) [32]byte {
	return sha256.Sum256(b)
}

func LegacyBlock(key []byte) (cipher.Block, error) {
	return des.NewTripleDESCipher(key) // expect: DES
}

func NewGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func ServerConfig() *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}, // expect: PQC, ECDH
		CipherSuites: []uint16{
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, // expect: ECDH, AES128
		},
	}
}

func Describe() string {
	return "webhook signatures use RSA today and will move to ML-DSA"
}
