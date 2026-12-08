package bastion

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha512"
	"crypto/x509"
	"log"

	"golang.org/x/crypto/ssh"
)

func HostSigner() (ssh.Signer, error) {
	key, err := rsa.GenerateKey(rand.Reader, 4096) // expect: RSA
	if err != nil {
		return nil, err
	}
	log.Printf("generated host key for the bastion")
	return ssh.NewSignerFromKey(key)
}

func ServerConfig(signer ssh.Signer) *ssh.ServerConfig {
	cfg := &ssh.ServerConfig{}
	cfg.KeyExchanges = []string{"mlkem768x25519-sha256", "curve25519-sha256", "diffie-hellman-group14-sha1"} // expect: PQC, ECDH, SHA1
	cfg.Ciphers = []string{"chacha20-poly1305@openssh.com", "aes128-ctr"} // expect: AES128
	cfg.MACs = []string{"hmac-sha2-256-etm@openssh.com", "hmac-sha1"} // expect: SHA1
	cfg.AddHostKey(signer)
	return cfg
}

func ParseLegacy(der []byte) (*rsa.PublicKey, error) { // expect: RSA
	pub, err := x509.ParsePKCS1PublicKey(der) // expect: RSA
	return pub, err
}

func Tag(key, msg []byte) []byte {
	m := hmac.New(sha512.New, key)
	m.Write(msg)
	return m.Sum(nil)
}
