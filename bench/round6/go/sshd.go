package sshd

import (
	"crypto/ed25519"
	"crypto/rand"

	"golang.org/x/crypto/ssh"
)

func HostSigner() (ssh.Signer, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader) // expect: ECDSA
	if err != nil {
		return nil, err
	}
	return ssh.NewSignerFromKey(priv)
}

func Config() *ssh.ServerConfig {
	cfg := &ssh.ServerConfig{}
	cfg.KeyExchanges = []string{"mlkem768x25519-sha256", "curve25519-sha256"} // expect: PQC, ECDH
	cfg.Ciphers = []string{"aes256-gcm@openssh.com", "aes128-ctr"}           // expect: AES128
	cfg.MACs = []string{"hmac-sha2-256", "hmac-sha1"}                          // expect: SHA1
	return cfg
}
