package gate

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"

	"golang.org/x/crypto/ssh"
)

func HostSigner() (ssh.Signer, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader) // expect: ECDSA
	if err != nil {
		return nil, err
	}
	return ssh.NewSignerFromKey(k)
}

func ServerConfig() *ssh.ServerConfig {
	cfg := &ssh.ServerConfig{}
	cfg.KeyExchanges = []string{"mlkem768x25519-sha256", "curve25519-sha256", "diffie-hellman-group14-sha1"} // expect: PQC, ECDH, SHA1
	cfg.Ciphers = []string{"aes128-gcm@openssh.com", "chacha20-poly1305@openssh.com"} // expect: AES128
	return cfg
}
