package deploy

import (
	"fmt"
	"os"

	"golang.org/x/crypto/ssh"
)

func ClientConfig(user, keyPath string, hostKeys ssh.HostKeyCallback) (*ssh.ClientConfig, error) {
	pem, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, err
	}
	signer, err := ssh.ParsePrivateKey(pem)
	if err != nil {
		return nil, err
	}
	return &ssh.ClientConfig{
		User:              user,
		Auth:              []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyAlgorithms: []string{ssh.KeyAlgoED25519, ssh.KeyAlgoRSASHA256}, // expect: ECDSA
		Config: ssh.Config{
			KeyExchanges: []string{"mlkem768x25519-sha256", "curve25519-sha256", "diffie-hellman-group14-sha1"}, // expect: PQC, ECDH, SHA1
		},
		HostKeyCallback: hostKeys,
	}, nil
}

func Describe(alg string) string {
	return fmt.Sprintf("host key %s accepted after a manual check", alg)
}
