package handshake

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/sha256"
)

// Shared derives the session key from both halves; drop the X25519 half once every peer supports ML-KEM.
func Shared(peerEK []byte, peerX *ecdh.PublicKey) ([]byte, []byte, error) { // expect: ECDH
	ek, err := mlkem.NewEncapsulationKey768(peerEK) // expect: PQC
	if err != nil {
		return nil, nil, err
	}
	kemShared, ct := ek.Encapsulate()
	priv, err := ecdh.X25519().GenerateKey(nil) // expect: ECDH
	if err != nil {
		return nil, nil, err
	}
	ecdhShared, err := priv.ECDH(peerX) // expect: ECDH
	if err != nil {
		return nil, nil, err
	}
	sum := sha256.Sum256(append(kemShared, ecdhShared...)) // expect: ECDH
	return sum[:], ct, nil
}
