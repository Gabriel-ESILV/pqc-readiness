package kem

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha3"
	"errors"
)

// Keys for the agent protocol: ML-KEM-768 next to X25519 until every agent is updated.
type Keys struct {
	Classical   *ecdh.PrivateKey          // expect: ECDH
	PostQuantum *mlkem.DecapsulationKey768 // expect: PQC
}

func NewKeys() (*Keys, error) {
	c, err := ecdh.X25519().GenerateKey(rand.Reader) // expect: ECDH
	if err != nil {
		return nil, err
	}
	pq, err := mlkem.GenerateKey768() // expect: PQC
	if err != nil {
		return nil, err
	}
	return &Keys{Classical: c, PostQuantum: pq}, nil
}

func Combine(classical, pq []byte) []byte {
	h := sha3.New256()
	h.Write(classical)
	h.Write(pq)
	return h.Sum(nil)
}

var ErrPeer = errors.New("peer sent a P-256 share, expected X25519")
