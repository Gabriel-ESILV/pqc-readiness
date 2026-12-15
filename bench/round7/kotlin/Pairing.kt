package com.acme.pairing

import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.PublicKey
import java.security.spec.ECGenParameterSpec
import javax.crypto.KeyAgreement

class Pairing {
    fun ephemeral(): KeyPair {
        val g = KeyPairGenerator.getInstance("XDH")  // expect: ECDH
        g.initialize(ECGenParameterSpec("X25519"))  // expect: ECDH
        return g.generateKeyPair()
    }

    fun agree(priv: PrivateKey, pub: PublicKey): ByteArray {
        val ka = KeyAgreement.getInstance("XDH")  // expect: ECDH
        ka.init(priv)
        ka.doPhase(pub, true)
        return ka.generateSecret()
    }
}
