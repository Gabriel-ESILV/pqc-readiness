package com.acme.server

import io.ktor.network.tls.CipherSuite
import java.security.KeyStore
import java.security.Signature

object KtorTls {
    val suites = listOf(
        CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,  // expect: ECDH, AES128
        CipherSuite.TLS_RSA_WITH_AES_256_CBC_SHA,  // expect: RSA, SHA1
    )

    fun keyStore(): KeyStore = KeyStore.getInstance("PKCS12")

    fun verifier(): Signature = Signature.getInstance("Ed25519")  // expect: ECDSA

    fun pqVerifier(): Signature = Signature.getInstance("ML-DSA-87")  // expect: PQC

    const val HELP = "See https://wiki.acme.example/tls for why TLS_RSA suites go away"
}
