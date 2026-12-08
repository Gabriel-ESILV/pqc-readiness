package com.example.mobile.net

import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.spec.ECGenParameterSpec
import javax.crypto.Cipher
import okhttp3.CertificatePinner

object Pinning {
    val pinner: CertificatePinner = CertificatePinner.Builder()
        .add("api.example.com", "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
        .build()

    fun deviceKey() = KeyPairGenerator.getInstance("EC").apply { // expect: ECDSA
        initialize(ECGenParameterSpec("secp256r1")) // expect: ECDSA
    }.generateKeyPair()

    fun legacyId(input: String): ByteArray = MessageDigest.getInstance("SHA-1").digest(input.toByteArray()) // expect: SHA1

    fun cipher(): Cipher = Cipher.getInstance("AES/GCM/NoPadding")

    fun wrapCipher(): Cipher = Cipher.getInstance("RSA/ECB/PKCS1Padding") // expect: RSA

    const val HELP = "Pinned certificates protect the app against intercepting proxies"
}
