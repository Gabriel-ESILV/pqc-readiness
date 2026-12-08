package com.example.wallet.security

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyPairGenerator
import java.security.Signature
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

object DeviceKeys {
    fun signingPair() = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore").apply { // expect: ECDSA
        initialize(
            KeyGenParameterSpec.Builder("wallet-sign", KeyProperties.PURPOSE_SIGN)
                .setDigests(KeyProperties.DIGEST_SHA256)
                .build()
        )
    }.generateKeyPair()

    fun backupPair() = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_RSA, "AndroidKeyStore").apply { // expect: RSA
        initialize(
            KeyGenParameterSpec.Builder("wallet-backup", KeyProperties.PURPOSE_ENCRYPT)
                .setKeySize(2048)
                .setDigests(KeyProperties.DIGEST_SHA1) // expect: SHA1
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_RSA_OAEP) // expect: RSA
                .build()
        )
    }.generateKeyPair()

    fun verifier() = Signature.getInstance("SHA256withECDSA") // expect: ECDSA

    fun legacyMac(key: ByteArray) = Mac.getInstance("HmacSHA1").apply { init(SecretKeySpec(key, "HmacSHA1")) } // expect: SHA1

    const val SUPPORT_TEXT = "If you lose this phone, restore your wallet from the backup phrase"
}
