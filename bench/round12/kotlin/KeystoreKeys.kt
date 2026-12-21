package com.example.wallet.security

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec

object KeystoreKeys {
    private const val PROVIDER = "AndroidKeyStore"
    private val shareDescription = "Back up your wallet before changing phones"

    fun signingKey(alias: String) = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, PROVIDER).apply { // expect: ECDSA
        initialize(
            KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1")) // expect: ECDSA
                .setDigests(KeyProperties.DIGEST_SHA256)
                .build()
        )
    }.generateKeyPair()

    fun backupKey(alias: String) = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_RSA, PROVIDER).apply { // expect: RSA
        initialize(
            KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setKeySize(2048)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_RSA_OAEP) // expect: RSA
                .setDigests(KeyProperties.DIGEST_SHA1) // expect: SHA1
                .build()
        )
    }.generateKeyPair()

    fun label(alias: String) = "Key $alias is stored in the hardware keystore"
}
