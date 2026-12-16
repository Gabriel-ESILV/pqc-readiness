package com.acme.wallet

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyPairGenerator
import java.security.MessageDigest
import javax.crypto.KeyGenerator

object Keystore {
    fun signingKey(alias: String) = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore").apply {  // expect: ECDSA
        initialize(
            KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
                .setDigests(KeyProperties.DIGEST_SHA256)
                .build()
        )
    }.generateKeyPair()

    fun backupKey(alias: String) = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").apply {
        init(
            KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setKeySize(128)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .build()
        )
    }.generateKey()

    fun legacyDigest(): MessageDigest = MessageDigest.getInstance(KeyProperties.DIGEST_MD5)  // expect: MD5
}
