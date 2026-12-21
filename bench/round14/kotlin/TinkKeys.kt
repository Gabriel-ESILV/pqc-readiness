package com.example.vault

import com.google.crypto.tink.KeyTemplates
import com.google.crypto.tink.KeysetHandle
import com.google.crypto.tink.aead.AeadConfig
import com.google.crypto.tink.signature.SignatureConfig

object TinkKeys {
    init {
        SignatureConfig.register()
        AeadConfig.register()
    }

    fun signing(): KeysetHandle = KeysetHandle.generateNew(KeyTemplates.get("ECDSA_P256")) // expect: ECDSA

    fun legacySigning(): KeysetHandle = KeysetHandle.generateNew(KeyTemplates.get("RSA_SSA_PKCS1_3072_SHA256_F4")) // expect: RSA

    fun records(): KeysetHandle = KeysetHandle.generateNew(KeyTemplates.get("AES128_GCM")) // expect: AES128

    fun postQuantum(): KeysetHandle = KeysetHandle.generateNew(KeyTemplates.get("ML_DSA_65")) // expect: PQC

    const val DESCRIPTION = "Keysets rotate every 90 days"
}
