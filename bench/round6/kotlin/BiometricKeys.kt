import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyPairGenerator

fun createBiometricKey(alias: String) {
    val gen = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_RSA, "AndroidKeyStore") // expect: RSA
    gen.initialize(
        KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
            .setDigests(KeyProperties.DIGEST_SHA1) // expect: SHA1
            .setSignaturePaddings(KeyProperties.SIGNATURE_PADDING_RSA_PKCS1) // expect: RSA
            .build()
    )
    gen.generateKeyPair()
}
