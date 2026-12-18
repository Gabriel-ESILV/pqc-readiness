#include <oqs/oqs.h>
#include <openssl/evp.h>

/* Session keys are agreed with ML-KEM-768 (liboqs) and X25519, combined. */
int agree(uint8_t *shared, const uint8_t *peer_pk) {
    OQS_KEM *kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);  /* expect: PQC */
    uint8_t ct[OQS_KEM_ml_kem_768_length_ciphertext];  /* expect: PQC */
    int rc = OQS_KEM_encaps(kem, ct, shared, peer_pk);
    OQS_KEM_free(kem);
    return rc;
}

EVP_PKEY *classical_half(void) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);  /* expect: ECDH */
    EVP_PKEY *k = NULL;
    EVP_PKEY_keygen_init(ctx);
    EVP_PKEY_keygen(ctx, &k);
    EVP_PKEY_CTX_free(ctx);
    return k;
}

int sign_firmware(const uint8_t *img, size_t n, uint8_t *sig, size_t *sig_len, const uint8_t *sk) {
    OQS_SIG *s = OQS_SIG_new(OQS_SIG_alg_ml_dsa_65);  /* expect: PQC */
    int rc = OQS_SIG_sign(s, sig, sig_len, img, n, sk);
    OQS_SIG_free(s);
    return rc;
}
