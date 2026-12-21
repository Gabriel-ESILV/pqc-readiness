#include <openssl/evp.h>
#include <openssl/objects.h>
#include <stdio.h>

/* Key generation for the device fleet: ML-DSA for new firmware, P-256 kept for the old bootloader. */
EVP_PKEY *new_firmware_key(void) {
    return EVP_PKEY_Q_keygen(NULL, NULL, "ML-DSA-65"); // expect: PQC
}

EVP_PKEY *new_bootloader_key(void) {
    return EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256"); // expect: ECDSA
}

EVP_PKEY *new_transport_key(void) {
    return EVP_PKEY_Q_keygen(NULL, NULL, "X25519"); // expect: ECDH
}

EVP_PKEY *new_session_kem(void) {
    return EVP_PKEY_Q_keygen(NULL, NULL, "ML-KEM-768"); // expect: PQC
}

int sign_legacy(EVP_PKEY *key, const unsigned char *msg, size_t len, unsigned char *sig, size_t *siglen) {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    int ok = EVP_DigestSignInit(ctx, NULL, EVP_sha1(), NULL, key) == 1 // expect: SHA1
             && EVP_DigestSign(ctx, sig, siglen, msg, len) == 1;
    EVP_MD_CTX_free(ctx);
    return ok;
}

int is_weak_digest(int nid) {
    if (nid == NID_md5) return 1; // expect: MD5
    return nid == NID_sha1; // expect: SHA1
}

void report(const char *name) {
    printf("generated %s key, stored in the secure element\n", name);
}
