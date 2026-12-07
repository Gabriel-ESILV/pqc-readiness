#include <openssl/ssl.h>
#include <openssl/rsa.h>
#include <openssl/evp.h>
#include <openssl/md5.h>
#include <stdio.h>

/* Server setup for the legacy terminal fleet (RSA certificates). */
SSL_CTX *make_ctx(void) {
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    SSL_CTX_set_cipher_list(ctx, "ECDHE-RSA-AES128-GCM-SHA256:DES-CBC3-SHA"); /* expect: ECDH, AES128, DES, SHA1 */
    SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768:X25519"); /* expect: PQC, ECDH */
    return ctx;
}

EVP_PKEY *new_key(void) {
    EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL); /* expect: RSA */
    EVP_PKEY *key = NULL;
    EVP_PKEY_keygen_init(kctx);
    EVP_PKEY_CTX_set_rsa_keygen_bits(kctx, 2048); /* expect: RSA */
    EVP_PKEY_keygen(kctx, &key);
    EVP_PKEY_CTX_free(kctx);
    return key;
}

void checksum(const unsigned char *buf, size_t n, unsigned char out[16]) {
    MD5(buf, n, out); /* expect: MD5 */
}

int digest(const unsigned char *buf, size_t n, unsigned char *out, unsigned int *len) {
    return EVP_Digest(buf, n, out, len, EVP_sha256(), NULL);
}

int legacy_digest(const unsigned char *buf, size_t n, unsigned char *out, unsigned int *len) {
    return EVP_Digest(buf, n, out, len, EVP_sha1(), NULL); /* expect: SHA1 */
}

void usage(void) {
    printf("usage: server --cert cert.pem --key key.pem\n");
}
