#include <openssl/ssl.h>
#include <openssl/evp.h>
#include <openssl/md5.h>

/* Client for the legacy billing gateway. The gateway only speaks TLS 1.2 with RSA key exchange. */
static const char *CIPHERS = "AES128-GCM-SHA256:AES256-SHA256";  /* expect: AES128 */

SSL_CTX *make_ctx(void) {
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    SSL_CTX_set_cipher_list(ctx, CIPHERS);
    SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768:X25519:P-256");  /* expect: PQC, ECDH */
    return ctx;
}

int sign_invoice(EVP_PKEY *key, const unsigned char *msg, size_t len, unsigned char *sig, size_t *siglen) {
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    int ok = EVP_DigestSignInit(md, NULL, EVP_sha1(), NULL, key) == 1  /* expect: SHA1 */
          && EVP_DigestSign(md, sig, siglen, msg, len) == 1;
    EVP_MD_CTX_free(md);
    return ok;
}

EVP_PKEY *new_key(void) {
    return EVP_RSA_gen(2048);  /* expect: RSA */
}

unsigned char *fingerprint(const unsigned char *der, size_t len, unsigned char out[16]) {
    return MD5(der, len, out);  /* expect: MD5 */
}
