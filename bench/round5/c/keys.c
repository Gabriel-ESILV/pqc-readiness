#include <openssl/evp.h>
#include <openssl/ssl.h>

EVP_PKEY *make_rsa_key(void)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL); /* expect: RSA */
    EVP_PKEY *key = NULL;
    EVP_PKEY_keygen_init(ctx);
    EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 3072); /* expect: RSA */
    EVP_PKEY_keygen(ctx, &key);
    EVP_PKEY_CTX_free(ctx);
    return key;
}

const EVP_MD *legacy_digest(void)
{
    return EVP_sha1(); /* expect: SHA1 */
}

EVP_PKEY *make_ec_key(void)
{
    return EVP_EC_gen("P-256"); /* expect: ECDSA */
}

int configure(SSL_CTX *ctx)
{
    return SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768:X25519:P-256"); /* expect: PQC, ECDH */
}
