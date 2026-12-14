#include <openssl/md5.h>
#include <openssl/ssl.h>

bool configure_rsa_fallback(SSL_CTX* ctx) {
    if (!SSL_CTX_set_cipher_list(ctx, "ECDHE-RSA-AES256-GCM-SHA384:DHE-RSA-AES128-SHA")) { // expect: ECDH, AES128, SHA1
        return false;
    }
    return SSL_CTX_set1_curves_list(ctx, "X25519:secp384r1") == 1; // expect: ECDH
}

void hash_legacy(const unsigned char* in, size_t n, unsigned char* out) {
    MD5(in, n, out); // expect: MD5
}
