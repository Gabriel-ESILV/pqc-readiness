#ifndef KEYS_H
#define KEYS_H
#include <openssl/evp.h>

/* Key types accepted by the HSM bridge. DSA was removed in v3. */
#define BRIDGE_KEY_TYPE   EVP_PKEY_EC  /* expect: ECDSA */
#define BRIDGE_CURVE      "secp256k1"  /* expect: ECDSA */
#define BRIDGE_WRAP_ALG   "AES-256-KW"
#define BRIDGE_LEGACY_MAC "HMAC-MD5"  /* expect: MD5 */

EVP_PKEY *bridge_load(const char *path);
#endif
