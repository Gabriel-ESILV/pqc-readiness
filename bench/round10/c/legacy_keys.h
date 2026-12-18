#ifndef LEGACY_KEYS_H
#define LEGACY_KEYS_H

/* Firmware v1 devices still verify with these. Do not reuse for new devices. */
#define FW1_SIG_ALG      "ecdsa-with-SHA1"  /* expect: ECDSA, SHA1 */
#define FW1_KEY_BITS     1024
#define FW1_DH_GROUP     "ffdhe2048"  /* expect: DH */
#define FW2_SIG_ALG      "ML-DSA-65"  /* expect: PQC */
#define FW2_KEM          "ML-KEM-768"  /* expect: PQC */
extern const unsigned char fw1_rsa_pubkey[270];  /* expect: RSA */

#endif
