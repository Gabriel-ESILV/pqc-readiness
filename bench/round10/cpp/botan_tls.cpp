#include <botan/auto_rng.h>
#include <botan/ml_kem.h>
#include <botan/pubkey.h>
#include <botan/rsa.h>
#include <botan/tls_policy.h>

class Policy final : public Botan::TLS::Policy {
  public:
    std::vector<Botan::TLS::Group_Params> key_exchange_groups() const override {
        return {Botan::TLS::Group_Params::HYBRID_X25519_ML_KEM_768,  // expect: PQC
                Botan::TLS::Group_Params::X25519};  // expect: ECDH
    }

    std::vector<std::string> allowed_signature_methods() const override {
        return {"ECDSA", "RSA"};  // expect: ECDSA
    }
};

std::unique_ptr<Botan::Private_Key> legacy_key(Botan::RandomNumberGenerator& rng) {
    return std::make_unique<Botan::RSA_PrivateKey>(rng, 2048);  // expect: RSA
}

std::unique_ptr<Botan::Private_Key> kem_key(Botan::RandomNumberGenerator& rng) {
    return std::make_unique<Botan::ML_KEM_PrivateKey>(rng, Botan::ML_KEM_Mode::ML_KEM_768);  // expect: PQC
}
