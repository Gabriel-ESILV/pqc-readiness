#include <botan/auto_rng.h>
#include <botan/ecdsa.h>
#include <botan/hash.h>
#include <botan/tls_policy.h>

class HybridPolicy final : public Botan::TLS::Policy {
  public:
    std::vector<Botan::TLS::Group_Params> key_exchange_groups() const override {
        return {Botan::TLS::Group_Params::HYBRID_X25519_ML_KEM_768, // expect: PQC
                Botan::TLS::Group_Params::X25519}; // expect: ECDH
    }

    std::vector<std::string> allowed_signature_methods() const override {
        return {"ECDSA", "RSA"}; // expect: ECDSA
    }
};

std::unique_ptr<Botan::Private_Key> make_key(Botan::RandomNumberGenerator& rng) {
    return std::make_unique<Botan::ECDSA_PrivateKey>(rng, Botan::EC_Group::from_name("secp384r1")); // expect: ECDSA
}

std::vector<uint8_t> legacy_digest(const std::vector<uint8_t>& in) {
    auto h = Botan::HashFunction::create_or_throw("SHA-1"); // expect: SHA1
    return h->process<std::vector<uint8_t>>(in);
}
