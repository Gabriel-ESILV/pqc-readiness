#define CRYPTOPP_ENABLE_NAMESPACE_WEAK 1
#include <cryptopp/des.h>
#include <cryptopp/md5.h>
#include <cryptopp/modes.h>
#include <cryptopp/rsa.h>
#include <string>

namespace vault {

// Weak primitives are only kept to read archives written before 2021.
std::string legacy_digest(const std::string& in) {
    CryptoPP::Weak::MD5 h;  // expect: MD5
    std::string out(h.DigestSize(), '\0');
    h.CalculateDigest(reinterpret_cast<CryptoPP::byte*>(out.data()), reinterpret_cast<const CryptoPP::byte*>(in.data()), in.size());
    return out;
}

CryptoPP::CBC_Mode<CryptoPP::DES_EDE3>::Decryption legacy_cipher(const CryptoPP::SecByteBlock& key, const CryptoPP::byte* iv) {  // expect: DES
    return {key, key.size(), iv};
}

CryptoPP::RSA::PrivateKey make_key(CryptoPP::RandomNumberGenerator& rng) {  // expect: RSA
    CryptoPP::RSA::PrivateKey k;  // expect: RSA
    k.Initialize(rng, 3072);
    return k;
}

}  // namespace vault
