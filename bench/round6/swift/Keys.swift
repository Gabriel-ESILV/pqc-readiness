import CryptoKit
import Foundation
import Security

func makeSigningKey() -> P256.Signing.PrivateKey { // expect: ECDSA
    P256.Signing.PrivateKey() // expect: ECDSA
}

func makeAgreementKey() -> Curve25519.KeyAgreement.PrivateKey { // expect: ECDH
    Curve25519.KeyAgreement.PrivateKey() // expect: ECDH
}

func legacyDigest(_ data: Data) -> Insecure.SHA1.Digest { // expect: SHA1
    Insecure.SHA1.hash(data: data) // expect: SHA1
}

let rsaAttributes: [String: Any] = [kSecAttrKeyType as String: kSecAttrKeyTypeRSA, kSecAttrKeySizeInBits as String: 2048] // expect: RSA
