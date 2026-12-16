import CryptoKit
import Foundation

struct Pairing {
    let ephemeral = Curve25519.KeyAgreement.PrivateKey()  // expect: ECDH
    let signing = P256.Signing.PrivateKey()  // expect: ECDSA

    func sharedKey(with peer: Curve25519.KeyAgreement.PublicKey) throws -> SymmetricKey {  // expect: ECDH
        let secret = try ephemeral.sharedSecretFromKeyAgreement(with: peer)
        return secret.hkdfDerivedSymmetricKey(using: SHA256.self, salt: Data(), sharedInfo: Data("pairing".utf8), outputByteCount: 32)
    }

    func legacyChecksum(_ data: Data) -> String {
        Insecure.SHA1.hash(data: data).map { String(format: "%02x", $0) }.joined()  // expect: SHA1
    }

    func seal(_ data: Data, key: SymmetricKey) throws -> Data {
        try AES.GCM.seal(data, using: key).combined!
    }
}
