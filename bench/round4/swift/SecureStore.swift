import CryptoKit
import Foundation
import Security

struct SecureStore {
    /// Device identity used to sign API requests.
    func makeIdentity() throws -> SecKey {
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom, // expect: ECDSA
            kSecAttrKeySizeInBits as String: 256,
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
        ]
        var error: Unmanaged<CFError>?
        guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else {
            throw error!.takeRetainedValue() as Error
        }
        return key
    }

    func sign(_ data: Data, with key: SecKey) -> Data? {
        SecKeyCreateSignature(key, .ecdsaSignatureMessageX962SHA256, data as CFData, nil) as Data? // expect: ECDSA
    }

    func legacyEncrypt(_ data: Data, for key: SecKey) -> Data? {
        SecKeyCreateEncryptedData(key, .rsaEncryptionOAEPSHA256, data as CFData, nil) as Data? // expect: RSA
    }

    func sessionKey(peer: Curve25519.KeyAgreement.PublicKey) throws -> SymmetricKey { // expect: ECDH
        let mine = Curve25519.KeyAgreement.PrivateKey() // expect: ECDH
        let shared = try mine.sharedSecretFromKeyAgreement(with: peer)
        return shared.hkdfDerivedSymmetricKey(using: SHA256.self, salt: Data(), sharedInfo: Data(), outputByteCount: 32)
    }

    func shortKey() -> SymmetricKey {
        SymmetricKey(size: .bits128)
    }

    func fileID(_ data: Data) -> String {
        Insecure.SHA1.hash(data: data).description // expect: SHA1
    }

    let footer = "Your keys are stored on this device and never synced"
}
