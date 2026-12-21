import CryptoKit
import Foundation
import Security

enum Enclave {
    static func makeKey(tag: Data) throws -> SecKey {
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom, // expect: ECDSA
            kSecAttrKeySizeInBits as String: 256,
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            kSecPrivateKeyAttrs as String: [kSecAttrIsPermanent as String: true, kSecAttrApplicationTag as String: tag],
        ]
        var error: Unmanaged<CFError>?
        guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else { throw error!.takeRetainedValue() as Error }
        return key
    }

    static func sign(_ data: Data, with key: SecKey) -> Data? {
        SecKeyCreateSignature(key, .ecdsaSignatureMessageX962SHA256, data as CFData, nil) as Data? // expect: ECDSA
    }

    static func agreement(peer: P256.KeyAgreement.PublicKey) throws -> SharedSecret { // expect: ECDH
        let mine = P256.KeyAgreement.PrivateKey() // expect: ECDH
        return try mine.sharedSecretFromKeyAgreement(with: peer)
    }

    static func postQuantumKey() throws -> MLKEM768.PrivateKey { // expect: PQC
        try MLKEM768.PrivateKey() // expect: PQC
    }

    static func legacyHash(_ data: Data) -> String {
        Insecure.SHA1.hash(data: data).description // expect: SHA1
    }
}
