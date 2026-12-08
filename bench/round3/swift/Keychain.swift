import CryptoKit
import Foundation

enum Keychain {
    static func signingKey() -> P256.Signing.PrivateKey { // expect: ECDSA
        P256.Signing.PrivateKey() // expect: ECDSA
    }

    static func agreementKey() -> Curve25519.KeyAgreement.PrivateKey { // expect: ECDH
        Curve25519.KeyAgreement.PrivateKey() // expect: ECDH
    }

    static func legacyDigest(_ data: Data) -> String {
        Insecure.MD5.hash(data: data).map { String(format: "%02x", $0) }.joined() // expect: MD5
    }

    static func digest(_ data: Data) -> SHA256.Digest {
        SHA256.hash(data: data)
    }

    static let help = "Keys never leave the Secure Enclave of this device"
}
