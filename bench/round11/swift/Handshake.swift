import CryptoKit
import Foundation

enum Handshake {
    static func hybridKey() throws -> XWingMLKEM768X25519.PrivateKey {  // expect: PQC
        try XWingMLKEM768X25519.PrivateKey.generate()  // expect: PQC
    }

    static func pqKey() throws -> MLKEM768.PrivateKey {  // expect: PQC
        try MLKEM768.PrivateKey()  // expect: PQC
    }

    static func legacySigner() -> P384.Signing.PrivateKey {  // expect: ECDSA
        P384.Signing.PrivateKey()  // expect: ECDSA
    }

    static func checksum(_ data: Data) -> String {
        Insecure.MD5.hash(data: data).description  // expect: MD5
    }
}
