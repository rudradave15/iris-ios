// Port of the EC owner-key helpers from core/identity (Credentials.kt, KeyHint.kt), on CryptoKit.
import CryptoKit
import Foundation

/// A problem with an owner key or its PEM.
public struct CredentialsError: Error, CustomStringConvertible {
    public let message: String
    public init(_ message: String) { self.message = message }
    public var description: String { message }
}

/// An owner key in the two forms the ownership flow and the store need.
public struct OwnerKey {
    /// A PKCS#8 PEM, as the key store keeps it.
    public let pem: [UInt8]
    /// The public key as 64 raw bytes, x then y.
    public let publicKey64: [UInt8]
    public init(pem: [UInt8], publicKey64: [UInt8]) {
        self.pem = pem
        self.publicKey64 = publicKey64
    }
}

/// A fresh EC P-256 owner key, as a PKCS#8 PEM.
public func generateOwnerKey() -> OwnerKey {
    let key = P256.Signing.PrivateKey()
    return OwnerKey(pem: Array(key.pemRepresentation.utf8), publicKey64: Array(key.publicKey.rawRepresentation))
}

/// Load an existing owner key in the same shape `generateOwnerKey` returns (PKCS#8 or SEC1 PEM).
public func ownerKeyFromPem(_ pem: [UInt8]) throws -> OwnerKey {
    let key = try signingKey(fromPem: pem)
    return OwnerKey(pem: pem, publicKey64: Array(key.publicKey.rawRepresentation))
}

/// The 64 raw bytes (x ‖ y) of a public key given as raw-64, uncompressed-65 (0x04 ‖ x ‖ y), or an X.509/SPKI DER.
public func rawPublicKey(_ encoded: [UInt8]) -> [UInt8]? {
    if encoded.count == 64 { return encoded }
    if encoded.count == 65, encoded[0] == 0x04 { return Array(encoded[1...]) }
    if let key = try? P256.Signing.PublicKey(derRepresentation: Data(encoded)) { return Array(key.rawRepresentation) }
    return nil
}

/// Read a P-256 signing key from a PKCS#8 or SEC1 PEM, mapping CryptoKit's errors to `CredentialsError`.
func signingKey(fromPem pem: [UInt8]) throws -> P256.Signing.PrivateKey {
    do {
        return try P256.Signing.PrivateKey(pemRepresentation: String(decoding: pem, as: UTF8.self))
    } catch {
        throw CredentialsError("the owner key is not a P-256 private key PEM: \(error)")
    }
}
