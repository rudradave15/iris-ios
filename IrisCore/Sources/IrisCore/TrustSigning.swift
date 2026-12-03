// Port of core/identity/Trust.kt's signing path and Der.kt: a SHA-256 digest signed as the glasses check it
// (NONEwithECDSA, r then low s, 64 bytes), and the ENABLE_TRUST message built from it.
import CryptoKit
import Foundation
import Security

public struct TrustError: Error, CustomStringConvertible {
    public let message: String
    public init(_ message: String) { self.message = message }
    public var description: String { message }
}

/// Minimal 256-bit big-endian arithmetic, just enough to canonicalise an ECDSA `s` to the low half.
enum Big256 {
    /// The secp256r1 group order.
    static let order: [UInt8] = [
        0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51,
    ]
    static let halfOrder: [UInt8] = shiftRight1(order)

    /// Left-pad or right-trim a magnitude to exactly 32 bytes.
    static func pad32(_ bytes: [UInt8]) -> [UInt8] {
        if bytes.count == 32 { return bytes }
        if bytes.count > 32 { return Array(bytes.suffix(32)) }
        return [UInt8](repeating: 0, count: 32 - bytes.count) + bytes
    }

    /// -1, 0 or 1 for a < b, a == b, a > b. Both must be 32 bytes.
    static func compare(_ a: [UInt8], _ b: [UInt8]) -> Int {
        for i in 0..<32 where a[i] != b[i] { return a[i] < b[i] ? -1 : 1 }
        return 0
    }

    /// a - b, assuming a >= b; both 32 bytes.
    static func subtract(_ a: [UInt8], _ b: [UInt8]) -> [UInt8] {
        var out = [UInt8](repeating: 0, count: 32)
        var borrow = 0
        for i in stride(from: 31, through: 0, by: -1) {
            let diff = Int(a[i]) - Int(b[i]) - borrow
            if diff < 0 { out[i] = UInt8(diff + 256); borrow = 1 } else { out[i] = UInt8(diff); borrow = 0 }
        }
        return out
    }

    static func shiftRight1(_ a: [UInt8]) -> [UInt8] {
        var out = [UInt8](repeating: 0, count: a.count)
        var carry: UInt8 = 0
        for i in 0..<a.count {
            out[i] = (a[i] >> 1) | (carry << 7)
            carry = a[i] & 1
        }
        return out
    }
}

/// Decode an X9.62 ECDSA DER signature (`SEQUENCE { INTEGER r, INTEGER s }`) to r and s, each 32 bytes.
func decodeEcdsaDer(_ der: [UInt8]) throws -> (r: [UInt8], s: [UInt8]) {
    var reader = DerReader(der)
    var sequence = DerReader(try reader.read(DerReader.sequence))
    let r = try sequence.read(DerReader.integer)
    let s = try sequence.read(DerReader.integer)
    return (Big256.pad32(r), Big256.pad32(s))
}

/// Just enough DER to walk `SEQUENCE { INTEGER, INTEGER }`.
struct DerReader {
    static let integer = 0x02
    static let sequence = 0x30

    private let data: [UInt8]
    private var position = 0
    init(_ data: [UInt8]) { self.data = data }

    mutating func read(_ expectedTag: Int) throws -> [UInt8] {
        guard position < data.count else { throw TrustError("DER truncated") }
        let tag = Int(data[position]); position += 1
        guard tag == expectedTag else { throw TrustError("DER tag \(tag) != \(expectedTag)") }
        var length = try nextByte()
        if length & 0x80 != 0 {
            let count = length & 0x7F
            guard count >= 1, count <= 4 else { throw TrustError("DER length form unsupported") }
            length = 0
            for _ in 0..<count { length = (length << 8) | (try nextByte()) }
        }
        guard length >= 0, position + length <= data.count else { throw TrustError("DER truncated") }
        defer { position += length }
        return Array(data[position..<position + length])
    }

    private mutating func nextByte() throws -> Int {
        guard position < data.count else { throw TrustError("DER truncated") }
        defer { position += 1 }
        return Int(data[position])
    }
}

/// A SHA-256 `digest` (32 bytes) signed as the glasses check signatures: NONEwithECDSA, r then low s, 64 bytes.
public func signTrustDigest(privateKeyPem: [UInt8], digest: [UInt8]) throws -> [UInt8] {
    guard digest.count == 32 else { throw TrustError("the challenge is a SHA-256 digest and must be 32 bytes, got \(digest.count)") }
    let key = try signingKey(fromPem: privateKeyPem)

    var error: Unmanaged<CFError>?
    let attributes: [String: Any] = [
        kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
        kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
    ]
    guard let secKey = SecKeyCreateWithData(key.x963Representation as CFData, attributes as CFDictionary, &error) else {
        throw TrustError("could not build the signing key: \(error.map { "\($0.takeRetainedValue())" } ?? "unknown")")
    }
    // The "Digest" variant signs the 32 bytes as given, without hashing again (NONEwithECDSA).
    guard let der = SecKeyCreateSignature(secKey, .ecdsaSignatureDigestX962SHA256, Data(digest) as CFData, &error) as Data? else {
        throw TrustError("signing failed: \(error.map { "\($0.takeRetainedValue())" } ?? "unknown")")
    }

    let (r, s) = try decodeEcdsaDer([UInt8](der))
    let canonicalS = Big256.compare(s, Big256.halfOrder) > 0 ? Big256.subtract(Big256.order, s) : s
    return Big256.pad32(r) + Big256.pad32(canonicalS)
}

/// ENABLE_TRUST (message type 0x1000): `{1: SHA256(app_pubkey), 2: ECDSA sig over the txChallenge, 3: capabilities}`.
public func buildEnableTrust(appPublicKey64: [UInt8], privateKeyPem: [UInt8], txChallenge: [UInt8]) throws -> [UInt8] {
    guard txChallenge.count == 32 else { throw TrustError("the channel binding must be a 32-byte SHA-256 digest") }
    let pubkeyHash = Array(SHA256.hash(data: Data(appPublicKey64)))
    let signature = try signTrustDigest(privateKeyPem: privateKeyPem, digest: txChallenge)
    return Wire.fieldBytes(1, pubkeyHash)
        + Wire.fieldBytes(2, signature)
        + Wire.fieldVarint(3, UInt64(resignProvisioningCapabilities))
}
