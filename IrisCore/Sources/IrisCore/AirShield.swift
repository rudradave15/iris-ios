// Port of core/protocol/Ecdh.kt, Kdf.kt and Cipher.kt: ECDH on P-256, the AirShield key schedule,
// and the per-frame AES-256-CBC + truncated HMAC-SHA256 cipher.
import CommonCrypto
import CryptoKit
import Foundation

public struct AuthenticationError: Error, CustomStringConvertible {
    public let description: String
    public init(_ description: String) { self.description = description }
}

func sha256(_ parts: [UInt8]...) -> [UInt8] {
    var h = SHA256()
    for p in parts { h.update(data: p) }
    return Array(h.finalize())
}

func hmacSha256(key: [UInt8], _ data: [UInt8]) -> [UInt8] {
    Array(HMAC<SHA256>.authenticationCode(for: data, using: SymmetricKey(data: key)))
}

func le32(_ value: UInt32) -> [UInt8] {
    [UInt8(value & 0xFF), UInt8((value >> 8) & 0xFF), UInt8((value >> 16) & 0xFF), UInt8((value >> 24) & 0xFF)]
}

public enum Ecdh {
    public static func generate() -> P256.KeyAgreement.PrivateKey { P256.KeyAgreement.PrivateKey() }

    /// From a 32-byte big-endian scalar.
    public static func privateKey(scalar: [UInt8]) throws -> P256.KeyAgreement.PrivateKey {
        try P256.KeyAgreement.PrivateKey(rawRepresentation: scalar)
    }

    /// The wire form of a public key: 64 raw bytes of x ‖ y.
    public static func raw(_ key: P256.KeyAgreement.PrivateKey) -> [UInt8] { Array(key.publicKey.rawRepresentation) }

    /// The 32-byte shared secret, the X coordinate of the shared point.
    public static func sharedSecret(_ key: P256.KeyAgreement.PrivateKey, peer64: [UInt8]) throws -> [UInt8] {
        guard peer64.count == 64 else { throw ProtocolFormatError("peer public key must be 64 bytes, got \(peer64.count)") }
        let peer = try P256.KeyAgreement.PublicKey(rawRepresentation: peer64)
        return try key.sharedSecretFromKeyAgreement(with: peer).withUnsafeBytes { Array($0) }
    }
}

/// One direction's key set: AES-256, HMAC-SHA256, and the initial CBC IV.
public struct SessionKeys {
    public let aesKey: [UInt8]
    public let hmacKey: [UInt8]
    public let iv: [UInt8]
}

public enum Kdf {
    static let airshieldInfo = Array("AirShield".utf8)
    static let hmacDeriveLabel = Array("hmac_derive".utf8)
    // QCS7: "AirShield" in a 128-byte label, then u32 32 and u32 256.
    static let qcs7Info = airshieldInfo + [UInt8](repeating: 0, count: 128 - airshieldInfo.count) + [32, 0, 0, 0, 0, 1, 0, 0]

    /// EncryptionParameters flag 0x04: a separate HMAC key.
    public static let multikey = 4
    public static let quirksQcs7 = 1

    public static func deriveDirectionKeys(secret: [UInt8], nonce: [UInt8], seed: [UInt8], preambleIv: [UInt8],
                                           multikey: Bool = true, quirks: Int = 0) -> SessionKeys {
        precondition(secret.count == 32 && preambleIv.count == 16, "bad secret or IV size")
        let info = quirks == quirksQcs7 ? qcs7Info : airshieldInfo
        let aesKey = expand(hmacSha256(key: sha256(nonce, seed), secret), info)
        if !multikey { return SessionKeys(aesKey: aesKey, hmacKey: aesKey, iv: preambleIv) }
        let hmacKey = expand(hmacSha256(key: sha256(seed, nonce, hmacDeriveLabel), secret), info)
        return SessionKeys(aesKey: aesKey, hmacKey: hmacKey, iv: preambleIv)
    }

    // RFC 5869 T(1): one HMAC-SHA256 block is the whole 32-byte key.
    static func expand(_ prk: [UInt8], _ info: [UInt8]) -> [UInt8] { hmacSha256(key: prk, info + [1]) }
}

public enum AirShieldCipher {
    public static let tagSize = 8
    public static let block = 16
    static let padOffset = 0xC0
    static let counterPrefix: UInt32 = 0x0000_0202

    /// Modified PKCS#7: the pad byte is pad_len + 0xC0, and aligned input gets a whole block.
    public static func pad(_ data: [UInt8]) -> [UInt8] {
        let padLen = block - data.count % block
        return data + [UInt8](repeating: UInt8((padLen + padOffset) & 0xFF), count: padLen)
    }

    public static func stripPad(_ data: [UInt8]) -> [UInt8] {
        guard let last = data.last else { return data }
        let padLen = (Int(last) - padOffset) & 0xFF
        guard (1...block).contains(padLen), padLen <= data.count else { return data }
        for i in (data.count - padLen)..<data.count where data[i] != last { return data }
        return Array(data[0..<(data.count - padLen)])
    }

    static func aesCbc(key: [UInt8], iv: [UInt8], data: [UInt8], encrypt: Bool) -> [UInt8] {
        var out = [UInt8](repeating: 0, count: data.count + kCCBlockSizeAES128)
        let outCount = out.count
        var moved = 0
        let status = CCCrypt(CCOperation(encrypt ? kCCEncrypt : kCCDecrypt), CCAlgorithm(kCCAlgorithmAES),
                             CCOptions(0), key, key.count, iv, data, data.count, &out, outCount, &moved)
        precondition(status == kCCSuccess, "AES-CBC failed: \(status)")
        return Array(out.prefix(moved))
    }
}

/// One direction's crypto on AirShield DATA frame bodies: seal for tx, unseal for rx.
public final class FrameCrypto {
    private let aesKey: [UInt8]
    private let hmacKey: [UInt8]
    private var iv: [UInt8]
    private var seq: UInt32
    private let macPrefix: [UInt8]

    public init(keys: SessionKeys, initSeq: UInt32 = 0, quirks: Int = 0) {
        precondition(keys.aesKey.count == 32 && keys.hmacKey.count == 32 && keys.iv.count == 16, "bad key/iv sizes")
        aesKey = keys.aesKey
        hmacKey = keys.hmacKey
        iv = keys.iv
        seq = initSeq
        macPrefix = le32(AirShieldCipher.counterPrefix | (UInt32(quirks & 0xFF) << 24))
    }

    private func mac(_ blockCount: Int, _ ciphertext: [UInt8]) -> [UInt8] {
        Array(hmacSha256(key: hmacKey, macPrefix + le32(seq) + [UInt8(blockCount)] + ciphertext).prefix(AirShieldCipher.tagSize))
    }

    public func seal(_ plaintext: [UInt8]) -> [UInt8] {
        let ct = AirShieldCipher.aesCbc(key: aesKey, iv: iv, data: AirShieldCipher.pad(plaintext), encrypt: true)
        let blockCount = ct.count / AirShieldCipher.block - 1
        precondition((0...0xFF).contains(blockCount), "plaintext too large for a single AirShield frame")
        let frame = mac(blockCount, ct) + [UInt8(blockCount)] + ct
        iv = Array(ct.suffix(AirShieldCipher.block))
        seq &+= 1
        return frame
    }

    /// Verify and decrypt one DATA frame body. The pad stays; DataX takes it off.
    public func unseal(_ frame: [UInt8]) throws -> [UInt8] {
        guard frame.count >= AirShieldCipher.tagSize + 1 + AirShieldCipher.block else { throw AuthenticationError("frame too short") }
        let tag = Array(frame[0..<AirShieldCipher.tagSize])
        let blockCount = Int(frame[AirShieldCipher.tagSize])
        let ct = Array(frame[(AirShieldCipher.tagSize + 1)...])
        guard ct.count == (blockCount + 1) * AirShieldCipher.block else {
            throw AuthenticationError("ciphertext length does not match the block count")
        }
        let expected = mac(blockCount, ct)
        var diff: UInt8 = 0
        for i in 0..<AirShieldCipher.tagSize { diff |= tag[i] ^ expected[i] }
        guard diff == 0 else { throw AuthenticationError("MAC verification failed") }
        let plaintext = AirShieldCipher.aesCbc(key: aesKey, iv: iv, data: ct, encrypt: false)
        iv = Array(ct.suffix(AirShieldCipher.block))
        seq &+= 1
        return plaintext
    }
}
