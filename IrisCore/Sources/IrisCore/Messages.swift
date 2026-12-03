// Port of core/protocol/Messages.kt: the link setup messages on svc5.
import Foundation

public enum LinkSetupMsgType {
    public static let requestEncryption = 1
    public static let enableEncryption = 2
    public static let endLinkSetup = 0x1000
}

public enum ServiceIds {
    public static let linkSetup = 5
    public static let atc = 10
    public static let identity = 36
}

/// First handshake message: the initiator proposes ECDH parameters.
public struct RequestEncryption {
    public var publicKey: [UInt8]
    public var challenge: [UInt8]
    public var ellipticCurve: Int = 0
    public var supportedParameters: Int
    public var keyHint: [[UInt8]] = []
    public var quirks: Int = 0
    public var airshieldVersion: Int = 16
    public var hasSupportedParameters = true

    public init(publicKey: [UInt8], challenge: [UInt8], supportedParameters: Int) {
        self.publicKey = publicKey
        self.challenge = challenge
        self.supportedParameters = supportedParameters
    }

    public func encode() -> [UInt8] {
        var parts = Wire.fieldBytes(1, publicKey)
        parts += Wire.fieldBytes(2, challenge)
        parts += Wire.fieldVarint(3, UInt64(ellipticCurve))
        parts += Wire.fieldVarint(4, UInt64(supportedParameters))
        for hint in keyHint { parts += Wire.fieldBytes(5, hint) }
        parts += Wire.fieldVarintNonZero(6, UInt64(quirks))
        parts += Wire.fieldVarint(7, UInt64(airshieldVersion))
        return parts
    }

    public static func decode(_ data: [UInt8]) throws -> RequestEncryption {
        let f = try Wire.parse(data)
        var r = RequestEncryption(publicKey: f.bytes(1), challenge: f.bytes(2), supportedParameters: Int(truncatingIfNeeded: f.varint(4)))
        r.ellipticCurve = Int(truncatingIfNeeded: f.varint(3))
        r.keyHint = f.repeatedBytes(5)
        r.quirks = Int(truncatingIfNeeded: f.varint(6))
        r.airshieldVersion = Int(truncatingIfNeeded: f.varint(7))
        r.hasSupportedParameters = f.has(4)
        return r
    }
}

/// Second handshake message: the responder accepts and provides the seed and IV.
public struct EnableEncryption {
    public var publicKey: [UInt8]
    public var seed: [UInt8]
    public var iv: [UInt8]
    /// The sender's preamble seq, unsigned 32-bit.
    public var base: UInt64 = 0
    public var parameters: Int
    public var quirks: Int = 0
    public var phasedLinkSetupSupported: Int = 0
    public var supportedLinkSetupServices: UInt64 = 0
    public var linkSwitchVersionSupported: Int = 0
    public var hasParameters = true

    public init(publicKey: [UInt8], seed: [UInt8], iv: [UInt8], base: UInt64, parameters: Int) {
        self.publicKey = publicKey
        self.seed = seed
        self.iv = iv
        self.base = base
        self.parameters = parameters
    }

    /// Fields 1 to 5 always; 6 to 9 only when non-zero.
    public func encode() -> [UInt8] {
        var parts = Wire.fieldBytes(1, publicKey)
        parts += Wire.fieldBytes(2, seed)
        parts += Wire.fieldBytes(3, iv)
        parts += Wire.fieldVarint(4, base)
        parts += Wire.fieldVarint(5, UInt64(parameters))
        parts += Wire.fieldVarintNonZero(6, UInt64(quirks))
        parts += Wire.fieldVarintNonZero(7, UInt64(phasedLinkSetupSupported))
        parts += Wire.fieldVarintNonZero(8, supportedLinkSetupServices)
        parts += Wire.fieldVarintNonZero(9, UInt64(linkSwitchVersionSupported))
        return parts
    }

    public static func decode(_ data: [UInt8]) throws -> EnableEncryption {
        let f = try Wire.parse(data)
        let hasParameters = f.has(5)
        // Left out, the glasses mean 31: Multikey on.
        var e = EnableEncryption(publicKey: f.bytes(1), seed: f.bytes(2), iv: f.bytes(3), base: f.varint(4),
                                 parameters: hasParameters ? Int(truncatingIfNeeded: f.varint(5)) : 31)
        e.quirks = Int(truncatingIfNeeded: f.varint(6))
        e.phasedLinkSetupSupported = Int(truncatingIfNeeded: f.varint(7))
        e.supportedLinkSetupServices = f.varint(8)
        e.linkSwitchVersionSupported = Int(truncatingIfNeeded: f.varint(9))
        e.hasParameters = hasParameters
        return e
    }
}

/// Final handshake message: {1 state, 2 stream uuid, 3 link uuid}.
public enum EndLinkSetup {
    public static let ready = 0
    public static let main = 1

    public static func encode(state: Int, streamUuid: [UInt8], linkUuid: [UInt8]) -> [UInt8] {
        // The glasses drop the channel silently on a non-v4 uuid.
        precondition(LinkUuid.isValid(streamUuid) && LinkUuid.isValid(linkUuid), "EndLinkSetup uuids must be RFC 4122 v4")
        return Wire.fieldVarint(1, UInt64(state)) + Wire.fieldBytes(2, streamUuid) + Wire.fieldBytes(3, linkUuid)
    }
}

public enum LinkUuid {
    /// Foundation's UUID() is version 4, variant 10xx.
    public static func random() -> [UInt8] {
        let u = UUID().uuid
        return [u.0, u.1, u.2, u.3, u.4, u.5, u.6, u.7, u.8, u.9, u.10, u.11, u.12, u.13, u.14, u.15]
    }

    public static func isValid(_ b: [UInt8]) -> Bool {
        b.count == 16 && (b[6] & 0xF0) == 0x40 && (b[8] & 0xC0) == 0x80
    }
}
