// Port of the Receipt and DeviceIdentity wire types from core/identity/provision/Provision.kt.
import Foundation

/// An ownership receipt as carried over svc36: `{1: signature, 2: JSON body}`.
public struct Receipt {
    public let signature: [UInt8]
    /// The receipt body, kept as the exact bytes the signature covers.
    public let bodyJson: [UInt8]

    public init(signature: [UInt8], bodyJson: [UInt8]) {
        self.signature = signature
        self.bodyJson = bodyJson
    }

    public func encode() -> [UInt8] {
        Wire.fieldBytes(1, signature) + Wire.fieldBytes(2, bodyJson)
    }

    public static func decode(_ data: [UInt8]) throws -> Receipt {
        let fields = try Wire.parse(data)
        return Receipt(signature: fields.bytes(1), bodyJson: fields.bytes(2))
    }

    /// The body parsed for its fields (order does not matter for reading), or nil if it is not JSON.
    public var info: JSONObject? { JSONObject.parse(bodyJson) }
}

/// IdentityResponse `{1: certificate, 2: serial, 3: registration challenge, 4: DRK present, 5: secondary certificate}`.
public struct DeviceIdentity {
    public let certDer: [UInt8]
    public let serial: String
    public let registration: [UInt8]
    public let secondaryCert: [UInt8]

    public init(certDer: [UInt8], serial: String, registration: [UInt8], secondaryCert: [UInt8]) {
        self.certDer = certDer
        self.serial = serial
        self.registration = registration
        self.secondaryCert = secondaryCert
    }

    public static func decode(_ data: [UInt8]) throws -> DeviceIdentity {
        let fields = try Wire.parse(data)
        return DeviceIdentity(
            certDer: fields.bytes(1),
            serial: String(decoding: fields.bytes(2), as: UTF8.self),
            registration: fields.bytes(3),
            secondaryCert: fields.bytes(5))
    }
}
