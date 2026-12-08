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

    /// The glasses' device EC public key as 64 raw bytes — Meta's final receipt names it
    /// `additional_data.device_ec_public_key`, "the key their constellation manifest lists them by". Searched for
    /// anywhere in the body (the exact nesting varies); nil if absent or not a P-256 public key.
    public func deviceEcPublicKey() -> [UInt8]? {
        guard let json = try? JSONSerialization.jsonObject(with: Data(bodyJson)),
              let b64 = findJsonString(json, key: "device_ec_public_key"),
              let data = Data(base64Encoded: b64, options: .ignoreUnknownCharacters) else { return nil }
        return rawPublicKey([UInt8](data))
    }

    /// Every key name in the body, sorted, descending into string-encoded JSON (Meta double-encodes
    /// `additional_data`) — for diagnosing where a field lives when extraction misses.
    public func allKeys() -> [String] {
        guard let json = try? JSONSerialization.jsonObject(with: Data(bodyJson)) else { return [] }
        var keys = Set<String>()
        collectJsonKeys(json, into: &keys)
        return keys.sorted()
    }
}

/// Depth-first search for the first string value under `key`, through nested objects, arrays, and any string value
/// that is itself JSON (Meta's `additional_data` is a JSON string).
private func findJsonString(_ json: Any, key: String) -> String? {
    if let dict = json as? [String: Any] {
        if let s = dict[key] as? String { return s }
        for v in dict.values { if let found = findJsonString(v, key: key) { return found } }
    } else if let arr = json as? [Any] {
        for v in arr { if let found = findJsonString(v, key: key) { return found } }
    } else if let s = json as? String, let nested = try? JSONSerialization.jsonObject(with: Data(s.utf8)) {
        return findJsonString(nested, key: key)
    }
    return nil
}

private func collectJsonKeys(_ json: Any, into keys: inout Set<String>) {
    if let dict = json as? [String: Any] {
        for (k, v) in dict { keys.insert(k); collectJsonKeys(v, into: &keys) }
    } else if let arr = json as? [Any] {
        for v in arr { collectJsonKeys(v, into: &keys) }
    } else if let s = json as? String, let nested = try? JSONSerialization.jsonObject(with: Data(s.utf8)) {
        collectJsonKeys(nested, into: &keys)
    }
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
