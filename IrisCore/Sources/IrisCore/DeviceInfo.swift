// Port of core/connection/DeviceInfo.kt: the svc100 (peer_build_info) device identity push.
import Foundation

/// svc100, peer_build_info. The glasses push their build fingerprint and serial as message type 3.
public let svcPeerBuildInfo = 100
public let peerDeviceInfoType = 3
/// svc100 GET_INFO (empty payload): asks the glasses for their peer device info, answered with type 3. Visor sends it
/// on every READY as a canary (core/connection Canary.kt); the glasses don't reliably push it unasked.
public let peerGetInfoType = 1

/// svc100 device identity: build fingerprint and serial.
public struct DeviceInfo {
    public let build: String
    public let serial: String
    public let deviceUuid: String
    public let model: String
    /// The wearables release version (field 9), e.g. 129.0.0.218.272.
    public let wearablesRelease: String
    /// The classic (BR/EDR) address (field 6), as AA:BB:CC:DD:EE:FF.
    public let btcAddress: String
}

/// A build fingerprint's parts: "Meta/<product>/<device>:14/<id>/<firmware>:<type>/release-keys"; `device` lowercase.
public struct Fingerprint {
    public let product: String
    public let device: String
    public let firmware: String
    public let type: String
    /// The device type Meta's update and pack servers know the glasses by.
    public var otaType: String { "ota.\(product).\(type)" }
}

/// Null without a fingerprint or for one too short to name the device; a missing firmware part reads empty.
public func parseBuild(_ build: String?) -> Fingerprint? {
    guard let build else { return nil }
    let parts = build.split(separator: "/", omittingEmptySubsequences: false).map(String.init)
    guard parts.count > 2 else { return nil }
    let deviceField = parts[2].split(separator: ":", omittingEmptySubsequences: false).map(String.init)
    let releaseField = parts.count > 4 ? parts[4].split(separator: ":", omittingEmptySubsequences: false).map(String.init) : []
    return Fingerprint(
        product: parts[1],
        device: (deviceField.first ?? "").lowercased(),
        firmware: releaseField.first ?? "",
        type: releaseField.count > 1 ? releaseField[1] : "user")
}

/// The Meta app's product ids by the device codename a build fingerprint names.
private let productIds: [String: Int] = [
    "stella": 257, "hammerhead": 258, "greatwhite": 259, "zebra": 262, "lager": 263, "mako": 264,
    "pylades": 265, "greathammerhead": 266, "topaz": 267, "orca": 268, "oatmeal": 269, "diamond": 514,
    "colada": 770, "tiki": 771, "swiftlet": 1537, "ithaca": 1538, "amethyst": 1793, "solvang": 2049,
]

public func productId(_ build: String?) -> Int? {
    guard let device = parseBuild(build)?.device else { return nil }
    return productIds[device]
}

private let displayProducts: Set<Int> = [259, 270, 271]
public func isDisplayProduct(_ product: Int?) -> Bool { product.map { displayProducts.contains($0) } ?? false }

/// The name Meta sells a model under, for the product ids Visor has seen named; nil for the others.
public func productName(_ product: Int?) -> String? {
    if product == 257 { return "Ray-Ban Stories" }
    if isDisplayProduct(product) { return "Meta Ray-Ban Display" }
    switch product {
    case 264: return "Oakley Meta Vanguard"
    case 265: return "Oakley Meta HSTN"
    case 266: return "Ray-Ban Meta (Gen 2)"
    default: return nil
    }
}

// Audio-only glasses: orca refuses the captures service and Wi-Fi.
private let noCameraProducts: Set<Int> = [268]
/// False for glasses with no camera; true when the product is not known.
public func hasCamera(_ product: Int?) -> Bool { !(product.map { noCameraProducts.contains($0) } ?? false) }

public func isDisplayBuild(_ build: String?) -> Bool { isDisplayProduct(productId(build)) }

private func latin1(_ bytes: [UInt8]) -> String {
    String(String.UnicodeScalarView(bytes.map { UnicodeScalar($0) }))
}

private func uuidShaped(_ text: String) -> Bool {
    text.count == 36 && text.split(separator: "-", omittingEmptySubsequences: false).map(\.count) == [8, 4, 4, 4, 12]
}

/// Decode a svc100/3 DeviceInfo push.
public func decodePeerDeviceInfo(_ payload: [UInt8]) throws -> DeviceInfo {
    let fields = try Wire.parse(payload)
    let deviceUuid = latin1(fields.bytes(4))
    return DeviceInfo(
        build: latin1(fields.bytes(1)),
        serial: latin1(fields.bytes(2)),
        deviceUuid: uuidShaped(deviceUuid) ? deviceUuid : "",
        model: latin1(fields.bytes(8)),
        wearablesRelease: latin1(fields.bytes(9)),
        btcAddress: latin1(fields.bytes(6)))
}
