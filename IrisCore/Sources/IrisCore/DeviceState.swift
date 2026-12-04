// Port of core/connection/Status.kt (the DeviceState subset): svc28 device-state pushes — battery, wear, case, etc.
import Foundation

/// svc28, smartglasses_appmanager: device-state pushes.
public let svcStatus = 28
public let mtStatusInit = 1000
private let subscriptionDeviceState: UInt64 = 1
private let mtDeviceStateStart = 2005

/// Every svc28 message type that carries a DeviceState. 2005 is the snapshot; the rest name one field.
public func isDeviceStateType(_ messageType: Int) -> Bool {
    (2005...2037).contains(messageType) || (2039...2044).contains(messageType)
}

private func nm(_ table: [UInt64: String], _ v: UInt64) -> String { table[v] ?? "UNKNOWN_\(v)" }

private let chargeState: [UInt64: String] = [0: "NO_DATA", 1: "CHARGING", 2: "CHARGING_FULL", 3: "CHARGING_LOW", 4: "NOT_CHARGING"]
private let chargingStates: Set<String> = ["CHARGING", "CHARGING_FULL", "CHARGING_LOW"]
private let batteryHealth: [UInt64: String] = [0: "UNKNOWN", 1: "NORMAL", 2: "WARNING", 3: "CRITICAL", 4: "SHUTDOWN", 5: "EMERGENCY_SHUTDOWN"]
private let mountState: [UInt64: String] = [0: "NONE", 1: "DON", 2: "DOFF"]
private let cameraState: [UInt64: String] = [
    0: "NO_STATE", 1: "CAPTURE_PHOTO_STARTED", 2: "CAPTURE_VIDEO_STARTED", 3: "CAPTURE_COMPLETED", 4: "CAPTURE_FAILED",
    5: "CAPTURE_READY", 6: "CAMERA_FAILING", 7: "CAPTURE_PREVIEW_STARTED", 8: "CAPTURE_PREVIEW_PHOTO_STARTED",
    9: "CAPTURE_PREVIEW_VIDEO_STARTED", 10: "CAPTURE_READY_PREVIEW_ON"]
private let hingeState: [UInt64: String] = [0: "UNKNOWN", 1: "OPEN", 2: "CLOSED"]
private let casePlatform: [UInt64: String] = [
    0: "UNKNOWN", 1: "CABO", 2: "LYNX", 3: "BORA", 4: "RIO", 5: "BORACAY", 6: "BATAN", 7: "ORCA", 8: "TIGERFISH",
    9: "BRANZINO", 10: "BORA_ULC", 11: "ORCA_ULC", 16: "SHALE", 17: "FUJI", 18: "RAPTOR", 19: "TOPAZ", 20: "BLUEFIN",
    21: "BIGEYE", 253: "COCOS"]

public struct Battery {
    public let percent: Int
    public let charging: Bool
    public let chargeState: String
    public let health: String
    public let volts: Double
    public let temperatureC: Double
}

public struct CaseBattery {
    public let known: Bool
    public let present: Bool
    public let level: Int
    public let percent: Int?
    public let charging: Bool
    public let platform: String
}

/// What Iris reads of a DeviceState message.
public struct DeviceState {
    public var battery: Battery?
    public var caseBattery: CaseBattery?
    public var camera: String?
    public var hinge: String?
    public var mount: String?
    public var streamingActive: Bool?
    /// Band battery percent (Display's Neural Band), when present.
    public var bandBattery: Int?
    public var bandCharging: Bool?
    public init() {}

    /// DON means the glasses are being worn.
    public var worn: Bool? { mount.map { $0 == "DON" } }
}

private func int32(_ value: UInt64) -> Int { Int(Int32(truncatingIfNeeded: value)) }
private func boolOf(_ value: UInt64) -> Bool { value != 0 }

/// Merge a svc28 DeviceState push (full snapshot or partial) into `base`. `display` is false for Ray-Ban/Oakley.
public func decodeDeviceStatePush(_ payload: [UInt8], display: Bool, base: DeviceState?) throws -> DeviceState {
    let body = display ? try Wire.parse(payload).bytes(1) : payload
    let top = try Wire.parse(body)
    var state = base ?? DeviceState()

    if top.has(1) {
        let b = try Wire.parse(top.bytes(1))
        let charge = nm(chargeState, b.varint(2))
        state.battery = Battery(
            percent: Int(b.varint(3)), charging: chargingStates.contains(charge), chargeState: charge,
            health: nm(batteryHealth, b.varint(1)),
            volts: Double(b.varint(5)) / 1000.0, temperatureC: Double(b.varint(4)) / 1000.0)
    }
    if top.has(2) {
        let c = try Wire.parse(top.bytes(2))
        let level = int32(c.varint(3))
        let scale = c.varint(7) != 0 ? c.varint(7) : 4
        // Avoid building a range from an untrusted varint (Int(scale) could trap on a huge value).
        let known = level >= 0 && UInt64(level) <= scale
        state.caseBattery = CaseBattery(
            known: known, present: boolOf(c.varint(8)), level: level,
            percent: (known && scale == 100) ? level : nil,
            charging: boolOf(c.varint(2)), platform: nm(casePlatform, c.varint(9)))
    }
    if top.has(3) { state.camera = nm(cameraState, top.varint(3)) }
    if top.has(6) { state.hinge = nm(hingeState, top.varint(6)) }
    if top.has(9) { state.mount = nm(mountState, top.varint(9)) }
    if top.has(17) { state.streamingActive = boolOf(top.varint(17)) }
    if top.has(23) {
        let b = try Wire.parse(top.bytes(23))
        state.bandBattery = Int(b.varint(1))
        state.bandCharging = b.varint(2) == 1
    }
    return state
}

/// A CompanionDeviceInit (message type 1000) that subscribes to DEVICE_STATE. Send it on svc28.
public func deviceStateSubscribePayload() -> [UInt8] {
    Wire.fieldBytes(1, Wire.varint(subscriptionDeviceState)) + Wire.fieldString(2, UUID().uuidString)
}
