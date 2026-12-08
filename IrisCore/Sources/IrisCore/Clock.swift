// Port of core/connection/Clock.kt: svc22 clock sync, sent on every connect like the Meta app so the glasses'
// clock/timezone match the phone and captures are stamped correctly.
import Foundation

/// svc22, device_info: the clock/timezone request.
public let svcDeviceInfo = 22
public let mtDeviceInfoRequest = 1

/// A DeviceInfoRequest (messageType 1) setting the glasses' clock to now: `{1: Timestamp{1: secs, 2: nanos}, 2: tz id, 3: request uuid}`.
public func clockSyncPayload(date: Date = Date(), timeZoneId: String = TimeZone.current.identifier) -> [UInt8] {
    let now = date.timeIntervalSince1970
    let seconds = UInt64(now)
    let nanos = UInt64((now - Double(seconds)) * 1_000_000_000)
    let timestamp = Wire.fieldVarint(1, seconds) + Wire.fieldVarint(2, nanos)
    let requestId = withUnsafeBytes(of: UUID().uuid) { [UInt8]($0) }
    return Wire.fieldBytes(1, timestamp) + Wire.fieldString(2, timeZoneId) + Wire.fieldBytes(3, requestId)
}
