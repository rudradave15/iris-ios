// Port of core/session/ChannelRegistry.kt: which DataX channel is talking to which service, right now.
import Foundation

/// Which DataX channel is talking to which service, right now.
public final class ChannelRegistry {

    // Not 1: 0x8001 is the link setup channel.
    private static let firstLocalChannel = 0x0002

    private var local: [Int: Int] = [:]
    private var peer: [Int: Int] = [:]
    private var nextChannel = ChannelRegistry.firstLocalChannel

    public init() {}

    /// Allocate the next channel id for a channel this side opens, with the originator bit.
    public func nextLocalChannel() -> Int {
        let channel = nextChannel
        nextChannel += 1
        return DataXConnection.originatorBit | channel
    }

    /// Record the service of a channel this side opened.
    public func bindLocal(_ channelId: Int, _ serviceId: Int) {
        local[key(channelId)] = serviceId
    }

    /// The service of `channelId`, a channel this side opened, or 0 when it is not open.
    public func localService(_ channelId: Int) -> Int {
        local[key(channelId)] ?? 0
    }

    /// Record the service named on an inbound frame, whichever side opened the channel.
    public func bindInbound(_ channelId: Int, _ serviceId: Int) {
        let k = key(channelId)
        // A channel with the originator bit was opened by the peer; without it, by us.
        if DataXConnection.hasOriginatorBit(channelId) { peer[k] = serviceId } else { local[k] = serviceId }
    }

    /// The service on `channelId`, or 0 when nothing has named one.
    public func serviceForInbound(_ channelId: Int) -> Int {
        let k = key(channelId)
        return (DataXConnection.hasOriginatorBit(channelId) ? peer[k] : local[k]) ?? 0
    }

    /// Forget `channelId`, and return the service it had, or 0.
    public func closeInbound(_ channelId: Int) -> Int {
        let k = key(channelId)
        if DataXConnection.hasOriginatorBit(channelId) {
            return peer.removeValue(forKey: k) ?? 0
        }
        return local.removeValue(forKey: k) ?? 0
    }

    private func key(_ channelId: Int) -> Int { channelId & (DataXConnection.originatorBit - 1) }
}
