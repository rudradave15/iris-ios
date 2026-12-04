// Port of core/session/DataXConnection.kt as a transport-free channel mux riding on one SecureLink.
//
// Visor's DataXConnection is a coroutine reader with Wi-Fi link-switch machinery (FrameSource, LinkFrames,
// switchLinks, rxMove). None of that is needed until the Display/Wi-Fi phase, so this port keeps only the
// channel logic: the registry, splitting a decrypted frame into DataX messages across frame boundaries
// (carry), the per-channel messageType cache, and the send/refusal rules. Sends return the sealed frames
// to write, matching IrisCore's transport-free, returns-what-to-send style (see SecureLink).
//
// One deliberate merge: Visor binds an inbound channel's service in GlassesSession (its line 432), the layer
// above the mux. Iris has no such layer yet, so `ingest` does that bookkeeping itself, which keeps a channel
// close reporting its service correctly.
import Foundation

/// One decoded DataX message: its header and its application payload. On a close, `closedService` is the channel's service.
public struct DataXMessage {
    public let info: MessageInfo
    public let payload: [UInt8]
    public let closedService: Int
    public init(info: MessageInfo, payload: [UInt8], closedService: Int = 0) {
        self.info = info
        self.payload = payload
        self.closedService = closedService
    }
}

/// A send on a channel this connection has not opened, or under another service's tag. Nothing went out.
public struct ChannelRefused: Error, CustomStringConvertible {
    public let description: String
    public init(_ description: String) { self.description = description }
}

/// The channel mux riding on one `SecureLink`.
public final class DataXConnection {

    public static let originatorBit = 0x8000

    public static func hasOriginatorBit(_ channelId: Int) -> Bool { (channelId & originatorBit) != 0 }

    /// The ack channel for a peer-opened channel: the originator bit cleared.
    public static func mirror(_ channelId: Int) -> Int { channelId & (originatorBit - 1) }

    /// The reply channel for a message: the originator bit flipped, so our own channels get it back and the
    /// glasses' channels get their mirror.
    public static func own(_ channelId: Int) -> Int { channelId ^ originatorBit }

    private let link: SecureLink
    public let registry: ChannelRegistry

    // RX messageType delta-decode cache, per channel.
    private var rxLastType: [Int: Int] = [:]
    // The DataX stream after the last whole message: the start of the next one, cut wherever the frame ended.
    private var carry: [UInt8] = []
    // This connection's one channel per service.
    private var serviceChannels: [Int: Int] = [:]

    public init(link: SecureLink, registry: ChannelRegistry = ChannelRegistry()) {
        self.link = link
        self.registry = registry
    }

    /// Diagnostic: bytes held awaiting the rest of a message, and their head — a growing carry means the DataX
    /// byte stream has lost alignment and no further message can be cut.
    public var carriedBytes: Int { carry.count }
    public var carriedHead: [UInt8] { Array(carry.prefix(16)) }

    // MARK: opening channels

    /// Allocate a local channel id for `serviceId` and bind it in the registry.
    @discardableResult
    public func openChannel(_ serviceId: Int) -> Int {
        let channelId = registry.nextLocalChannel()
        registry.bindLocal(channelId, serviceId)
        return channelId
    }

    /// The service of `channelId`, a channel this connection opened, or 0 when it is not open.
    public func localService(_ channelId: Int) -> Int { registry.localService(channelId) }

    // MARK: sending

    /// Build one DataX message on `channelId` as sealed frames. A channel with the originator bit must be open
    /// here, for `serviceId` if given, or `ChannelRefused` is thrown and nothing is produced.
    public func send(_ channelId: Int, _ payload: [UInt8], messageType: Int? = nil, serviceId: Int? = nil) throws -> [[UInt8]] {
        let opened = Self.hasOriginatorBit(channelId)
        let bound = opened ? registry.localService(channelId) : 0
        if opened && (bound == 0 || (serviceId != nil && serviceId != bound)) {
            let channelHex = String(channelId, radix: 16)
            throw ChannelRefused("refused a send on channel 0x\(channelHex): tag \(serviceId.map(String.init) ?? "none"), open for \(bound)")
        }
        let header = Header.build(channelId: channelId, dataLen: payload.count, serviceId: serviceId, messageType: messageType)
        return link.seal(header + payload)
    }

    /// Send on this connection's one channel for `serviceId`, opening it the first time and again after the glasses
    /// close it.
    public func sendOnService(_ serviceId: Int, messageType: Int, _ payload: [UInt8]) throws -> [[UInt8]] {
        if let known = serviceChannels[serviceId], registry.localService(known) == serviceId {
            return try send(known, payload, messageType: messageType)
        }
        let channel = openChannel(serviceId)
        serviceChannels[serviceId] = channel
        return try send(channel, payload, messageType: messageType, serviceId: serviceId)
    }

    /// Forget `channelId` as its service's channel, so the next `sendOnService` opens a new one. The glasses answer
    /// on the mirrored id, so the originator bit does not count.
    public func forgetServiceChannel(_ channelId: Int) {
        let id = channelId & (Self.originatorBit - 1)
        for (service, channel) in serviceChannels where (channel & (Self.originatorBit - 1)) == id {
            serviceChannels.removeValue(forKey: service)
        }
    }

    /// A bare DataX status frame: an error id tag, zero payload, on `channelId`.
    public func sendStatus(_ channelId: Int, errorId: Int) -> [[UInt8]] {
        link.seal(Header.build(channelId: channelId, dataLen: 0, errorId: errorId))
    }

    // MARK: receiving

    /// Decode one decrypted frame plaintext into the DataX messages it carries, across frame boundaries. Feed it the
    /// `raw` of each `SecureLink.Output.message`: IrisCore's `SecureLink` has already stripped the frame pad, so
    /// unlike Visor's mux this does not strip it again (that would corrupt a payload ending in pad-like bytes).
    public func ingest(_ plaintext: [UInt8]) throws -> [DataXMessage] {
        try splitMessages(plaintext).map { message in
            let info = applyTypeCache(message.info)
            // GlassesSession line 432: a frame that names its service binds the channel, so a later close knows it.
            if info.serviceId != 0 { registry.bindInbound(info.channelId, info.serviceId) }
            return deliver(DataXMessage(info: info, payload: message.payload))
        }
    }

    private func deliver(_ message: DataXMessage) -> DataXMessage {
        // A close pushed back keeps the service its first delivery found.
        if !message.info.isClosed || message.closedService != 0 { return message }
        return DataXMessage(info: message.info, payload: message.payload,
                            closedService: registry.closeInbound(message.info.channelId))
    }

    /// Update or apply the per-channel messageType cache.
    private func applyTypeCache(_ info: MessageInfo) -> MessageInfo {
        var info = info
        let channel = info.channelId
        // A type tag names the new type, 0 included; only a frame without one takes the last.
        if info.setType || info.messageType != 0 {
            rxLastType[channel] = info.messageType
            return info
        }
        if !info.hasError, let cached = rxLastType[channel] {
            info.messageType = cached
        }
        return info
    }

    /// Messages of `4 + length`, which may run across frames. The frame pad is already off (SecureLink did it),
    /// so the depadded chunks simply concatenate into the DataX byte stream.
    private func splitMessages(_ plaintext: [UInt8]) throws -> [DataXMessage] {
        let stream = carry + plaintext
        var messages: [DataXMessage] = []
        var pos = 0
        while stream.count - pos >= 4 {
            let wireTotal = 4 + (try Header.parse(Array(stream[pos..<pos + 4]))).length
            if stream.count - pos < wireTotal { break }
            let whole = Array(stream[pos..<pos + wireTotal])
            let info = try Header.parse(whole)
            let payload = info.headerLen <= wireTotal ? Array(whole[info.headerLen..<wireTotal]) : []
            messages.append(DataXMessage(info: info, payload: payload))
            pos += wireTotal
        }
        carry = Array(stream[pos..<stream.count])
        return messages
    }
}
