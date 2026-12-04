// Port of core/protocol/Header.kt, Framing.kt and core/transport/Sdu.kt.
import Foundation

public let dataxMaxMessage = 16383

/// A DataX message header.
public struct MessageInfo {
    public var length: Int
    public var channelId: Int
    public var serviceId: Int
    public var messageType: Int
    public var errorId: Int
    public var headerLen: Int
    public var setType: Bool
    public var hasError: Bool
    public var isClosed: Bool
}

/// DataX 4-byte fixed header plus extension tags.
public enum Header {
    static let tagServiceId = 1, tagMessageType = 2, tagErrorId = 3, tagMessageTypeClosed = 4

    public static func parse(_ buf: [UInt8]) throws -> MessageInfo {
        guard buf.count >= 4 else { throw ProtocolFormatError("buffer too short for fixed header: \(buf.count) < 4") }
        let b0 = Int(buf[0]), b1 = Int(buf[1]), b2 = Int(buf[2]), b3 = Int(buf[3])
        let hasExtension = b0 & 0x80 != 0
        var info = MessageInfo(length: ((b0 & 0x3F) << 8) | b1, channelId: (b2 << 8) | b3, serviceId: 0, messageType: 0,
                               errorId: 0, headerLen: 4, setType: false, hasError: false, isClosed: false)
        if hasExtension {
            var offset = 4
            let available = min(buf.count, 4 + info.length)
            while offset + 4 <= available {
                let tagByte = Int(buf[offset])
                let continuation = (tagByte >> 7) & 1
                let tagId = tagByte & 0x7F
                let value = (Int(buf[offset + 2]) << 8) | Int(buf[offset + 3])
                switch tagId {
                case tagServiceId:
                    info.serviceId = value; info.setType = true
                    if value == 0 { info.isClosed = true }
                case tagMessageType:
                    info.messageType = value; info.setType = true
                case tagErrorId:
                    info.errorId = value; info.hasError = true
                case tagMessageTypeClosed:
                    info.messageType = value; info.isClosed = true
                default: break
                }
                info.headerLen += 4
                offset += 4
                if continuation == 0 { break }
            }
        }
        return info
    }

    public static func build(channelId: Int, dataLen: Int, serviceId: Int? = nil, messageType: Int? = nil,
                             errorId: Int? = nil) -> [UInt8] {
        var tags: [(Int, Int)] = []
        if let serviceId { tags.append((tagServiceId, serviceId & 0xFFFF)) }
        if let messageType { tags.append((tagMessageType, messageType & 0xFFFF)) }
        if let errorId { tags.append((tagErrorId, errorId & 0xFFFF)) }
        let payloadLen = tags.count * 4 + dataLen
        precondition(payloadLen <= dataxMaxMessage, "payload length \(payloadLen) exceeds \(dataxMaxMessage)")
        var out = [UInt8](repeating: 0, count: 4 + tags.count * 4)
        out[0] = UInt8(((tags.isEmpty ? 0 : 1) << 7) | ((payloadLen >> 8) & 0x3F))
        out[1] = UInt8(payloadLen & 0xFF)
        out[2] = UInt8((channelId >> 8) & 0xFF)
        out[3] = UInt8(channelId & 0xFF)
        for (i, (tagId, value)) in tags.enumerated() {
            let at = 4 + 4 * i
            let continuation = i < tags.count - 1 ? 1 : 0
            out[at] = UInt8((continuation << 7) | (tagId & 0x7F))
            out[at + 2] = UInt8((value >> 8) & 0xFF)
            out[at + 3] = UInt8(value & 0xFF)
        }
        return out
    }
}

/// AirShield substream frame type: the top two bits of the one-byte stream header.
public enum FrameType: UInt8 {
    case data = 0x40
    case command = 0x80
}

public enum Framing {
    public static let streamMask: UInt8 = 0x3F
    public static let typeMask: UInt8 = 0xC0

    public static func pack(_ type: FrameType, stream: UInt8, body: [UInt8]) -> [UInt8] {
        [(type.rawValue & typeMask) | (stream & streamMask)] + body
    }
}

/// How long the message starting at some bytes is (Sdu.kt).
public enum Sdu {
    static let dataxHeader = 4, airshieldHeader = 10, longCommandHeader = 5, aesBlock = 16, minHead = 2
    static let plaintextHeader = 3

    /// Total length of the message at the start of [head], or nil if more bytes are needed to tell.
    public static func length(_ head: ArraySlice<UInt8>, encrypted: Bool) -> Int? {
        guard head.count >= minHead else { return nil }
        let s = head.startIndex
        let first = Int(head[s])
        if first & 0x80 != 0 {
            if !encrypted { return dataxHeader + (((first & 0x3F) << 8) | Int(head[s + 1])) }
            if Int(head[s + 1]) & 0x80 == 0 { return minHead }
            guard head.count >= longCommandHeader else { return nil }
            return longCommandHeader + ((Int(head[s + 2]) << 8) | Int(head[s + 3]))
        }
        if first & 0xC0 == 0 { return plaintextHeader + Int(head[s + 1]) }
        guard head.count >= airshieldHeader else { return nil }
        return airshieldHeader + aesBlock * (Int(head[s + 9]) + 1)
    }
}

/// Cuts the L2CAP byte stream into whole messages, one at a time, so the mode can change between them.
public final class SduAssembler {
    /// Set once the handshake is done: from then on bit 7 starts a COMMAND frame.
    public var encrypted = false
    private var buffer: [UInt8] = []

    public init() {}

    public func push(_ bytes: [UInt8]) { buffer += bytes }

    public func next() -> [UInt8]? {
        guard let total = Sdu.length(buffer[...], encrypted: encrypted), buffer.count >= total else { return nil }
        let sdu = Array(buffer[0..<total])
        buffer.removeFirst(total)
        return sdu
    }

    public var buffered: Int { buffer.count }

    /// The first `n` buffered bytes, for diagnostics when the stream can't be cut into a frame.
    public func peek(_ n: Int) -> [UInt8] { Array(buffer.prefix(n)) }

    /// What `next()` thinks the frame at the head needs, for diagnostics (nil = needs more bytes to even tell).
    public func pendingFrameLength() -> Int? { Sdu.length(buffer[...], encrypted: encrypted) }
}
