// Port of core/protocol/Wire.kt: minimal protobuf-lite encode and parse.
import Foundation

public struct ProtocolFormatError: Error, CustomStringConvertible {
    public let description: String
    public init(_ description: String) { self.description = description }
}

public enum Wire {

    // MARK: encode

    public static func varint(_ value: UInt64) -> [UInt8] {
        var out: [UInt8] = []
        var remaining = value
        repeat {
            var b = UInt8(remaining & 0x7F)
            remaining >>= 7
            if remaining != 0 { b |= 0x80 }
            out.append(b)
        } while remaining != 0
        return out
    }

    static func tag(_ field: Int, _ wireType: Int) -> [UInt8] { varint(UInt64(field << 3 | wireType)) }

    public static func fieldVarint(_ field: Int, _ value: UInt64) -> [UInt8] { tag(field, 0) + varint(value) }

    /// Nothing for 0, as the firmware writes it.
    public static func fieldVarintNonZero(_ field: Int, _ value: UInt64) -> [UInt8] {
        value == 0 ? [] : fieldVarint(field, value)
    }

    public static func fieldBytes(_ field: Int, _ value: [UInt8]) -> [UInt8] {
        tag(field, 2) + varint(UInt64(value.count)) + value
    }

    public static func fieldString(_ field: Int, _ value: String) -> [UInt8] { fieldBytes(field, Array(value.utf8)) }

    // MARK: decode

    public static func decodeVarint(_ data: [UInt8], _ offset: Int) throws -> (value: UInt64, offset: Int) {
        var result: UInt64 = 0
        var shift: UInt64 = 0
        var at = offset
        while true {
            guard at < data.count else { throw ProtocolFormatError("truncated varint") }
            let b = data[at]
            at += 1
            result |= UInt64(b & 0x7F) << shift
            if b & 0x80 == 0 { return (result, at) }
            shift += 7
            if shift >= 64 { throw ProtocolFormatError("varint too long") }
        }
    }

    public enum Value {
        case varint(UInt64)
        case bytes([UInt8])
        case fixed32(UInt32)
        case fixed64(UInt64)
    }

    /// A parsed message: field number to its values, in wire order.
    public struct Fields {
        public private(set) var byField: [Int: [Value]] = [:]

        mutating func add(_ field: Int, _ value: Value) { byField[field, default: []].append(value) }

        public func bytes(_ field: Int) -> [UInt8] {
            for v in byField[field] ?? [] { if case .bytes(let b) = v { return b } }
            return []
        }

        public func varint(_ field: Int, default fallback: UInt64 = 0) -> UInt64 {
            for v in byField[field] ?? [] { if case .varint(let n) = v { return n } }
            return fallback
        }

        public func repeatedBytes(_ field: Int) -> [[UInt8]] {
            (byField[field] ?? []).compactMap { if case .bytes(let b) = $0 { return b } else { return nil } }
        }

        public func has(_ field: Int) -> Bool { byField[field] != nil }

        public var fieldNumbers: [Int] { byField.keys.sorted() }
    }

    public static func parse(_ data: [UInt8]) throws -> Fields {
        var fields = Fields()
        var offset = 0
        let n = data.count
        while offset < n {
            let key = try decodeVarint(data, offset)
            offset = key.offset
            guard key.value >> 3 <= UInt64(Int32.max) else { throw ProtocolFormatError("field number out of range") }
            let field = Int(key.value >> 3)
            switch key.value & 0x07 {
            case 0:
                let v = try decodeVarint(data, offset)
                offset = v.offset
                fields.add(field, .varint(v.value))
            case 2:
                let len = try decodeVarint(data, offset)
                offset = len.offset
                // A length past the end takes what is there and ends the parse.
                let remaining = n - offset
                let fits = len.value <= UInt64(remaining)
                let take = fits ? Int(len.value) : remaining
                fields.add(field, .bytes(Array(data[offset..<offset + take])))
                offset = fits ? offset + take : n
            case 5:
                if offset + 4 <= n { fields.add(field, .fixed32(UInt32(truncatingIfNeeded: littleEndian(data, offset, 4)))) }
                offset += 4
            case 1:
                if offset + 8 <= n { fields.add(field, .fixed64(littleEndian(data, offset, 8))) }
                offset += 8
            default:
                throw ProtocolFormatError("unsupported wire type \(key.value & 0x07) for field \(field)")
            }
        }
        return fields
    }

    private static func littleEndian(_ data: [UInt8], _ at: Int, _ size: Int) -> UInt64 {
        var v: UInt64 = 0
        for i in stride(from: size - 1, through: 0, by: -1) { v = (v << 8) | UInt64(data[at + i]) }
        return v
    }
}

public extension Array where Element == UInt8 {
    var hex: String { map { String(format: "%02X", $0) }.joined(separator: " ") }
}
