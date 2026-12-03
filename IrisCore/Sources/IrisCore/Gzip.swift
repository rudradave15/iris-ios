// A minimal gzip encoder for the pairing request bodies (Content-Encoding: gzip).
//
// The DEFLATE payload is emitted as stored (uncompressed) blocks: valid DEFLATE that any inflater accepts,
// with no compression-ratio concern for the small form bodies and no dependency on the Compression framework.
import Foundation

/// CRC-32 (IEEE, as zlib computes it) for the gzip trailer.
public enum CRC32 {
    private static let table: [UInt32] = (0..<256).map { index -> UInt32 in
        var crc = UInt32(index)
        for _ in 0..<8 { crc = (crc & 1) != 0 ? 0xEDB8_8320 ^ (crc >> 1) : crc >> 1 }
        return crc
    }

    public static func checksum(_ data: [UInt8]) -> UInt32 {
        var crc: UInt32 = 0xFFFF_FFFF
        for byte in data { crc = (crc >> 8) ^ table[Int((crc ^ UInt32(byte)) & 0xFF)] }
        return crc ^ 0xFFFF_FFFF
    }
}

public enum Gzip {

    /// A gzip stream wrapping `data`: 10-byte header, stored DEFLATE blocks, CRC-32 and ISIZE (both little-endian).
    public static func compress(_ data: [UInt8]) -> [UInt8] {
        var out: [UInt8] = [0x1F, 0x8B, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF]
        out += storedDeflate(data)
        out += littleEndian32(CRC32.checksum(data))
        out += littleEndian32(UInt32(truncatingIfNeeded: data.count))
        return out
    }

    /// `data` as one or more stored DEFLATE blocks, the last with BFINAL set.
    private static func storedDeflate(_ data: [UInt8]) -> [UInt8] {
        if data.isEmpty { return [0x01, 0x00, 0x00, 0xFF, 0xFF] } // one final, empty stored block
        var out: [UInt8] = []
        var offset = 0
        while offset < data.count {
            let chunk = min(0xFFFF, data.count - offset)
            let isFinal: UInt8 = offset + chunk >= data.count ? 1 : 0
            let length = UInt16(chunk)
            out.append(isFinal) // BTYPE = 00 (stored), BFINAL in bit 0
            out += [UInt8(length & 0xFF), UInt8(length >> 8)]
            let negated = ~length
            out += [UInt8(negated & 0xFF), UInt8(negated >> 8)]
            out += data[offset..<offset + chunk]
            offset += chunk
        }
        return out
    }

    private static func littleEndian32(_ value: UInt32) -> [UInt8] {
        [UInt8(value & 0xFF), UInt8((value >> 8) & 0xFF), UInt8((value >> 16) & 0xFF), UInt8((value >> 24) & 0xFF)]
    }
}
