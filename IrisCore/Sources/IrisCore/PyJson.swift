// Port of core/identity/provision/PyJson.kt: Python's json.dumps(value) with its defaults — ", " and ": "
// separators, ensure_ascii. The glasses verify a receipt body's exact bytes, and Meta builds the
// additional_data this way, so the serialization must match Python byte for byte.
import Foundation

/// A JSON value with ordered object keys, so serialization is reproducible.
public indirect enum PyJson {
    case null
    case bool(Bool)
    /// A numeric literal, kept as text so it round-trips exactly.
    case number(String)
    case string(String)
    case array([PyJson])
    case object([(String, PyJson)])
}

public func pyJsonDumps(_ value: PyJson) -> String {
    var out = ""
    pyWrite(value, &out)
    return out
}

private func pyWrite(_ value: PyJson, _ out: inout String) {
    switch value {
    case .null: out += "null"
    case .bool(let flag): out += flag ? "true" : "false"
    case .number(let text): out += text
    case .string(let text): pyWriteString(text, &out)
    case .array(let items):
        out += "["
        for (index, item) in items.enumerated() {
            if index > 0 { out += ", " }
            pyWrite(item, &out)
        }
        out += "]"
    case .object(let pairs):
        out += "{"
        for (index, pair) in pairs.enumerated() {
            if index > 0 { out += ", " }
            pyWriteString(pair.0, &out)
            out += ": "
            pyWrite(pair.1, &out)
        }
        out += "}"
    }
}

private func pyWriteString(_ value: String, _ out: inout String) {
    out += "\""
    for scalar in value.unicodeScalars {
        switch scalar {
        case "\"": out += "\\\""
        case "\\": out += "\\\\"
        case "\n": out += "\\n"
        case "\r": out += "\\r"
        case "\t": out += "\\t"
        case "\u{08}": out += "\\b"
        case "\u{0C}": out += "\\f"
        default:
            let code = scalar.value
            if code < 0x20 || code > 0x7E {
                // ensure_ascii: BMP as \uXXXX; astral as the surrogate pair Python writes.
                if code > 0xFFFF {
                    let v = code - 0x10000
                    out += String(format: "\\u%04x\\u%04x", 0xD800 + (v >> 10), 0xDC00 + (v & 0x3FF))
                } else {
                    out += String(format: "\\u%04x", code)
                }
            } else {
                out.unicodeScalars.append(scalar)
            }
        }
    }
    out += "\""
}
