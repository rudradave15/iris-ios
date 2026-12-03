// Port of core/identity/bloks/BloksJson.kt: JSON as Bloks writes it (android.util.JsonWriter) — insertion order,
// and booleans as 1/0 unless asked otherwise.
import Foundation

public enum BloksJson {
    public static func encode(_ value: BVal, boolsAsInts: Bool) -> String {
        switch value {
        case .null: return ""
        case .array, .object:
            var out = ""
            write(&out, value, boolsAsInts: boolsAsInts)
            return out
        default:
            // A bare scalar encodes as its string form (JsonWriter is only used for containers here).
            var out = ""
            writeScalar(&out, value, boolsAsInts: boolsAsInts)
            return out
        }
    }

    private static func write(_ out: inout String, _ value: BVal, boolsAsInts: Bool) {
        switch value {
        case .null: out += "null"
        case .bool(let flag): out += boolsAsInts ? (flag ? "1" : "0") : (flag ? "true" : "false")
        case .int(let n): out += String(n)
        case .double(let d): out += (d.isNaN || d.isInfinite) ? "null" : String(d)
        case .string(let s): string(&out, s)
        case .array(let items):
            out += "["
            for (i, item) in items.enumerated() {
                if i > 0 { out += "," }
                write(&out, item, boolsAsInts: boolsAsInts)
            }
            out += "]"
        case .object(let pairs):
            out += "{"
            for (i, pair) in pairs.enumerated() {
                if i > 0 { out += "," }
                string(&out, pair.0)
                out += ":"
                write(&out, pair.1, boolsAsInts: boolsAsInts)
            }
            out += "}"
        }
    }

    private static func writeScalar(_ out: inout String, _ value: BVal, boolsAsInts: Bool) {
        switch value {
        case .bool(let flag): out += boolsAsInts ? (flag ? "1" : "0") : (flag ? "true" : "false")
        case .int(let n): out += String(n)
        case .double(let d): out += (d.isNaN || d.isInfinite) ? "null" : String(d)
        case .string(let s): out += s
        default: break
        }
    }

    private static func string(_ out: inout String, _ s: String) {
        out += "\""
        for scalar in s.unicodeScalars {
            switch scalar {
            case "\"": out += "\\\""
            case "\\": out += "\\\\"
            case "\n": out += "\\n"
            case "\r": out += "\\r"
            case "\t": out += "\\t"
            case "\u{08}": out += "\\b"
            case "\u{0C}": out += "\\f"
            default:
                // JsonWriter escapes control chars and the line/paragraph separators.
                if scalar.value < 0x20 || scalar == "\u{2028}" || scalar == "\u{2029}" {
                    out += String(format: "\\u%04x", scalar.value)
                } else {
                    out.unicodeScalars.append(scalar)
                }
            }
        }
        out += "\""
    }

    /// Parse JSON into a BVal (ordered objects), as Bloks reads answers.
    public static func decode(_ s: String) -> BVal? { pyJsonParse(s).map(toBVal) }

    private static func toBVal(_ value: PyJson) -> BVal {
        switch value {
        case .null: return .null
        case .bool(let b): return .bool(b)
        case .number(let text):
            if let n = Int(text) { return .int(n) }
            return .double(Double(text) ?? 0)
        case .string(let s): return .string(s)
        case .array(let items): return .array(items.map(toBVal))
        case .object(let pairs): return .object(pairs.map { ($0.0, toBVal($0.1)) })
        }
    }
}
