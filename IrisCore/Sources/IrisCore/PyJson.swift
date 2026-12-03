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

// MARK: reading

public extension PyJson {
    var isString: Bool { if case .string = self { return true }; return false }
    var stringValue: String? { if case .string(let value) = self { return value }; return nil }

    /// Object member lookup, preserving nothing but the value; nil for a non-object or a missing key.
    subscript(_ key: String) -> PyJson? {
        if case .object(let pairs) = self { return pairs.first { $0.0 == key }?.1 }
        return nil
    }

    /// Meta's `error` as text: its message, else the raw value; nil when there is none.
    func errorMessage() -> String? {
        guard let error = self["error"] else { return nil }
        if case .object = error { return error["message"]?.stringValue ?? pyJsonDumps(error) }
        if case .string(let text) = error { return text }
        return pyJsonDumps(error)
    }

    /// Throws `SessionEnded` when the answer carries error code 190.
    func checkSession() throws {
        if let error = self["error"], case .object = error, case .number(let code)? = error["code"], code == "190" {
            throw SessionEnded()
        }
    }
}

/// Parse JSON into an ordered `PyJson`, or nil if the text is not valid JSON. Object key order is preserved so a
/// receipt body re-serialized with `pyJsonDumps` reproduces the exact bytes the signature covers.
public func pyJsonParse(_ text: String) -> PyJson? {
    var parser = JsonParser(Array(text.unicodeScalars))
    guard let value = parser.parseValue() else { return nil }
    parser.skipWhitespace()
    return parser.atEnd ? value : nil
}

private struct JsonParser {
    private let scalars: [Unicode.Scalar]
    private var index = 0
    init(_ scalars: [Unicode.Scalar]) { self.scalars = scalars }

    var atEnd: Bool { index >= scalars.count }

    mutating func skipWhitespace() {
        while index < scalars.count, scalars[index] == " " || scalars[index] == "\t" || scalars[index] == "\n" || scalars[index] == "\r" {
            index += 1
        }
    }

    mutating func parseValue() -> PyJson? {
        skipWhitespace()
        guard index < scalars.count else { return nil }
        switch scalars[index] {
        case "{": return parseObject()
        case "[": return parseArray()
        case "\"": return parseString().map { .string($0) }
        case "t": return parseLiteral("true", .bool(true))
        case "f": return parseLiteral("false", .bool(false))
        case "n": return parseLiteral("null", .null)
        default: return parseNumber()
        }
    }

    private mutating func parseLiteral(_ word: String, _ result: PyJson) -> PyJson? {
        for expected in word.unicodeScalars {
            guard index < scalars.count, scalars[index] == expected else { return nil }
            index += 1
        }
        return result
    }

    private mutating func parseObject() -> PyJson? {
        index += 1 // {
        var pairs: [(String, PyJson)] = []
        skipWhitespace()
        if index < scalars.count, scalars[index] == "}" { index += 1; return .object(pairs) }
        while true {
            skipWhitespace()
            guard index < scalars.count, scalars[index] == "\"", let key = parseString() else { return nil }
            skipWhitespace()
            guard index < scalars.count, scalars[index] == ":" else { return nil }
            index += 1
            guard let value = parseValue() else { return nil }
            pairs.append((key, value))
            skipWhitespace()
            guard index < scalars.count else { return nil }
            if scalars[index] == "," { index += 1; continue }
            if scalars[index] == "}" { index += 1; return .object(pairs) }
            return nil
        }
    }

    private mutating func parseArray() -> PyJson? {
        index += 1 // [
        var items: [PyJson] = []
        skipWhitespace()
        if index < scalars.count, scalars[index] == "]" { index += 1; return .array(items) }
        while true {
            guard let value = parseValue() else { return nil }
            items.append(value)
            skipWhitespace()
            guard index < scalars.count else { return nil }
            if scalars[index] == "," { index += 1; continue }
            if scalars[index] == "]" { index += 1; return .array(items) }
            return nil
        }
    }

    private mutating func parseNumber() -> PyJson? {
        let start = index
        while index < scalars.count, "+-0123456789.eE".unicodeScalars.contains(scalars[index]) { index += 1 }
        guard index > start else { return nil }
        return .number(String(String.UnicodeScalarView(scalars[start..<index])))
    }

    private mutating func parseString() -> String? {
        index += 1 // opening quote
        var out = String.UnicodeScalarView()
        while index < scalars.count {
            let scalar = scalars[index]; index += 1
            if scalar == "\"" { return String(out) }
            if scalar == "\\" {
                guard index < scalars.count else { return nil }
                let escape = scalars[index]; index += 1
                switch escape {
                case "\"": out.append("\"")
                case "\\": out.append("\\")
                case "/": out.append("/")
                case "b": out.append("\u{08}")
                case "f": out.append("\u{0C}")
                case "n": out.append("\n")
                case "r": out.append("\r")
                case "t": out.append("\t")
                case "u":
                    guard let code = readHex4() else { return nil }
                    if code >= 0xD800, code <= 0xDBFF {
                        // A high surrogate must be followed by \uDC00..\uDFFF.
                        guard index + 1 < scalars.count, scalars[index] == "\\", scalars[index + 1] == "u" else { return nil }
                        index += 2
                        guard let low = readHex4(), low >= 0xDC00, low <= 0xDFFF else { return nil }
                        let combined = 0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00)
                        guard let unicode = Unicode.Scalar(combined) else { return nil }
                        out.append(unicode)
                    } else {
                        guard let unicode = Unicode.Scalar(code) else { return nil }
                        out.append(unicode)
                    }
                default: return nil
                }
            } else {
                out.append(scalar)
            }
        }
        return nil
    }

    private mutating func readHex4() -> Int? {
        guard index + 4 <= scalars.count else { return nil }
        var value = 0
        for _ in 0..<4 {
            guard let digit = scalars[index].hexDigitValue else { return nil }
            value = value << 4 | digit
            index += 1
        }
        return value
    }
}

private extension Unicode.Scalar {
    var hexDigitValue: Int? {
        switch self {
        case "0"..."9": return Int(value - 0x30)
        case "a"..."f": return Int(value - 0x61 + 10)
        case "A"..."F": return Int(value - 0x41 + 10)
        default: return nil
        }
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
