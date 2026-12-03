// Port of core/identity/bloks/Lispy.kt: the Bloks script language `(e24 (e1w "a" 1))`, each head a function id in base 36.
import Foundation

/// A Bloks script expression.
public indirect enum Expr {
    /// A call to function `fn`, or to the payload's own script `local` when the head is `#id`.
    case call(fn: Int, args: [Expr], local: String?)
    /// A literal value.
    case lit(BVal)
}

/// The dynamic value the Bloks runtime passes around: nulls, scalars, arrays, and ordered objects.
public indirect enum BVal: Equatable {
    case null
    case bool(Bool)
    case int(Int)
    case double(Double)
    case string(String)
    case array([BVal])
    /// An object with insertion-ordered keys, as Bloks' JsonWriter emits them.
    case object([(String, BVal)])

    public static func == (lhs: BVal, rhs: BVal) -> Bool {
        switch (lhs, rhs) {
        case (.null, .null): return true
        case let (.bool(a), .bool(b)): return a == b
        case let (.int(a), .int(b)): return a == b
        case let (.double(a), .double(b)): return a == b
        case let (.string(a), .string(b)): return a == b
        case let (.array(a), .array(b)): return a == b
        case let (.object(a), .object(b)): return a.count == b.count && zip(a, b).allSatisfy { $0.0 == $1.0 && $0.1 == $1.1 }
        default: return false
        }
    }
}

public struct BloksException: Error, CustomStringConvertible {
    public let message: String
    public init(_ message: String) { self.message = message }
    public var description: String { message }
}

public enum Lispy {
    /// A string attribute holds a script when it starts with a tab and an opening parenthesis.
    public static func isScript(_ text: String) -> Bool { text.hasPrefix("\t(") }

    public static func parse(_ source: String) throws -> Expr {
        var reader = Reader(source)
        reader.skipSpace()
        let expr = try reader.read()
        reader.skipSpace()
        guard reader.atEnd else { throw BloksException("trailing text at \(reader.position)") }
        return expr
    }

    private struct Reader {
        private let chars: [Character]
        private(set) var position = 0
        init(_ text: String) { chars = Array(text) }
        var atEnd: Bool { position >= chars.count }

        private func isSpace(_ c: Character) -> Bool {
            c == " " || c == "\t" || c == "\n" || c == "\r" || c == "," || c == "\u{0C}" || c == "\u{FEFF}"
        }

        mutating func skipSpace() { while position < chars.count && isSpace(chars[position]) { position += 1 } }

        mutating func read() throws -> Expr {
            skipSpace()
            guard position < chars.count else { throw BloksException("unexpected end") }
            switch chars[position] {
            case "(": return try readCall()
            case "\"", "'": return .lit(.string(try readString(chars[position])))
            default: return atom(readAtom())
            }
        }

        private mutating func readCall() throws -> Expr {
            position += 1 // (
            skipSpace()
            let head = readAtom()
            var args: [Expr] = []
            while true {
                skipSpace()
                guard position < chars.count else { throw BloksException("unclosed call to \(head)") }
                if chars[position] == ")" {
                    position += 1
                    if head.hasPrefix("#") { return .call(fn: -1, args: args, local: String(head.dropFirst())) }
                    if head == "null" || head.contains(".") { return .call(fn: Functions.id(head), args: args, local: nil) }
                    guard let fn = Int(head, radix: 36) else { throw BloksException("bad function id \(head)") }
                    return .call(fn: fn, args: args, local: nil)
                }
                args.append(try read())
            }
        }

        private mutating func readAtom() -> String {
            let start = position
            while position < chars.count && !isSpace(chars[position]) && chars[position] != "(" && chars[position] != ")" {
                position += 1
            }
            return String(chars[start..<position])
        }

        private mutating func readString(_ quote: Character) throws -> String {
            var out = ""
            position += 1
            while true {
                guard position < chars.count else { throw BloksException("unclosed string") }
                let c = chars[position]; position += 1
                if c == quote { return out }
                if c == "\\" {
                    guard position < chars.count else { throw BloksException("unclosed string") }
                    let e = chars[position]; position += 1
                    switch e {
                    case "n": out.append("\n")
                    case "t": out.append("\t")
                    case "r": out.append("\r")
                    case "b": out.append("\u{08}")
                    case "f": out.append("\u{0C}")
                    case "u":
                        let hex = String(chars[position..<min(position + 4, chars.count)])
                        position += 4
                        if let code = UInt32(hex, radix: 16), let scalar = Unicode.Scalar(code) { out.unicodeScalars.append(scalar) }
                    default: out.append(e)
                    }
                } else {
                    out.append(c)
                }
            }
        }

        private func atom(_ word: String) -> Expr {
            if word == "null" { return .lit(.null) }
            if word == "true" { return .lit(.bool(true)) }
            if word == "false" { return .lit(.bool(false)) }
            if word.contains(".") || word.contains("e") || word.contains("E") {
                if let d = Double(word) { return .lit(.double(d)) }
                return .lit(.string(word))
            }
            if let n = Int(word) { return .lit(.int(n)) }
            return .lit(.string(word))
        }
    }
}

/// Function ids and names of the Meta AI runtime, loaded from the bundled functions.txt.
public enum Functions {
    private static let tables: (byId: [Int: String], byName: [String: Int]) = {
        guard let url = Bundle.module.url(forResource: "functions", withExtension: "txt", subdirectory: "Resources/bloks")
            ?? Bundle.module.url(forResource: "functions", withExtension: "txt"),
            let text = try? String(contentsOf: url, encoding: .utf8) else {
            return ([:], [:])
        }
        var byId: [Int: String] = [:]
        var byName: [String: Int] = [:]
        for line in text.split(separator: "\n") where !line.isEmpty {
            let parts = line.split(separator: " ", maxSplits: 1)
            guard parts.count == 2, let id = Int(parts[0]) else { continue }
            let name = String(parts[1])
            byId[id] = name
            byName[name] = id
        }
        return (byId, byName)
    }()

    public static func name(_ id: Int) -> String { tables.byId[id] ?? "#\(id)" }
    public static func id(_ name: String) -> Int { tables.byName[name] ?? -2 }
}
