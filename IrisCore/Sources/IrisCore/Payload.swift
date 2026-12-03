// Port of core/identity/bloks/Payload.kt: the Bloks payload model (components, scripts, variables) and its parser.
import Foundation

/// The dynamic value the Bloks payload tree and interpreter pass around: scalars, arrays, ordered objects,
/// components (`Node`) and scripts (`Script`).
public indirect enum BloksAny {
    case null
    case bool(Bool)
    case int(Int)
    case double(Double)
    case string(String)
    case array([BloksAny])
    /// Insertion-ordered keys.
    case object([(String, BloksAny)])
    case node(Node)
    case script(Script)

    public var asString: String? { if case .string(let s) = self { return s } else { return nil } }
    public var asNode: Node? { if case .node(let n) = self { return n } else { return nil } }
    public var asArray: [BloksAny]? { if case .array(let a) = self { return a } else { return nil } }
    public subscript(_ key: String) -> BloksAny? {
        if case .object(let pairs) = self { return pairs.first { $0.0 == key }?.1 }
        return nil
    }
}

/// A component: its type (a code point in the payload) and its attributes by attribute id.
public final class Node {
    public let type: Int
    public let attrs: [Int: BloksAny]
    public init(type: Int, attrs: [Int: BloksAny]) { self.type = type; self.attrs = attrs }
    public subscript(_ attr: Int) -> BloksAny? { attrs[attr] }
}

/// A script attribute or table entry, parsed on first use.
public final class Script {
    public let source: String
    private var parsed: Expr?
    public init(_ source: String) { self.source = source }
    public func expr() throws -> Expr {
        if let parsed { return parsed }
        let e = try Lispy.parse(source)
        parsed = e
        return e
    }
}

/// A local ("ls") or global ("gs") variable the payload declares.
public struct Variable {
    public let id: String
    public let type: String
    public let initial: BloksAny?
    public let initialScript: Script?
    public let key: String?
    public let mode: String?
}

/// An async component: fetched on its own, its tree replaces the children of `target`.
public struct ComponentQuery {
    public let target: String?
    public let appId: Script?
    public let params: Script?
    public let clientParams: Script?
}

/// One `bloks_payload`: a screen, an action, or a payload embedded in another.
public final class Payload {
    public let tree: Node?
    public let action: Script?
    public let variables: [Variable]
    public let scripts: [String: Script]
    public let embedded: [String: Payload]
    public let props: [String: String]
    public let values: [String: Script]
    public let constants: [String: BloksAny]
    public let templates: [String: Node]
    public let componentQueries: [ComponentQuery]

    public init(tree: Node?, action: Script?, variables: [Variable], scripts: [String: Script],
                embedded: [String: Payload], props: [String: String], values: [String: Script] = [:],
                constants: [String: BloksAny] = [:], templates: [String: Node] = [:],
                componentQueries: [ComponentQuery] = []) {
        self.tree = tree; self.action = action; self.variables = variables; self.scripts = scripts
        self.embedded = embedded; self.props = props; self.values = values; self.constants = constants
        self.templates = templates; self.componentQueries = componentQueries
    }

    /// The same payload drawn from another root (a bottom sheet shows the content node of its parse result).
    public func withTree(_ root: Node?) -> Payload {
        Payload(tree: root, action: nil, variables: variables, scripts: scripts, embedded: embedded,
                props: props, values: values, constants: constants, templates: templates, componentQueries: componentQueries)
    }

    /// `{"layout":{"bloks_payload":{...}}}`, the JSON string a Bloks query answers with.
    public static func parse(_ bundle: String) throws -> Payload {
        guard let decoded = BloksJson.decode(bundle) else { throw BloksException("payload is not JSON") }
        return try of(bloksConvert(decoded))
    }

    public static func of(_ holder: BloksAny) throws -> Payload {
        guard let p = holder["layout"]?["bloks_payload"] else { throw BloksException("answer has no layout.bloks_payload") }
        let scripts: [String: Script] = objectPairs(p["ft"]).reduce(into: [:]) { acc, kv in
            if case .string(let s) = kv.1 { acc[kv.0] = Script(s) }
        }
        var embedded: [String: Payload] = [:]
        for item in arrayItems(p["embedded_payloads"]) {
            guard let id = item["id"]?.asString, let inner = item["payload"] else { throw BloksException("embedded payload missing id/payload") }
            embedded[id] = try of(.object([("layout", .object([("bloks_payload", inner)]))]))
        }
        var props: [String: String] = [:]
        for item in arrayItems(p["props"]) {
            if let name = item["name"]?.asString, let id = item["id"]?.asString { props[name] = id }
        }
        var values: [String: Script] = [:]
        for item in arrayItems(p["values"]) {
            if let id = item["id"]?.asString, let expr = item["expression"]?.asString { values[id] = Script(expr) }
        }
        var templates: [String: Node] = [:]
        for kv in objectPairs(p["templates"]) { if let node = kv.1.asNode { templates[kv.0] = node } }

        return Payload(
            tree: p["tree"]?.asNode,
            action: p["action"]?.asString.map(Script.init),
            variables: arrayItems(p["data"]).compactMap(variable),
            scripts: scripts,
            embedded: embedded,
            props: props,
            values: values,
            constants: constants(p["ct"]),
            templates: templates,
            componentQueries: arrayItems(p["component_queries"]).map(componentQuery))
    }

    // MARK: helpers

    private static func objectPairs(_ value: BloksAny?) -> [(String, BloksAny)] {
        if case .object(let pairs)? = value { return pairs }
        return []
    }
    private static func arrayItems(_ value: BloksAny?) -> [BloksAny] {
        if case .array(let items)? = value { return items }
        return []
    }

    private static func variable(_ item: BloksAny) -> Variable? {
        guard let id = item["id"]?.asString else { return nil }
        let data = item["data"]
        return Variable(
            id: id,
            type: item["type"]?.asString ?? "",
            initial: data?["initial"],
            initialScript: data?["initial_lispy"]?.asString.map(Script.init),
            key: data?["key"]?.asString,
            mode: data?["mode"]?.asString)
    }

    private static func componentQuery(_ item: BloksAny) -> ComponentQuery {
        ComponentQuery(
            target: item["targets"]?["component"]?.asString,
            appId: item["app_id_expr"]?.asString.map(Script.init),
            params: item["params"]?.asString.map(Script.init),
            clientParams: item["client_params"]?.asString.map(Script.init))
    }

    private static func constants(_ value: BloksAny?) -> [String: BloksAny] {
        if case .object(let pairs)? = value { return pairs.reduce(into: [:]) { $0[$1.0] = $1.1 } }
        if case .array(let items)? = value {
            return items.reduce(into: [:]) { acc, item in
                if let name = (item["name"] ?? item["id"])?.asString { acc[name] = item["value"] ?? .null }
            }
        }
        return [:]
    }
}

/// Convert decoded JSON (via BloksJson) into the Bloks payload value model, detecting components and scripts.
public func bloksConvert(_ value: BVal) -> BloksAny {
    switch value {
    case .null: return .null
    case .bool(let b): return .bool(b)
    case .int(let n): return .int(n)
    case .double(let d): return .double(d)
    case .string(let s): return Lispy.isScript(s) ? .script(Script(s)) : .string(s)
    case .array(let items): return .array(items.map(bloksConvert))
    case .object(let pairs):
        // A one-key object keyed by a code point past U+3000 is a component.
        if pairs.count == 1, let scalar = pairs[0].0.unicodeScalars.first,
           pairs[0].0.unicodeScalars.count == 1, scalar.value >= 0x3000,
           case .object(let attrPairs) = pairs[0].1 {
            var attrs: [Int: BloksAny] = [:]
            for (k, v) in attrPairs { attrs[attrId(k)] = bloksConvert(v) }
            return .node(Node(type: Int(scalar.value), attrs: attrs))
        }
        return .object(pairs.map { ($0.0, bloksConvert($0.1)) })
    }
}

private func attrId(_ key: String) -> Int {
    if key.count == 1, let scalar = key.unicodeScalars.first { return Int(scalar.value) }
    return Int(key) ?? -1
}
