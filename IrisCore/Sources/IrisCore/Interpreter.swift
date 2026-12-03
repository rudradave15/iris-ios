// Port of core/identity/bloks/Interpreter.kt: the Bloks script evaluator — special forms, a large built-in table,
// and everything else handed to the context. Values are Any?; containers are reference types (BList/BMap) because
// Bloks mutates them in place, unlike Swift's value-type Array/Dictionary.
import Foundation

/// A script function: its body, the args bound in front of a call's, and the context it resolves names in.
public final class Lambda {
    public let body: Expr
    public let bound: [Any?]
    public let ctx: Ctx
    public init(body: Expr, bound: [Any?], ctx: Ctx) { self.body = body; self.bound = bound; self.ctx = ctx }
}

/// `bk.action.ref.Make`: a mutable cell.
public final class Ref { public var value: Any?; public init(_ value: Any?) { self.value = value } }

/// A Bloks list: a mutable, reference-typed array.
public final class BList { public var items: [Any?]; public init(_ items: [Any?] = []) { self.items = items } }

/// A Bloks map: insertion-ordered, mutable, reference-typed, with Any? keys.
public final class BMap {
    public var keys: [Any?] = []
    public var vals: [Any?] = []
    public init() {}
    public init(_ pairs: [(Any?, Any?)]) { for (k, v) in pairs { self[k] = v } }
    public var size: Int { keys.count }
    private func indexOf(_ key: Any?) -> Int? { keys.firstIndex { Interpreter.sameKey($0, key) } }
    public func contains(_ key: Any?) -> Bool { indexOf(key) != nil }
    public func get(_ key: Any?) -> Any? { indexOf(key).map { vals[$0] } ?? nil }
    public subscript(_ key: Any?) -> Any? {
        get { get(key) }
        set { if let i = indexOf(key) { vals[i] = newValue } else { keys.append(key); vals.append(newValue) } }
    }
    public func remove(_ key: Any?) { if let i = indexOf(key) { keys.remove(at: i); vals.remove(at: i) } }
    public func putAll(_ other: BMap) { for i in 0..<other.keys.count { self[other.keys[i]] = other.vals[i] } }
}

/// Where a script resolves its `#id` scripts and sends everything that is not a pure built-in.
public protocol Ctx: AnyObject {
    func script(_ id: String) throws -> Lambda
    func ext(_ interpreter: Interpreter, _ name: String, _ args: [Any?]) throws -> Any?
}

private final class PatternMark { let value: Any?; let body: Expr; init(_ value: Any?, _ body: Expr) { self.value = value; self.body = body } }
private final class DefaultMark { let body: Expr; init(_ body: Expr) { self.body = body } }

private func arg(_ v: [Any?], _ i: Int) -> Any? { i >= 0 && i < v.count ? v[i] : nil }

/// Bloks script evaluator: one frame per lambda call, lazy special forms, pure built-ins, the rest to the context.
public final class Interpreter {
    private var frames: [[Any?]] = []

    public init() {}

    /// A top-level script with the given frame.
    public func run(_ expr: Expr, ctx: Ctx, args: [Any?] = []) throws -> Any? {
        try framed(args) { try eval(expr, ctx) }
    }

    public func call(_ fn: Any?, _ args: [Any?]) throws -> Any? {
        guard let f = fn as? Lambda else { throw BloksException("not a function: \(Interpreter.kind(fn))") }
        return try framed(f.bound + args) { try eval(f.body, f.ctx) }
    }

    private func framed<T>(_ frame: [Any?], _ block: () throws -> T) rethrows -> T {
        frames.append(frame)
        defer { frames.removeLast() }
        return try block()
    }

    private var frame: [Any?] {
        get { frames[frames.count - 1] }
        set { frames[frames.count - 1] = newValue }
    }

    public func eval(_ e: Expr, _ ctx: Ctx) throws -> Any? {
        switch e {
        case .lit(let v): return literal(v)
        case .call(_, let args, let local?):
            return try call(try ctx.script(local), try args.map { try eval($0, ctx) })
        case .call:
            return try special(e, ctx)
        }
    }

    private func literal(_ v: BVal) -> Any? {
        switch v {
        case .null: return nil
        case .bool(let b): return b
        case .int(let n): return n
        case .double(let d): return d
        case .string(let s): return s
        case .array(let a): return BList(a.map(literal))
        case .object(let o): let m = BMap(); for (k, val) in o { m[k] = literal(val) }; return m
        }
    }

    private func body(_ e: Expr) -> Expr {
        if case let .call(fn, args, local) = e, local == nil, Functions.name(fn) == "bk.action.core.FuncConst" { return args[0] }
        return e
    }

    private func special(_ e: Expr, _ ctx: Ctx) throws -> Any? {
        guard case let .call(fn, a, _) = e else { return nil }
        func ev(_ i: Int) throws -> Any? { i < a.count ? try eval(a[i], ctx) : nil }
        let name = Functions.name(fn)
        switch name {
        case "bk.action.core.FuncConst": return Lambda(body: a[0], bound: [], ctx: ctx)
        case "bk.action.core.Apply": return try call(try ev(0), try a.dropFirst().map { try eval($0, ctx) })
        case "bk.action.core.GetArg": return (Interpreter.int(try ev(0))).flatMap { ($0 >= 0 && $0 < frame.count) ? frame[$0] : nil }
        case "bk.action.core.SetArg":
            let i = Interpreter.intOr(try ev(0)); let val = try ev(1)
            var f = frame; while f.count <= i { f.append(nil) }; f[i] = val; frame = f
            return nil
        case "bk.action.core.TakeLast":
            var last: Any?; for x in a { last = try eval(x, ctx) }; return last
        case "bk.action.core.If": return Interpreter.truthy(try ev(0)) ? try ev(1) : try ev(2)
        case "bk.action.core.Coalesce":
            for x in a { if let r = try eval(x, ctx) { return r } }; return nil
        case "bk.action.core.Pattern": return PatternMark(try ev(0), body(a[1]))
        case "bk.action.core.Default": return DefaultMark(body(a[0]))
        case "bk.action.core.Match":
            let value = try ev(0)
            let hits = (try ev(1) as? BList)?.items.compactMap { $0 as? PatternMark } ?? []
            if let hit = hits.first(where: { Interpreter.equal($0.value, value) }) { return try eval(hit.body, ctx) }
            guard let def = try ev(2) as? DefaultMark else { throw BloksException("Match without default") }
            return try eval(def.body, ctx)
        case "bk.action.core.While":
            let cond = body(a[0]); let loop = body(a[1])
            while Interpreter.truthy(try eval(cond, ctx)) { _ = try eval(loop, ctx) }
            return nil
        case "bk.action.mins.ArgCount": return frame.count
        case "bk.action.bloks.debug.Breakpoint": return nil
        case "bk.action.i64.Const": return Interpreter.asDouble(try ev(0)).map { Int64($0) }
        case "bk.action.i32.Const": return Interpreter.asDouble(try ev(0)).map { Int($0) }
        case "bk.action.f32.Const", "bk.action.f64.Const": return Interpreter.asDouble(try ev(0)).map(Interpreter.norm)
        case "bk.action.bool.Const": return Interpreter.truthy(try ev(0))
        default:
            let args = try a.map { try eval($0, ctx) }
            guard let builtin = Interpreter.builtins[name] else { return try ctx.ext(self, name, args) }
            do { return try builtin(self, args) }
            catch let error as BloksException { throw error }
            catch { throw BloksException("\(name): \(error)") }
        }
    }

    // MARK: built-ins

    private typealias Builtin = (Interpreter, [Any?]) throws -> Any?

    private static let builtins: [String: Builtin] = buildBuiltins()

    // swiftlint:disable:next function_body_length
    private static func buildBuiltins() -> [String: Builtin] {
        var m: [String: Builtin] = [:]
        func on(_ names: String..., do f: @escaping Builtin) { for n in names { m[n] = f } }

        // ---- Arrays ----
        on("bk.action.array.Make") { _, v in BList(v) }
        on("bk.action.array.Get") { _, v in
            switch arg(v, 0) {
            case let c as BList:
                let i = int(arg(v, 1)); guard let i, i >= 0, i < c.items.count else { throw BloksException("index \(arg(v, 1) ?? "nil") out of \( (arg(v,0) as? BList)?.items.count ?? 0)") }
                return c.items[i]
            case let c as BMap: guard c.contains(arg(v, 1)) else { throw BloksException("key not found: \(arg(v, 1) ?? "nil")") }; return c.get(arg(v, 1))
            case let c as String: let i = intOr(arg(v, 1)); return Int(Array(c.unicodeScalars)[i].value)
            default: throw BloksException("array.Get on \(kind(arg(v, 0)))")
            }
        }
        on("bk.action.array.Length", "bk.action.string.Length") { _, v in
            switch arg(v, 0) {
            case let c as String: return c.count
            case let c as BList: return c.items.count
            case let c as BMap: return c.size
            default: throw BloksException("length of \(kind(arg(v, 0)))")
            }
        }
        on("bk.action.array.Map") { i, v in
            guard let list = arg(v, 0) as? BList else { return BList() }
            var out: [Any?] = []
            for (idx, x) in list.items.enumerated() { out.append(try i.call(arg(v, 1), [idx, x])) }
            return BList(out)
        }
        on("bk.action.array.Filter") { i, v in
            let list = (arg(v, 0) as? BList)?.items ?? []
            return BList(try list.filter { try strict(i.call(arg(v, 1), [$0])) })
        }
        on("bk.action.array.FindIndex") { i, v in
            let list = (arg(v, 0) as? BList)?.items ?? []
            for (idx, x) in list.enumerated() where try strict(i.call(arg(v, 1), [x])) { return idx }
            return -1
        }
        on("bk.action.array.Reduce") { i, v in
            var acc = arg(v, 2)
            let list = (arg(v, 0) as? BList)?.items ?? []
            for (idx, x) in list.enumerated() { acc = try i.call(arg(v, 1), [acc, x, idx]) }
            return acc
        }
        on("bk.action.array.Concat") { _, v in BList(v.flatMap { ($0 as? BList)?.items ?? [] }) }
        on("bk.action.array.Append") { _, v in BList(((arg(v, 0) as? BList)?.items ?? []) + [arg(v, 1)]) }
        on("bk.action.array.Slice") { _, v in
            guard let l = arg(v, 0) as? BList, let start = int(arg(v, 1)) else { return nil }
            let end = int(arg(v, 2)) ?? l.items.count
            guard start >= 0, end <= l.items.count, start <= end else { return nil }
            return BList(Array(l.items[start..<end]))
        }
        on("bk.action.array.Contains") { _, v in
            switch arg(v, 0) {
            case let c as String: return c.contains(anyToString(arg(v, 1)))
            case let c as BList: return c.items.contains { equal($0, arg(v, 1)) }
            case let c as BMap: return c.vals.contains { equal($0, arg(v, 1)) }
            default: return false
            }
        }
        on("bk.action.array.Put") { _, v in try put(arg(v, 0), arg(v, 1), arg(v, 2), quiet: true) }
        on("bk.action.mins.PutByVal") { _, v in try put(arg(v, 0), arg(v, 1), arg(v, 2), quiet: false) }
        on("bk.action.array.Remove") { _, v in
            guard let list = arg(v, 0) as? BList else { throw BloksException("array.Remove on \(kind(arg(v, 0)))") }
            let i = try index(arg(v, 1)); if i < list.items.count { list.items.remove(at: i) }; return nil
        }
        on("bk.action.array.Update") { _, v in
            guard let indices = arg(v, 1) as? BList, let values = arg(v, 2) as? BList else { throw BloksException("array.Update") }
            guard indices.items.count == values.items.count else { throw BloksException("Malformatted Lispy: array.Update") }
            for (i, k) in indices.items.enumerated() { _ = try? put(arg(v, 0), k, values.items[i], quiet: false) }
            return nil
        }
        on("bk.action.array.SortedArray") { i, v in
            guard let src = arg(v, 0) as? BList else { throw BloksException("SortedArray") }
            var out = src.items
            try out.sort { x, y in (asDouble(try i.call(arg(v, 1), [x, y])) ?? 0) < 0 }
            return BList(out)
        }
        on("bk.action.array.Max") { _, v in ((arg(v, 0) as? BList)?.items ?? []).compactMap(asNumber).max().map(norm) }
        on("bk.action.array.Min") { _, v in ((arg(v, 0) as? BList)?.items ?? []).compactMap(asNumber).min().map(norm) }

        // ---- Maps ----
        on("bk.action.map.Make") { _, v in
            guard let keys = arg(v, 0) as? BList, let values = arg(v, 1) as? BList, keys.items.count == values.items.count else {
                throw BloksException("Malformatted Lispy: map.Make")
            }
            let map = BMap(); for (i, k) in keys.items.enumerated() { map[k] = values.items[i] }; return map
        }
        on("bk.action.map.Get") { _, v in
            switch arg(v, 0) {
            case let c as BMap: return c.get(arg(v, 1))
            case let c as BList: let i = intOr(arg(v, 1)); return (i >= 0 && i < c.items.count) ? c.items[i] : nil
            default: throw BloksException("map.Get on \(kind(arg(v, 0)))")
            }
        }
        on("bk.action.map.Merge") { _, v in let out = BMap(); for x in v { (x as? BMap).map(out.putAll) }; return out }
        on("bk.action.map.Keys") { _, v in BList((arg(v, 0) as? BMap)?.keys ?? []) }
        on("bk.action.map.Values") { _, v in BList((arg(v, 0) as? BMap)?.vals ?? []) }
        on("bk.action.map.Remove") { _, v in (arg(v, 0) as? BMap)?.remove(arg(v, 1)); return nil }
        on("bk.action.map.Update") { _, v in
            guard let a0 = arg(v, 0) as? BMap, let a1 = arg(v, 1) as? BMap else { throw BloksException("map.Update") }
            a0.putAll(a1); return nil
        }
        on("bk.action.map.Filter") { i, v in
            let out = BMap()
            if let src = arg(v, 0) as? BMap {
                for idx in 0..<src.keys.count where try strict(i.call(arg(v, 1), [src.keys[idx], src.vals[idx]])) {
                    out[src.keys[idx]] = src.vals[idx]
                }
            }
            return out
        }

        // ---- mins ----
        on("bk.action.mins.CallRuntime") { _, v in try runtime(intOr(arg(v, 0)), Array(v.dropFirst())) }
        on("bk.action.mins.GetByValOr") { _, v in
            switch arg(v, 0) {
            case let c as BMap: return c.contains(arg(v, 1)) ? c.get(arg(v, 1)) : arg(v, 2)
            case let c as BList: let i = int(arg(v, 1)); return (i != nil && i! >= 0 && i! < c.items.count) ? c.items[i!] : arg(v, 2)
            default: return arg(v, 2)
            }
        }
        on("bk.action.mins.InByVal") { _, v in
            switch arg(v, 1) {
            case let c as BMap: return c.contains(arg(v, 0))
            case let c as BList: let i = int(arg(v, 0)); return i != nil && i! >= 0 && i! < c.items.count
            default: return false
            }
        }
        on("bk.action.mins.TypeOf") { _, v in typeOf(arg(v, 0)) }
        on("bk.action.mins.AssertType") { _, v in
            let want = intOr(arg(v, 1)); let t = typeOf(arg(v, 0))
            if t == want || (want == 100 && (t == 3 || t == 4)) { return arg(v, 0) }
            throw BloksException("type \(t) is not \(want)")
        }
        on("bk.action.mins.ToBool") { _, v in truthy(arg(v, 0)) }
        on("bk.action.mins.ToInt32", "bk.action.mins.Trunc", "bk.action.i32.Convert") { _, v in toI32(arg(v, 0)) }
        on("bk.action.i64.Convert") { _, v in toI64(arg(v, 0)) }
        on("bk.action.f32.Convert") { _, v in norm(numD(arg(v, 0))) }
        on("bk.action.mins.Raise") { _, v in throw BloksException("raised: \(arg(v, 0) ?? "nil")") }
        on("bk.action.mins.BinAsr") { _, v in toI32(arg(v, 0)) >> (toI32(arg(v, 1)) & 31) }
        on("bk.action.mins.BinNot") { _, v in ~toI32(arg(v, 0)) }
        on("bk.action.mins.BinShl") { _, v in toI32(arg(v, 0)) << (toI32(arg(v, 1)) & 31) }
        on("bk.action.mins.BinShr") { _, v in norm(Double(UInt32(bitPattern: Int32(truncatingIfNeeded: toI32(arg(v, 0)))) >> (UInt32(toI32(arg(v, 1)) & 31)))) }
        on("bk.action.mins.BinXor") { _, v in toI32(arg(v, 0)) ^ toI32(arg(v, 1)) }
        on("bk.action.mins.IMul") { _, v in Int(Int32(truncatingIfNeeded: toI32(arg(v, 0)) &* toI32(arg(v, 1)))) }
        on("bk.action.mins.Int64And") { _, v in toI64(arg(v, 0)) & toI64(arg(v, 1)) }
        on("bk.action.mins.Int64Or") { _, v in toI64(arg(v, 0)) | toI64(arg(v, 1)) }
        on("bk.action.mins.Int64Xor") { _, v in toI64(arg(v, 0)) ^ toI64(arg(v, 1)) }
        on("bk.action.mins.Int64Not") { _, v in ~toI64(arg(v, 0)) }
        on("bk.action.mins.Int64Shl") { _, v in toI64(arg(v, 0)) << Int(toI64(arg(v, 1)) & 63) }
        on("bk.action.mins.Int64Asr") { _, v in toI64(arg(v, 0)) >> Int(toI64(arg(v, 1)) & 63) }
        on("bk.action.mins.Int64Shr") { _, v in Int64(bitPattern: UInt64(bitPattern: toI64(arg(v, 0))) >> UInt64(toI64(arg(v, 1)) & 63)) }
        on("bk.action.mins.Int64Mod") { _, v in let d = toI64(arg(v, 1)); if d == 0 { throw BloksException("Division by Zero") }; return toI64(arg(v, 0)) % d }
        on("bk.action.mins.ContainerClone") { _, v in
            switch arg(v, 0) {
            case let c as BList: return BList(c.items)
            case let c as BMap: let o = BMap(); o.putAll(c); return o
            default: throw BloksException("ContainerClone of \(kind(arg(v, 0)))")
            }
        }
        on("bk.action.mins.ImmutableClone") { _, v in
            switch arg(v, 0) {
            case let c as BList: return BList(c.items)
            case let c as BMap: let o = BMap(); o.putAll(c); return o
            default: return arg(v, 0)
            }
        }
        on("bk.action.mins.DelByVal") { _, v in
            guard let map = arg(v, 0) as? BMap else { throw BloksException("DelByVal on \(kind(arg(v, 0)))") }
            map.remove(arg(v, 1)); return nil
        }
        on("bk.action.mins.VectorAppend") { _, v in
            guard let list = arg(v, 0) as? BList else { throw BloksException("VectorAppend on \(kind(arg(v, 0)))") }
            list.items.append(arg(v, 1)); return nil
        }
        on("bk.action.mins.Chr16", "bk.action.mins.EqArgCount", "bk.action.mins.GetArguments", "bk.action.mins.ToUint32",
           "bk.action.mins.VectorResize", "bk.action.splice.Apply", "bk.action.splice.Get", "bk.action.bloks.Timestamp",
           "bk.action.bloks.TimestampOfLastTouchUp") { _, _ in nil }

        // ---- Core helpers ----
        on("bk.action.core.AsNonnull") { _, v in guard let x = arg(v, 0) else { throw BloksException("AsNonnull on null") }; return x }
        on("null") { _, v in arg(v, 0) == nil }
        on("bk.action.core.Let") { i, v in try arg(v, 0).map { try i.call(arg(v, 1), [$0]) } ?? nil }
        on("bk.action.function.BindWithArrayV2") { _, v in
            guard let f = arg(v, 0) as? Lambda else { throw BloksException("bind on \(kind(arg(v, 0)))") }
            guard let list = arg(v, 1) as? BList, !list.items.isEmpty else { return f }
            return Lambda(body: f.body, bound: list.items, ctx: f.ctx)
        }
        on("data.Get") { _, v in (arg(v, 0) as? Node)?.attrs[intOr(arg(v, 1))].flatMap { bloksAnyToAny($0) } }
        on("pando.As") { _, v in (arg(v, 0) as? BMap).flatMap { $0.get(arg(v, 1)) != nil ? $0 : nil } }
        on("pando.Read") { _, v in try pandoWalk(v, require: false) }
        on("pando.Require") { _, v in try pandoWalk(v, require: true) }
        on("bk.action.react.NormalizeChildren") { _, v in
            switch arg(v, 0) {
            case nil: return BList()
            case let c as BList: return c.items.allSatisfy(isChild) ? c : BList(c.items.filter(isChild))
            case let other: return isChild(other) ? BList([other]) : BList()
            }
        }

        // ---- Strings ----
        on("bk.action.string.Concat") { _, v in
            if let x = arg(v, 0) as? String, let y = arg(v, 1) as? String { return x + y }
            return try arith(arg(v, 0), arg(v, 1), { $0 + $1 }, { $0 &+ $1 })
        }
        on("bk.action.string.ValueOfNumber") { _, v in try valueOfNumber(arg(v, 0)) }
        on("bk.action.string.ValueOfNumberInBase") { _, v in
            let radix = intOr(arg(v, 1)); guard (2...36).contains(radix) else { throw BloksException("radix must be between 2 and 36") }
            return String(toI64(arg(v, 0)), radix: radix)
        }
        on("bk.action.string.JsonEncode", "bk.action.string.JsonEncodeV2") { _, v in BloksJson.encode(anyToBVal(arg(v, 0)), boolsAsInts: true) }
        on("bk.action.string.JsonEncodeV3") { _, v in BloksJson.encode(anyToBVal(arg(v, 0)), boolsAsInts: false) }
        on("bk.action.string.JsonDecode", "bk.action.string.JsonDecodeArray") { _, v in (arg(v, 0) as? String).flatMap(BloksJson.decode).map(bvalToAny) }
        on("bk.action.string.Join") { _, v in ((arg(v, 1) as? BList)?.items ?? []).map { ($0 as? String) ?? "" }.joined(separator: (arg(v, 0) as? String) ?? "") }
        on("bk.action.string.Contains") { _, v in ((arg(v, 0) as? String) ?? "").contains((arg(v, 1) as? String) ?? "") }
        on("bk.action.string.StartsWith") { _, v in ((arg(v, 0) as? String) ?? "").hasPrefix((arg(v, 1) as? String) ?? "") }
        on("bk.action.string.ToLowerCase") { _, v in ((arg(v, 0) as? String) ?? "").lowercased() }
        on("bk.action.string.ToUpperCase") { _, v in ((arg(v, 0) as? String) ?? "").uppercased() }
        on("bk.action.string.Trim") { _, v in ((arg(v, 0) as? String) ?? "").trimmingCharacters(in: .whitespacesAndNewlines) }
        on("bk.action.string.SplitWithString") { _, v in BList(((arg(v, 0) as? String) ?? "").components(separatedBy: (arg(v, 1) as? String) ?? "")) }
        on("bk.action.string.AsInteger") { _, v in (arg(v, 0) as? String).flatMap { Int($0.trimmingCharacters(in: .whitespaces)) } }
        on("bk.action.string.AsLong") { _, v in (arg(v, 0) as? String).flatMap { Int64($0.trimmingCharacters(in: .whitespaces)) } }
        on("bk.action.string.Base64Encode") { _, v in Data(((arg(v, 0) as? String) ?? "").utf8).base64EncodedString() }
        on("bk.action.string.ReplaceAll") { _, v in ((arg(v, 0) as? String) ?? "").replacingOccurrences(of: (arg(v, 1) as? String) ?? "", with: (arg(v, 2) as? String) ?? "") }
        on("bk.action.string.ParseUrl") { _, v in parseUrl((arg(v, 0) as? String) ?? "") }
        on("bk.action.string.EncryptPassword") { _, v in
            let s = (arg(v, 0) as? String) ?? ""
            return s.isEmpty ? s : "#PWD_ENC:0:\(Int(Date().timeIntervalSince1970)):\(s)"
        }

        // ---- JS string helpers ----
        on("bk.action.js.string.CharAt") { _, v in let a = Array((arg(v, 0) as? String ?? "")); let i = intOr(arg(v, 1)); return (i >= 0 && i < a.count) ? String(a[i]) : "" }
        on("bk.action.js.string.IndexOf") { _, v in jsIndexOf((arg(v, 0) as? String) ?? "", (arg(v, 1) as? String) ?? "", intOr(arg(v, 2))) }
        on("bk.action.js.string.Repeat") { _, v in let n = intOr(arg(v, 1)); if n < 0 { throw BloksException("RangeError: Invalid count value: \(n)") }; return String(repeating: (arg(v, 0) as? String) ?? "", count: n) }
        on("bk.action.js.string.Trim") { _, v in ((arg(v, 0) as? String) ?? "").trimmingCharacters(in: CharacterSet.whitespacesAndNewlines.union(CharacterSet(charactersIn: "\u{FEFF}"))) }

        // ---- JS syntax ----
        on("bk.action.js.syntax.StrictEqual") { _, v in strictEqual(arg(v, 0), arg(v, 1)) }

        // ---- Numbers ----
        on("bk.action.f32.Eq", "bk.action.i32.Eq", "bk.action.i64.Eq") { _, v in equal(arg(v, 0), arg(v, 1)) }
        on("bk.action.f32.Gt", "bk.action.i32.Gt", "bk.action.i64.Gt") { _, v in try compare(arg(v, 0), arg(v, 1)) > 0 }
        on("bk.action.f32.Lt", "bk.action.i32.Lt", "bk.action.i64.Lt") { _, v in try compare(arg(v, 0), arg(v, 1)) < 0 }
        on("bk.action.mins.Ge") { _, v in try compare(arg(v, 0), arg(v, 1)) >= 0 }
        on("bk.action.mins.Le") { _, v in try compare(arg(v, 0), arg(v, 1)) <= 0 }
        on("bk.action.f32.Add", "bk.action.i32.Add", "bk.action.i64.Add", "bk.action.num.Add") { _, v in try arith(arg(v, 0), arg(v, 1), { $0 + $1 }, { $0 &+ $1 }) }
        on("bk.action.f32.Sub", "bk.action.i32.Sub", "bk.action.i64.Sub", "bk.action.num.Sub") { _, v in try arith(arg(v, 0), arg(v, 1), { $0 - $1 }, { $0 &- $1 }) }
        on("bk.action.f32.Mul", "bk.action.i32.Mul", "bk.action.i64.Mul", "bk.action.num.Mul") { _, v in try arith(arg(v, 0), arg(v, 1), { $0 * $1 }, { $0 &* $1 }) }
        on("bk.action.f32.Div") { _, v in norm(numD(arg(v, 0)) / numD(arg(v, 1))) }
        on("bk.action.i32.Div") { _, v in norm((numD(arg(v, 0)) / numD(arg(v, 1))).rounded(.towardZero)) }
        on("bk.action.i32.Mod") { _, v in norm((numD(arg(v, 0)).truncatingRemainder(dividingBy: numD(arg(v, 1)))).rounded(.towardZero)) }
        on("bk.action.i64.Div") { _, v in let d = toI64(arg(v, 1)); if d == 0 { throw BloksException("Division by Zero") }; return toI64(arg(v, 0)) / d }
        on("bk.action.i32.And") { _, v in toI32(arg(v, 0)) & toI32(arg(v, 1)) }
        on("bk.action.i32.Or") { _, v in toI32(arg(v, 0)) | toI32(arg(v, 1)) }
        on("bk.action.f32.Log") { _, v in norm(Foundation.log(numD(arg(v, 0)))) }
        on("bk.action.f32.Pow") { _, v in norm(Foundation.pow(numD(arg(v, 0)), numD(arg(v, 1)))) }
        on("bk.action.f32.Sqrt") { _, v in norm(numD(arg(v, 0)).squareRoot()) }
        on("bk.action.f32.Cos") { _, v in norm(Foundation.cos(numD(arg(v, 0)) * .pi / 180)) }
        on("bk.action.f32.Sin") { _, v in norm(Foundation.sin(numD(arg(v, 0)) * .pi / 180)) }
        on("bk.action.math.Max") { _, v in norm(v.map(numD).max() ?? 0) }
        on("bk.action.math.Min") { _, v in norm(v.map(numD).min() ?? 0) }
        on("bk.action.math.Abs") { _, v in norm(Swift.abs(numD(arg(v, 0)))) }
        on("bk.action.math.Floor") { _, v in norm(numD(arg(v, 0)).rounded(.down)) }
        on("bk.action.math.Ceil") { _, v in norm(numD(arg(v, 0)).rounded(.up)) }
        on("bk.action.bool.Not") { _, v in !truthy(arg(v, 0)) }
        on("bk.action.bool.Or") { _, v in truthy(toI32(arg(v, 0)) | toI32(arg(v, 1))) }
        on("bk.action.bool.And") { _, v in truthy(toI32(arg(v, 0)) & toI32(arg(v, 1))) }

        // ---- Time ----
        on("bk.action.io.CurrentTimeMillis", "bk.action.io.CurrentTimeMillisV2") { _, _ in Int64(Date().timeIntervalSince1970 * 1000) }
        on("bk.action.bloks.TimestampOfLastTouchUpV2") { _, _ in Int64(-1) }
        on("bk.action.GetClientTimezone") { _, _ in TimeZone.current.identifier }
        on("bk.action.i18n.LanguagePackResolveFbt", "bk.action.i18n.LanguagePackResolveFbtV2") { _, _ in nil }

        return m
    }

    // MARK: value helpers (static, matching the Kotlin companion)

    static func truthy(_ x: Any?) -> Bool {
        switch x {
        case nil: return false
        case let b as Bool: return b
        case let s as String: return !s.isEmpty
        case let n as Int: return n != 0
        case let n as Int64: return n != 0
        case let d as Double: return d != 0 && !d.isNaN
        default: return true
        }
    }

    private static func strict(_ x: Any?) throws -> Bool {
        if let b = x as? Bool { return b }
        if let i = int(x) { return i != 0 }
        throw BloksException("predicate returned \(kind(x))")
    }

    static func equal(_ a: Any?, _ b: Any?) -> Bool {
        if a == nil || b == nil { return a == nil && b == nil }
        if let x = a as? Bool, let y = b as? Bool { return x == y }
        if isNumberOrBool(a) && isNumberOrBool(b) { return numD(a) == numD(b) }
        if a is String || b is String { return (a as? String) == (b as? String) }
        if a is BList || a is BMap || a is Lambda { return (a as AnyObject) === (b as AnyObject) }
        return (a as AnyObject) === (b as AnyObject)
    }

    private static func strictEqual(_ a: Any?, _ b: Any?) -> Bool {
        if a == nil || b == nil { return a == nil && b == nil }
        if a is Bool || b is Bool { if let x = a as? Bool, let y = b as? Bool { return x == y }; return false }
        if let x = asNumber(a), let y = asNumber(b) { return x == y }
        if let x = a as? String, let y = b as? String { return x == y }
        return (a as AnyObject) === (b as AnyObject)
    }

    static func compare(_ a: Any?, _ b: Any?) throws -> Int {
        if let x = a as? String, let y = b as? String { return x < y ? -1 : (x > y ? 1 : 0) }
        if isNumberOrBool(a) && isNumberOrBool(b) { let x = numD(a), y = numD(b); return x < y ? -1 : (x > y ? 1 : 0) }
        throw BloksException("cannot order \(kind(a)) and \(kind(b))")
    }

    static func typeOf(_ x: Any?) -> Int {
        switch x {
        case nil: return 0
        case is Bool: return 1
        case is String: return 2
        case is Int, is Int64: return 3
        case is Double: return 4
        case is BList: return 6
        case is BMap: return 7
        case is Lambda: return 8
        default: return 5
        }
    }

    /// Map-key equality (BMap lookups), matching Kotlin LinkedHashMap: strings by content, numbers by value, else identity.
    static func sameKey(_ a: Any?, _ b: Any?) -> Bool {
        if a == nil || b == nil { return a == nil && b == nil }
        if let x = a as? String, let y = b as? String { return x == y }
        if let x = a as? Bool, let y = b as? Bool { return x == y }
        if let x = asNumber(a), let y = asNumber(b) { return x == y }
        return (a as AnyObject) === (b as AnyObject)
    }

    private static func isNumberOrBool(_ x: Any?) -> Bool { x is Int || x is Int64 || x is Double || x is Bool }
    static func asNumber(_ x: Any?) -> Double? {
        if let i = x as? Int { return Double(i) }
        if let l = x as? Int64 { return Double(l) }
        if let d = x as? Double { return d }
        return nil
    }
    static func asDouble(_ x: Any?) -> Double? { asNumber(x) }

    static func numD(_ x: Any?) -> Double {
        if let d = asNumber(x) { return d }
        if let b = x as? Bool { return b ? 1 : 0 }
        return 0
    }

    static func int(_ x: Any?) -> Int? { asNumber(x).map { Int($0) } }
    static func intOr(_ x: Any?) -> Int { int(x) ?? 0 }

    private static func index(_ x: Any?) throws -> Int {
        guard let d = asNumber(x) else { throw BloksException("not an index: \(kind(x))") }
        if d < 0 || d != d.rounded() { throw BloksException("\(d) is an invalid index") }
        return Int(d)
    }

    static func toI32(_ x: Any?) -> Int { Int(Int32(truncatingIfNeeded: Int64(numD(x).isFinite ? numD(x) : 0))) }
    static func toI64(_ x: Any?) -> Int64 {
        if let l = x as? Int64 { return l }
        if let i = x as? Int { return Int64(i) }
        if let b = x as? Bool { return b ? 1 : 0 }
        if let d = asNumber(x) { return Int64(d) }
        return 0
    }

    /// A double that is an exact int32 becomes an Int.
    static func norm(_ d: Double) -> Any {
        if d == d.rounded() && d >= -2147483648 && d <= 2147483647 && !(d == 0 && d.sign == .minus) { return Int(d) }
        return d
    }

    private static func arith(_ a: Any?, _ b: Any?, _ d: (Double, Double) -> Double, _ l: (Int64, Int64) -> Int64) throws -> Any {
        let aLong = a is Int64, bLong = b is Int64
        let aInt = a is Int || a is Int64, bInt = b is Int || b is Int64
        if (aLong || bLong) && aInt && bInt {
            let r = l(toI64(a), toI64(b))
            return (r >= -2147483648 && r <= 2147483647) ? Int(r) : r
        }
        return norm(d(numD(a), numD(b)))
    }

    static func valueOfNumber(_ x: Any?) throws -> String {
        switch x {
        case let s as String: return s
        case let b as Bool: return b ? "true" : "false"
        case let l as Int64: return String(l)
        case let i as Int: return String(i)
        default:
            guard let d = asNumber(x) else { throw BloksException("ValueOfNumber of \(kind(x))") }
            if d == d.rounded() && d >= -2147483648 && d <= 2147483647 { return String(Int(d)) }
            return String(d)
        }
    }

    private static func isChild(_ x: Any?) -> Bool { x is Node }

    private static func anyToString(_ x: Any?) -> String {
        switch x {
        case nil: return "null"
        case let s as String: return s
        case let b as Bool: return b ? "true" : "false"
        default: if let d = asNumber(x) { return (try? valueOfNumber(x)) ?? String(d) }; return "\(x!)"
        }
    }

    @discardableResult
    private static func put(_ container: Any?, _ key: Any?, _ value: Any?, quiet: Bool) throws -> Any? {
        switch container {
        case let list as BList:
            let i = try index(key)
            if i < list.items.count { list.items[i] = value }
            else if i == list.items.count { list.items.append(value) }
            else { throw BloksException("\(i) is an invalid index into an array of size \(list.items.count)") }
        case let map as BMap: map[key] = value
        default: throw BloksException("put into \(kind(container))")
        }
        return nil
    }

    private static func pandoWalk(_ v: [Any?], require: Bool) throws -> Any? {
        var cur: Any? = arg(v, 0)
        for field in v.dropFirst() {
            cur = (cur as? BMap)?.get(field)
            if cur == nil {
                if require { throw BloksException("BKPandoRequire: unexpected null at \(field ?? "nil")") }
                return nil
            }
        }
        return cur
    }

    private static func parseUrl(_ url: String) -> BMap {
        let comps = URLComponents(string: url)
        let params = BMap()
        for item in comps?.queryItems ?? [] where !params.contains(item.name) { params[item.name] = item.value ?? "" }
        let out = BMap()
        out["scheme"] = comps?.scheme
        out["host"] = comps?.host
        out["port"] = comps?.port
        out["path"] = comps?.path
        out["url_params"] = params
        out["fragment"] = comps?.fragment
        return out
    }

    private static func jsIndexOf(_ s: String, _ sub: String, _ from: Int) -> Int {
        let chars = Array(s); let start = Swift.max(0, from)
        let subChars = Array(sub)
        if subChars.isEmpty { return Swift.min(start, chars.count) }
        var i = start
        while i + subChars.count <= chars.count {
            if Array(chars[i..<i + subChars.count]) == subChars { return i }
            i += 1
        }
        return -1
    }

    private static func runtime(_ op: Int, _ v: [Any?]) throws -> Any? {
        switch op {
        case 2:
            switch arg(v, 0) {
            case nil: return nil
            case let b as Bool: return b ? 1 : 0
            case let s as String: return (s.contains("x") || s.contains { $0 < " " }) ? nil : Double(s.trimmingCharacters(in: .whitespaces)).map(norm)
            default: return asNumber(arg(v, 0)).map(norm)
            }
        case 6:
            guard v.count % 2 == 0 else { throw BloksException("odd map literal") }
            let n = v.count / 2; let map = BMap()
            for i in 0..<n { map[v[i]] = v[n + i] }
            return map
        case 8:
            switch arg(v, 0) {
            case nil: return nil
            case let b as Bool: return b ? Int64(1) : Int64(0)
            case let s as String: return Int64(s.trimmingCharacters(in: .whitespaces))
            default: return asNumber(arg(v, 0)).map { Int64($0) }
            }
        case 10:
            let s = Array((arg(v, 0) as? String) ?? "")
            var off = intOr(arg(v, 1)); if off < 0 { off += s.count }
            let len = int(arg(v, 2)) ?? (s.count - off)
            guard off >= 0, off + len <= s.count else { throw BloksException("substring out of range") }
            return String(s[off..<off + len])
        case 17:
            let map = BMap(); var i = 0
            while i < v.count { map[v[i]] = (i + 1 < v.count ? v[i + 1] : nil); i += 2 }
            return map
        default: throw BloksException("Unknown runtime function \(op)")
        }
    }

    static func kind(_ x: Any?) -> String {
        switch x {
        case nil: return "null"
        case let n as Node: return "node \(n.type)"
        default: return String(describing: type(of: x!))
        }
    }

    // MARK: bridging BloksAny (payload tree) <-> Any? (runtime)

    private static func bloksAnyToAny(_ x: BloksAny) -> Any? {
        switch x {
        case .null: return nil
        case .bool(let b): return b
        case .int(let n): return n
        case .double(let d): return d
        case .string(let s): return s
        case .array(let a): return BList(a.map(bloksAnyToAny))
        case .object(let o): let m = BMap(); for (k, v) in o { m[k] = bloksAnyToAny(v) }; return m
        case .node(let n): return n
        case .script(let s): return s
        }
    }

    private static func anyToBVal(_ x: Any?) -> BVal {
        switch x {
        case nil: return .null
        case let b as Bool: return .bool(b)
        case let i as Int: return .int(i)
        case let l as Int64: return .int(Int(l))
        case let d as Double: return .double(d)
        case let s as String: return .string(s)
        case let list as BList: return .array(list.items.map(anyToBVal))
        case let map as BMap: return .object((0..<map.keys.count).map { ((map.keys[$0] as? String) ?? anyToString(map.keys[$0]), anyToBVal(map.vals[$0])) })
        default: return .null
        }
    }

    private static func bvalToAny(_ x: BVal) -> Any? {
        switch x {
        case .null: return nil
        case .bool(let b): return b
        case .int(let n): return n
        case .double(let d): return d
        case .string(let s): return s
        case .array(let a): return BList(a.map(bvalToAny))
        case .object(let o): let m = BMap(); for (k, v) in o { m[k] = bvalToAny(v) }; return m
        }
    }
}
