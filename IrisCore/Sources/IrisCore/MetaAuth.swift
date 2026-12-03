// Port of core/identity/token (WebLogin, Frla, AccountToken, Token) and MetaGraph's JSON helpers.
//
// The browser-OIDC login: open Meta's login page, catch the `?code=` redirect, exchange the code for an FRLA,
// then the FRLA for an AR access token, then that for the glasses' accounts-app identity. This avoids porting
// Visor's ~3,100-line Bloks native-login interpreter entirely. The only Meta client token needed here is the
// `AR|` app token, injected by the app (never compiled into this package or committed).
import Foundation

// MARK: tokens and errors

public struct Token: Equatable {
    public let value: String
    public init(_ value: String) { self.value = value }
    // Never the value: this would otherwise reach logs.
    public var redacted: String { "Token(hidden)" }
}

/// `unreachable`: Meta was not reached at all, so the login itself may well be fine.
public struct TokenError: Error, CustomStringConvertible {
    public let message: String
    public let unreachable: Bool
    public init(_ message: String, unreachable: Bool = false) {
        self.message = message
        self.unreachable = unreachable
    }
    public var description: String { message }
}

/// Meta answered OAuthException 190: the session behind the token has ended.
public struct SessionEnded: Error { public init() {} }

/// Meta turned the FRLA down (a real refusal, not an unreachable server).
public struct LoginRefused: Error, CustomStringConvertible {
    public let message: String
    public init(_ message: String) { self.message = message }
    public var description: String { message }
}

// MARK: a thin JSON object, matching Visor's kotlinx helpers

public struct JSONObject {
    public let raw: [String: Any]

    static func parse(_ bytes: [UInt8]) -> JSONObject? {
        guard let obj = try? JSONSerialization.jsonObject(with: Data(bytes)), let dict = obj as? [String: Any] else { return nil }
        return JSONObject(raw: dict)
    }

    /// `(this[key] as? JsonPrimitive)?.contentOrNull`: a primitive's text, or nil.
    public func text(_ key: String) -> String? {
        if let s = raw[key] as? String { return s }
        if let n = raw[key] as? NSNumber { return n.stringValue }
        return nil
    }

    public func bool(_ key: String) -> Bool { (raw[key] as? NSNumber)?.boolValue ?? false }

    /// Meta's `error` as text: its message, else the raw value; nil when there is none.
    public func errorMessage() -> String? {
        guard let error = raw["error"] else { return nil }
        if let object = error as? [String: Any] { return (object["message"] as? String) ?? "\(object)" }
        if let string = error as? String { return string }
        return "\(error)"
    }

    /// Throws `SessionEnded` when the answer carries error code 190.
    public func checkSession() throws {
        if let e = raw["error"] as? [String: Any], (e["code"] as? NSNumber)?.intValue == 190 { throw SessionEnded() }
    }

    /// The keys, sorted, as `['a', 'b']`.
    public var sortedKeys: String { "[" + raw.keys.sorted().map { "'\($0)'" }.joined(separator: ", ") + "]" }
}

// MARK: Meta endpoints and the login flow

// One Meta login flow: these four values only work together.
public let metaAppId = "934401142814369"
public let metaRedirectUri = "https://accounts.meta.com/native/oidc/redirect/metaai"
public let metaAuthorizeUrl = "https://accounts.meta.com/oidc/"
let metaExchangeUrl = "https://api.accounts.meta.com/native/oidc/token-exchange/"
let arHost = "ar.graph.meta.com"

// The glasses' accounts app: the Meta account the Display keeps is minted for this app id and package.
private let accountsAppId = "1463123261063354"
private let accountsPackage = "com.meta.smartglass.app.accounts"

/// The Meta app's user agent, sent on Meta's auth calls.
let metaUserAgent =
    "Dalvik/2.1.0 (Linux; U; Android 15) [FBAN/Stella;FBAV/289.0.0.25.162;FBSN/Android;FBSV/15;FBLC/en_US]"

/// A form POST to one of Meta's auth endpoints, the answer as JSON.
func authPost(_ url: String, _ fields: [(String, String)], authorization: String? = nil, transport: HttpPost) throws -> JSONObject {
    var headers: [String: String] = ["Content-Type": "application/x-www-form-urlencoded", "User-Agent": metaUserAgent]
    if let authorization { headers["Authorization"] = authorization }
    let reply: HttpReply
    do {
        reply = try transport.post(url, headers: headers, body: Array(pyUrlencode(fields).utf8))
    } catch {
        // Refusals come back as replies; only a server never reached lands here.
        throw TokenError("Meta could not be reached: \(error)", unreachable: true)
    }
    guard let json = JSONObject.parse(reply.body) else { throw TokenError("\(url): HTTP \(reply.status), not JSON") }
    return json
}

/// The URL to open in the login web view.
public struct AuthorizeRequest {
    public let url: String
    public let state: String
    public init(url: String, state: String) {
        self.url = url
        self.state = state
    }
}

/// The auth code for an FRLA. Returns the token string; throws `TokenError` otherwise.
public func exchangeCode(_ code: String, transport: HttpPost) throws -> String {
    let payload = try authPost(metaExchangeUrl,
                               [("mt_app_id", metaAppId), ("oidc_auth_code", code), ("redirect_uri", metaRedirectUri)],
                               transport: transport)
    let token = payload.text("access_token") ?? ""
    let userId = payload.text("user_id") ?? ""
    // The Meta app's own guard: it refuses the response unless both are present.
    if token.isEmpty || userId.isEmpty {
        let problem = ["title", "status", "detail"].compactMap { key in payload.text(key).map { "\(key)=\($0)" } }
        throw TokenError(problem.isEmpty
            ? "token-exchange returned no access_token/user_id pair; keys: \(payload.sortedKeys)"
            : "token-exchange refused the code: \(problem.joined(separator: ", "))")
    }
    return token
}

/// Trade an FRLA for an AR access token, using the Meta app's own `AR|` token.
public func exchangeFrla(_ frla: String, arAppToken: String, transport: HttpPost) throws -> Token {
    if arAppToken.isEmpty { throw TokenError("no Meta AR app token configured") }
    let payload = try authPost("https://\(arHost)/login",
                               [("access_token", arAppToken), ("frl_access_token", frla),
                                ("logging_session_id", UUID().uuidString), ("device_id", UUID().uuidString),
                                ("format", "json"), ("generate_session_cookies", "1"), ("generate_analytics_claim", "1")],
                               transport: transport)
    if let message = payload.errorMessage() { throw LoginRefused("exchange refused: \(message)") }
    guard let value = payload.text("access_token"), !value.isEmpty else {
        throw LoginRefused("no access_token in the response; keys: \(payload.sortedKeys)")
    }
    return Token(value)
}

/// What the token exchange answers for the Meta account. The access token is a secret: never log it.
public struct AccountIdentity {
    public let accessToken: String
    public let userId: String
    public let appId: String
    public let accountId: String
    public let name: String
    public let profilePictureUrl: String
    public let isEmployee: Bool
    public let isTestUser: Bool
    public let analyticsClaim: String
}

/// `POST /app_token_exchange`: an access token for the glasses' accounts app, minted from the user's own Meta login.
public func exchangeAccountToken(userToken: Token, transport: HttpPost) throws -> AccountIdentity {
    let payload = try authPost("https://\(arHost)/app_token_exchange",
                               [("target_app_id", accountsAppId), ("package_name", accountsPackage),
                                ("extras", "account_id,is_employee,is_test_user,name,profile_picture_url,analytics_claim")],
                               authorization: "OAuth \(userToken.value)", transport: transport)
    try payload.checkSession()
    if let message = payload.errorMessage() { throw TokenError("token exchange refused: \(message)") }
    guard let token = payload.text("access_token"), !token.isEmpty, let userId = payload.text("user_id"), !userId.isEmpty else {
        throw TokenError("no access_token or user_id in the answer; keys: \(payload.sortedKeys)")
    }
    return AccountIdentity(
        accessToken: token, userId: userId, appId: payload.text("app_id") ?? accountsAppId,
        accountId: payload.text("account_id") ?? "", name: payload.text("name") ?? "",
        profilePictureUrl: payload.text("profile_picture_url") ?? "", isEmployee: payload.bool("is_employee"),
        isTestUser: payload.bool("is_test_user"), analyticsClaim: payload.text("analytics_claim") ?? "")
}

// MARK: cached browser login

/// Where the sealed FRLA is kept between runs.
public protocol BlobStore {
    func load() -> [UInt8]?
    func save(_ bytes: [UInt8])
    func delete()
}

/// Seals and unseals the cached login. The iOS implementation (`KeychainSealer`) is in KeychainSealer.swift.
public protocol Sealer {
    func seal(_ data: [UInt8]) throws -> [UInt8]
    func unseal(_ blob: [UInt8]) throws -> [UInt8]
}

/// Browser login to FRLA to AR token, with the FRLA cached (sealed) between runs.
public final class WebLoginSource {
    private let sealer: Sealer
    private let store: BlobStore
    private let arAppToken: String
    private let transport: HttpPost

    private var loggedIn: Bool?
    // One token for the run: each exchange opens a new Meta session, and Meta ends the older ones.
    private var token: Token?

    public init(sealer: Sealer, store: BlobStore, arAppToken: String, transport: HttpPost = URLSessionPost()) {
        self.sealer = sealer
        self.store = store
        self.arAppToken = arAppToken
        self.transport = transport
    }

    /// True when an FRLA is cached. Says nothing about whether Meta still accepts it.
    public var hasCachedLogin: Bool {
        if let loggedIn { return loggedIn }
        let has = readCache() != nil
        loggedIn = has
        return has
    }

    /// The AR token for the run, exchanging the cached FRLA the first time.
    public func get() throws -> Token {
        if let token { return token }
        guard let cached = readCache() else { throw TokenError("not logged in to Meta") }
        do {
            let fresh = try exchangeFrla(cached, arAppToken: arAppToken, transport: transport)
            token = fresh
            return fresh
        } catch is LoginRefused {
            throw TokenError("the saved Meta login no longer works; log in again")
        }
    }

    /// Meta no longer takes `dropped`: the next `get` exchanges the login for a new token.
    public func forget(_ dropped: Token) {
        if token == dropped { token = nil }
    }

    /// Runs `block` with the token; on `SessionEnded`, forgets it and runs once more with a fresh one.
    public func withToken<T>(_ block: (Token) throws -> T) throws -> T {
        let current = try get()
        do {
            return try block(current)
        } catch is SessionEnded {
            forget(current)
            return try block(try get())
        }
    }

    /// The authorize URL to open, with a fresh anti-forgery state.
    public func begin() -> AuthorizeRequest {
        let state = tokenUrlsafe(16)
        let query = pyUrlencode([("app_id", metaAppId), ("scope", "openid"), ("response_type", "code"),
                                 ("redirect_uri", metaRedirectUri), ("state", state)])
        return AuthorizeRequest(url: "\(metaAuthorizeUrl)?\(query)", state: state)
    }

    /// The login handed back a code: exchange it and cache the FRLA.
    public func finishCode(_ code: String) throws { writeCache(try exchangeCode(code, transport: transport)) }

    /// The login handed back the FRLA itself.
    public func finishToken(_ frla: String) { writeCache(frla) }

    /// Forget the cached login.
    public func logOut() {
        token = nil
        store.delete()
        loggedIn = false
    }

    private func readCache() -> String? {
        guard let blob = store.load() else { return nil }
        // A cache sealed by another install is not worth failing on: log in again and overwrite it.
        guard let opened = try? sealer.unseal(blob) else { return nil }
        let text = String(decoding: opened, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
        return text.isEmpty ? nil : text
    }

    private func writeCache(_ frla: String) {
        token = nil
        if let sealed = try? sealer.seal(Array(frla.utf8)) {
            store.save(sealed)
            loggedIn = true
        }
    }
}

/// `bytes` random bytes, base64url, no padding.
func tokenUrlsafe(_ bytes: Int) -> String {
    var raw = [UInt8](repeating: 0, count: bytes)
    _ = SecRandomCopyBytes(kSecRandomDefault, bytes, &raw)
    return Data(raw).base64EncodedString()
        .replacingOccurrences(of: "+", with: "-")
        .replacingOccurrences(of: "/", with: "_")
        .replacingOccurrences(of: "=", with: "")
}
