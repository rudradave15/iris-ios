// Port of core/identity/Http.kt: a minimal POST and Python-compatible urlencode.
import Foundation

/// A reply's status and body.
public struct HttpReply {
    public let status: Int
    public let body: [UInt8]
    public init(status: Int, body: [UInt8]) {
        self.status = status
        self.body = body
    }
}

/// A POST; error statuses come back as replies, not thrown. Mirrors Visor's `fun interface HttpPost`.
public protocol HttpPost {
    func post(_ url: String, headers: [String: String], body: [UInt8]) throws -> HttpReply
}

/// Wrap a closure as an `HttpPost` (for tests and ad-hoc transports).
public struct HttpPostFunc: HttpPost {
    private let fn: (String, [String: String], [UInt8]) throws -> HttpReply
    public init(_ fn: @escaping (String, [String: String], [UInt8]) throws -> HttpReply) { self.fn = fn }
    public func post(_ url: String, headers: [String: String], body: [UInt8]) throws -> HttpReply {
        try fn(url, headers, body)
    }
}

/// A blocking POST over URLSession, 30 s connect/read. Must be called off the main thread.
public struct URLSessionPost: HttpPost {
    public init() {}

    public func post(_ url: String, headers: [String: String], body: [UInt8]) throws -> HttpReply {
        guard let parsed = URL(string: url) else { throw TokenError("not a URL: \(url)", unreachable: true) }
        var request = URLRequest(url: parsed, timeoutInterval: 30)
        request.httpMethod = "POST"
        request.httpBody = Data(body)
        for (name, value) in headers { request.setValue(value, forHTTPHeaderField: name) }

        let semaphore = DispatchSemaphore(value: 0)
        var reply: HttpReply?
        var failure: Error?
        URLSession.shared.dataTask(with: request) { data, response, error in
            if let error { failure = error } else {
                let status = (response as? HTTPURLResponse)?.statusCode ?? 0
                reply = HttpReply(status: status, body: [UInt8](data ?? Data()))
            }
            semaphore.signal()
        }.resume()
        semaphore.wait()
        if let failure { throw failure }
        return reply!
    }
}

/// Python's `urllib.parse.urlencode(fields)` for ordered pairs of strings.
public func pyUrlencode(_ fields: [(String, String)]) -> String {
    fields.map { pyQuotePlus($0.0) + "=" + pyQuotePlus($0.1) }.joined(separator: "&")
}

/// Python's `urllib.parse.quote_plus`, applied by `urlencode` to every key and value.
func pyQuotePlus(_ value: String) -> String {
    let hex = Array("0123456789ABCDEF")
    var out = ""
    for byte in Array(value.utf8) {
        let b = Int(byte)
        let c = Character(UnicodeScalar(byte))
        if ("A"..."Z").contains(c) || ("a"..."z").contains(c) || ("0"..."9").contains(c) || "_.-~".contains(c) {
            out.append(c)
        } else if c == " " {
            out.append("+")
        } else {
            out.append("%"); out.append(hex[b >> 4]); out.append(hex[b & 0x0F])
        }
    }
    return out
}
