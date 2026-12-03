// Port of PairingBackend from core/identity/provision/Provision.kt: Meta's pair_request and pair, which mint the
// ownership receipts. Needs the Meta app's HW| token and the user's AR access token; both are injected.
import Foundation

public struct ProvisioningError: Error, CustomStringConvertible {
    public let message: String
    public init(_ message: String) { self.message = message }
    public var description: String { message }
}

/// 0x1042: the glasses already have an owner, and Meta's receipt names a different account.
public struct WrongOwnerError: Error, CustomStringConvertible {
    public init() {}
    public var description: String { "These glasses belong to another Meta account" }
}

/// `pair_request` then `pair`, against the hardware Graph host.
public final class PairingBackend {
    // Ownership receipts come from the hardware Graph host.
    static let graphBase = "https://graph.facebook-hardware.com"
    static let pairProtocolVersion = "4"

    private let hwAppToken: String
    private let userToken: String
    private let transport: HttpPost

    public init(hwAppToken: String, userToken: String, transport: HttpPost = URLSessionPost()) {
        self.hwAppToken = hwAppToken
        self.userToken = userToken
        self.transport = transport
    }

    private func common() -> [(String, String)] {
        [("access_token", hwAppToken), ("user_access_token", userToken),
         ("user_token_universe", "ar"), ("pair_protocol_version", Self.pairProtocolVersion)]
    }

    private func post(_ method: String, _ fields: [(String, String)], receiptKey: String) throws -> Receipt {
        if hwAppToken.isEmpty { throw ProvisioningError("\(method): no Meta HW app token configured") }
        let form = Gzip.compress(Array(pyUrlencode(fields).utf8))
        let reply: HttpReply
        do {
            reply = try transport.post("\(Self.graphBase)/\(method)",
                                       headers: ["Content-Type": "application/x-www-form-urlencoded", "Content-Encoding": "gzip"],
                                       body: form)
        } catch {
            throw ProvisioningError("\(method): Meta could not be reached: \(error)")
        }
        let text = String(decoding: reply.body, as: UTF8.self)
        guard let payload = pyJsonParse(text), case .object = payload else {
            throw ProvisioningError("\(method): HTTP \(reply.status) \(text.prefix(300))")
        }
        try payload.checkSession()
        if let message = payload.errorMessage() { throw ProvisioningError("\(method): \(message)") }
        if reply.status >= 400 { throw ProvisioningError("\(method): HTTP \(reply.status) \(text.prefix(300))") }
        guard let value = payload[receiptKey] else { throw ProvisioningError("\(method): no \(receiptKey) in the response") }
        guard let signatureText = payload["receipt_signature"]?.stringValue else {
            throw ProvisioningError("\(method): no receipt_signature in the response")
        }
        // The signature is base64; Visor's MIME decoder skips characters outside the alphabet.
        guard let signature = Data(base64Encoded: signatureText, options: .ignoreUnknownCharacters) else {
            throw ProvisioningError("\(method): receipt_signature is not base64")
        }
        // A string value is the receipt verbatim; an object is re-serialized the way Meta signed it.
        let body = value.stringValue ?? pyJsonDumps(value)
        return Receipt(signature: [UInt8](signature), bodyJson: Array(body.utf8))
    }

    public func pairRequest(certDer: [UInt8], serial: String, deviceNonce: [UInt8], appPubkey: [UInt8], secondaryCert: [UInt8]) throws -> Receipt {
        var fields = common()
        fields.append(("device_cert", base64(certDer)))
        fields.append(("serial_number", serial))
        fields.append(("additional_data", pyJsonDumps(.object([
            ("device_nonce", .string(base64(deviceNonce))),
            ("app_pubkey", .string(base64(appPubkey))),
            // IdentityResponse field 5, as the Meta app sends it; glasses have none.
            ("secondary_cert", .string(base64(secondaryCert))),
        ]))))
        return try post("pair_request", fields, receiptKey: "pending_ownership_receipt")
    }

    public func pair(devicePendingReceipt: Receipt) throws -> Receipt {
        var fields = common()
        fields.append(("device_pending_ownership_receipt", String(decoding: devicePendingReceipt.bodyJson, as: UTF8.self)))
        fields.append(("device_pending_ownership_receipt_signature", base64(devicePendingReceipt.signature)))
        // A normal pairing leaves ephemeral_pairing_flag out.
        return try post("pair", fields, receiptKey: "final_ownership_receipt")
    }

    private func base64(_ bytes: [UInt8]) -> String { Data(bytes).base64EncodedString() }
}
