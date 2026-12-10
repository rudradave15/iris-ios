// Port of IdentityTrustExchange from core/identity/Trust.kt: the svc36 exchange that enables trust in both
// directions, driven over a GlassesLink.
import Foundation

/// Which direction of the svc36 trust exchange succeeded.
public struct TrustResult {
    public let txOk: Bool
    public let rxOk: Bool
    /// The status the glasses answered our credential with, when it was not SUCCESS; nil when they said nothing.
    public let refusal: Int?
    public var complete: Bool { txOk && rxOk }
}

/// The owner key the trust exchange signs with.
public struct TrustCredentials {
    public let privateKeyPem: [UInt8]
    public let appPublicKey64: [UInt8]
    public init(privateKeyPem: [UInt8], appPublicKey64: [UInt8]) {
        self.privateKeyPem = privateKeyPem
        self.appPublicKey64 = appPublicKey64
    }
}


/// Send ENABLE_TRUST for our key and acknowledge the glasses' pushed trust credential, reporting which directions
/// completed. `txChallenge` is `handshakeTxChallenge(...)` over `SecureLink.binding`.
public func runTrustExchange(link: GlassesLink, txChallenge: [UInt8], credentials: TrustCredentials,
                             timeoutMs: Int = 5_000) throws -> TrustResult {
    let ourChannel = link.openIdentityChannel()
    try link.send(channelId: ourChannel, messageType: IdentityMsgType.enableTrust,
                  payload: try buildEnableTrust(appPublicKey64: credentials.appPublicKey64,
                                                privateKeyPem: credentials.privateKeyPem, txChallenge: txChallenge))
    let ourStatusChannel = DataXConnection.mirror(ourChannel)

    var txOk = false
    var rxOk = false
    var refusal: Int?
    while !(txOk && rxOk) {
        let message: DataXMessage
        do {
            message = try link.receive(timeoutMs: timeoutMs, onSlow: nil)
        } catch {
            // A timeout (or the link ending) leaves the result partial, as Visor's bounded wait does.
            break
        }
        let info = message.info
        if info.hasError && info.channelId == ourStatusChannel {
            // A status frame carries the verdict on our credential, SUCCESS included.
            if info.errorId == IdentityStatus.success { txOk = true } else { refusal = info.errorId }
        } else if DataXConnection.hasOriginatorBit(info.channelId), info.serviceId == ServiceIds.identity,
                  info.messageType == IdentityMsgType.enableTrust || info.messageType == IdentityMsgType.enableTrustEc {
            // The glasses pushed their own trust credential; acknowledge it on the mirror channel.
            try link.sendStatus(channelId: DataXConnection.mirror(info.channelId), errorId: IdentityStatus.success)
            rxOk = true
        } else if !info.hasError, info.messageType == LinkSetupMsgType.endLinkSetup {
            // We send EndLinkSetup before trust now, so the glasses' EndLinkSetup can arrive mid-exchange;
            // acknowledge it with SUCCESS on the mirror channel so link setup completes.
            try link.sendStatus(channelId: DataXConnection.mirror(info.channelId), errorId: IdentityStatus.success)
        }
        // Anything else is not part of the trust exchange; ignore it.
    }
    return TrustResult(txOk: txOk, rxOk: rxOk, refusal: refusal)
}
