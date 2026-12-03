// Port of ProvisioningFlow (change owner) from core/identity/provision/Provision.kt, as a linear flow driven over a
// GlassesLink. Visor's version is a coroutine over DataXConnection; the logic is identical and linear, so here it is
// a straight function the app drives with a live BLE link and tests drive with a scripted mock.
import Foundation

/// A live, bidirectional svc36 conversation. The app implements this over BLE + SecureLink + DataXConnection; tests
/// implement it with a scripted mock.
public protocol GlassesLink: AnyObject {
    /// Open a local channel for svc36 and return its id (with the originator bit).
    func openIdentityChannel() -> Int
    /// Send one svc36 DataX message on `channelId`. The implementation names the IDENTITY service on the first send.
    func send(channelId: Int, messageType: Int, payload: [UInt8]) throws
    /// Send a bare status frame (an error id, empty payload) on `channelId`.
    func sendStatus(channelId: Int, errorId: Int) throws
    /// The next svc36 message, waiting up to `timeoutMs`; `onSlow` fires once if the answer is slow (button press).
    func receive(timeoutMs: Int, onSlow: (() -> Void)?) throws -> DataXMessage
}

/// The steps a change-owner reports as it reaches each one, for the person watching it.
public enum ProvisionStep: Equatable {
    case token, connect, secureLink
    case identity, skipChallenge, pairRequest, startChangeOwner
    /// The glasses still wait for a press of their button.
    case pressButton
    case pair, finishChangeOwner
}

/// Meta's final receipt and the glasses' identity the change of owner ran with.
public struct Changed {
    public let receipt: Receipt
    public let identity: DeviceIdentity
}

private let stepTimeoutMillis = 20_000
private let pressTimeoutMillis = 90_000

/// Change owner: four svc36 exchanges around Meta's pair_request and pair.
public func runChangeOwner(link: GlassesLink, backend: PairingBackend, appPubkey: [UInt8],
                           onStep: @escaping (ProvisionStep) -> Void = { _ in }) throws -> Changed {
    let channel = link.openIdentityChannel()
    let mirror = DataXConnection.mirror(channel)

    func awaitReply(_ expected: Int, timeoutMs: Int = stepTimeoutMillis, onSlow: (() -> Void)? = nil) throws -> [UInt8] {
        while true {
            let message = try link.receive(timeoutMs: timeoutMs, onSlow: onSlow)
            let info = message.info
            // A peer names a channel's error on the mirror of the channel we opened.
            if info.hasError && info.channelId == mirror {
                if info.errorId == IdentityStatus.invalidUserId { throw WrongOwnerError() }
                throw ProvisioningError("glasses answered status 0x\(String(info.errorId, radix: 16)) while awaiting 0x\(String(expected, radix: 16))")
            }
            if info.messageType == expected { return message.payload }
            // Anything else on this dedicated channel is not part of the change-owner; ignore it.
        }
    }

    onStep(.identity)
    try link.send(channelId: channel, messageType: IdentityMsgType.identityRequest, payload: [])
    let identity = try DeviceIdentity.decode(try awaitReply(IdentityMsgType.identityResponse))
    // Meta's pair_request needs the certificate; glasses Meta never registered may send only a registration package.
    if identity.certDer.isEmpty {
        throw ProvisioningError("the glasses sent no device certificate, and a registration package of \(identity.registration.count) bytes")
    }

    onStep(.skipChallenge)
    try link.send(channelId: channel, messageType: IdentityMsgType.skipChallenge, payload: [])
    let nonce = try Wire.parse(try awaitReply(IdentityMsgType.skipChallengeAck)).bytes(1)

    onStep(.pairRequest)
    let pending = try backend.pairRequest(certDer: identity.certDer, serial: identity.serial, deviceNonce: nonce,
                                          appPubkey: appPubkey, secondaryCert: identity.secondaryCert)

    onStep(.startChangeOwner)
    try link.send(channelId: channel, messageType: IdentityMsgType.startChangeOwnerReq, payload: pending.encode())
    // Some glasses ack the skip and still answer only after a press of their button.
    let devicePending = try Receipt.decode(try awaitReply(IdentityMsgType.startChangeOwnerResp,
                                                      timeoutMs: pressTimeoutMillis, onSlow: { onStep(.pressButton) }))

    onStep(.pair)
    let final = try backend.pair(devicePendingReceipt: devicePending)

    onStep(.finishChangeOwner)
    try link.send(channelId: channel, messageType: IdentityMsgType.finishChangeOwnerReq, payload: final.encode())
    _ = try awaitReply(IdentityMsgType.finishChangeOwnerResp)
    return Changed(receipt: final, identity: identity)
}
