// Port of core/session/SecureLink.kt as a transport-free state machine: the app writes what it returns and feeds it
// every whole message the SduAssembler cuts.
import CryptoKit
import Foundation
import Security

/// RequestEncryption and EndLinkSetup ride the secure variant of channel 1, bit 15 set.
public let linkSetupChannel = 0x8001
let enableChannel = 0x0001
/// The parameters this side's RequestEncryption and EnableEncryption announce.
let ourParameters = 31
/// The most one frame holds: 256 blocks, less the pad's one byte at least.
let framePlaintext = 256 * 16 - 1

public final class SecureLink {

    public enum Output {
        /// A decrypted DataX message, pad removed.
        case message(MessageInfo, payload: [UInt8], raw: [UInt8])
        /// A cleartext COMMAND frame on stream 0, its code.
        case command(Int)
        /// A relay sub-stream's frame, passed on whole.
        case substream([UInt8])
        /// The handshake finished; the description says what the glasses offered.
        case handshakeDone(String)
    }

    public private(set) var isOpen = false
    public private(set) var description = ""
    public let linkUuid = LinkUuid.random()

    private let key: P256.KeyAgreement.PrivateKey
    private let myPublic: [UInt8]
    private let myChallenge: [UInt8]
    private let mySeed: [UInt8]
    private let myIv: [UInt8]
    private let mySeq: UInt32

    private var peerRequest: RequestEncryption?
    private var peerEnable: EnableEncryption?
    private var pending: [[UInt8]] = []
    private var tx: FrameCrypto?
    private var rx: FrameCrypto?
    // seal() runs the TX cipher; it may be called from several threads (the session pump, keepalive, EndLinkSetup),
    // so serialize it. The RX cipher (handle/open) is only ever driven from one place and needs no lock.
    private let sealLock = NSLock()

    /// Material the svc36 trust exchange signs over; nil until the handshake is done.
    public private(set) var binding: (glChallenge: [UInt8], mySeed: [UInt8], glReqPub: [UInt8], myPub: [UInt8])?

    public init() {
        key = Ecdh.generate()
        myPublic = Ecdh.raw(key)
        myChallenge = SecureLink.random(16)
        mySeed = SecureLink.random(32)
        myIv = SecureLink.random(16)
        mySeq = SecureLink.random(4).withUnsafeBytes { $0.loadUnaligned(as: UInt32.self) }
    }

    /// Both opening messages, sent at once: RequestEncryption on 0x8001 with svc5, EnableEncryption on 0x0001.
    public func start() -> [[UInt8]] {
        let request = RequestEncryption(publicKey: myPublic, challenge: myChallenge, supportedParameters: ourParameters).encode()
        let enable = EnableEncryption(publicKey: myPublic, seed: mySeed, iv: myIv, base: UInt64(mySeq), parameters: ourParameters).encode()
        return [
            Header.build(channelId: linkSetupChannel, dataLen: request.count, serviceId: ServiceIds.linkSetup,
                         messageType: LinkSetupMsgType.requestEncryption) + request,
            Header.build(channelId: enableChannel, dataLen: enable.count, messageType: LinkSetupMsgType.enableEncryption) + enable,
        ]
    }

    /// Feed one whole message. Returns what it held; after the handshake, DATA frames that came early come out too.
    public func handle(_ sdu: [UInt8]) throws -> [Output] {
        guard let first = sdu.first else { return [] }
        if !isOpen {
            if first & Framing.typeMask == FrameType.data.rawValue {
                pending.append(sdu)
                return []
            }
            let info = try Header.parse(sdu)
            let payload = Array(sdu[min(info.headerLen, sdu.count)...])
            switch info.messageType {
            case LinkSetupMsgType.requestEncryption: peerRequest = try RequestEncryption.decode(payload)
            case LinkSetupMsgType.enableEncryption: peerEnable = try EnableEncryption.decode(payload)
            default: break
            }
            guard let request = peerRequest, let enable = peerEnable else { return [] }
            try install(request, enable)
            var out: [Output] = [.handshakeDone(description)]
            let queued = pending
            pending = []
            for frame in queued { out += try open(frame) }
            return out
        }
        return try open(sdu)
    }

    private func install(_ request: RequestEncryption, _ enable: EnableEncryption) throws {
        let secret = try Ecdh.sharedSecret(key, peer64: enable.publicKey)
        binding = (request.challenge, mySeed, request.publicKey, myPublic)
        let multikey = (ourParameters & request.supportedParameters & enable.parameters & Kdf.multikey) != 0
        // TX takes the peer's RequestEncryption challenge as nonce and our seed; RX our challenge and their seed.
        let rxKeys = Kdf.deriveDirectionKeys(secret: secret, nonce: myChallenge, seed: enable.seed, preambleIv: enable.iv,
                                             multikey: multikey, quirks: enable.quirks)
        let txKeys = Kdf.deriveDirectionKeys(secret: secret, nonce: request.challenge, seed: mySeed, preambleIv: myIv,
                                             multikey: multikey, quirks: request.quirks)
        rx = FrameCrypto(keys: rxKeys, initSeq: UInt32(truncatingIfNeeded: enable.base), quirks: enable.quirks)
        tx = FrameCrypto(keys: txKeys, initSeq: mySeq, quirks: request.quirks)
        isOpen = true
        description = "params req=\(request.hasSupportedParameters ? String(request.supportedParameters) : "absent") " +
            "enable=\(enable.hasParameters ? String(enable.parameters) : "absent") quirks=\(request.quirks)/\(enable.quirks) " +
            "airshield=v\(request.airshieldVersion) keyHints=\(request.keyHint.count) multikey=\(multikey) " +
            "linkSwitch=\(enable.linkSwitchVersionSupported) early=\(pending.count)"
    }

    private func open(_ sdu: [UInt8]) throws -> [Output] {
        guard let rx else { return [] }
        let header = sdu[0]
        if header & Framing.streamMask != 0 { return [.substream(sdu)] }
        if header & Framing.typeMask != FrameType.data.rawValue { return [.command(sdu.count > 1 ? Int(sdu[1]) : -1)] }
        let plain = AirShieldCipher.stripPad(try rx.unseal(Array(sdu[1...])))
        let info = try Header.parse(plain)
        let end = min(plain.count, 4 + info.length)
        let payload = info.headerLen <= end ? Array(plain[info.headerLen..<end]) : []
        return [.message(info, payload: payload, raw: plain)]
    }

    /// EndLinkSetup as the first encrypted DATA frame.
    public func endLinkSetup(main: Bool = true) -> [[UInt8]] {
        let body = EndLinkSetup.encode(state: main ? EndLinkSetup.main : EndLinkSetup.ready,
                                       streamUuid: LinkUuid.random(), linkUuid: linkUuid)
        return seal(Header.build(channelId: linkSetupChannel, dataLen: body.count, messageType: LinkSetupMsgType.endLinkSetup) + body)
    }

    /// A plaintext DataX message as one or more sealed DATA frames.
    public func seal(_ plaintext: [UInt8]) -> [[UInt8]] {
        sealLock.lock()
        defer { sealLock.unlock() }
        guard let tx else { preconditionFailure("link not open") }
        var frames: [[UInt8]] = []
        var at = 0
        repeat {
            let end = min(plaintext.count, at + framePlaintext)
            frames.append(Framing.pack(.data, stream: 0, body: tx.seal(Array(plaintext[at..<end]))))
            at = end
        } while at < plaintext.count
        return frames
    }

    static func random(_ n: Int) -> [UInt8] {
        var bytes = [UInt8](repeating: 0, count: n)
        _ = SecRandomCopyBytes(kSecRandomDefault, n, &bytes)
        return bytes
    }
}
