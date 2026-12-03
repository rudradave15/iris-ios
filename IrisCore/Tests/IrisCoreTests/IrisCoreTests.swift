import Compression
import CryptoKit
import Security
import XCTest
@testable import IrisCore

/// Inflate a raw DEFLATE stream with Apple's Compression framework — an independent check on Gzip's stored blocks.
private func inflateRawDeflate(_ deflate: [UInt8], expectedSize: Int) -> [UInt8] {
    var dst = [UInt8](repeating: 0, count: max(expectedSize, 1) + 64)
    let written = dst.withUnsafeMutableBufferPointer { out in
        deflate.withUnsafeBufferPointer { src in
            compression_decode_buffer(out.baseAddress!, out.count, src.baseAddress!, deflate.count, nil, COMPRESSION_ZLIB)
        }
    }
    return Array(dst[0..<written])
}

private func bytes(_ hex: String) -> [UInt8] {
    var out: [UInt8] = []
    var i = hex.startIndex
    while i < hex.endIndex {
        let j = hex.index(i, offsetBy: 2)
        out.append(UInt8(hex[i..<j], radix: 16)!)
        i = j
    }
    return out
}

/// Identity sealer: the login tests check the flow, not the Keychain (unavailable in CI).
private final class MemorySealer: Sealer {
    func seal(_ data: [UInt8]) -> [UInt8] { data }
    func unseal(_ blob: [UInt8]) -> [UInt8] { blob }
}

private final class MemoryBlobStore: BlobStore {
    private var blob: [UInt8]?
    func load() -> [UInt8]? { blob }
    func save(_ bytes: [UInt8]) { blob = bytes }
    func delete() { blob = nil }
}

private func json(_ s: String) -> HttpReply { HttpReply(status: 200, body: Array(s.utf8)) }

/// A Ctx with no scripts or extensions, for interpreter unit tests.
private final class NoCtx: Ctx {
    func script(_ id: String) throws -> Lambda { throw BloksException("no script \(id)") }
    func ext(_ interpreter: Interpreter, _ name: String, _ args: [Any?]) throws -> Any? { throw BloksException("no ext \(name)") }
}

/// Build a decoded svc36 DataXMessage for a scripted mock link.
private func dataxMsg(_ messageType: Int, _ payload: [UInt8], channelId: Int = 0, serviceId: Int = 0,
                      hasError: Bool = false, errorId: Int = 0) -> DataXMessage {
    DataXMessage(info: MessageInfo(length: payload.count + 4, channelId: channelId, serviceId: serviceId,
                                   messageType: messageType, errorId: errorId, headerLen: 4,
                                   setType: serviceId != 0 || messageType != 0, hasError: hasError, isClosed: false),
                 payload: payload)
}

/// A scripted GlassesLink: each send may enqueue responses the next receive() returns.
private final class MockGlassesLink: GlassesLink {
    var sent: [(channel: Int, type: Int, payload: [UInt8])] = []
    var statuses: [(channel: Int, errorId: Int)] = []
    private var inbox: [DataXMessage] = []
    private var next = 0x8002
    var responder: ((_ messageType: Int, _ channel: Int) -> [DataXMessage])?

    func openIdentityChannel() -> Int { defer { next += 1 }; return next }
    func send(channelId: Int, messageType: Int, payload: [UInt8]) throws {
        sent.append((channelId, messageType, payload))
        if let responses = responder?(messageType, channelId) { inbox += responses }
    }
    func sendStatus(channelId: Int, errorId: Int) throws { statuses.append((channelId, errorId)) }
    func receive(timeoutMs: Int, onSlow: (() -> Void)?) throws -> DataXMessage {
        guard !inbox.isEmpty else { throw ProvisioningError("mock: nothing queued") }
        return inbox.removeFirst()
    }
}

/// Re-encode a raw 64-byte r‖s ECDSA signature as X9.62 DER, for SecKeyVerifySignature in a test.
private func derFromRawSignature(_ raw: [UInt8]) -> [UInt8] {
    func derInteger(_ magnitude: ArraySlice<UInt8>) -> [UInt8] {
        var value = Array(magnitude)
        while value.count > 1 && value.first == 0 { value.removeFirst() }
        if (value.first ?? 0) >= 0x80 { value = [0] + value }
        return [0x02, UInt8(value.count)] + value
    }
    let body = derInteger(raw[0..<32]) + derInteger(raw[32..<64])
    return [0x30, UInt8(body.count)] + body
}

final class IrisCoreTests: XCTestCase {

    private var vectors: [String: Any] = [:]

    override func setUpWithError() throws {
        let url = try XCTUnwrap(Bundle.module.url(forResource: "vectors", withExtension: "json"))
        vectors = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
    }

    /// The first 116 bytes the glasses sent an iPhone: RequestEncryption on svc5.
    func testRealGlassesHeader() throws {
        let head: [UInt8] = [0x80, 0x70, 0x80, 0x01, 0x81, 0x00, 0x00, 0x05, 0x02, 0x00, 0x00, 0x01, 0x0A, 0x40]
        XCTAssertEqual(Sdu.length(head[...], encrypted: false), 116)
        let info = try Header.parse(head)
        XCTAssertEqual(info.length, 112)
        XCTAssertEqual(info.channelId, 0x8001)
        XCTAssertEqual(info.serviceId, 5)
        XCTAssertEqual(info.messageType, 1)
        XCTAssertEqual(info.headerLen, 12)
    }

    func testHeaderRoundTrip() throws {
        let built = Header.build(channelId: 0x8001, dataLen: 104, serviceId: 5, messageType: 1)
        XCTAssertEqual(built, [0x80, 0x70, 0x80, 0x01, 0x81, 0x00, 0x00, 0x05, 0x02, 0x00, 0x00, 0x01])
        let plain = Header.build(channelId: 0x0001, dataLen: 3)
        XCTAssertEqual(plain, [0x00, 0x03, 0x00, 0x01])
    }

    func testWireRoundTrip() throws {
        var r = RequestEncryption(publicKey: [UInt8](repeating: 7, count: 64), challenge: [UInt8](repeating: 9, count: 16),
                                  supportedParameters: 31)
        r.keyHint = [[1, 2, 3, 4]]
        let d = try RequestEncryption.decode(r.encode())
        XCTAssertEqual(d.publicKey, r.publicKey)
        XCTAssertEqual(d.challenge, r.challenge)
        XCTAssertEqual(d.supportedParameters, 31)
        XCTAssertEqual(d.keyHint, [[1, 2, 3, 4]])
        XCTAssertEqual(d.airshieldVersion, 16)
        XCTAssertEqual(Wire.varint(300), [0xAC, 0x02])
        let e = try EnableEncryption.decode(EnableEncryption(publicKey: [1], seed: [2], iv: [3], base: 0xFFFF_FFFF, parameters: 27).encode())
        XCTAssertEqual(e.base, 0xFFFF_FFFF)
        XCTAssertEqual(e.parameters, 27)
    }

    func testEcdh() throws {
        let v = try XCTUnwrap(vectors["ecdh"] as? [String: String])
        let a = try Ecdh.privateKey(scalar: bytes(v["a"]!))
        XCTAssertEqual(Ecdh.raw(a), bytes(v["aPub"]!))
        XCTAssertEqual(try Ecdh.sharedSecret(a, peer64: bytes(v["bPub"]!)), bytes(v["shared"]!))
    }

    func testKdf() throws {
        for case let v as [String: Any] in try XCTUnwrap(vectors["kdf"] as? [Any]) {
            let keys = Kdf.deriveDirectionKeys(secret: bytes(v["secret"] as! String), nonce: bytes(v["nonce"] as! String),
                                               seed: bytes(v["seed"] as! String), preambleIv: bytes(v["iv"] as! String),
                                               multikey: v["multikey"] as! Bool, quirks: v["quirks"] as! Int)
            XCTAssertEqual(keys.aesKey, bytes(v["aes"] as! String))
            XCTAssertEqual(keys.hmacKey, bytes(v["hmac"] as! String))
        }
    }

    func testFrameCryptoMatchesVisorAndRoundTrips() throws {
        for case let v as [String: Any] in try XCTUnwrap(vectors["frames"] as? [Any]) {
            let keys = SessionKeys(aesKey: bytes(v["aes"] as! String), hmacKey: bytes(v["hmac"] as! String), iv: bytes(v["iv"] as! String))
            let seq = UInt32((v["seq"] as! NSNumber).uint32Value)
            let quirks = v["quirks"] as! Int
            let tx = FrameCrypto(keys: keys, initSeq: seq, quirks: quirks)
            let rx = FrameCrypto(keys: keys, initSeq: seq, quirks: quirks)
            let plains = (v["plaintexts"] as! [String]).map(bytes)
            let sealed = (v["sealed"] as! [String]).map(bytes)
            for (p, s) in zip(plains, sealed) {
                XCTAssertEqual(tx.seal(p), s)
                XCTAssertEqual(AirShieldCipher.stripPad(try rx.unseal(s)), p)
            }
        }
    }

    func testTamperedFrameFails() throws {
        let keys = SessionKeys(aesKey: [UInt8](repeating: 1, count: 32), hmacKey: [UInt8](repeating: 2, count: 32),
                               iv: [UInt8](repeating: 3, count: 16))
        var frame = FrameCrypto(keys: keys).seal([1, 2, 3])
        frame[frame.count - 1] ^= 1
        XCTAssertThrowsError(try FrameCrypto(keys: keys).unseal(frame))
    }

    // MARK: DataX channel mux (milestone 1)

    func testChannelRegistry() throws {
        let r = ChannelRegistry()
        let first = r.nextLocalChannel()
        let second = r.nextLocalChannel()
        // Local channels start at 0x0002 and carry the originator bit.
        XCTAssertEqual(first, 0x8002)
        XCTAssertEqual(second, 0x8003)
        XCTAssertTrue(DataXConnection.hasOriginatorBit(first))

        r.bindLocal(first, ServiceIds.identity)
        XCTAssertEqual(r.localService(first), ServiceIds.identity)
        XCTAssertEqual(r.localService(0x8099), 0)

        // A peer-opened channel (originator bit set) binds in the peer map, keyed without the bit.
        r.bindInbound(0x8005, ServiceIds.atc)
        XCTAssertEqual(r.serviceForInbound(0x8005), ServiceIds.atc)
        XCTAssertEqual(r.closeInbound(0x8005), ServiceIds.atc)
        XCTAssertEqual(r.serviceForInbound(0x8005), 0)
    }

    /// A message built on an unopened or mis-tagged channel is refused before anything is sealed.
    func testDataXSendRefusal() throws {
        let conn = DataXConnection(link: SecureLink())
        // Nothing opened yet: a send on an originator-bit channel is refused.
        XCTAssertThrowsError(try conn.send(0x8002, [1], serviceId: ServiceIds.identity))
        let channel = conn.openChannel(ServiceIds.identity)
        XCTAssertEqual(channel, 0x8002)
        // Opened for identity (36); a send tagged for a different service is refused.
        XCTAssertThrowsError(try conn.send(channel, [1], serviceId: ServiceIds.atc)) { error in
            XCTAssertTrue(error is ChannelRefused)
        }
    }

    /// Several messages packed in one frame, a type tag cached for an untagged follower, and a message split
    /// across two frames via carry.
    func testDataXSplitCarryAndTypeCache() throws {
        let conn = DataXConnection(link: SecureLink())
        // Message 1: names service 36 and type 0x100, payload [1,2,3,4].
        let m1 = Header.build(channelId: 0x8002, dataLen: 4, serviceId: ServiceIds.identity, messageType: 0x100) + [1, 2, 3, 4]
        // Message 2: same channel, no tags, payload [5,6] — inherits type 0x100 from the cache.
        let m2 = Header.build(channelId: 0x8002, dataLen: 2) + [5, 6]
        let stream = m1 + m2

        let both = try conn.ingest(stream)
        XCTAssertEqual(both.count, 2)
        XCTAssertEqual(both[0].info.channelId, 0x8002)
        XCTAssertEqual(both[0].info.serviceId, ServiceIds.identity)
        XCTAssertEqual(both[0].info.messageType, 0x100)
        XCTAssertEqual(both[0].payload, [1, 2, 3, 4])
        XCTAssertEqual(both[1].info.messageType, 0x100, "an untagged frame inherits the channel's last type")
        XCTAssertEqual(both[1].payload, [5, 6])

        // Same stream, cut at 3 bytes: nothing whole yet, the rest arrives on the next frame.
        let conn2 = DataXConnection(link: SecureLink())
        XCTAssertEqual(try conn2.ingest(Array(stream[0..<3])).count, 0)
        let rest = try conn2.ingest(Array(stream[3...]))
        XCTAssertEqual(rest.count, 2)
        XCTAssertEqual(rest[0].payload, [1, 2, 3, 4])
        XCTAssertEqual(rest[1].payload, [5, 6])
    }

    /// A channel close reports the service bound by the inbound frame that named it.
    func testDataXCloseReportsService() throws {
        let conn = DataXConnection(link: SecureLink())
        let open = Header.build(channelId: 0x8007, dataLen: 1, serviceId: ServiceIds.identity, messageType: 0x100) + [9]
        _ = try conn.ingest(open)
        // A close names service 0 (the closed tag); the registry still knows whose channel it was.
        let close = Header.build(channelId: 0x8007, dataLen: 0, serviceId: 0)
        let messages = try conn.ingest(close)
        XCTAssertEqual(messages.count, 1)
        XCTAssertTrue(messages[0].info.isClosed)
        XCTAssertEqual(messages[0].closedService, ServiceIds.identity)
    }

    /// Full handshake, then a DataX message sent through one connection and decoded by the other.
    func testTwoConnectionsExchangeDataX() throws {
        let phone = SecureLink(), glasses = SecureLink()
        let phoneOut = SduAssembler(), glassesOut = SduAssembler()
        phone.start().forEach(glassesOut.push)
        glasses.start().forEach(phoneOut.push)
        while let sdu = phoneOut.next() {
            for case .handshakeDone in try phone.handle(sdu) { phoneOut.encrypted = true }
        }
        while let sdu = glassesOut.next() {
            for case .handshakeDone in try glasses.handle(sdu) { glassesOut.encrypted = true }
        }
        XCTAssertTrue(phone.isOpen && glasses.isOpen)

        let phoneConn = DataXConnection(link: phone)
        let glassesConn = DataXConnection(link: glasses)
        let channel = phoneConn.openChannel(ServiceIds.identity)
        try phoneConn.send(channel, [10, 20, 30], messageType: 0x200, serviceId: ServiceIds.identity).forEach(glassesOut.push)

        var received: DataXMessage?
        while let sdu = glassesOut.next() {
            for case .message(_, _, let raw) in try glasses.handle(sdu) {
                received = try glassesConn.ingest(raw).first
            }
        }
        let message = try XCTUnwrap(received)
        XCTAssertEqual(message.info.channelId, channel)
        XCTAssertEqual(message.info.serviceId, ServiceIds.identity)
        XCTAssertEqual(message.info.messageType, 0x200)
        XCTAssertEqual(message.payload, [10, 20, 30])
        // The glasses side bound the inbound channel to its service.
        XCTAssertEqual(glassesConn.registry.serviceForInbound(channel), ServiceIds.identity)
    }

    // MARK: Meta login (milestone 2)

    func testPyUrlencodeMatchesPython() throws {
        XCTAssertEqual(pyUrlencode([("a", "b c"), ("x", "y/z")]), "a=b+c&x=y%2Fz")
        // quote_plus keeps unreserved _.-~, turns space into +, percent-encodes the rest uppercase.
        XCTAssertEqual(pyQuotePlus("hello world!"), "hello+world%21")
        XCTAssertEqual(pyQuotePlus("a.b-c_d~e"), "a.b-c_d~e")
        XCTAssertEqual(pyQuotePlus("=&:/"), "%3D%26%3A%2F")
        // UTF-8 is encoded byte by byte.
        XCTAssertEqual(pyQuotePlus("é"), "%C3%A9")
    }

    func testAuthorizeUrl() throws {
        let source = WebLoginSource(sealer: MemorySealer(), store: MemoryBlobStore(), arAppToken: "AR|x",
                                    transport: HttpPostFunc { _, _, _ in json("{}") })
        let request = source.begin()
        let prefix = "https://accounts.meta.com/oidc/?app_id=934401142814369&scope=openid&response_type=code" +
            "&redirect_uri=https%3A%2F%2Faccounts.meta.com%2Fnative%2Foidc%2Fredirect%2Fmetaai&state="
        XCTAssertTrue(request.url.hasPrefix(prefix), request.url)
        XCTAssertFalse(request.state.isEmpty)
        XCTAssertTrue(request.url.hasSuffix(request.state))
    }

    func testExchangeCode() throws {
        var seenUrl = ""
        var seenBody = ""
        let ok = HttpPostFunc { url, _, body in
            seenUrl = url
            seenBody = String(decoding: body, as: UTF8.self)
            return json(#"{"access_token":"FRLA-123","user_id":"42"}"#)
        }
        XCTAssertEqual(try exchangeCode("THECODE", transport: ok), "FRLA-123")
        XCTAssertEqual(seenUrl, "https://api.accounts.meta.com/native/oidc/token-exchange/")
        XCTAssertTrue(seenBody.contains("mt_app_id=934401142814369"))
        XCTAssertTrue(seenBody.contains("oidc_auth_code=THECODE"))

        // A refusal arrives as a problem document.
        let bad = HttpPostFunc { _, _, _ in json(#"{"title":"Bad Request","status":400,"detail":"nope"}"#) }
        XCTAssertThrowsError(try exchangeCode("x", transport: bad)) { error in
            XCTAssertTrue("\(error)".contains("refused"), "\(error)")
        }
    }

    func testExchangeFrla() throws {
        let ok = HttpPostFunc { url, _, body in
            XCTAssertEqual(url, "https://ar.graph.meta.com/login")
            XCTAssertTrue(String(decoding: body, as: UTF8.self).contains("frl_access_token=FRLA-123"))
            return json(#"{"access_token":"AR-token-xyz"}"#)
        }
        XCTAssertEqual(try exchangeFrla("FRLA-123", arAppToken: "AR|app", transport: ok), Token("AR-token-xyz"))

        let refused = HttpPostFunc { _, _, _ in json(#"{"error":{"message":"frl rejected"}}"#) }
        XCTAssertThrowsError(try exchangeFrla("x", arAppToken: "AR|app", transport: refused)) { error in
            XCTAssertTrue(error is LoginRefused, "\(error)")
        }
    }

    func testExchangeAccountToken() throws {
        let ok = HttpPostFunc { url, headers, _ in
            XCTAssertEqual(url, "https://ar.graph.meta.com/app_token_exchange")
            XCTAssertEqual(headers["Authorization"], "OAuth AR-token-xyz")
            return json(#"{"access_token":"ACC","user_id":"42","name":"Rudra","is_employee":false}"#)
        }
        let identity = try exchangeAccountToken(userToken: Token("AR-token-xyz"), transport: ok)
        XCTAssertEqual(identity.accessToken, "ACC")
        XCTAssertEqual(identity.userId, "42")
        XCTAssertEqual(identity.name, "Rudra")
        XCTAssertFalse(identity.isEmployee)

        // Error code 190 means the login session ended.
        let ended = HttpPostFunc { _, _, _ in json(#"{"error":{"code":190,"message":"expired"}}"#) }
        XCTAssertThrowsError(try exchangeAccountToken(userToken: Token("x"), transport: ended)) { error in
            XCTAssertTrue(error is SessionEnded, "\(error)")
        }
    }

    func testWebLoginSourceCachesAndExchanges() throws {
        let transport = HttpPostFunc { url, _, _ in
            if url.contains("token-exchange") { return json(#"{"access_token":"FRLA-9","user_id":"7"}"#) }
            if url.hasSuffix("/login") { return json(#"{"access_token":"AR-9"}"#) }
            return HttpReply(status: 404, body: Array("{}".utf8))
        }
        let store = MemoryBlobStore()
        let source = WebLoginSource(sealer: MemorySealer(), store: store, arAppToken: "AR|app", transport: transport)
        XCTAssertFalse(source.hasCachedLogin)
        try source.finishCode("auth-code")
        XCTAssertTrue(source.hasCachedLogin)
        XCTAssertEqual(try source.get(), Token("AR-9"))
        source.logOut()
        XCTAssertFalse(source.hasCachedLogin)
        XCTAssertThrowsError(try source.get())
    }

    // MARK: provisioning crypto (milestone 3, part 1)

    func testOwnerKeyRoundTrip() throws {
        let key = generateOwnerKey()
        XCTAssertEqual(key.publicKey64.count, 64)
        let reloaded = try ownerKeyFromPem(key.pem)
        XCTAssertEqual(reloaded.publicKey64, key.publicKey64)
        // A PKCS#8 PEM is what we write out.
        XCTAssertTrue(String(decoding: key.pem, as: UTF8.self).contains("BEGIN PRIVATE KEY"))
        XCTAssertThrowsError(try ownerKeyFromPem(Array("not a pem".utf8)))
    }

    func testRawPublicKey() throws {
        let key = generateOwnerKey()
        XCTAssertEqual(rawPublicKey(key.publicKey64), key.publicKey64)
        XCTAssertEqual(rawPublicKey([0x04] + key.publicKey64), key.publicKey64)
        XCTAssertNil(rawPublicKey([1, 2, 3]))
    }

    func testBig256() throws {
        XCTAssertEqual(Big256.halfOrder, bytes("7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a8"))
        let one = [UInt8](repeating: 0, count: 31) + [1]
        XCTAssertEqual(Big256.subtract(Big256.order, one),
                       bytes("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632550"))
        XCTAssertEqual(Big256.compare(Big256.order, Big256.halfOrder), 1)
        XCTAssertEqual(Big256.compare(one, one), 0)
    }

    func testHandshakeTxChallengeMatchesPython() throws {
        let tx = handshakeTxChallenge(glChallenge: [UInt8](repeating: 1, count: 16),
                                      mySeed: [UInt8](repeating: 2, count: 32),
                                      glReqPub: [UInt8](repeating: 3, count: 64),
                                      myPub: [UInt8](repeating: 4, count: 64))
        XCTAssertEqual(tx, bytes("e943a007b111f0888e0da42be23f862f9bb7994be767dda6b4566a2f9b4c8cf3"))
    }

    func testTrustSignatureIsCanonicalAndVerifies() throws {
        let key = generateOwnerKey()
        let digest = Array(SHA256.hash(data: Data("iris".utf8)))
        let sig = try signTrustDigest(privateKeyPem: key.pem, digest: digest)
        XCTAssertEqual(sig.count, 64)
        // s (the high 32 bytes) must be in the low half of the order.
        XCTAssertLessThanOrEqual(Big256.compare(Array(sig[32..<64]), Big256.halfOrder), 0)

        // Re-encode r‖s as DER and verify against the public key over the same digest.
        let attributes: [String: Any] = [kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
                                         kSecAttrKeyClass as String: kSecAttrKeyClassPublic]
        let pubKey = try XCTUnwrap(SecKeyCreateWithData(Data([0x04] + key.publicKey64) as CFData, attributes as CFDictionary, nil))
        let ok = SecKeyVerifySignature(pubKey, .ecdsaSignatureDigestX962SHA256,
                                       Data(digest) as CFData, Data(derFromRawSignature(sig)) as CFData, nil)
        XCTAssertTrue(ok)

        XCTAssertThrowsError(try signTrustDigest(privateKeyPem: key.pem, digest: [1, 2, 3]))
    }

    func testBuildEnableTrust() throws {
        let key = generateOwnerKey()
        let tx = [UInt8](repeating: 9, count: 32)
        let message = try buildEnableTrust(appPublicKey64: key.publicKey64, privateKeyPem: key.pem, txChallenge: tx)
        let fields = try Wire.parse(message)
        XCTAssertEqual(fields.bytes(1).count, 32, "field 1 is SHA256(app_pubkey)")
        XCTAssertEqual(fields.bytes(1), Array(SHA256.hash(data: Data(key.publicKey64))))
        XCTAssertEqual(fields.bytes(2).count, 64, "field 2 is the 64-byte signature")
        XCTAssertEqual(fields.varint(3), UInt64(resignProvisioningCapabilities))
    }

    // MARK: gzip (milestone 3, part 3a)

    func testCrc32MatchesPython() throws {
        XCTAssertEqual(CRC32.checksum([]), 0)
        XCTAssertEqual(CRC32.checksum(Array("hello".utf8)), 0x3610_a686)
        XCTAssertEqual(CRC32.checksum(Array("The quick brown fox".utf8)), 0xb745_74de)
    }

    func testGzipFramingAndInflates() throws {
        for data in [[UInt8](), Array("café → pair_request body".utf8), [UInt8](repeating: 0x5A, count: 70_000)] {
            let gz = Gzip.compress(data)
            XCTAssertEqual(Array(gz[0..<3]), [0x1F, 0x8B, 0x08], "gzip magic + deflate method")
            let n = gz.count
            let crc = UInt32(gz[n - 8]) | UInt32(gz[n - 7]) << 8 | UInt32(gz[n - 6]) << 16 | UInt32(gz[n - 5]) << 24
            let isize = UInt32(gz[n - 4]) | UInt32(gz[n - 3]) << 8 | UInt32(gz[n - 2]) << 16 | UInt32(gz[n - 1]) << 24
            XCTAssertEqual(crc, CRC32.checksum(data))
            XCTAssertEqual(Int(isize), data.count)
            // The DEFLATE body between header (10) and trailer (8) inflates back to the original.
            XCTAssertEqual(inflateRawDeflate(Array(gz[10..<(n - 8)]), expectedSize: data.count), data)
        }
    }

    // MARK: receipts and ordered JSON (milestone 3, part 2)

    func testPyJsonDumpsMatchesPython() throws {
        let bs = String(UnicodeScalar(92)!)   // backslash
        let q = String(UnicodeScalar(34)!)    // double quote
        XCTAssertEqual(
            pyJsonDumps(.object([("device_nonce", .string("QUJD")), ("app_pubkey", .string("eHk=")), ("secondary_cert", .string(""))])),
            #"{"device_nonce": "QUJD", "app_pubkey": "eHk=", "secondary_cert": ""}"#)
        XCTAssertEqual(
            pyJsonDumps(.object([("arr", .array([.number("1"), .string("two"), .bool(false)]))])),
            #"{"arr": [1, "two", false]}"#)
        // Quote and backslash are escaped.
        XCTAssertEqual(pyJsonDumps(.string(q + bs)), q + bs + q + bs + bs + q)
        // ensure_ascii: non-ASCII becomes a backslash-u escape and the output stays ASCII.
        let unicode = pyJsonDumps(.string("café→"))
        XCTAssertTrue(unicode.allSatisfy(\.isASCII), unicode)
        XCTAssertEqual(unicode, q + "caf" + bs + "u00e9" + bs + "u2192" + q)
    }

    func testReceiptRoundTrip() throws {
        let body = Array(#"{"serial": "ABC123"}"#.utf8)
        let receipt = Receipt(signature: [1, 2, 3, 4], bodyJson: body)
        let decoded = try Receipt.decode(receipt.encode())
        XCTAssertEqual(decoded.signature, [1, 2, 3, 4])
        XCTAssertEqual(decoded.bodyJson, body)
        XCTAssertEqual(decoded.info?.text("serial"), "ABC123")
    }

    func testDeviceIdentityDecode() throws {
        // Fields may arrive in any order; field 4 (a flag) is ignored.
        let message = Wire.fieldBytes(2, Array("SN-9".utf8)) + Wire.fieldBytes(1, [0xDE, 0xAD])
            + Wire.fieldVarint(4, 1) + Wire.fieldBytes(5, [0xBE, 0xEF]) + Wire.fieldBytes(3, [0x11])
        let identity = try DeviceIdentity.decode(message)
        XCTAssertEqual(identity.certDer, [0xDE, 0xAD])
        XCTAssertEqual(identity.serial, "SN-9")
        XCTAssertEqual(identity.registration, [0x11])
        XCTAssertEqual(identity.secondaryCert, [0xBE, 0xEF])
    }

    // MARK: JSON parsing + pairing backend (milestone 3, part 3b)

    func testPyJsonParse() throws {
        let bs = String(UnicodeScalar(92)!), q = String(UnicodeScalar(34)!)
        // Order preserved; numbers/bools/null; round-trips through dumps.
        let obj = try XCTUnwrap(pyJsonParse(#"{"b": 1, "a": "x", "arr": [true, null, 2.5]}"#))
        XCTAssertEqual(pyJsonDumps(obj), #"{"b": 1, "a": "x", "arr": [true, null, 2.5]}"#)
        XCTAssertEqual(obj["a"]?.stringValue, "x")
        // Quote and backslash escapes (a raw string keeps them literal).
        XCTAssertEqual(pyJsonParse(#"{"k": "a\"b\\c"}"#)?["k"]?.stringValue, "a" + q + "b" + bs + "c")
        // \uXXXX (backslash built at runtime so the editor tooling cannot fold it to é).
        let uInput = "{" + q + "s" + q + ": " + q + "caf" + bs + "u00e9" + q + "}"
        XCTAssertEqual(pyJsonParse(uInput)?["s"]?.stringValue, "café")
        // Error helpers.
        XCTAssertEqual(pyJsonParse(#"{"error": {"message": "nope", "code": 100}}"#)?.errorMessage(), "nope")
        XCTAssertThrowsError(try XCTUnwrap(pyJsonParse(#"{"error": {"code": 190}}"#)).checkSession()) {
            XCTAssertTrue($0 is SessionEnded)
        }
        XCTAssertNil(pyJsonParse("not json"))
    }

    func testPairRequestBuildsFormAndParsesReceipt() throws {
        var seenURL = "", seenHeaders: [String: String] = [:], seenBody: [UInt8] = []
        let transport = HttpPostFunc { url, headers, body in
            seenURL = url; seenHeaders = headers; seenBody = body
            return json(#"{"pending_ownership_receipt": "RB", "receipt_signature": "QUJD"}"#)
        }
        let backend = PairingBackend(hwAppToken: "HW|tok", userToken: "AR-user", transport: transport)
        let receipt = try backend.pairRequest(certDer: [0xDE], serial: "SN1", deviceNonce: [0x01], appPubkey: [0x02], secondaryCert: [])

        XCTAssertEqual(seenURL, "https://graph.facebook-hardware.com/pair_request")
        XCTAssertEqual(seenHeaders["Content-Encoding"], "gzip")
        let form = String(decoding: inflateRawDeflate(Array(seenBody[10..<seenBody.count - 8]), expectedSize: seenBody.count + 2048), as: UTF8.self)
        XCTAssertTrue(form.contains("pair_protocol_version=4"), form)
        XCTAssertTrue(form.contains("access_token=HW%7Ctok"), form)          // '|' percent-encodes to %7C
        XCTAssertTrue(form.contains("serial_number=SN1"), form)
        XCTAssertTrue(form.contains("device_cert=3g%3D%3D"), form)           // base64([0xDE]) = "3g=="
        // The receipt string body is taken verbatim; the signature is base64-decoded.
        XCTAssertEqual(receipt.bodyJson, Array("RB".utf8))
        XCTAssertEqual(receipt.signature, Array("ABC".utf8))                 // base64 "QUJD" = "ABC"
    }

    func testPairPropagatesErrors() throws {
        let refused = PairingBackend(hwAppToken: "HW", userToken: "u", transport: HttpPostFunc { _, _, _ in
            json(#"{"error": {"message": "bad"}}"#)
        })
        XCTAssertThrowsError(try refused.pair(devicePendingReceipt: Receipt(signature: [], bodyJson: Array("{}".utf8)))) {
            XCTAssertTrue($0 is ProvisioningError, "\($0)")
        }
        let ended = PairingBackend(hwAppToken: "HW", userToken: "u", transport: HttpPostFunc { _, _, _ in
            json(#"{"error": {"code": 190}}"#)
        })
        XCTAssertThrowsError(try ended.pairRequest(certDer: [], serial: "", deviceNonce: [], appPubkey: [], secondaryCert: [])) {
            XCTAssertTrue($0 is SessionEnded, "\($0)")
        }
    }

    // MARK: device info (milestone 7, svc100)

    func testDecodePeerDeviceInfo() throws {
        let build = "Meta/anellov3/greathammerhead:14/abc123/129.0.0.218.272:user/release-keys"
        let payload = Wire.fieldString(1, build) + Wire.fieldString(2, "SN-ABCDE")
            + Wire.fieldString(8, "Ray-Ban Meta") + Wire.fieldString(9, "129.0.0.218.272")
        let info = try decodePeerDeviceInfo(payload)
        XCTAssertEqual(info.build, build)
        XCTAssertEqual(info.serial, "SN-ABCDE")
        XCTAssertEqual(info.model, "Ray-Ban Meta")
        XCTAssertEqual(info.wearablesRelease, "129.0.0.218.272")

        let fingerprint = try XCTUnwrap(parseBuild(build))
        XCTAssertEqual(fingerprint.product, "anellov3")
        XCTAssertEqual(fingerprint.device, "greathammerhead")
        XCTAssertEqual(fingerprint.firmware, "129.0.0.218.272")
        XCTAssertEqual(fingerprint.type, "user")
        XCTAssertEqual(fingerprint.otaType, "ota.anellov3.user")

        XCTAssertEqual(productId(build), 266)
        XCTAssertEqual(productName(productId(build)), "Ray-Ban Meta (Gen 2)")
        XCTAssertTrue(hasCamera(productId(build)))
        XCTAssertFalse(isDisplayBuild(build))
        XCTAssertNil(parseBuild("too/short"))
    }

    // MARK: device state (svc28 battery)

    func testDecodeDeviceState() throws {
        let batterySub = Wire.fieldVarint(1, 1)      // health NORMAL
            + Wire.fieldVarint(2, 1)                  // charge CHARGING
            + Wire.fieldVarint(3, 85)                 // percent
            + Wire.fieldVarint(4, 25000)              // temp (milli-°C)
            + Wire.fieldVarint(5, 4100)               // volts (mV)
        let payload = Wire.fieldBytes(1, batterySub) + Wire.fieldVarint(9, 1)  // mount DON
        let state = try decodeDeviceStatePush(payload, display: false, base: nil)
        XCTAssertEqual(state.battery?.percent, 85)
        XCTAssertTrue(state.battery?.charging ?? false)
        XCTAssertEqual(state.battery?.chargeState, "CHARGING")
        XCTAssertEqual(state.battery?.volts, 4.1)
        XCTAssertEqual(state.battery?.temperatureC, 25.0)
        XCTAssertEqual(state.mount, "DON")
        XCTAssertEqual(state.worn, true)
        XCTAssertTrue(isDeviceStateType(2005))
        XCTAssertFalse(isDeviceStateType(0x2005))   // hex 8197, not a device-state type
    }

    // MARK: provisioning + trust state machines (milestone 3, part 4)

    func testRunChangeOwnerHappyPath() throws {
        let backend = PairingBackend(hwAppToken: "HW", userToken: "AR", transport: HttpPostFunc { url, _, _ in
            if url.hasSuffix("/pair_request") { return json(#"{"pending_ownership_receipt": "PENDING", "receipt_signature": "QUJD"}"#) }
            if url.hasSuffix("/pair") { return json(#"{"final_ownership_receipt": "FINAL", "receipt_signature": "QUJE"}"#) }
            return HttpReply(status: 404, body: [])
        })

        let link = MockGlassesLink()
        let mirror = 0x0002 // mirror of the first opened channel (0x8002)
        let identityPayload = Wire.fieldBytes(1, [0xCE, 0x27]) + Wire.fieldBytes(2, Array("SER-1".utf8)) + Wire.fieldBytes(5, [0x55])
        let devicePending = Receipt(signature: [0x09], bodyJson: Array("DEVPEND".utf8)).encode()
        link.responder = { type, _ in
            switch type {
            case IdentityMsgType.identityRequest: return [dataxMsg(IdentityMsgType.identityResponse, identityPayload, channelId: mirror)]
            case IdentityMsgType.skipChallenge: return [dataxMsg(IdentityMsgType.skipChallengeAck, Wire.fieldBytes(1, [0xAB, 0xCD]), channelId: mirror)]
            case IdentityMsgType.startChangeOwnerReq: return [dataxMsg(IdentityMsgType.startChangeOwnerResp, devicePending, channelId: mirror)]
            case IdentityMsgType.finishChangeOwnerReq: return [dataxMsg(IdentityMsgType.finishChangeOwnerResp, [], channelId: mirror)]
            default: return []
            }
        }

        var steps: [ProvisionStep] = []
        let changed = try runChangeOwner(link: link, backend: backend, appPubkey: [0x01, 0x02]) { steps.append($0) }
        XCTAssertEqual(changed.identity.serial, "SER-1")
        XCTAssertEqual(changed.identity.certDer, [0xCE, 0x27])
        XCTAssertEqual(changed.receipt.bodyJson, Array("FINAL".utf8))
        XCTAssertEqual(changed.receipt.signature, Array("ABD".utf8)) // base64 "QUJE" = "ABD"
        XCTAssertEqual(link.sent.map(\.type),
                       [IdentityMsgType.identityRequest, IdentityMsgType.skipChallenge,
                        IdentityMsgType.startChangeOwnerReq, IdentityMsgType.finishChangeOwnerReq])
        XCTAssertEqual(steps, [.identity, .skipChallenge, .pairRequest, .startChangeOwner, .pair, .finishChangeOwner])
    }

    func testRunChangeOwnerWrongOwner() throws {
        let backend = PairingBackend(hwAppToken: "HW", userToken: "AR", transport: HttpPostFunc { _, _, _ in json("{}") })
        let link = MockGlassesLink()
        link.responder = { type, _ in
            type == IdentityMsgType.identityRequest
                ? [dataxMsg(0, [], channelId: 0x0002, hasError: true, errorId: IdentityStatus.invalidUserId)] : []
        }
        XCTAssertThrowsError(try runChangeOwner(link: link, backend: backend, appPubkey: [])) {
            XCTAssertTrue($0 is WrongOwnerError, "\($0)")
        }
    }

    func testRunTrustExchangeBothDirections() throws {
        let key = generateOwnerKey()
        let credentials = TrustCredentials(privateKeyPem: key.pem, appPublicKey64: key.publicKey64)
        let link = MockGlassesLink()
        let ourMirror = 0x0002
        link.responder = { type, _ in
            guard type == IdentityMsgType.enableTrust else { return [] }
            return [
                dataxMsg(0, [], channelId: ourMirror, hasError: true, errorId: IdentityStatus.success),            // TX ack
                dataxMsg(IdentityMsgType.enableTrustEc, [0x01], channelId: 0x8010, serviceId: ServiceIds.identity), // glasses push
            ]
        }
        let result = try runTrustExchange(link: link, txChallenge: [UInt8](repeating: 7, count: 32), credentials: credentials)
        XCTAssertTrue(result.complete)
        XCTAssertNil(result.refusal)
        XCTAssertEqual(link.statuses.first?.channel, DataXConnection.mirror(0x8010))
        XCTAssertEqual(link.statuses.first?.errorId, IdentityStatus.success)
    }

    // MARK: Bloks interpreter (milestone 8c)

    func testInterpreterBasics() throws {
        let interp = Interpreter()
        let ctx = NoCtx()
        XCTAssertEqual(try interp.run(Lispy.parse("(bk.action.i32.Add 2 3)"), ctx: ctx) as? Int, 5)
        XCTAssertEqual(try interp.run(Lispy.parse("(bk.action.string.Concat \"a\" \"b\")"), ctx: ctx) as? String, "ab")
        XCTAssertEqual(try interp.run(Lispy.parse("(bk.action.core.If true 1 2)"), ctx: ctx) as? Int, 1)
        XCTAssertEqual(try interp.run(Lispy.parse("(bk.action.core.If false 1 2)"), ctx: ctx) as? Int, 2)
        XCTAssertEqual(try interp.run(Lispy.parse("(bk.action.array.Length (bk.action.array.Make 1 2 3))"), ctx: ctx) as? Int, 3)
        XCTAssertEqual(try interp.run(Lispy.parse("(bk.action.string.ToUpperCase \"hi\")"), ctx: ctx) as? String, "HI")
    }

    // MARK: Bloks payload model (milestone 8b)

    func testPayloadParse() throws {
        let comp = String(UnicodeScalar(0x3000)!)   // a component key (code point ≥ U+3000)
        // "\t" below is a real tab, which marks a Bloks script attribute.
        let json = "{\"layout\":{\"bloks_payload\":{"
            + "\"tree\":{\"\(comp)\":{\"1\":\"hello\"}},"
            + "\"action\":\"\t(e1 1)\","
            + "\"ft\":{\"s1\":\"\t(e2 2)\"},"
            + "\"data\":[{\"id\":\"v1\",\"type\":\"ls\",\"data\":{\"initial\":\"x\"}}],"
            + "\"props\":[{\"name\":\"p\",\"id\":\"pid\"}]"
            + "}}}"
        let payload = try Payload.parse(json)
        XCTAssertEqual(payload.tree?.type, 0x3000)
        XCTAssertEqual(payload.tree?[49]?.asString, "hello")   // attr key "1" → char code 49
        XCTAssertNotNil(payload.action)
        XCTAssertNotNil(payload.scripts["s1"])
        XCTAssertEqual(payload.variables.count, 1)
        XCTAssertEqual(payload.variables.first?.id, "v1")
        XCTAssertEqual(payload.variables.first?.type, "ls")
        XCTAssertEqual(payload.variables.first?.initial?.asString, "x")
        XCTAssertEqual(payload.props["p"], "pid")
        // The action's script parses to a call to function e1.
        guard case .call = try XCTUnwrap(payload.action).expr() else { return XCTFail("action not a call") }
    }

    // MARK: Bloks foundation (milestone 8a)

    func testLispyParse() throws {
        guard case let .call(fn, args, local) = try Lispy.parse("(e24 (e1w \"a\" 1))") else { return XCTFail("not a call") }
        XCTAssertEqual(fn, 18220)        // "e24" base36
        XCTAssertNil(local)
        XCTAssertEqual(args.count, 1)
        guard case let .call(fn2, args2, _) = args[0] else { return XCTFail("inner not a call") }
        XCTAssertEqual(fn2, 18212)       // "e1w" base36
        XCTAssertEqual(args2.count, 2)
        guard case .lit(.string("a")) = args2[0] else { return XCTFail("arg0") }
        guard case .lit(.int(1)) = args2[1] else { return XCTFail("arg1") }

        // Literals.
        guard case .lit(.null) = try Lispy.parse("null") else { return XCTFail("null") }
        guard case .lit(.bool(true)) = try Lispy.parse("true") else { return XCTFail("true") }
        guard case .lit(.double(1.5)) = try Lispy.parse("1.5") else { return XCTFail("double") }
        // A payload-local script call: (#foo 1).
        guard case let .call(-1, localArgs, "foo") = try Lispy.parse("(#foo 1)") else { return XCTFail("local") }
        XCTAssertEqual(localArgs.count, 1)
    }

    func testFunctionsTableLoads() throws {
        // Verifies the bundled functions.txt resource loads and maps both ways.
        XCTAssertEqual(Functions.id("bk.action.DispatchAsync"), 17335)
        XCTAssertEqual(Functions.name(17335), "bk.action.DispatchAsync")
    }

    func testBloksJson() throws {
        XCTAssertEqual(BloksJson.encode(.object([("a", .bool(true)), ("b", .int(1))]), boolsAsInts: true), #"{"a":1,"b":1}"#)
        XCTAssertEqual(BloksJson.encode(.object([("a", .bool(true))]), boolsAsInts: false), #"{"a":true}"#)
        XCTAssertEqual(BloksJson.encode(.array([.string("x"), .int(2)]), boolsAsInts: true), #"["x",2]"#)
        XCTAssertEqual(BloksJson.decode(#"{"x":[1,true,"y"]}"#), .object([("x", .array([.int(1), .bool(true), .string("y")]))]))
    }

    func testWithTokenRetriesOnSessionEnded() throws {
        let transport = HttpPostFunc { url, _, _ in
            url.hasSuffix("/login") ? json(#"{"access_token":"AR-fresh"}"#) : json(#"{"access_token":"FRLA","user_id":"7"}"#)
        }
        let source = WebLoginSource(sealer: MemorySealer(), store: MemoryBlobStore(), arAppToken: "AR|app", transport: transport)
        try source.finishCode("code")
        var calls = 0
        let result: String = try source.withToken { _ in
            calls += 1
            if calls == 1 { throw SessionEnded() }
            return "ok"
        }
        XCTAssertEqual(calls, 2)
        XCTAssertEqual(result, "ok")
    }

    /// Two SecureLinks complete the handshake with each other and exchange EndLinkSetup.
    func testHandshakeBetweenTwoLinks() throws {
        let phone = SecureLink(), glasses = SecureLink()
        let phoneOut = SduAssembler(), glassesOut = SduAssembler()
        phone.start().forEach(glassesOut.push)
        glasses.start().forEach(phoneOut.push)
        var phoneDone = false, glassesDone = false
        while let sdu = phoneOut.next() {
            for case .handshakeDone in try phone.handle(sdu) { phoneDone = true; phoneOut.encrypted = true }
        }
        while let sdu = glassesOut.next() {
            for case .handshakeDone in try glasses.handle(sdu) { glassesDone = true; glassesOut.encrypted = true }
        }
        XCTAssertTrue(phoneDone && glassesDone)
        phone.endLinkSetup().forEach(glassesOut.push)
        let sdu = try XCTUnwrap(glassesOut.next())
        let outputs = try glasses.handle(sdu)
        guard case .message(let info, let payload, _) = outputs.first else { return XCTFail("no message") }
        XCTAssertEqual(info.channelId, linkSetupChannel)
        XCTAssertEqual(info.messageType, LinkSetupMsgType.endLinkSetup)
        XCTAssertEqual(try Wire.parse(payload).varint(1), 1)
    }
}
