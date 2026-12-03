import XCTest
@testable import IrisCore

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
