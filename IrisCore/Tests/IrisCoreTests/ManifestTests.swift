import CryptoKit
import XCTest
@testable import IrisCore

final class ManifestTests: XCTestCase {
    /// A P-256 key as (PKCS#8 PEM, raw 64-byte public key).
    private func key() -> (pem: [UInt8], pub: [UInt8]) {
        let k = generateOwnerKey()
        return (k.pem, k.publicKey64)
    }

    func testBuildProducesParseableSignedBlob() throws {
        let authority = key()
        let device = key()
        let app = key()

        let (blob, salt) = try ConstellationManifest.build(
            authorityPem: authority.pem, authorityPublic64: authority.pub,
            devices: [.init(publicKey: device.pub, vendorData: ConstellationManifest.vendorData(product: 0x0401),
                            bleAddress: "AA:BB:CC:DD:EE:FF")],
            apps: [.init(publicKey: app.pub, bundleId: "com.rudradave15.iris")],
            version: 7, groupId: [UInt8](repeating: 0x11, count: 16))

        // Outer signed content: {1: signature(64), 2: 0, 3: body}.
        let outer = try Wire.parse(blob)
        XCTAssertEqual(outer.bytes(1).count, 64, "signature is 64 raw bytes (r‖s)")
        XCTAssertEqual(outer.varint(2), 0)
        let body = outer.bytes(3)
        XCTAssertFalse(body.isEmpty)

        // Body: {1: version, 2: salt, 3: wraps×2, 4: authority pubkey msg, 5: device list, 6: app list}.
        let parsed = try Wire.parse(body)
        XCTAssertEqual(parsed.varint(1), 7)
        XCTAssertEqual(parsed.bytes(2), salt)
        XCTAssertEqual(salt.count, 4)
        XCTAssertEqual(parsed.repeatedBytes(3).count, 2, "one wrap per device + one per app")
        XCTAssertTrue(parsed.has(4))
        XCTAssertTrue(parsed.has(5))
        XCTAssertTrue(parsed.has(6), "app list present when apps are non-empty")

        // Field 4 names the authority key: {1: pub64, 2: curve}.
        let authMsg = try Wire.parse(parsed.bytes(4))
        XCTAssertEqual(authMsg.bytes(1), authority.pub)

        // The signature verifies over SHA256(body) with the authority public key (NONEwithECDSA, low-s r‖s).
        let pub = try P256.Signing.PublicKey(rawRepresentation: Data(authority.pub))
        let sig = outer.bytes(1)
        let ecSig = try P256.Signing.ECDSASignature(rawRepresentation: Data(sig))
        XCTAssertTrue(pub.isValidSignature(ecSig, for: SHA256.hash(data: Data(body))))
    }

    func testNoAppListWhenEmpty() throws {
        let authority = key(), device = key()
        let (blob, _) = try ConstellationManifest.build(
            authorityPem: authority.pem, authorityPublic64: authority.pub,
            devices: [.init(publicKey: device.pub, vendorData: ConstellationManifest.vendorData(product: 0x0401),
                            bleAddress: "AA:BB:CC:DD:EE:FF")],
            apps: [], version: 1, groupId: [UInt8](repeating: 0, count: 16))
        let body = try Wire.parse(try Wire.parse(blob).bytes(3))
        XCTAssertEqual(body.repeatedBytes(3).count, 1, "one wrap for the single device")
        XCTAssertFalse(body.has(6), "no app-list field when apps are empty")
    }

    func testChunking() {
        // 1024-byte boundary: a 1024 blob is one FILE_COMPLETE; 1025 is one FILE_DATA + one FILE_COMPLETE.
        let one = ConstellationManifest.chunks([UInt8](repeating: 1, count: 1024))
        XCTAssertEqual(one.count, 1)
        XCTAssertEqual(one[0].type, ConstellationManifest.fileComplete)

        let two = ConstellationManifest.chunks([UInt8](repeating: 2, count: 1025))
        XCTAssertEqual(two.map(\.type), [ConstellationManifest.fileData, ConstellationManifest.fileComplete])
        XCTAssertEqual(two[0].payload.count, 1024)
        XCTAssertEqual(two[1].payload.count, 1)
    }

    func testVersionParse() throws {
        let payload = Wire.fieldVarint(1, 42) + Wire.fieldBytes(2, [0xDE, 0xAD, 0xBE, 0xEF])
        let v = try ConstellationManifest.version(payload)
        XCTAssertEqual(v.version, 42)
        XCTAssertEqual(v.salt, [0xDE, 0xAD, 0xBE, 0xEF])
    }
}
