// Port of core/identity/ConstellationManifest.kt and the manifest build from app/dat: the svc10 "constellation
// manifest" that names the authorised glasses and app. Installing it makes the glasses remember the owner across
// sleeps, so a later reconnect's svc36 trust is accepted instead of refused with INVALID_APP_IDENTITY (0x1043).
//
// The authority key is a SEPARATE persistent P-256 key (not the owner key). It signs the manifest body and its
// public half is sent in SET_AUTHORITY_KEY and named in body field 4. The blob is built once, then stored and
// re-sent verbatim on reconnect (the glasses compare only the 4-byte salt, reported in VERSION_INFO).
import CryptoKit
import Foundation

public enum ConstellationManifest {
    /// svc10, the link manager, carries the install.
    public static let service = 10
    public static let getVersion = 4144
    public static let versionInfo = 4145
    public static let setAuthorityKey = 4127
    public static let fileData = 4122
    public static let fileComplete = 4126
    static let chunk = 1024
    /// secp256r1, the only curve the glasses' public-key messages name.
    static let curveSecp256r1: UInt64 = 0

    /// One glasses or band in the manifest's device list.
    public struct Device {
        public let publicKey: [UInt8]
        public let vendorData: [UInt8]
        public let bleAddress: String
        public let btcAddress: String
        public init(publicKey: [UInt8], vendorData: [UInt8], bleAddress: String, btcAddress: String = "") {
            self.publicKey = publicKey
            self.vendorData = vendorData
            self.bleAddress = bleAddress
            self.btcAddress = btcAddress
        }
    }

    /// One app allowed into the constellation.
    public struct App {
        public let publicKey: [UInt8]
        public let bundleId: String
        public init(publicKey: [UInt8], bundleId: String) {
            self.publicKey = publicKey
            self.bundleId = bundleId
        }
    }

    /// The version and 4-byte salt the glasses report in VERSION_INFO.
    public struct Version: Equatable {
        public let version: UInt64
        public let salt: [UInt8]
    }

    /// `vendorData(product)`: a 4-byte tag the glasses are listed by. `[1, 0xAB, product>>8, product]`.
    public static func vendorData(product: Int) -> [UInt8] {
        [1, 0xAB, UInt8((product >> 8) & 0xFF), UInt8(product & 0xFF)]
    }

    /// SET_AUTHORITY_KEY payload: `{1: authority public key (64 bytes)}`.
    public static func authorityKeyMessage(_ publicKey64: [UInt8]) -> [UInt8] { Wire.fieldBytes(1, publicKey64) }

    /// Parse a VERSION_INFO reply: `{1: version (varint), 2: salt (4 bytes)}`.
    public static func version(_ payload: [UInt8]) throws -> Version {
        let fields = try Wire.parse(payload)
        return Version(version: fields.varint(1), salt: fields.bytes(2))
    }

    /// Split a manifest blob into svc10 messages: FILE_DATA for every 1024-byte chunk but the last, FILE_COMPLETE
    /// for the last (which may be up to 1024 bytes). An empty blob still sends one empty FILE_COMPLETE.
    public static func chunks(_ manifest: [UInt8]) -> [(type: Int, payload: [UInt8])] {
        guard !manifest.isEmpty else { return [(fileComplete, [])] }
        var out: [(Int, [UInt8])] = []
        var at = 0
        while at < manifest.count {
            let end = min(manifest.count, at + chunk)
            let piece = Array(manifest[at..<end])
            out.append((end == manifest.count ? fileComplete : fileData, piece))
            at = end
        }
        return out
    }

    // MARK: building the signed blob

    /// `publicKeyMessage(raw)`: `{1: raw 64-byte key, 2: curve = secp256r1}`.
    static func publicKeyMessage(_ raw: [UInt8]) -> [UInt8] {
        Wire.fieldBytes(1, raw) + Wire.fieldVarint(2, curveSecp256r1)
    }

    /// `keyTag(pk, salt)`: the first 10 bytes of `SHA256(SHA256(pk) ‖ salt)`.
    static func keyTag(_ publicKey: [UInt8], _ salt: [UInt8]) -> [UInt8] {
        Array(sha256(sha256(publicKey), salt).prefix(10))
    }

    /// `hkdf(ikm, salt)`: one HMAC-SHA256 block, `HMAC(PRK = HMAC(salt, ikm), "AirShield" ‖ 0x01)`.
    static func hkdf(ikm: [UInt8], salt: [UInt8]) -> [UInt8] {
        Kdf.expand(hmacSha256(key: salt, ikm), Kdf.airshieldInfo)
    }

    /// `pad(list)`: PKCS#7 with the top two bits set, then AES-256-CBC with a random 16-byte IV, prefixed by that IV.
    static func sealed(key: [UInt8], _ list: [UInt8]) -> [UInt8] {
        let iv = randomBytes(AirShieldCipher.block)
        let ct = AirShieldCipher.aesCbc(key: key, iv: iv, data: AirShieldCipher.pad(list), encrypt: true)
        return Wire.fieldBytes(1, iv) + Wire.fieldBytes(2, ct)
    }

    /// `wrap(pk)`: the content key encrypted to one peer, `{1: iv, 2: AES(contentKey), 3: keyTag(pk)[0..10]}`.
    static func wrap(peer64: [UInt8], authority: P256.KeyAgreement.PrivateKey, salt: [UInt8], contentKey: [UInt8]) throws -> [UInt8] {
        let shared = try Ecdh.sharedSecret(authority, peer64: peer64)
        let key = hkdf(ikm: shared, salt: sha256(salt))
        let iv = randomBytes(AirShieldCipher.block)
        let ct = AirShieldCipher.aesCbc(key: key, iv: iv, data: contentKey, encrypt: true)
        return Wire.fieldBytes(1, iv) + Wire.fieldBytes(2, ct) + Wire.fieldBytes(3, keyTag(peer64, salt))
    }

    /// Build and sign a manifest naming `devices` and `apps`, signed by `authority`. `authorityPem` is the same key
    /// as a PKCS#8 PEM (it both key-agrees and signs). `salt` is 4 fresh random bytes the glasses will report back.
    public static func build(authorityPem: [UInt8], authorityPublic64: [UInt8], devices: [Device], apps: [App],
                             version: UInt64, groupId: [UInt8], salt: [UInt8]? = nil) throws -> (blob: [UInt8], salt: [UInt8]) {
        let salt = salt ?? randomBytes(4)
        let authority = try P256.KeyAgreement.PrivateKey(pemRepresentation: String(decoding: authorityPem, as: UTF8.self))

        let contentKey = randomBytes(32)
        let listKey = hkdf(ikm: contentKey, salt: sha256(contentKey, sha256(contentKey)))

        // Field 3: the content key wrapped to each device then each app, in that order.
        var wraps: [UInt8] = []
        for peer in devices.map(\.publicKey) + apps.map(\.publicKey) {
            wraps += Wire.fieldBytes(3, try wrap(peer64: peer, authority: authority, salt: salt, contentKey: contentKey))
        }

        // Field 5: the device list, sealed with listKey.
        var deviceList: [UInt8] = []
        for d in devices {
            var entry = Wire.fieldBytes(1, publicKeyMessage(d.publicKey)) + Wire.fieldBytes(2, d.vendorData)
            if !d.btcAddress.isEmpty { entry += Wire.fieldString(4, d.btcAddress) }
            entry += Wire.fieldString(5, d.bleAddress)
            deviceList += Wire.fieldBytes(1, entry)
        }
        deviceList += Wire.fieldBytes(2, groupId)

        // Field 6: the app list, sealed with contentKey (only when there are apps).
        var appList: [UInt8] = []
        for a in apps {
            appList += Wire.fieldBytes(1, Wire.fieldBytes(1, publicKeyMessage(a.publicKey)) + Wire.fieldString(3, a.bundleId))
        }

        var body = Wire.fieldVarint(1, version) + Wire.fieldBytes(2, salt) + wraps
            + Wire.fieldBytes(4, publicKeyMessage(authorityPublic64))
            + Wire.fieldBytes(5, sealed(key: listKey, deviceList))
        if !apps.isEmpty { body += Wire.fieldBytes(6, sealed(key: contentKey, appList)) }

        let signature = try signTrustDigest(privateKeyPem: authorityPem, digest: sha256(body))
        let blob = Wire.fieldBytes(1, signature) + Wire.fieldVarint(2, 0) + Wire.fieldBytes(3, body)
        return (blob, salt)
    }

    static func randomBytes(_ n: Int) -> [UInt8] {
        var bytes = [UInt8](repeating: 0, count: n)
        _ = SecRandomCopyBytes(kSecRandomDefault, n, &bytes)
        return bytes
    }
}
