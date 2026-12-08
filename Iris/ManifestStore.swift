// Iris — an iOS port of Visor (github.com/macedonga/visor) by macedonga. AGPL-3.0.
// Persists the constellation-manifest material: a persistent authority key (signs the manifest), an app key (names
// Iris in the manifest), the group id, and the installed manifest blob + salt + version so reconnects can re-send it
// verbatim. The two private keys are sealed like the owner key; the rest are not secret.
import Foundation
import IrisCore
import Security

enum ManifestStore {
    private static func keyURL(_ name: String) -> URL {
        FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("Iris/\(name).sealed")
    }

    /// Load the sealed P-256 key named `name`, or generate, seal, and store one.
    private static func loadOrCreateKey(_ name: String) -> OwnerKey {
        let url = keyURL(name)
        if let blob = FileBlobStore(url: url).load(),
           let pem = try? KeychainSealer(account: "iris.\(name)").unseal(blob),
           let key = try? ownerKeyFromPem(pem) { return key }
        let key = generateOwnerKey()
        if let sealed = try? KeychainSealer(account: "iris.\(name)").seal(key.pem) {
            FileBlobStore(url: url).save(sealed)
        }
        return key
    }

    static func authorityKey() -> OwnerKey { loadOrCreateKey("authority_key") }
    static func appKey() -> OwnerKey { loadOrCreateKey("app_key") }

    /// A random 16-byte constellation group id, generated once and kept.
    static var groupId: [UInt8] {
        if let b64 = UserDefaults.standard.string(forKey: "iris.manifest.group"), let d = Data(base64Encoded: b64) {
            return [UInt8](d)
        }
        var g = [UInt8](repeating: 0, count: 16)
        _ = SecRandomCopyBytes(kSecRandomDefault, 16, &g)
        UserDefaults.standard.set(Data(g).base64EncodedString(), forKey: "iris.manifest.group")
        return g
    }

    private static func bytes(_ key: String) -> [UInt8]? {
        UserDefaults.standard.string(forKey: key).flatMap { Data(base64Encoded: $0) }.map { [UInt8]($0) }
    }
    private static func setBytes(_ value: [UInt8]?, _ key: String) {
        UserDefaults.standard.set(value.map { Data($0).base64EncodedString() }, forKey: key)
    }

    /// The installed manifest blob, re-sent verbatim on reconnect.
    static var blob: [UInt8]? {
        get { bytes("iris.manifest.blob") }
        set { setBytes(newValue, "iris.manifest.blob") }
    }
    /// The 4-byte salt of the installed manifest; the glasses report theirs in VERSION_INFO to compare.
    static var salt: [UInt8]? {
        get { bytes("iris.manifest.salt") }
        set { setBytes(newValue, "iris.manifest.salt") }
    }
    static var version: UInt64 {
        get { UInt64(UserDefaults.standard.integer(forKey: "iris.manifest.version")) }
        set { UserDefaults.standard.set(Int(newValue), forKey: "iris.manifest.version") }
    }
}
