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

    /// A stable 4-byte salt, generated once and kept, so a rebuilt manifest keeps the same version identity and the
    /// glasses report a matching salt once it is installed (lets reconnect skip a redundant re-install).
    static var salt: [UInt8] {
        if let b64 = UserDefaults.standard.string(forKey: "iris.manifest.salt"), let d = Data(base64Encoded: b64) {
            return [UInt8](d)
        }
        var s = [UInt8](repeating: 0, count: 4)
        _ = SecRandomCopyBytes(kSecRandomDefault, 4, &s)
        UserDefaults.standard.set(Data(s).base64EncodedString(), forKey: "iris.manifest.salt")
        return s
    }
    static var version: UInt64 {
        get { UInt64(UserDefaults.standard.integer(forKey: "iris.manifest.version")) }
        set { UserDefaults.standard.set(Int(newValue), forKey: "iris.manifest.version") }
    }
}
