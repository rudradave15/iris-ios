// Iris — an iOS port of Visor (github.com/macedonga/visor) by macedonga. AGPL-3.0.
// Persists the owner key (the P-256 key the glasses trust after a change-owner) sealed on disk, plus the serial.
import Foundation
import IrisCore

enum OwnerStore {
    private static var keyURL: URL {
        FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("Iris/owner_key.sealed")
    }
    private static let serialKey = "iris.owner.serial"

    static func loadKey() -> OwnerKey? {
        guard let blob = FileBlobStore(url: keyURL).load(),
              let pem = try? KeychainSealer(account: "iris.owner.key").unseal(blob) else { return nil }
        return try? ownerKeyFromPem(pem)
    }

    static func saveKey(_ key: OwnerKey) {
        guard let sealed = try? KeychainSealer(account: "iris.owner.key").seal(key.pem) else { return }
        FileBlobStore(url: keyURL).save(sealed)
    }

    static var serial: String? {
        get { UserDefaults.standard.string(forKey: serialKey) }
        set { UserDefaults.standard.set(newValue, forKey: serialKey) }
    }

    /// The glasses' device EC public key (64 raw bytes), captured from Meta's receipt at change-owner. Needed to
    /// build the constellation manifest. A public key, so stored in the clear.
    static var deviceKey: [UInt8]? {
        get {
            guard let b64 = UserDefaults.standard.string(forKey: "iris.owner.deviceKey"),
                  let data = Data(base64Encoded: b64) else { return nil }
            return [UInt8](data)
        }
        set {
            UserDefaults.standard.set(newValue.map { Data($0).base64EncodedString() }, forKey: "iris.owner.deviceKey")
        }
    }

    static var isOwner: Bool { serial != nil && loadKey() != nil }
}
