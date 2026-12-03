// iOS equivalent of core/identity/KeystoreSealer.kt: seal data with an AES-GCM key kept in the Keychain.
import CryptoKit
import Foundation
import Security

/// The blob is not one of ours, or it is damaged.
public struct SealingException: Error, CustomStringConvertible {
    public let message: String
    public init(_ message: String) { self.message = message }
    public var description: String { message }
}

/// Seals data with an AES-256-GCM key kept in the iOS Keychain. The key never leaves the device; the cached
/// Meta login is useless without it.
public final class KeychainSealer: Sealer {

    // Marks a sealed blob; also the GCM associated data.
    private static let magic = Array("IKS1".utf8)
    private static let service = "com.rudradave15.iris.sealer"

    private let account: String

    public init(account: String = "iris.identity.store") { self.account = account }

    public func seal(_ data: [UInt8]) throws -> [UInt8] {
        let box = try AES.GCM.seal(Data(data), using: key(), authenticating: Data(Self.magic))
        guard let combined = box.combined else { throw SealingException("the sealed box has no combined form") }
        return Self.magic + [UInt8](combined)
    }

    public func unseal(_ blob: [UInt8]) throws -> [UInt8] {
        guard blob.count > Self.magic.count, Array(blob[0..<Self.magic.count]) == Self.magic else {
            throw SealingException("not a sealed blob")
        }
        do {
            let box = try AES.GCM.SealedBox(combined: Data(blob[Self.magic.count...]))
            return [UInt8](try AES.GCM.open(box, using: key(), authenticating: Data(Self.magic)))
        } catch {
            throw SealingException("the store will not open: \(error)")
        }
    }

    // MARK: the keychain-held key

    private func key() throws -> SymmetricKey {
        if let raw = loadKeyBytes() { return SymmetricKey(data: raw) }
        let fresh = SymmetricKey(size: .bits256)
        try storeKeyBytes(fresh.withUnsafeBytes { Data($0) })
        return fresh
    }

    private func baseQuery() -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: Self.service,
         kSecAttrAccount as String: account]
    }

    private func loadKeyBytes() -> Data? {
        var query = baseQuery()
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var out: CFTypeRef?
        return SecItemCopyMatching(query as CFDictionary, &out) == errSecSuccess ? out as? Data : nil
    }

    private func storeKeyBytes(_ data: Data) throws {
        var item = baseQuery()
        item[kSecValueData as String] = data
        item[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        let status = SecItemAdd(item as CFDictionary, nil)
        guard status == errSecSuccess || status == errSecDuplicateItem else {
            throw SealingException("could not store the sealing key: OSStatus \(status)")
        }
    }
}

/// A sealed blob kept in one file. Used by the app for the cached Meta login.
public final class FileBlobStore: BlobStore {
    private let url: URL
    public init(url: URL) { self.url = url }

    public func load() -> [UInt8]? {
        guard let data = try? Data(contentsOf: url) else { return nil }
        return [UInt8](data)
    }

    public func save(_ bytes: [UInt8]) {
        try? FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        try? Data(bytes).write(to: url, options: .atomic)
    }

    public func delete() { try? FileManager.default.removeItem(at: url) }
}
