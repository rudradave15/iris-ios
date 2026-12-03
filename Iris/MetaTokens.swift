// Iris — an iOS port of Visor (github.com/macedonga/visor) by macedonga. AGPL-3.0.
// The Meta client tokens, read from the app's Info.plist where the build baked them from the
// META_* build settings. They are never in the source tree; see Config/Base.xcconfig.
import Foundation

enum MetaTokens {
    /// The Meta app's `AR|` token: needed for the login (FRLA -> AR access token) exchange.
    static var ar: String { info("MetaARToken") }
    /// The Meta app's `HW|` token: needed later for the ownership (pair) step.
    static var hw: String { info("MetaHWToken") }

    static var hasAR: Bool { !ar.isEmpty }

    private static func info(_ key: String) -> String {
        (Bundle.main.object(forInfoDictionaryKey: key) as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
    }
}
