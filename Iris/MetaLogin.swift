// Iris — an iOS port of Visor (github.com/macedonga/visor) by macedonga. AGPL-3.0.
// The Meta login as the app sees it: a WebLoginSource backed by the Keychain and a sealed file,
// with a published status the UI follows. The browser login UI lives in MetaLoginView.
import Foundation
import IrisCore

@MainActor
final class MetaLogin: ObservableObject {

    enum Status: Equatable {
        case loggedOut
        case working
        case loggedIn
        case failed(String)
    }

    @Published private(set) var status: Status = .loggedOut

    let source: WebLoginSource

    init() {
        let support = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        let store = FileBlobStore(url: support.appendingPathComponent("Iris/meta_login.sealed"))
        source = WebLoginSource(sealer: KeychainSealer(), store: store, arAppToken: MetaTokens.ar)
        status = source.hasCachedLogin ? .loggedIn : .loggedOut
    }

    /// False when the build has no `AR|` token: the login cannot work, and the UI says so.
    var tokenConfigured: Bool { MetaTokens.hasAR }

    /// A fresh authorize request to open in the login web view.
    func authorize() -> AuthorizeRequest { source.begin() }

    /// Meta's login handed back a code: exchange it for the FRLA off the main thread.
    func finish(code: String) {
        status = .working
        DispatchQueue.global(qos: .userInitiated).async { [source] in
            let next: Status
            do {
                try source.finishCode(code)
                next = .loggedIn
            } catch {
                next = .failed("\(error)")
            }
            DispatchQueue.main.async { self.status = next }
        }
    }

    /// The web view closed without finishing: fall back to whatever was cached.
    func cancelled() {
        if case .working = status { return }
        status = source.hasCachedLogin ? .loggedIn : .loggedOut
    }

    func logOut() {
        source.logOut()
        status = .loggedOut
    }
}
