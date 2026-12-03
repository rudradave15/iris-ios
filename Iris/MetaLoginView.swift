// Iris — an iOS port of Visor (github.com/macedonga/visor) by macedonga. AGPL-3.0.
// Meta's real login page in a WKWebView. When Meta redirects to the native OIDC redirect URL with a
// ?code=, the code is handed to MetaLogin and the sheet closes; the token exchange happens off-screen.
import IrisCore
import SwiftUI
import WebKit

struct MetaLoginView: View {
    @EnvironmentObject private var login: MetaLogin
    @Environment(\.dismiss) private var dismiss

    // One authorize request per presentation, with its own anti-forgery state.
    @State private var request = AuthorizeRequest(url: metaAuthorizeUrl, state: "")
    @State private var started = false

    var body: some View {
        NavigationStack {
            Group {
                if let url = URL(string: request.url), started {
                    MetaWebView(url: url) { code in
                        login.finish(code: code)
                        dismiss()
                    }
                } else {
                    ProgressView()
                }
            }
            .navigationTitle("Sign in to Meta")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") {
                        login.cancelled()
                        dismiss()
                    }
                }
            }
        }
        .onAppear {
            if !started {
                request = login.authorize()
                started = true
            }
        }
    }
}

/// A WKWebView that loads `url` and watches for Meta's `…/redirect/metaai?code=` redirect.
private struct MetaWebView: UIViewRepresentable {
    let url: URL
    let onCode: (String) -> Void

    func makeCoordinator() -> Coordinator { Coordinator(onCode: onCode) }

    func makeUIView(context: Context) -> WKWebView {
        let web = WKWebView()
        web.navigationDelegate = context.coordinator
        web.load(URLRequest(url: url))
        return web
    }

    func updateUIView(_ web: WKWebView, context: Context) {}

    final class Coordinator: NSObject, WKNavigationDelegate {
        private let onCode: (String) -> Void
        private var handled = false

        init(onCode: @escaping (String) -> Void) { self.onCode = onCode }

        func webView(_ webView: WKWebView, decidePolicyFor navigationAction: WKNavigationAction,
                     decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
            guard let target = navigationAction.request.url, target.absoluteString.hasPrefix(metaRedirectUri) else {
                decisionHandler(.allow)
                return
            }
            // The redirect carries the auth code; take it once and stop the navigation.
            if !handled,
               let code = URLComponents(url: target, resolvingAgainstBaseURL: false)?
                   .queryItems?.first(where: { $0.name == "code" })?.value {
                handled = true
                onCode(code)
            }
            decisionHandler(.cancel)
        }
    }
}
