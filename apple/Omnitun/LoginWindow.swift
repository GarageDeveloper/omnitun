import SwiftUI
import VPNClientCore
import WebKit

/// The page, with the usual editing shortcuts: a menu bar app may have no
/// Edit menu to bring them, and a password is often pasted.
final class LoginWebView: WKWebView {
    static func action(for event: NSEvent) -> Selector? {
        let flags = event.modifierFlags.intersection([.command, .shift, .option, .control])
        switch (flags, event.charactersIgnoringModifiers?.lowercased()) {
        case ([.command], "x"): return #selector(NSText.cut(_:))
        case ([.command], "c"): return #selector(NSText.copy(_:))
        case ([.command], "v"): return #selector(NSText.paste(_:))
        case ([.command], "a"): return #selector(NSText.selectAll(_:))
        case ([.command], "z"): return Selector(("undo:"))
        case ([.command, .shift], "z"): return Selector(("redo:"))
        default: return nil
        }
    }

    override func performKeyEquivalent(with event: NSEvent) -> Bool {
        if let action = Self.action(for: event), NSApp.sendAction(action, to: nil, from: self) { return true }
        return super.performKeyEquivalent(with: event)
    }
}

/// A login in a web page (SAML) shown by the app itself: the gateway leaves
/// the result in a cookie, which the user's browser would not give us. The
/// page's data (cookies, sessions) is forgotten with the window.
@MainActor
final class LoginWeb: NSObject, ObservableObject, WKNavigationDelegate, WKUIDelegate {
    enum Outcome {
        case token(String)
        /// Why, as the gateway says it.
        case failed(String)
    }

    /// The site of the page shown: where a password typed would go.
    @Published private(set) var site = ""
    @Published private(set) var loading = true
    let view: WKWebView
    private let endURL: URL
    private let cookie: String
    private let errorCookie: String?
    private var done: ((Outcome) -> Void)?

    init(url: URL, endURL: URL, cookie: String, errorCookie: String?, done: @escaping (Outcome) -> Void) {
        self.endURL = endURL
        self.cookie = cookie
        self.errorCookie = errorCookie
        self.done = done
        let configuration = WKWebViewConfiguration()
        configuration.websiteDataStore = .nonPersistent()
        view = LoginWebView(frame: .zero, configuration: configuration)
        super.init()
        view.navigationDelegate = self
        view.uiDelegate = self
        view.load(URLRequest(url: url))
    }

    /// Whether `url` is the page the login ends on (its query is its own).
    static func isEnd(_ url: URL?, _ end: URL) -> Bool {
        guard let url else { return false }
        return url.scheme?.lowercased() == "https" && url.host()?.lowercased() == end.host()?.lowercased()
            && (url.port ?? 443) == (end.port ?? 443) && url.path() == end.path()
    }

    /// Whether a cookie of `domain` is one of `host`'s.
    static func belongs(_ domain: String, to host: String) -> Bool {
        let (domain, host) = (domain.lowercased(), host.lowercased())
        return domain == host || (domain.hasPrefix(".") && ("." + host).hasSuffix(domain))
    }

    private func finish(_ outcome: Outcome) {
        done?(outcome)
        done = nil
    }

    // MARK: Navigation

    func webView(_ webView: WKWebView, decidePolicyFor action: WKNavigationAction) async -> WKNavigationActionPolicy {
        // Frames may be blank; the page itself is always a site's.
        let scheme = action.request.url?.scheme?.lowercased()
        return scheme == "https" || (scheme == "about" && action.targetFrame?.isMainFrame == false) ? .allow : .cancel
    }

    func webView(_ webView: WKWebView, didCommit navigation: WKNavigation!) {
        site = webView.url?.host() ?? ""
        loading = true
    }

    func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
        loading = false
        guard Self.isEnd(webView.url, endURL), let host = endURL.host() else { return }
        webView.configuration.websiteDataStore.httpCookieStore.getAllCookies { [weak self] cookies in
            guard let self else { return }
            let value = { (name: String) in
                cookies.first { $0.name == name && Self.belongs($0.domain, to: host) && !$0.value.isEmpty }?.value
            }
            if let token = value(self.cookie) {
                self.finish(.token(token))
            } else {
                self.finish(.failed(printable(text: self.errorCookie.flatMap(value) ?? "")))
            }
        }
    }

    func webView(_ webView: WKWebView, didFail navigation: WKNavigation!, withError error: Error) {
        failed(error)
    }

    func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: Error) {
        failed(error)
    }

    private func failed(_ error: Error) {
        loading = false
        let error = error as NSError
        // A page replaced by the next one, or refused above.
        if error.domain == NSURLErrorDomain && error.code == NSURLErrorCancelled { return }
        if error.domain == "WebKitErrorDomain" && error.code == 102 { return }
        finish(.failed(error.localizedDescription))
    }

    // MARK: Windows

    /// A page opened in a new window replaces this one.
    func webView(_ webView: WKWebView, createWebViewWith configuration: WKWebViewConfiguration,
                 for action: WKNavigationAction, windowFeatures: WKWindowFeatures) -> WKWebView? {
        webView.load(action.request)
        return nil
    }
}

private struct WebContent: NSViewRepresentable {
    let view: WKWebView
    func makeNSView(context: Context) -> WKWebView { view }
    func updateNSView(_ view: WKWebView, context: Context) {}
}

struct LoginView: View {
    @ObservedObject var web: LoginWeb
    /// Installed browsers, to go on in one of them.
    let browsers: [String]
    let open: (String) -> Void
    let cancel: () -> Void

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 6) {
                Image(systemName: "lock.fill").foregroundStyle(.secondary)
                Text(verbatim: web.site).font(.callout).textSelection(.enabled).lineLimit(1).truncationMode(.head)
                if web.loading { ProgressView().controlSize(.small) }
                Spacer()
                Button("Cancel", action: cancel).keyboardShortcut(.cancelAction)
            }
            .padding(10)
            Divider()
            WebContent(view: web.view)
            Divider()
            HStack {
                if browsers.isEmpty {
                    Text("Passkeys do not work in this window: they take Google Chrome or Microsoft Edge.")
                } else {
                    Text("Passkeys do not work in this window.")
                    Spacer()
                    ForEach(browsers.prefix(2), id: \.self) { name in
                        Button("Open in \(name)") { open(name) }
                    }
                }
            }
            .font(.callout).foregroundStyle(.secondary).padding(10)
        }
        .frame(minWidth: 440, idealWidth: 520, minHeight: 480, idealHeight: 680)
    }
}

/// The login goes on in a window of `browser`; this one closes by itself.
struct LoginBrowserView: View {
    let profile: String
    let browser: String
    let useApp: () -> Void
    let cancel: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            PromptHeader(symbol: "person.badge.key", title: String(localized: "Sign in with \(browser)"),
                         subtitle: String(localized: "\(profile) · finish signing in in the window that just opened. \(browser) keeps this session apart from your own, for the next time."))
            ProgressView().controlSize(.small)
            HStack {
                Button("Use \(brand.product)’s Window", action: useApp)
                Spacer()
                Button("Cancel", action: cancel).keyboardShortcut(.cancelAction)
            }
        }
        .padding(20)
        .frame(width: 420)
    }
}

/// One login in a web page: in the browser chosen for this VPN the last
/// time, or in a window of the app, and from one to the other.
@MainActor
final class WebLogin {
    private let id: String
    private let profile: String
    private let page: LoginPage
    private let reply: Once<String?>
    /// Told of each window, to close it with the connection.
    var track: (NSWindow) -> Void = { _ in }

    init(id: String, profile: String, page: LoginPage, reply: @escaping (String?) -> Void) {
        self.id = id
        self.profile = profile
        self.page = page
        self.reply = Once(reply)
    }

    func show() {
        let browsers = loginBrowsers()
        if let chosen = Settings.loginBrowsers[id], browsers.contains(chosen) {
            showBrowser(chosen)
        } else {
            showApp(browsers)
        }
    }

    private func showApp(_ browsers: [String]) {
        guard let url = URL(string: page.url), let end = URL(string: page.endUrl) else { return reply(nil) }
        weak var window: Panel?
        let web = LoginWeb(url: url, endURL: end, cookie: page.cookie, errorCookie: page.errorCookie) { outcome in
            window?.close()
            switch outcome {
            case let .token(token): self.reply(token)
            case let .failed(reason): self.failed(reason)
            }
        }
        let panel = Panel(title: profile, content: LoginView(web: web, browsers: browsers) { browser in
            window?.close()
            Settings.loginBrowsers[self.id] = browser
            self.showBrowser(browser)
        } cancel: {
            window?.close()
            self.reply(nil)
        })
        window = panel
        panel.styleMask.insert(.resizable)
        panel.onUserClose = { self.reply(nil) }
        track(panel)
        panel.present()
    }

    private func showBrowser(_ browser: String) {
        let login = BrowserLogin(browser: browser, id: id, name: profile, page: page)
        weak var window: Panel?
        var left = false
        let panel = Panel(title: profile, content: LoginBrowserView(profile: profile, browser: browser) {
            left = true
            window?.close()
            Settings.loginBrowsers[self.id] = nil
            self.showApp(loginBrowsers())
        } cancel: {
            window?.close()
        })
        window = panel
        // However it closes, the connection's end included.
        panel.onClose = { login.cancel() }
        track(panel)
        panel.present()
        Task {
            do {
                let token = try await login.run()
                if left { return }
                window?.close()
                reply(token)
            } catch {
                if left { return }
                window?.close()
                failed(describe(error))
            }
        }
    }

    private func failed(_ reason: String) {
        reply(nil)
        Windows.shared.alert(String(localized: "\(profile): the login did not succeed"), String(reason.prefix(300)))
    }
}
