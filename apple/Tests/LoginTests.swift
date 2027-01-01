import XCTest
@testable import Omnitun

@MainActor
final class LoginTests: XCTestCase {
    func testTheLastPage() {
        let end = URL(string: "https://vpn.example.com:4443/saml/sp/login_final")!
        XCTAssertTrue(LoginWeb.isEnd(URL(string: "https://VPN.example.com:4443/saml/sp/login_final?x=1"), end))
        for other in ["https://vpn.example.com/saml/sp/login_final", "https://vpn.example.com:4443/saml/sp/login",
                      "http://vpn.example.com:4443/saml/sp/login_final", "https://evil.example:4443/saml/sp/login_final"] {
            XCTAssertFalse(LoginWeb.isEnd(URL(string: other), end), other)
        }
    }

    func testCookiesOfTheGatewayOnly() {
        for domain in ["vpn.example.com", ".vpn.example.com", ".example.com", "VPN.example.com"] {
            XCTAssertTrue(LoginWeb.belongs(domain, to: "vpn.example.com"), domain)
        }
        for domain in ["example.com", "evil.example", ".n.example.com", "x.vpn.example.com", ""] {
            XCTAssertFalse(LoginWeb.belongs(domain, to: "vpn.example.com"), domain)
        }
    }

    func testEditingShortcuts() {
        func key(_ characters: String, _ flags: NSEvent.ModifierFlags) -> Selector? {
            LoginWebView.action(for: NSEvent.keyEvent(
                with: .keyDown, location: .zero, modifierFlags: flags, timestamp: 0, windowNumber: 0, context: nil,
                characters: characters, charactersIgnoringModifiers: characters, isARepeat: false, keyCode: 0)!)
        }
        XCTAssertEqual(key("v", .command), #selector(NSText.paste(_:)))
        XCTAssertEqual(key("Z", [.command, .shift]), Selector(("redo:")))
        XCTAssertNil(key("v", []))
        XCTAssertNil(key("v", [.command, .option]))
    }
}
