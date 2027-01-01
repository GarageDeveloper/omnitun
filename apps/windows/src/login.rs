//! A login in a web page (SAML) in a window of the app: the gateway leaves
//! the result in a cookie, which the user's browser would not give us. The
//! page's data is forgotten with the window, which may call none of the
//! app's commands: they are declared in `build.rs`, and the capability
//! that allows them names the app's own windows only. Nor may a page show
//! the app's pages in a frame (`frame-ancestors` in `tauri.conf.json`).

use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, bail};
use tauri::webview::PageLoadEvent;
use tauri::{AppHandle, Url, WebviewUrl, WebviewWindow, WebviewWindowBuilder, WindowEvent};
use tokio::sync::mpsc;
use vpn_core::prompt::LoginPage;
use zeroize::Zeroizing;

use crate::settings::tr;

enum Step {
    /// The page the login ends on is loaded.
    Ended,
    Closed,
}

/// Closes the window however the login ends, a cancelled connection too.
struct Closing(WebviewWindow);

impl Drop for Closing {
    fn drop(&mut self) {
        let _ = self.0.destroy();
    }
}

/// The cookie the login ends with; `None` once the user closes the window.
pub async fn show(app: &AppHandle, profile: &str, page: &LoginPage) -> anyhow::Result<Option<Zeroizing<String>>> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let (url, end): (Url, Url) = (page.url.parse()?, page.end_url.parse()?);
    let (steps, mut next) = mpsc::unbounded_channel();
    let (ended, last, name) = (steps.clone(), end.clone(), profile.to_owned());
    let label = format!("login-{}", NEXT.fetch_add(1, Ordering::Relaxed));
    let window = WebviewWindowBuilder::new(app, label, WebviewUrl::External(url))
        .title(profile)
        .inner_size(520.0, 720.0)
        .incognito(true)
        .on_download(|_, _| false)
        .on_navigation(|url| matches!(url.scheme(), "https" | "about"))
        .on_page_load(move |window, load| {
            // The site shown: where a password typed would go.
            let _ = window.set_title(&format!("{} - {name}", shown_host(load.url().host_str().unwrap_or_default())));
            if load.event() == PageLoadEvent::Finished && same_page(load.url(), &last) {
                let _ = ended.send(Step::Ended);
            }
        })
        .build()
        .context("cannot open the login window")?;
    window.on_window_event(move |event| {
        // The app hides its windows when they are closed: this one goes.
        if let WindowEvent::CloseRequested { .. } | WindowEvent::Destroyed = event {
            let _ = steps.send(Step::Closed);
        }
    });
    let window = Closing(window);
    let _ = window.0.set_focus();
    match next.recv().await {
        Some(Step::Ended) => {}
        _ => return Ok(None),
    }
    // Not on the window's thread, which reads them.
    let webview = window.0.clone();
    let cookies = tokio::task::spawn_blocking(move || webview.cookies_for_url(end)).await??;
    let value = |name: &str| cookies.iter().find(|c| c.name() == name && !c.value().is_empty()).map(|c| c.value());
    if let Some(token) = value(&page.cookie) {
        return Ok(Some(Zeroizing::new(token.to_owned())));
    }
    let reason = page.error_cookie.as_deref().and_then(value).map(vpn_client::printable).unwrap_or_default();
    bail!("{} {reason}", tr("the login did not succeed", "la connexion n'a pas abouti"))
}

/// The end of a long name is what tells whose site it is.
fn shown_host(host: &str) -> String {
    const MOST: usize = 48;
    let length = host.chars().count();
    if length <= MOST {
        host.to_owned()
    } else {
        format!("…{}", host.chars().skip(length - MOST).collect::<String>())
    }
}

/// The same address, whatever the query.
fn same_page(url: &Url, other: &Url) -> bool {
    url.origin() == other.origin() && url.path() == other.path()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn long_hosts_keep_their_end() {
        assert_eq!(shown_host("vpn.example.com"), "vpn.example.com");
        let shown = shown_host(&format!("accounts.example.com.{}.evil.example", "a".repeat(60)));
        assert!(shown.starts_with('…') && shown.ends_with(".evil.example"), "{shown}");
        assert!(!shown.contains("accounts"));
    }

    /// Each command of the app is declared, and allowed to its windows: one
    /// that is not would be refused to them.
    #[test]
    fn commands_are_declared_and_allowed() {
        let main = include_str!("main.rs");
        let list = main.split_once("generate_handler![").unwrap().1.split_once(']').unwrap().0;
        let mut commands: Vec<&str> =
            list.split(',').map(|c| c.trim().rsplit("::").next().unwrap()).filter(|c| !c.is_empty()).collect();
        commands.sort_unstable();
        let mut declared = crate::commands::COMMANDS.to_vec();
        declared.sort_unstable();
        assert_eq!(commands, declared, "src/commands.rs");
        let capability = include_str!("../capabilities/default.json");
        for command in commands {
            let permission = format!("\"allow-{}\"", command.replace('_', "-"));
            assert!(capability.contains(&permission), "{permission} in capabilities/default.json");
        }
    }

    #[test]
    fn the_last_page() {
        let end: Url = "https://vpn.example.com:4443/saml/sp/login_final".parse().unwrap();
        let same = |url: &str| same_page(&url.parse().unwrap(), &end);
        assert!(same("https://VPN.example.com:4443/saml/sp/login_final?x=1"));
        for other in [
            "https://vpn.example.com/saml/sp/login_final",
            "https://vpn.example.com:4443/saml/sp/login",
            "http://vpn.example.com:4443/saml/sp/login_final",
            "https://evil.example:4443/saml/sp/login_final",
        ] {
            assert!(!same(other), "{other}");
        }
    }
}
