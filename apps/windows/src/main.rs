//! Omnitun for Windows: a tray icon and a window over `omnitund`, as the
//! macOS menu bar app is. Connections go through `vpn_client`, as
//! `omnitunctl`'s do: the window answers the questions (passwords, codes,
//! certificates) and this process keeps signing with a client certificate
//! while its sessions need it. Closing the window leaves the icon; Quit in
//! its menu ends the app, not the VPNs.
//!
//! `--hidden` (at sign-in) starts with the icon only.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

#[cfg(test)]
mod commands;
mod login;
mod manage;
mod settings;
mod updates;

use settings::tr;

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use serde::Serialize;
use tauri::menu::{CheckMenuItem, IsMenuItem, Menu, MenuItem, PredefinedMenuItem, Submenu};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, WindowEvent};
use tokio::sync::oneshot;
use vpn_client::{ConnectOptions, Daemon, Interaction, Notice, ProfileStore, Trust};
use vpn_core::ipc::{Event, SessionInfo, SessionState};
use vpn_core::{CertificateInfo, Prompt, PromptKind};
use zeroize::Zeroizing;

/// How the app names itself to the daemon.
const CLIENT: &str = "Omnitun (Windows)";
const RELEASES: &str = "https://github.com/GarageDeveloper/omnitun/releases/latest";
const LATEST: &str = "https://api.github.com/repos/GarageDeveloper/omnitun/releases/latest";
const UPDATE_EVERY: Duration = Duration::from_secs(24 * 3600);

enum Answer {
    /// The value (`None`: cancelled), and whether to keep it once the
    /// connection is up.
    Text(Option<String>, bool),
    Trust(Trust),
}

#[derive(Default)]
struct State {
    /// Questions waiting for the window, by id.
    pending: Mutex<HashMap<u64, oneshot::Sender<Answer>>>,
    next: AtomicU64,
    /// The daemon's sessions, as last reported.
    sessions: Mutex<Vec<SessionInfo>>,
    /// Sessions this process signs for (client certificates), by profile.
    signing: Mutex<HashMap<String, tokio::task::JoinHandle<()>>>,
    /// A newer release, if one was found.
    update: Mutex<Option<String>>,
    /// The states notified last, by profile.
    notified: Mutex<HashMap<String, SessionState>>,
}

type Shared = Arc<State>;

#[derive(Serialize, Clone)]
struct ProfileView {
    id: String,
    name: String,
    folder: Option<String>,
    protocol: String,
}

#[derive(Serialize, Clone)]
struct PromptView {
    id: u64,
    profile: String,
    kind: PromptKind,
    message: String,
    digits: u8,
    /// The answers to choose from; any text when empty.
    choices: Vec<String>,
    push: bool,
    /// For a secret: "key" (a pre-shared key, always kept once accepted),
    /// "choice" (the user may keep it), or "never" (asked each time).
    keep: &'static str,
}

#[derive(Serialize, Clone)]
struct TrustView {
    id: u64,
    profile: String,
    certificate: CertificateInfo,
}

#[derive(Serialize, Clone)]
struct NoticeView {
    profile: String,
    /// "state", "warning", "login", "refused", "pinned", "connecting".
    kind: &'static str,
    text: String,
}

/// The secrets the Credential Manager keeps, whatever key the engine asks.
const KEPT_SECRETS: [&str; 3] = ["password", "psk", "private_key"];

/// The user's side of one connection: the window.
struct Window {
    app: AppHandle,
    state: Shared,
    profile: Mutex<String>,
    /// The id of the profile connecting (a chain goes through several).
    current: Mutex<String>,
    /// Secrets to keep once the connection is up, as (profile id, key,
    /// value): a typo is never stored.
    remembered: Mutex<Vec<(String, String, Zeroizing<String>)>>,
}

impl Window {
    fn profile(&self) -> String {
        self.profile.lock().unwrap().clone()
    }

    /// How the window offers to keep the answer to `prompt`.
    fn keep(&self, prompt: &Prompt) -> &'static str {
        if prompt.kind != PromptKind::Secret || !KEPT_SECRETS.contains(&prompt.key.as_str()) {
            return "never";
        }
        if prompt.key == "psk" {
            return "key";
        }
        let current = self.current.lock().unwrap().clone();
        match store().and_then(|s| s.find(&current).map_err(|e| format!("{e:#}"))) {
            Ok(profile) if profile.save_password => "choice",
            _ => "never",
        }
    }

    /// Keeps the secrets typed for this connection, now that it is up.
    fn save_remembered(&self) {
        let remembered = std::mem::take(&mut *self.remembered.lock().unwrap());
        if remembered.is_empty() {
            return;
        }
        let Ok(store) = store() else { return };
        for (id, key, value) in remembered {
            let saved = store.find(&id).and_then(|p| vpn_client::secrets::set(&p, &key, &value));
            if let Err(e) = saved {
                let text = format!(
                    "{}: {e:#}",
                    tr(
                        "Cannot save to the Credential Manager",
                        "Enregistrement impossible dans le Gestionnaire d'identification"
                    )
                );
                let _ = self.app.emit("error", text);
            }
        }
    }

    /// Waits for the window's answer to question `id`, showing it.
    async fn wait(&self, id: u64) -> Option<Answer> {
        let (tx, rx) = oneshot::channel();
        self.state.pending.lock().unwrap().insert(id, tx);
        show(&self.app);
        rx.await.ok()
    }
}

#[async_trait]
impl Interaction for Window {
    async fn ask(&self, prompt: &Prompt) -> anyhow::Result<Option<Zeroizing<String>>> {
        if let Some(page) = &prompt.login {
            return login::show(&self.app, &self.profile(), page).await;
        }
        let id = self.state.next.fetch_add(1, Ordering::Relaxed);
        let view = PromptView {
            id,
            profile: self.profile(),
            kind: prompt.kind,
            message: vpn_client::printable(&prompt.message),
            digits: prompt.digits,
            choices: prompt.choices.iter().map(|c| vpn_client::printable(c)).collect(),
            push: prompt.push,
            keep: self.keep(prompt),
        };
        let keep = view.keep;
        self.app.emit("prompt", view)?;
        Ok(match self.wait(id).await {
            Some(Answer::Text(value, remember)) => {
                if let Some(value) = &value
                    && !value.is_empty()
                    && (keep == "key" || (keep == "choice" && remember))
                {
                    let current = self.current.lock().unwrap().clone();
                    self.remembered.lock().unwrap().push((current, prompt.key.clone(), Zeroizing::new(value.clone())));
                }
                value.map(Zeroizing::new)
            }
            _ => None,
        })
    }

    async fn trust(&self, certificate: &CertificateInfo) -> anyhow::Result<Trust> {
        let id = self.state.next.fetch_add(1, Ordering::Relaxed);
        let mut certificate = certificate.clone();
        certificate.host = vpn_client::printable(&certificate.host);
        certificate.reason = certificate.reason.as_deref().map(vpn_client::printable);
        self.app.emit("trust", TrustView { id, profile: self.profile(), certificate })?;
        Ok(match self.wait(id).await {
            Some(Answer::Trust(trust)) => trust,
            _ => Trust::Reject,
        })
    }

    fn open_url(&self, url: &str) {
        open(url);
    }

    fn notice(&self, notice: Notice) {
        let (kind, text) = match notice {
            Notice::State { state, detail, .. } => {
                ("state", format!("{state:?}{}", detail.map(|d| format!(": {d}")).unwrap_or_default()))
            }
            Notice::Warning(message) => ("warning", message),
            Notice::LoginStarted(url) => ("login", url),
            Notice::UrlRefused(url) => ("refused", url),
            Notice::CertificatePinned => ("pinned", String::new()),
            Notice::Connecting { id, name } => {
                *self.profile.lock().unwrap() = name.clone();
                *self.current.lock().unwrap() = id;
                ("connecting", name)
            }
        };
        let _ = self.app.emit("notice", NoticeView { profile: self.profile(), kind, text });
    }
}

/// Opens a page in the default browser (url.dll takes it as is, where
/// `start` would cut it at its first `&`).
fn open(url: &str) {
    let mut opener = if cfg!(windows) {
        let mut c = std::process::Command::new("rundll32");
        c.arg("url.dll,FileProtocolHandler");
        c
    } else if cfg!(target_os = "macos") {
        std::process::Command::new("open")
    } else {
        std::process::Command::new("xdg-open")
    };
    let _ = opener.arg(url).spawn();
}

fn store() -> Result<ProfileStore, String> {
    ProfileStore::open(None).map_err(|e| format!("{e:#}"))
}

fn show(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
    }
}

#[tauri::command]
fn profiles() -> Result<Vec<ProfileView>, String> {
    let profiles = store()?.load().map_err(|e| format!("{e:#}"))?;
    Ok(profiles
        .into_iter()
        .map(|p| ProfileView { id: p.id, name: p.name, folder: p.folder, protocol: p.protocol.name().to_owned() })
        .collect())
}

#[tauri::command]
fn sessions(state: tauri::State<'_, Shared>) -> Vec<SessionInfo> {
    state.sessions.lock().unwrap().clone()
}

/// Brings `id` up; returns once the daemon took it over, or with why not.
/// `direct`: without the VPNs it is chained through; `split`: only its
/// split mode networks.
#[tauri::command]
async fn connect(
    app: AppHandle,
    state: tauri::State<'_, Shared>,
    id: String,
    direct: Option<bool>,
    split: Option<bool>,
) -> Result<(), String> {
    let store = store()?;
    let profile = store.find(&id).map_err(|e| format!("{e:#}"))?;
    let name = profile.name.clone();
    let window = Window {
        app: app.clone(),
        state: state.inner().clone(),
        profile: Mutex::new(name.clone()),
        current: Mutex::new(id.clone()),
        remembered: Mutex::default(),
    };
    let connected = vpn_client::connect_with(
        profile,
        &store,
        CLIENT,
        &window,
        ConnectOptions { direct: direct.unwrap_or(false), split: split.unwrap_or(false) },
    )
    .await
    .map_err(|e| format!("{e:#}"))?;
    window.save_remembered();
    if connected.signs() {
        // The key stays here: this process signs while the session needs it.
        let task = tokio::spawn(connected.signing());
        if let Some(previous) = state.signing.lock().unwrap().insert(id, task) {
            previous.abort();
        }
    }
    Ok(())
}

#[tauri::command]
async fn disconnect(state: tauri::State<'_, Shared>, id: String) -> Result<(), String> {
    let daemon = Daemon::open(CLIENT).await.map_err(|e| format!("{e:#}"))?;
    daemon.disconnect(&id).await.map_err(|e| format!("{e:#}"))?;
    if let Some(task) = state.signing.lock().unwrap().remove(&id) {
        task.abort();
    }
    Ok(())
}

/// The answer to question `id`; `None` cancels. `remember`: keep the
/// secret once the connection is up.
#[tauri::command]
fn answer(state: tauri::State<'_, Shared>, id: u64, value: Option<String>, remember: Option<bool>) {
    if let Some(waiting) = state.pending.lock().unwrap().remove(&id) {
        let _ = waiting.send(Answer::Text(value, remember.unwrap_or(false)));
    }
}

/// "reject", "once" or "pin".
#[tauri::command]
fn trust(state: tauri::State<'_, Shared>, id: u64, decision: String) {
    let trust = match decision.as_str() {
        "once" => Trust::Once,
        "pin" => Trust::Pin,
        _ => Trust::Reject,
    };
    if let Some(waiting) = state.pending.lock().unwrap().remove(&id) {
        let _ = waiting.send(Answer::Trust(trust));
    }
}

/// Opens the profiles window, on profile `id` if given. Async: on Windows,
/// a window built from a synchronous command blocks its webview.
#[tauri::command]
async fn open_manager(app: AppHandle, id: Option<String>) -> Result<(), String> {
    if focus(&app, "manage") {
        let _ = app.emit_to("manage", "select", id);
        return Ok(());
    }
    let url = match &id {
        Some(id) => format!("manage.html#{id}"),
        None => "manage.html".to_owned(),
    };
    tauri::WebviewWindowBuilder::new(&app, "manage", tauri::WebviewUrl::App(url.into()))
        .title(tr("Manage VPNs", "Gérer les VPN"))
        .inner_size(980.0, 680.0)
        .min_inner_size(760.0, 480.0)
        .build()
        .map_err(|e| e.to_string())?;
    Ok(())
}

/// Opens the Settings window.
#[tauri::command]
async fn open_settings(app: AppHandle) -> Result<(), String> {
    if focus(&app, "settings") {
        return Ok(());
    }
    tauri::WebviewWindowBuilder::new(&app, "settings", tauri::WebviewUrl::App("settings.html".into()))
        .title(tr("Settings", "Réglages"))
        .inner_size(580.0, 560.0)
        .min_inner_size(480.0, 420.0)
        .build()
        .map_err(|e| e.to_string())?;
    Ok(())
}

/// Brings window `label` forward; false if it is not open.
fn focus(app: &AppHandle, label: &str) -> bool {
    let Some(window) = app.get_webview_window(label) else { return false };
    let _ = window.unminimize();
    let _ = window.show();
    let _ = window.set_focus();
    true
}

/// Opens one of the app's pages in the browser.
#[tauri::command]
fn open_link(which: String) {
    let url = match which.as_str() {
        "source" => "https://github.com/GarageDeveloper/omnitun",
        "mit" => "https://github.com/GarageDeveloper/omnitun/blob/main/LICENSE-MIT",
        "apache" => "https://github.com/GarageDeveloper/omnitun/blob/main/LICENSE-APACHE",
        _ => RELEASES,
    };
    open(url);
}

#[derive(serde::Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum Checked {
    /// WinSparkle's window tells.
    Shown,
    Newer {
        version: String,
    },
    UpToDate,
}

/// Looks for a newer release now: in WinSparkle's window, or on GitHub.
/// A latest release without a Windows feed (made for macOS only) has
/// nothing for WinSparkle, which would report it as an error: the window
/// answers from GitHub instead.
#[tauri::command]
async fn check_now(app: AppHandle, state: tauri::State<'_, Shared>) -> Result<Checked, String> {
    if updates::feed_published().await != Some(false) && updates::check_with_ui() {
        return Ok(Checked::Shown);
    }
    let latest = latest_release().await.map_err(|e| format!("{e:#}"))?;
    Ok(match found_release(&app, &state, latest) {
        Some(version) => Checked::Newer { version },
        None => Checked::UpToDate,
    })
}

/// The profiles changed in the profiles window: the main window and the
/// tray menu read them again.
#[tauri::command]
fn profiles_changed(app: AppHandle, state: tauri::State<'_, Shared>) {
    let _ = app.emit_to("main", "profiles-changed", ());
    refresh_tray(&app, &state);
}

#[tauri::command]
fn update(state: tauri::State<'_, Shared>) -> Option<String> {
    state.update.lock().unwrap().clone()
}

#[tauri::command]
fn open_releases() {
    open(RELEASES);
}

#[tauri::command]
fn version() -> String {
    env!("CARGO_PKG_VERSION").to_owned()
}

/// Follows the daemon's sessions for the window and the icon: their
/// changes as they come, and the whole status (traffic, addresses) after
/// each and every few seconds. Tries again when the daemon is away
/// (stopped, or this user not in its group).
async fn watch(app: AppHandle, state: Shared) {
    let poller = {
        let (app, state) = (app.clone(), state.clone());
        tokio::spawn(async move {
            // The profiles file may change outside the app (omnitunctl, a
            // copy, an editor): the window and the menu read it again.
            let stamp = || store().ok().and_then(|s| std::fs::metadata(s.path()).and_then(|m| m.modified()).ok());
            let mut seen = stamp();
            loop {
                tokio::time::sleep(Duration::from_secs(3)).await;
                refresh(&app, &state).await;
                let now = stamp();
                if now != seen {
                    seen = now;
                    let _ = app.emit_to("main", "profiles-changed", ());
                    refresh_tray(&app, &state);
                }
            }
        })
    };
    loop {
        let result = async {
            let mut daemon = Daemon::open(CLIENT).await?.watch().await?;
            let _ = app.emit("daemon", Option::<String>::None);
            loop {
                match daemon.next().await? {
                    Event::Status { sessions } => *state.sessions.lock().unwrap() = sessions,
                    Event::State { id, state: now, detail, .. } => {
                        if let Some(session) = state.sessions.lock().unwrap().iter_mut().find(|s| s.id == id) {
                            session.state = now;
                            session.detail = detail;
                        }
                        let (app, state) = (app.clone(), state.clone());
                        tokio::spawn(async move { refresh(&app, &state).await });
                    }
                    _ => continue,
                }
                let _ = app.emit("sessions", ());
                refresh_tray(&app, &state);
                notify(&app, &state);
            }
            #[allow(unreachable_code)]
            anyhow::Ok(())
        }
        .await;
        if let Err(e) = result {
            // The window gives the advice in its own language: the cause only.
            let _ = app.emit("daemon", Some(e.root_cause().to_string()));
            state.sessions.lock().unwrap().clear();
            refresh_tray(&app, &state);
        }
        tokio::time::sleep(Duration::from_secs(3)).await;
        if poller.is_finished() {
            return;
        }
    }
}

/// Reads the whole status once.
async fn refresh(app: &AppHandle, state: &State) {
    let Ok(daemon) = Daemon::open(CLIENT).await else { return };
    let Ok(sessions) = daemon.status().await else { return };
    let changed = {
        let mut current = state.sessions.lock().unwrap();
        let ids = |list: &[SessionInfo]| list.iter().map(|s| (s.id.clone(), s.state)).collect::<Vec<_>>();
        let changed = ids(&current) != ids(&sessions);
        *current = sessions;
        changed
    };
    let _ = app.emit("sessions", ());
    if changed {
        refresh_tray(app, state);
        notify(app, state);
    }
}

/// Tells of connections up, failed or dropped, as the settings say.
fn notify(app: &AppHandle, state: &State) {
    use tauri_plugin_notification::NotificationExt;
    let wanted = settings::current();
    let sessions = state.sessions.lock().unwrap().clone();
    let mut notified = state.notified.lock().unwrap();
    for s in &sessions {
        let before = notified.insert(s.id.clone(), s.state);
        if before == Some(s.state) {
            continue;
        }
        let text = match s.state {
            SessionState::Connected if wanted.notify_connected => Some(tr("Connected", "Connexion établie").to_owned()),
            SessionState::Failed if wanted.notify_failures => {
                Some(s.detail.clone().unwrap_or_else(|| tr("The connection failed.", "La connexion a échoué.").into()))
            }
            SessionState::Reconnecting if wanted.notify_failures && before == Some(SessionState::Connected) => {
                Some(tr("Connection lost: reconnecting.", "Connexion perdue : reconnexion.").to_owned())
            }
            _ => None,
        };
        if let Some(text) = text {
            let _ = app.notification().builder().title(&s.name).body(text).show();
        }
    }
    notified.retain(|id, _| sessions.iter().any(|s| &s.id == id));
}

/// Without WinSparkle: looks for a newer release once a day; the window
/// offers it, the user decides (the page opens in the browser).
async fn check_updates(app: AppHandle, state: Shared) {
    loop {
        if settings::current().check_updates
            && let Ok(latest) = latest_release().await
        {
            found_release(&app, &state, latest);
        }
        tokio::time::sleep(UPDATE_EVERY).await;
    }
}

/// The version of the latest release on GitHub.
async fn latest_release() -> anyhow::Result<String> {
    tokio::task::spawn_blocking(|| -> anyhow::Result<String> {
        let release: serde_json::Value = ureq::get(LATEST)
            .header("User-Agent", "omnitun-app")
            .header("Accept", "application/vnd.github+json")
            .call()?
            .body_mut()
            .read_json()?;
        Ok(release["tag_name"].as_str().unwrap_or_default().trim_start_matches('v').to_owned())
    })
    .await?
}

/// `latest` if it is newer than this app, which the window then offers.
fn found_release(app: &AppHandle, state: &State, latest: String) -> Option<String> {
    if !newer(&latest, env!("CARGO_PKG_VERSION")) {
        return None;
    }
    *state.update.lock().unwrap() = Some(latest.clone());
    let _ = app.emit("update", latest.clone());
    Some(latest)
}

/// Ends the app, and the VPNs too if the settings say so.
async fn quit(app: AppHandle) {
    if settings::current().disconnect_on_quit
        && let Ok(daemon) = Daemon::open(CLIENT).await
        && let Ok(sessions) = daemon.status().await
    {
        for s in sessions {
            if let Ok(daemon) = Daemon::open(CLIENT).await {
                let _ = daemon.disconnect(&s.id).await;
            }
        }
    }
    app.exit(0);
}

/// Whether version `a` (x.y.z) comes after `b`.
fn newer(a: &str, b: &str) -> bool {
    let parse = |v: &str| v.split('.').map(|p| p.parse::<u64>().unwrap_or(0)).collect::<Vec<_>>();
    parse(a) > parse(b)
}

/// The icon's menu: the window, the profiles window, the profiles (checked
/// when up), Quit.
fn tray_menu(app: &AppHandle, state: &State) -> tauri::Result<Menu<tauri::Wry>> {
    let menu = Menu::new(app)?;
    menu.append(&MenuItem::with_id(app, "open", "Omnitun…", true, None::<&str>)?)?;
    menu.append(&MenuItem::with_id(app, "manage", tr("Manage VPNs…", "Gérer les VPN…"), true, None::<&str>)?)?;
    menu.append(&MenuItem::with_id(app, "settings", tr("Settings…", "Réglages…"), true, None::<&str>)?)?;
    menu.append(&MenuItem::with_id(
        app,
        "check",
        tr("Check for Updates…", "Rechercher des mises à jour…"),
        true,
        None::<&str>,
    )?)?;
    menu.append(&PredefinedMenuItem::separator(app)?)?;
    let up: Vec<String> = state
        .sessions
        .lock()
        .unwrap()
        .iter()
        .filter(|s| matches!(s.state, SessionState::Connected | SessionState::Connecting | SessionState::Reconnecting))
        .map(|s| s.id.clone())
        .collect();
    match profiles() {
        Ok(profiles) if !profiles.is_empty() => fill_menu(app, &|item| menu.append(item), &profiles, &up, None)?,
        _ => menu.append(&MenuItem::with_id(app, "none", tr("No profile", "Aucun profil"), false, None::<&str>)?)?,
    }
    menu.append(&PredefinedMenuItem::separator(app)?)?;
    menu.append(&MenuItem::with_id(app, "quit", tr("Quit", "Quitter"), true, None::<&str>)?)?;
    Ok(menu)
}

/// The subfolders of `folder` as submenus, then its VPNs, as in the macOS
/// menu; a folder's title tells how many of its VPNs are up.
fn fill_menu(
    app: &AppHandle,
    append: &dyn Fn(&dyn IsMenuItem<tauri::Wry>) -> tauri::Result<()>,
    profiles: &[ProfileView],
    up: &[String],
    folder: Option<&str>,
) -> tauri::Result<()> {
    let prefix = folder.map(|f| format!("{f}/")).unwrap_or_default();
    let mut subfolders: Vec<&str> = profiles
        .iter()
        .filter_map(|p| p.folder.as_deref()?.strip_prefix(prefix.as_str())?.split('/').next())
        .filter(|sub| !sub.is_empty())
        .collect();
    subfolders.sort_by_key(|sub| sub.to_lowercase());
    subfolders.dedup();
    for sub in subfolders {
        let path = format!("{prefix}{sub}");
        let count = profiles
            .iter()
            .filter(|p| {
                p.folder.as_deref().is_some_and(|f| f == path || f.starts_with(&format!("{path}/")))
                    && up.contains(&p.id)
            })
            .count();
        let title = match count {
            0 => sub.to_owned(),
            1 => format!("{sub} · {}", tr("1 up", "1 connecté")),
            n => format!("{sub} · {n} {}", tr("up", "connectés")),
        };
        let submenu = Submenu::with_id(app, format!("f:{path}"), title, true)?;
        fill_menu(app, &|item| submenu.append(item), profiles, up, Some(&path))?;
        append(&submenu)?;
    }
    for p in profiles.iter().filter(|p| p.folder.as_deref().filter(|f| !f.is_empty()) == folder) {
        let item = CheckMenuItem::with_id(app, format!("p:{}", p.id), &p.name, true, up.contains(&p.id), None::<&str>)?;
        append(&item)?;
    }
    Ok(())
}

fn refresh_tray(app: &AppHandle, state: &State) {
    if let (Some(tray), Ok(menu)) = (app.tray_by_id("main"), tray_menu(app, state)) {
        let _ = tray.set_menu(Some(menu));
        let up = state.sessions.lock().unwrap().iter().filter(|s| s.state == SessionState::Connected).count();
        let _ = tray.set_tooltip(Some(match up {
            0 => "Omnitun".to_owned(),
            1 => "Omnitun: 1 VPN up".to_owned(),
            n => format!("Omnitun: {n} VPNs up"),
        }));
    }
}

fn main() {
    let state: Shared = Arc::default();
    let hidden = std::env::args().any(|a| a == "--hidden");
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_notification::init())
        .manage(state.clone())
        .invoke_handler(tauri::generate_handler![
            profiles,
            sessions,
            connect,
            disconnect,
            answer,
            trust,
            open_manager,
            open_settings,
            open_link,
            check_now,
            profiles_changed,
            settings::settings,
            settings::language,
            settings::set_settings,
            settings::open_at_login,
            settings::set_open_at_login,
            settings::service_info,
            settings::restart_service,
            settings::open_services,
            settings::diagnostic_report,
            settings::open_notices,
            manage::profile_summaries,
            manage::profile_form,
            manage::new_profile_form,
            manage::save_profile,
            manage::stored_secrets,
            manage::remove_profile,
            manage::move_profile,
            manage::duplicate_profile,
            manage::export_profile,
            manage::read_vpnprofile,
            manage::replace_trusted_certificate,
            manage::identities,
            manage::wireguard_public_key,
            manage::new_wireguard_private_key,
            manage::certificate_file,
            manage::certificate_names,
            manage::read_text,
            manage::proposals_as_text,
            manage::proposals_as_choices,
            manage::entry_error,
            manage::parse_list,
            manage::import_preview,
            manage::add_imported,
            manage::add_wireguard,
            manage::is_wireguard_config,
            update,
            open_releases,
            version
        ])
        .setup(move |app| {
            let handle = app.handle().clone();
            settings::load(&handle);
            let sparkle = updates::start(&handle, settings::current().check_updates, settings::french());
            let menu = tray_menu(&handle, &state)?;
            TrayIconBuilder::with_id("main")
                .icon(app.default_window_icon().cloned().expect("the app has an icon"))
                .tooltip("Omnitun")
                .menu(&menu)
                .show_menu_on_left_click(false)
                .on_menu_event({
                    let state = state.clone();
                    move |app, event| {
                        let id = event.id().as_ref().to_owned();
                        match id.as_str() {
                            "open" => show(app),
                            "manage" => {
                                let app = app.clone();
                                tauri::async_runtime::spawn(async move {
                                    let _ = open_manager(app, None).await;
                                });
                            }
                            "settings" => {
                                let app = app.clone();
                                tauri::async_runtime::spawn(async move {
                                    let _ = open_settings(app).await;
                                });
                            }
                            "check" => {
                                // The window asks and tells the answer.
                                show(app);
                                let _ = app.emit_to("main", "check-updates", ());
                            }
                            "quit" => {
                                let app = app.clone();
                                tauri::async_runtime::spawn(quit(app));
                            }
                            _ => {
                                let Some(profile) = id.strip_prefix("p:") else { return };
                                let up = state
                                    .sessions
                                    .lock()
                                    .unwrap()
                                    .iter()
                                    .any(|s| s.id == profile && s.state != SessionState::Failed);
                                let (app, profile) = (app.clone(), profile.to_owned());
                                tauri::async_runtime::spawn(async move {
                                    let state = app.state::<Shared>();
                                    let result = if up {
                                        disconnect(state, profile).await
                                    } else {
                                        connect(app.clone(), state, profile, None, None).await
                                    };
                                    if let Err(e) = result {
                                        let _ = app.emit("error", e);
                                        show(&app);
                                    }
                                });
                            }
                        }
                    }
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left, button_state: MouseButtonState::Up, ..
                    } = event
                    {
                        show(tray.app_handle());
                    }
                })
                .build(app)?;
            tauri::async_runtime::spawn(watch(handle.clone(), state.clone()));
            if !sparkle {
                tauri::async_runtime::spawn(check_updates(handle.clone(), state.clone()));
            }
            if !hidden {
                show(&handle);
            }
            Ok(())
        })
        .on_window_event(|window, event| {
            // The window hides; the icon stays.
            if let WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .build(tauri::generate_context!())
        .expect("the app starts")
        .run(|_, event| {
            if let tauri::RunEvent::Exit = event {
                updates::cleanup();
            }
        });
}

#[cfg(test)]
mod tests {
    #[test]
    fn versions_compare_by_number() {
        assert!(super::newer("0.10.0", "0.9.9"));
        assert!(super::newer("0.4.6", "0.4.5"));
        assert!(!super::newer("0.4.5", "0.4.5"));
        assert!(!super::newer("0.4.4", "0.4.5"));
    }

    /// The app is a workspace of its own: its version (Cargo.toml and
    /// tauri.conf.json) must follow the release's, in the root Cargo.toml.
    #[test]
    fn version_follows_the_release() {
        let root = include_str!("../../../Cargo.toml");
        let release = root
            .lines()
            .find_map(|l| l.strip_prefix("version = \"")?.strip_suffix('"'))
            .expect("version in the root Cargo.toml");
        assert_eq!(env!("CARGO_PKG_VERSION"), release, "raise apps/windows/Cargo.toml's version");
        let tauri = include_str!("../tauri.conf.json");
        assert!(
            tauri.contains(&format!("\"version\": \"{release}\"")),
            "raise apps/windows/tauri.conf.json's version to {release}"
        );
    }
}
