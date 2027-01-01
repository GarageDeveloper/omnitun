//! A login in a web page (SAML) in an installed browser, where passkeys
//! work. The gateway leaves the result in a cookie, which the user's own
//! browser would not give us: this one runs with a profile of ours, one for
//! each VPN (their accounts may differ), kept so that the next login finds
//! the session of this one, and is read through a pipe (the DevTools
//! protocol; no port that others could reach). Only browsers made from
//! Chromium do that.
//!
//! Not on Windows, where passkeys work in the app's own window.

#[cfg(unix)]
use std::path::Path;
use std::path::PathBuf;

use vpn_core::profile::valid_id;
use zeroize::Zeroizing;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Browser {
    /// As people know it; also names the folder of its profile.
    pub name: &'static str,
    path: PathBuf,
}

/// Those installed, the most common first.
pub fn browsers() -> Vec<Browser> {
    let mut found: Vec<Browser> = Vec::new();
    for (name, path) in candidates() {
        if path.is_file() && !found.iter().any(|b| b.name == name) {
            found.push(Browser { name, path });
        }
    }
    found
}

#[cfg(target_os = "macos")]
fn candidates() -> Vec<(&'static str, PathBuf)> {
    let home = std::env::var_os("HOME").map(|home| PathBuf::from(home).join("Applications"));
    let folders: Vec<PathBuf> = [Some(PathBuf::from("/Applications")), home].into_iter().flatten().collect();
    let names = ["Google Chrome", "Microsoft Edge", "Brave Browser", "Chromium"];
    let in_folder = |name: &'static str| {
        folders.iter().map(move |f| (name, f.join(format!("{name}.app/Contents/MacOS/{name}")))).collect::<Vec<_>>()
    };
    names.into_iter().flat_map(in_folder).collect()
}

#[cfg(all(unix, not(target_os = "macos")))]
fn candidates() -> Vec<(&'static str, PathBuf)> {
    let names = [
        ("Google Chrome", "google-chrome-stable"),
        ("Google Chrome", "google-chrome"),
        ("Microsoft Edge", "microsoft-edge-stable"),
        ("Microsoft Edge", "microsoft-edge"),
        ("Brave Browser", "brave-browser"),
        ("Chromium", "chromium"),
        ("Chromium", "chromium-browser"),
    ];
    let folders: Vec<PathBuf> =
        std::env::var_os("PATH").map(|path| std::env::split_paths(&path).collect()).unwrap_or_default();
    let in_path = |(name, file): (&'static str, &str)| {
        folders.iter().filter(|f| f.is_absolute()).map(|f| (name, f.join(file))).collect::<Vec<_>>()
    };
    names.into_iter().flat_map(in_path).collect()
}

#[cfg(windows)]
fn candidates() -> Vec<(&'static str, PathBuf)> {
    Vec::new()
}

/// Where the browsers' profiles are, a folder for each VPN: sessions of
/// the user's organisations, as in any browser's.
fn profiles_dir() -> Option<PathBuf> {
    let home = || std::env::var_os("HOME").map(PathBuf::from);
    let base = if cfg!(target_os = "macos") {
        home()?.join("Library/Application Support").join(vpn_core::brand::PRODUCT)
    } else if cfg!(windows) {
        return None;
    } else {
        let data = std::env::var_os("XDG_DATA_HOME").map(PathBuf::from).or_else(|| Some(home()?.join(".local/share")));
        data?.join(vpn_core::brand::ID)
    };
    Some(base.join("Login Browser"))
}

/// Whether a login left a session behind.
pub fn has_sessions() -> bool {
    profiles_dir().is_some_and(|dir| dir.exists())
}

/// Forgets the sessions: the next login starts from nothing.
pub fn forget_sessions() -> std::io::Result<()> {
    match profiles_dir().map(std::fs::remove_dir_all) {
        Some(Err(e)) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// Forgets those of the VPN `id`.
pub fn forget_vpn(id: &str) -> std::io::Result<()> {
    match profiles_dir().filter(|_| valid_id(id)).map(|dir| std::fs::remove_dir_all(dir.join(id))) {
        Some(Err(e)) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// The same for a VPN just deleted, later if its browser, still closing,
/// writes there.
pub fn forget_deleted(id: String) {
    std::thread::spawn(move || {
        for _ in 0..10 {
            match forget_vpn(&id) {
                Ok(()) => return,
                Err(e) => tracing::warn!("the web session of the deleted VPN {id} is still there: {e}"),
            }
            std::thread::sleep(std::time::Duration::from_secs(1));
        }
    });
}

/// Shows the page for the VPN `id`, called `name`; the cookie the login ends with, `None` once the user
/// closes the window. Cancelled, it closes the window.
#[cfg(unix)]
pub async fn login(
    browser: &Browser,
    id: &str,
    name: &str,
    page: &vpn_core::prompt::LoginPage,
) -> anyhow::Result<Option<Zeroizing<String>>> {
    use anyhow::Context;
    anyhow::ensure!(valid_id(id), "invalid profile id");
    let profile = profiles_dir().context("no home directory")?.join(id).join(browser.name);
    create_profile(&profile, name).with_context(|| format!("cannot create {}", profile.display()))?;
    devtools::login(&browser.path, &profile, page, &[]).await
}

#[cfg(windows)]
pub async fn login(
    _: &Browser,
    _: &str,
    _: &str,
    _: &vpn_core::prompt::LoginPage,
) -> anyhow::Result<Option<Zeroizing<String>>> {
    anyhow::bail!("not on Windows")
}

/// The folder, for the user only.
#[cfg(unix)]
fn create_private(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
}

/// A browser's profile, which the browser shows as `Omnitun-<VPN>`; the name
/// is only given to a new one, the browser owns the file afterwards.
#[cfg(unix)]
fn create_profile(dir: &Path, vpn: &str) -> std::io::Result<()> {
    create_private(dir)?;
    let inner = dir.join("Default");
    if !inner.exists() {
        create_private(&inner)?;
        let name = format!("{}-{vpn}", vpn_core::brand::PRODUCT);
        std::fs::write(inner.join("Preferences"), serde_json::json!({ "profile": { "name": name } }).to_string())?;
    }
    Ok(())
}

#[cfg(unix)]
mod devtools {
    use std::borrow::Cow;
    use std::collections::HashMap;
    use std::ffi::{CString, OsString};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStringExt;
    use std::os::unix::net::UnixStream as StdStream;
    use std::path::Path;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use anyhow::{Context, bail, ensure};
    use serde::Deserialize;
    use serde_json::{Value, json};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixStream;
    use tokio::time::{Instant, sleep, timeout};
    use vpn_core::prompt::LoginPage;
    use zeroize::Zeroizing;

    use crate::printable;

    const LOOK_EVERY: Duration = Duration::from_millis(300);
    const ANSWER_TIMEOUT: Duration = Duration::from_secs(20);
    /// For the browser to write its profile.
    const CLOSE_TIMEOUT: Duration = Duration::from_secs(5);
    const MAX_MESSAGE: usize = 8 << 20;

    #[derive(Deserialize)]
    struct Targets<'a> {
        #[serde(rename = "targetInfos", borrow)]
        list: Vec<Target<'a>>,
    }

    #[derive(Deserialize)]
    struct Target<'a> {
        #[serde(rename = "targetId", borrow)]
        id: Cow<'a, str>,
        #[serde(rename = "type", borrow)]
        kind: Cow<'a, str>,
        #[serde(borrow)]
        url: Cow<'a, str>,
    }

    #[derive(Deserialize)]
    struct Attached {
        #[serde(rename = "sessionId")]
        session: String,
    }

    #[derive(Deserialize)]
    struct Cookies<'a> {
        #[serde(borrow)]
        cookies: Vec<Cookie<'a>>,
    }

    #[derive(Deserialize)]
    struct Cookie<'a> {
        #[serde(borrow)]
        name: Cow<'a, str>,
        #[serde(borrow)]
        value: Cow<'a, str>,
    }

    #[derive(Deserialize)]
    struct Answer<'a> {
        id: Option<u64>,
        #[serde(borrow)]
        result: Option<&'a serde_json::value::RawValue>,
    }

    /// The window was closed, by the user.
    struct Gone;

    pub async fn login(
        browser: &Path,
        profile: &Path,
        page: &LoginPage,
        more: &[&str],
    ) -> anyhow::Result<Option<Zeroizing<String>>> {
        let mut args = vec![
            OsString::from("--remote-debugging-pipe"),
            OsString::from_vec([b"--user-data-dir=", profile.as_os_str().as_encoded_bytes()].concat()),
            "--no-first-run".into(),
            "--no-default-browser-check".into(),
            "--window-size=560,760".into(),
        ];
        args.extend(more.iter().map(OsString::from));
        // A window of its own, without tabs; the title bar says whose site.
        args.push(format!("--app={}", page.url).into());
        let (ours, theirs) = StdStream::pair()?;
        let process = Process::start(browser, &args, theirs).context("cannot start the browser")?;
        ours.set_nonblocking(true)?;
        let mut devtools = DevTools { stream: UnixStream::from_std(ours)?, read: Zeroizing::default(), number: 0 };
        let outcome = devtools.follow(page).await;
        // Tidily, for it to keep its session.
        if devtools.send("Browser.close", json!({}), None).await.is_ok() {
            let _ = timeout(CLOSE_TIMEOUT, process.ended()).await;
        }
        outcome
    }

    struct DevTools {
        stream: UnixStream,
        read: Zeroizing<Vec<u8>>,
        number: u64,
    }

    impl DevTools {
        async fn follow(&mut self, page: &LoginPage) -> anyhow::Result<Option<Zeroizing<String>>> {
            let mut shown = false;
            let start = Instant::now();
            // The pages looked into, once each, and their sessions.
            let mut attached = HashMap::new();
            loop {
                let Ok(answer) = self.call("Target.getTargets", json!({}), None).await? else {
                    ensure!(shown, "the browser closed at once: is a login window already open?");
                    return Ok(None);
                };
                let targets: Targets = result(&answer)?;
                let pages: Vec<_> = targets.list.iter().filter(|t| t.kind == "page").collect();
                if pages.is_empty() && (shown || start.elapsed() > ANSWER_TIMEOUT) {
                    return Ok(None);
                }
                shown |= !pages.is_empty();
                for target in pages.into_iter().filter(|t| page.is_end(&t.url)) {
                    if let Some(outcome) = self.cookies(&target.id, page, &mut attached).await? {
                        return outcome.map(Some);
                    }
                }
                sleep(LOOK_EVERY).await;
            }
        }

        /// The gateway's cookies, read from its page; no others are asked
        /// for.
        async fn cookies(
            &mut self,
            target: &str,
            page: &LoginPage,
            attached: &mut HashMap<String, String>,
        ) -> anyhow::Result<Option<anyhow::Result<Zeroizing<String>>>> {
            if !attached.contains_key(target) {
                let attach = json!({ "targetId": target, "flatten": true });
                let Ok(answer) = self.call("Target.attachToTarget", attach, None).await? else { return Ok(None) };
                // Gone since: the next look tells.
                let Ok(now) = result::<Attached>(&answer) else { return Ok(None) };
                attached.insert(target.to_owned(), now.session.to_string());
            }
            let urls = json!({ "urls": [page.end_url] });
            let Ok(answer) = self.call("Network.getCookies", urls, Some(&attached[target])).await? else {
                return Ok(None);
            };
            let Ok(found) = result::<Cookies>(&answer) else { return Ok(None) };
            let value = |name: &str| found.cookies.iter().find(|c| c.name == name && !c.value.is_empty());
            if let Some(token) = value(&page.cookie) {
                return Ok(Some(Ok(Zeroizing::new(token.value.to_string()))));
            }
            let error = page.error_cookie.as_deref().and_then(value);
            Ok(error.map(|e| Err(anyhow::anyhow!("the login did not succeed: {}", printable(&e.value)))))
        }

        async fn send(&mut self, method: &str, params: Value, session: Option<&str>) -> std::io::Result<()> {
            self.number += 1;
            let mut message = json!({ "id": self.number, "method": method, "params": params });
            if let Some(session) = session {
                message["sessionId"] = session.into();
            }
            let mut message = message.to_string().into_bytes();
            message.push(0);
            self.stream.write_all(&message).await
        }

        async fn call(
            &mut self,
            method: &str,
            params: Value,
            session: Option<&str>,
        ) -> anyhow::Result<Result<Zeroizing<Vec<u8>>, Gone>> {
            if self.send(method, params, session).await.is_err() {
                return Ok(Err(Gone));
            }
            let answer = async {
                loop {
                    let Some(message) = self.message().await? else { return Ok(Err(Gone)) };
                    if serde_json::from_slice::<Answer>(&message)?.id == Some(self.number) {
                        return Ok(Ok(message));
                    }
                }
            };
            timeout(ANSWER_TIMEOUT, answer).await.context("the browser does not answer")?
        }

        /// Messages end with a zero byte; `None` at the end.
        async fn message(&mut self) -> anyhow::Result<Option<Zeroizing<Vec<u8>>>> {
            loop {
                if let Some(end) = self.read.iter().position(|b| *b == 0) {
                    let rest = Zeroizing::new(self.read[end + 1..].to_vec());
                    let mut message = std::mem::replace(&mut self.read, rest);
                    message.truncate(end);
                    return Ok(Some(message));
                }
                if self.read.len() > MAX_MESSAGE {
                    bail!("the browser says too much");
                }
                let mut chunk = Zeroizing::new([0; 16 * 1024]);
                match self.stream.read(&mut *chunk).await {
                    Ok(0) | Err(_) => return Ok(None),
                    Ok(n) => {
                        let larger = Zeroizing::new([&self.read[..], &chunk[..n]].concat());
                        self.read = larger;
                    }
                }
            }
        }
    }

    fn result<'a, T: Deserialize<'a>>(message: &'a [u8]) -> anyhow::Result<T> {
        let answer: Answer = serde_json::from_slice(message)?;
        let result = answer.result.context("the browser refuses a command")?;
        Ok(serde_json::from_str(result.get())?)
    }

    /// The browser, stopped when dropped.
    struct Process {
        pid: libc::pid_t,
        /// Set once its number may be another process's.
        reaped: Arc<Mutex<bool>>,
        ended: tokio::sync::watch::Receiver<bool>,
    }

    impl Process {
        /// `pipe` becomes its descriptors 3 (commands) and 4 (answers).
        fn start(program: &Path, args: &[OsString], pipe: StdStream) -> anyhow::Result<Self> {
            let text = |s: &std::ffi::OsStr| CString::new(s.as_encoded_bytes()).context("invalid argument");
            let program = text(program.as_os_str())?;
            let mut owned = vec![program.clone()];
            for arg in args {
                owned.push(text(arg)?);
            }
            let mut argv: Vec<*mut libc::c_char> = owned.iter().map(|a| a.as_ptr().cast_mut()).collect();
            argv.push(std::ptr::null_mut());
            let environment: Vec<CString> = std::env::vars_os()
                .filter_map(|(k, v)| CString::new([k.as_encoded_bytes(), b"=", v.as_encoded_bytes()].concat()).ok())
                .collect();
            let mut envp: Vec<*mut libc::c_char> = environment.iter().map(|e| e.as_ptr().cast_mut()).collect();
            envp.push(std::ptr::null_mut());
            // Above 3 and 4: copied onto itself, it would stay closed there.
            // SAFETY: a valid descriptor; the new one is ours.
            let pipe = unsafe {
                let high = libc::fcntl(pipe.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 10);
                ensure!(high >= 0, std::io::Error::last_os_error());
                OwnedFd::from_raw_fd(high)
            };
            let mut pid = 0;
            // SAFETY: the structures are initialised before use and destroyed
            // after; the arrays end with a null pointer and outlive the call.
            let status = unsafe {
                let mut actions = std::mem::zeroed();
                let mut attributes = std::mem::zeroed();
                libc::posix_spawn_file_actions_init(&mut actions);
                libc::posix_spawnattr_init(&mut attributes);
                // Nothing else of ours, whatever library opened it.
                #[cfg(target_os = "macos")]
                libc::posix_spawnattr_setflags(&mut attributes, libc::POSIX_SPAWN_CLOEXEC_DEFAULT as libc::c_short);
                libc::posix_spawn_file_actions_adddup2(&mut actions, pipe.as_raw_fd(), 3);
                libc::posix_spawn_file_actions_adddup2(&mut actions, pipe.as_raw_fd(), 4);
                for fd in 0..3 {
                    let mode = if fd == 0 { libc::O_RDONLY } else { libc::O_WRONLY };
                    libc::posix_spawn_file_actions_addopen(&mut actions, fd, c"/dev/null".as_ptr(), mode, 0);
                }
                #[cfg(target_os = "macos")]
                own_permissions(&mut attributes);
                let status =
                    libc::posix_spawn(&mut pid, program.as_ptr(), &actions, &attributes, argv.as_ptr(), envp.as_ptr());
                libc::posix_spawn_file_actions_destroy(&mut actions);
                libc::posix_spawnattr_destroy(&mut attributes);
                status
            };
            ensure!(status == 0, std::io::Error::from_raw_os_error(status));
            let reaped = Arc::new(Mutex::new(false));
            let (tell, ended) = tokio::sync::watch::channel(false);
            let flag = reaped.clone();
            std::thread::spawn(move || {
                // SAFETY: our own child; it is only reaped under the lock, so
                // that `drop` never signals another process.
                unsafe {
                    let mut info: libc::siginfo_t = std::mem::zeroed();
                    while libc::waitid(libc::P_PID, pid as libc::id_t, &mut info, libc::WEXITED | libc::WNOWAIT) != 0
                        && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted
                    {
                    }
                    let mut reaped = flag.lock().unwrap();
                    libc::waitpid(pid, std::ptr::null_mut(), 0);
                    *reaped = true;
                }
                let _ = tell.send(true);
            });
            Ok(Self { pid, reaped, ended })
        }

        async fn ended(&self) {
            let _ = self.ended.clone().wait_for(|ended| *ended).await;
        }
    }

    impl Drop for Process {
        fn drop(&mut self) {
            let reaped = self.reaped.lock().unwrap();
            if !*reaped {
                // SAFETY: still our child, see above.
                unsafe { libc::kill(self.pid, libc::SIGTERM) };
            }
        }
    }

    /// macOS asks for permissions in the name of the app that started a
    /// process. A passkey on a phone takes Bluetooth, which the browser has
    /// and we do not: it must stand for itself, as when opened from the
    /// Finder. Not in Apple's headers, but used by Chromium and LLVM;
    /// without it everything else works.
    #[cfg(target_os = "macos")]
    unsafe fn own_permissions(attributes: &mut libc::posix_spawnattr_t) {
        type Disclaim = unsafe extern "C" fn(*mut libc::posix_spawnattr_t, libc::c_int) -> libc::c_int;
        // SAFETY: the function, where it exists, has this signature.
        unsafe {
            let found = libc::dlsym(libc::RTLD_DEFAULT, c"responsibility_spawnattrs_setdisclaim".as_ptr());
            if found.is_null() {
                tracing::debug!("the browser will ask for permissions in our name");
            } else {
                std::mem::transmute::<*mut libc::c_void, Disclaim>(found)(attributes, 1);
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::super::create_profile;
        use super::*;

        fn page(url: &str, end: &str) -> LoginPage {
            LoginPage { url: url.into(), end_url: end.into(), cookie: "tok".into(), error_cookie: Some("err".into()) }
        }

        /// A browser played by a script: reads on 3, answers on 4.
        async fn played(name: &str, script: &str) -> anyhow::Result<Option<Zeroizing<String>>> {
            use std::os::unix::fs::PermissionsExt;
            let dir = std::env::temp_dir().join(format!("web-login-{}-{name}", std::process::id()));
            super::super::create_private(&dir).unwrap();
            let browser = dir.join("browser");
            // Each command ends with a zero byte, as do the answers.
            let text = format!(
                "#!/bin/bash\nnext() {{ IFS= read -r -d '' command <&3; }}\nsay() {{ printf '%s\\0' \"$1\" >&4; }}\n{script}\n"
            );
            std::fs::write(&browser, text).unwrap();
            std::fs::set_permissions(&browser, std::fs::Permissions::from_mode(0o700)).unwrap();
            let page = page("https://vpn.example.com/login", "https://vpn.example.com/final");
            create_profile(&dir.join("profile"), "a \"b\"").unwrap();
            let outcome = timeout(Duration::from_secs(20), login(&browser, &dir.join("profile"), &page, &[])).await;
            let mode = std::fs::metadata(dir.join("profile")).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o700);
            let preferences = std::fs::read(dir.join("profile/Default/Preferences")).unwrap();
            let preferences: Value = serde_json::from_slice(&preferences).unwrap();
            assert_eq!(preferences["profile"]["name"], "Omnitun-a \"b\"");
            std::fs::remove_dir_all(&dir).unwrap();
            outcome.expect("no end")
        }

        const LOGIN: &str = r#"
            next; say '{"method":"Target.event","params":{}}'
            say '{"id":1,"result":{"targetInfos":[{"targetId":"A","type":"page","url":"https://idp.example/?next=https://vpn.example.com/final"}]}}'
            next; say '{"id":2,"result":{"targetInfos":[{"targetId":"W","type":"worker","url":"https://vpn.example.com/final"},{"targetId":"A","type":"page","url":"https://vpn.example.com/final?x=1"}]}}'
            next; [[ $command == *'"targetId":"A"'* ]] && say '{"id":3,"result":{"sessionId":"S"}}'
            next; [[ $command == *'"sessionId":"S"'* && $command == *'["https://vpn.example.com/final"]'* ]] || exit"#;

        #[tokio::test]
        async fn the_cookie_of_the_last_page() {
            let cookies = r#"say '{"id":4,"result":{"cookies":[{"name":"other","value":"x"},{"name":"tok","value":"T\u002fK"}]}}'"#;
            let token = played("token", &format!("{LOGIN}\n{cookies}\nnext; [[ $command == *Browser.close* ]]")).await;
            assert_eq!(token.unwrap().unwrap().as_str(), "T/K");
        }

        /// Not even one that a library left open to children.
        #[cfg(target_os = "macos")]
        #[tokio::test]
        async fn the_browser_gets_none_of_our_files() {
            let file = std::fs::File::open("/dev/null").unwrap();
            // SAFETY: a valid descriptor.
            let open = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_DUPFD, 200) };
            let script = format!(
                "{LOGIN}\n[[ -e /dev/fd/{open} ]] && value=leaked || value=clean\n\
                say '{{\"id\":4,\"result\":{{\"cookies\":[{{\"name\":\"tok\",\"value\":\"'$value'\"}}]}}}}'\nnext"
            );
            let token = played("files", &script).await.unwrap().unwrap();
            // SAFETY: ours, opened above.
            unsafe { libc::close(open) };
            assert_eq!(*token, "clean");
        }

        #[tokio::test]
        async fn logins_without_a_token() {
            let refused = r#"say '{"id":4,"result":{"cookies":[{"name":"err","value":"not you"}]}}'; next"#;
            let error = played("refused", &format!("{LOGIN}\n{refused}")).await.unwrap_err();
            assert!(error.to_string().contains("not you"), "{error:#}");
            // Closed by the user, then a browser that starts nothing.
            assert!(played("closed", LOGIN).await.unwrap().is_none());
            let error = played("nothing", "exit 0").await.unwrap_err();
            assert!(error.to_string().contains("already open"), "{error:#}");
        }

        #[tokio::test]
        async fn a_cancelled_login_stops_the_browser() {
            let dir = std::env::temp_dir().join(format!("web-login-{}-cancel", std::process::id()));
            super::super::create_private(&dir).unwrap();
            let (_ours, theirs) = StdStream::pair().unwrap();
            let process = Process::start(Path::new("/bin/sleep"), &["60".into()], theirs).unwrap();
            let mut ended = process.ended.clone();
            drop(process);
            timeout(Duration::from_secs(5), ended.wait_for(|e| *e)).await.expect("still running").unwrap();
            std::fs::remove_dir_all(&dir).unwrap();
        }

        /// With an installed browser and a server that plays the gateway,
        /// twice with one profile: `cargo test -p vpn-client real_browser --
        /// --ignored`.
        #[tokio::test]
        #[ignore = "starts an installed browser"]
        async fn real_browser() {
            let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let base = format!("http://{}", server.local_addr().unwrap());
            tokio::spawn(async move {
                loop {
                    let (mut stream, _) = server.accept().await.unwrap();
                    let mut request = vec![0; 8192];
                    let n = stream.read(&mut request).await.unwrap();
                    let request = String::from_utf8_lossy(&request[..n]).into_owned();
                    let known = if request.contains("idp=1") { "known" } else { "first" };
                    let answer = if request.starts_with("GET /login") {
                        format!(
                            "302 Found\r\nSet-Cookie: idp=1; Max-Age=999\r\nSet-Cookie: tok={known}; HttpOnly\r\nLocation: /final?x=1"
                        )
                    } else {
                        "200 OK".into()
                    };
                    let answer = format!("HTTP/1.1 {answer}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                    let _ = stream.write_all(answer.as_bytes()).await;
                }
            });
            let page = page(&format!("{base}/login"), &format!("{base}/final"));
            for browser in super::super::browsers() {
                let dir = std::env::temp_dir().join(format!("web-login-{}-real", std::process::id()));
                create_profile(&dir, "Éssai").unwrap();
                for expected in ["first", "known"] {
                    let token = login(&browser.path, &dir, &page, &["--headless=new"]).await.unwrap().unwrap();
                    assert_eq!(token.as_str(), expected, "{}", browser.name);
                }
                let state: Value = serde_json::from_slice(&std::fs::read(dir.join("Local State")).unwrap()).unwrap();
                assert_eq!(state["profile"]["info_cache"]["Default"]["name"], "Omnitun-Éssai", "{}", browser.name);
                std::fs::remove_dir_all(&dir).unwrap();
            }
        }
    }
}
