//! Import of AnyConnect / Cisco Secure Client profiles: the XML files the
//! gateway or an IT department installs, which list servers. They hold no
//! password. Only SSL VPN entries are converted: IPsec ones use Cisco's
//! own IKEv2 authentication.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{Context, bail, ensure};
use quick_xml::events::Event;
use quick_xml::reader::Reader;
use vpn_core::anyconnect::valid_user_group;

use super::{Found, Imported, line};

/// Largest profile file read.
const MAX_SIZE: u64 = 1024 * 1024;
const MAX_FILES: usize = 32;
/// Most servers imported at a time.
const MAX_ENTRIES: usize = 128;
const MAX_DEPTH: usize = 32;

/// Where Cisco's clients keep their profiles, the newest client first.
pub fn anyconnect_dirs() -> Vec<PathBuf> {
    if cfg!(windows) {
        let data = std::env::var_os("ProgramData").map_or_else(|| PathBuf::from(r"C:\ProgramData"), PathBuf::from);
        return ["Cisco Secure Client\\VPN", "Cisco AnyConnect Secure Mobility Client"]
            .iter()
            .map(|dir| data.join("Cisco").join(dir).join("Profile"))
            .collect();
    }
    ["/opt/cisco/secureclient/vpn/profile", "/opt/cisco/anyconnect/profile"].iter().map(PathBuf::from).collect()
}

/// The servers of an XML profile, of a folder's, or of those installed on
/// this computer (`path` None).
pub fn anyconnect(path: Option<&Path>, existing: &[String]) -> anyhow::Result<Vec<Found>> {
    let files = match path {
        Some(path) if !path.is_dir() => vec![path.to_owned()],
        Some(dir) => xml_files(dir).with_context(|| format!("cannot read {}", dir.display()))?,
        None => anyconnect_dirs().iter().filter_map(|dir| xml_files(dir).ok()).flatten().collect(),
    };
    if files.is_empty() {
        match path {
            Some(dir) => bail!("no AnyConnect profile (.xml) in {}", dir.display()),
            None => bail!("no AnyConnect or Cisco Secure Client profile on this computer: choose an XML file"),
        }
    }
    let mut taken = existing.to_vec();
    let mut seen: Vec<Entry> = Vec::new();
    let mut out = Vec::new();
    let single = files.len() == 1;
    for file in files.iter().take(MAX_FILES) {
        let entries = match read(file) {
            Ok(entries) => entries,
            // Other XML files may lie beside the profiles.
            Err(e) if single => return Err(e),
            Err(e) => {
                let display = file.file_name().unwrap_or_default().to_string_lossy().into_owned();
                out.push(Found { display, result: Err(e) });
                continue;
            }
        };
        for entry in entries {
            // Both clients' folders often hold the same profile.
            if seen.contains(&entry) {
                continue;
            }
            seen.push(entry.clone());
            let display = if entry.name.is_empty() { entry.address.clone() } else { entry.name.clone() };
            let result = convert(&entry, &display, &taken);
            if let Ok(imported) = &result {
                taken.push(imported.name.clone());
            }
            out.push(Found { display, result });
        }
    }
    ensure!(!out.is_empty(), "the AnyConnect profile lists no server");
    Ok(out)
}

fn xml_files(dir: &Path) -> std::io::Result<Vec<PathBuf>> {
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.is_file() && p.extension().is_some_and(|e| e.eq_ignore_ascii_case("xml")))
        .collect();
    files.sort();
    Ok(files)
}

/// One `HostEntry`.
#[derive(Debug, Default, Clone, PartialEq)]
struct Entry {
    name: String,
    address: String,
    user_group: String,
    protocol: String,
    backups: usize,
}

fn read(path: &Path) -> anyhow::Result<Vec<Entry>> {
    let context = || format!("cannot read {}", path.display());
    ensure!(std::fs::metadata(path).with_context(context)?.len() <= MAX_SIZE, "{} is too large", path.display());
    let bytes = std::fs::read(path).with_context(context)?;
    parse(&String::from_utf8_lossy(&bytes)).with_context(|| format!("{} is not an AnyConnect profile", path.display()))
}

fn parse(xml: &str) -> anyhow::Result<Vec<Entry>> {
    let mut reader = Reader::from_str(xml.trim_start_matches('\u{feff}'));
    let mut path: Vec<String> = Vec::new();
    let mut text = String::new();
    let mut entries: Vec<Entry> = Vec::new();
    let mut rooted = false;
    loop {
        match reader.read_event()? {
            Event::Start(e) => {
                let name = e.local_name().as_ref().to_owned();
                rooted |= path.is_empty() && name == "AnyConnectProfile";
                ensure!(rooted, "its root is {name:?}");
                ensure!(path.len() < MAX_DEPTH, "too many levels");
                // An element's own text, before its children: PrimaryProtocol
                // has some.
                store(&path, &text, &mut entries);
                if name == "HostEntry" && path.last().is_some_and(|p| p == "ServerList") {
                    ensure!(entries.len() < MAX_ENTRIES, "more than {MAX_ENTRIES} servers");
                    entries.push(Entry::default());
                }
                path.push(name);
                text.clear();
            }
            Event::Text(e) => text.push_str(&e.xml10_content()),
            Event::CData(e) => text.push_str(&e.xml10_content()),
            Event::GeneralRef(e) => {
                if let Ok(Some(c)) = e.resolve_char_ref() {
                    text.push(c);
                } else if let Some(c) = quick_xml::escape::resolve_predefined_entity(&e) {
                    text.push_str(c);
                }
            }
            Event::End(_) => {
                store(&path, &text, &mut entries);
                path.pop();
                text.clear();
            }
            Event::Eof => break,
            _ => {}
        }
    }
    ensure!(rooted, "it holds no AnyConnectProfile");
    Ok(entries)
}

/// The text of the element at `path`, if it says something of the last
/// server.
fn store(path: &[String], text: &str, entries: &mut [Entry]) {
    let text = text.trim();
    let Some(start) = path.iter().position(|p| p == "HostEntry") else { return };
    let (Some(entry), false) = (entries.last_mut(), text.is_empty()) else { return };
    match path[start + 1..].iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["HostName"] => entry.name = text.to_owned(),
        ["HostAddress"] => entry.address = text.to_owned(),
        ["UserGroup"] => entry.user_group = text.to_owned(),
        ["PrimaryProtocol"] => entry.protocol = text.to_owned(),
        ["BackupServerList", "HostAddress"] => entry.backups += 1,
        _ => {}
    }
}

fn convert(entry: &Entry, display: &str, existing: &[String]) -> anyhow::Result<Imported> {
    if entry.protocol.eq_ignore_ascii_case("ipsec") {
        bail!("an IPsec (IKEv2) server of Cisco's: only its SSL VPN is supported");
    }
    // Without an address, the name is one.
    let address = if entry.address.is_empty() { &entry.name } else { &entry.address };
    let (host, port, path) = split_address(address).with_context(|| format!("invalid server address {address:?}"))?;
    // The group is the path of the address.
    let group = if entry.user_group.is_empty() { path } else { entry.user_group.trim_matches('/') };
    ensure!(group.is_empty() || valid_user_group(group), "invalid group {group:?}");
    let name = super::ovpn::free_name(&super::name_or(display, "anyconnect"), existing);
    let shown: String = display.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    let mut t = format!("# Imported from AnyConnect: \"{shown}\"\n[[profile]]\n");
    line(&mut t, "name", &name);
    line(&mut t, "protocol", "anyconnect");
    line(&mut t, "host", host);
    if port != 443 {
        writeln!(t, "port = {port}").unwrap();
    }
    if !group.is_empty() {
        line(&mut t, "user_group", group);
    }
    let mut notes = Vec::new();
    if entry.backups > 0 {
        notes.push(format!("{} backup server(s) not imported: add a VPN for each if needed", entry.backups));
    }
    Ok(Imported { name, toml: t, notes, needs_psk: false })
}

/// `vpn.example.com`, `vpn.example.com:8443`, `https://vpn.example.com/group`.
fn split_address(address: &str) -> Option<(&str, u16, &str)> {
    let address = address.trim();
    let address = address.split_once("://").map_or(address, |(_, rest)| rest);
    let (server, path) = address.split_once('/').unwrap_or((address, ""));
    let (host, port) = match server.rsplit_once(':') {
        Some((host, port)) => (host, port.parse().ok().filter(|p| *p != 0)?),
        None => (server, 443),
    };
    vpn_core::profile::valid_host(host).then_some((host, port, path.trim_matches('/')))
}

#[cfg(test)]
mod tests {
    use vpn_core::{AnyConnectProfile, ProfileFile, ProtocolConfig};

    use super::*;

    const SAMPLE: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<AnyConnectProfile xmlns="http://schemas.xmlsoap.org/encoding/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
  <ClientInitialization>
    <UseStartBeforeLogon UserControllable="true">false</UseStartBeforeLogon>
    <BackupServerList><HostAddress>elsewhere.example.com</HostAddress></BackupServerList>
  </ClientInitialization>
  <ServerList>
    <HostEntry>
      <HostName>Head office &amp; labs</HostName>
      <HostAddress>vpn.example.com</HostAddress>
      <UserGroup>staff</UserGroup>
      <BackupServerList><HostAddress>vpn2.example.com</HostAddress></BackupServerList>
      <PrimaryProtocol>SSL</PrimaryProtocol>
    </HostEntry>
    <HostEntry><HostName>vpn.example.org</HostName></HostEntry>
    <HostEntry><HostName>Port</HostName><HostAddress>https://192.0.2.7:8443/admins/</HostAddress></HostEntry>
    <HostEntry>
      <HostName>IKE</HostName><HostAddress>ike.example.com</HostAddress>
      <PrimaryProtocol>IPsec<StandardAuthenticationOnly>true</StandardAuthenticationOnly></PrimaryProtocol>
    </HostEntry>
    <HostEntry><HostName>Bad</HostName><HostAddress>vpn example?x</HostAddress></HostEntry>
  </ServerList>
</AnyConnectProfile>"#;

    fn folder(tag: &str, files: &[(&str, &str)]) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("omnitun-anyconnect-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for (name, text) in files {
            std::fs::write(dir.join(name), text).unwrap();
        }
        dir
    }

    fn profile(imported: &Imported) -> AnyConnectProfile {
        let file: ProfileFile = toml::from_str(&imported.toml).unwrap();
        file.profiles[0].validate().unwrap();
        let ProtocolConfig::AnyConnect(p) = &file.profiles[0].protocol else { panic!() };
        p.clone()
    }

    #[test]
    fn imports_the_servers_of_a_folder() {
        // The same profile twice, and a file that is not one.
        let dir = folder("list", &[("a.xml", SAMPLE), ("b.XML", SAMPLE), ("c.xml", "<other/>"), ("d.txt", "x")]);
        let found = anyconnect(Some(&dir), &["Port".into()]).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        let names: Vec<&str> = found.iter().map(|f| f.display.as_str()).collect();
        assert_eq!(names, ["Head office & labs", "vpn.example.org", "Port", "IKE", "Bad", "c.xml"]);

        let office = found[0].result.as_ref().unwrap();
        let p = profile(office);
        assert_eq!((p.host.as_str(), p.port, p.user_group.as_deref()), ("vpn.example.com", 443, Some("staff")));
        assert!(office.notes[0].starts_with("1 backup server"), "{:?}", office.notes);
        assert_eq!(profile(found[1].result.as_ref().unwrap()).host, "vpn.example.org", "the name is the address");
        let port = found[2].result.as_ref().unwrap();
        assert_eq!(port.name, "Port 2", "the name is taken");
        let p = profile(port);
        assert_eq!((p.host.as_str(), p.port, p.user_group.as_deref()), ("192.0.2.7", 8443, Some("admins")));
        for (i, why) in [(3, "IPsec"), (4, "invalid server address"), (5, "not an AnyConnect profile")] {
            let error = format!("{:#}", found[i].result.as_ref().err().unwrap());
            assert!(error.contains(why), "{error}");
        }
    }

    #[test]
    fn refuses_other_files() {
        let dir = folder(
            "other",
            &[("a.xml", "<plist><dict/></plist>"), ("empty.xml", "<AnyConnectProfile></AnyConnectProfile>")],
        );
        assert!(anyconnect(Some(&dir.join("a.xml")), &[]).is_err());
        let error = anyconnect(Some(&dir.join("empty.xml")), &[]).err().unwrap();
        assert!(error.to_string().contains("lists no server"), "{error}");
        assert!(anyconnect(Some(&dir.join("missing.xml")), &[]).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
