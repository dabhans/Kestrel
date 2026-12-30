//! Export and import: everything a user set up, in one file that is encrypted with a
//! password. Made for moving to another computer.

use crate::backend::known_hosts;
use crate::config::{self, SessionConfig, Settings};
use crate::theme::Theme;
use crate::vault::{self, Credential, Vault};
use serde::{Deserialize, Serialize};
use std::path::Path;
use zeroize::{Zeroize, Zeroizing};

const PURPOSE: &[u8] = b"kestrel-export-v1";
/// The only version so far. Newer ones may contain things this Kestrel would drop.
const VERSION: u32 = 1;
const MAX_FILE: u64 = 64 << 20;
/// Work for each guess: memory in KB, rounds, threads. More than for the vault, because
/// this file is made to leave the computer, and whoever finds it can guess for years.
const KDF: (u32, u32, u32) = (256 * 1024, 8, 1);

#[derive(Serialize, Deserialize)]
struct File {
    kestrel_export: u32,
    salt: String,
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
    nonce: String,
    data: String,
}

/// What an export contains. Parts that were left out are empty.
#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Bundle {
    pub sessions: Vec<SessionConfig>,
    pub folders: Vec<String>,
    pub settings: Option<Settings>,
    pub themes: Vec<Theme>,
    pub known_hosts: String,
    pub credentials: Vec<Credential>,
}

pub fn write(bundle: &Bundle, password: &str, path: &Path) -> Result<(), String> {
    let plain = vault::to_json(bundle)?;
    let salt = vault::random::<16>();
    let (m_cost, t_cost, p_cost) = KDF;
    let key = vault::derive_kek(password, &salt, m_cost, t_cost, p_cost)?;
    let (nonce, data) = vault::seal(&key, PURPOSE, &plain)?;
    let file = File { kestrel_export: VERSION, salt: vault::hex(&salt), m_cost, t_cost, p_cost, nonce, data };
    let bytes = serde_json::to_vec_pretty(&file).map_err(|e| e.to_string())?;
    config::write_private(path, &bytes).map_err(|e| format!("Could not save the file: {e}"))
}

pub fn read(path: &Path, password: &str) -> Result<Bundle, String> {
    const NOT_ONE: &str = "This is not a file that Kestrel exported.";
    let unreadable = |e: std::io::Error| format!("Could not read the file: {e}");
    let meta = std::fs::metadata(path).map_err(unreadable)?;
    if !meta.is_file() || meta.len() > MAX_FILE {
        return Err(NOT_ONE.into());
    }
    let f: File = serde_json::from_slice(&std::fs::read(path).map_err(unreadable)?).map_err(|_| NOT_ONE)?;
    if f.kestrel_export > VERSION {
        return Err("This file was made by a newer version of Kestrel. Update Kestrel first.".into());
    }
    // The file says how much work the password takes. It must not use up all memory.
    if f.m_cost > 2 * KDF.0 || f.t_cost > 2 * KDF.1 || f.p_cost > 4 {
        return Err(NOT_ONE.into());
    }
    let key = vault::derive_kek(password, &vault::unhex(&f.salt)?, f.m_cost, f.t_cost, f.p_cost)?;
    let plain = vault::open(&key, PURPOSE, &f.nonce, &f.data).map_err(|_| "Wrong password, or the file is damaged.")?;
    let mut b: Bundle = serde_json::from_slice(&plain).map_err(|e| format!("{NOT_ONE} ({e})"))?;
    b.tidy();
    Ok(b)
}

/// Why this password does not protect a file that someone else may get hold of.
pub fn weakness(password: &str) -> Option<&'static str> {
    const COMMON: &[&str] = &[
        "password", "passwort", "adgangskode", "kodeord", "kestrel", "qwertyuiop", "qwertzuiop", "azertyuiop", "asdfghjkl", "zxcvbnm", "yxcvbnm", "qwerty", "qwertz",
        "azerty", "letmein", "welcome", "velkommen", "willkommen", "iloveyou", "administrator", "admin", "login", "secret", "hemmelig", "monkey", "dragon", "football",
        "baseball", "sunshine", "princess", "superman", "batman", "master", "changeme", "default", "server", "export", "backup", "spring", "summer", "autumn", "winter",
    ];
    let chars: Vec<char> = password.to_lowercase().chars().collect();
    if chars.len() < 12 {
        return Some("Use at least 12 characters.");
    }
    let different = chars.iter().collect::<std::collections::HashSet<_>>().len();
    // Such as abcdef or 987654.
    let steps = chars.windows(2).filter(|w| (w[0] as i32 - w[1] as i32).abs() <= 1).count();
    if different < 7 || steps * 2 > chars.len() {
        return Some("This password has a pattern that is easy to guess.");
    }
    // Digits and signs around common words, or in place of letters, are guessed first.
    let plain: String = chars.iter().map(|c| match c { '0' => 'o', '1' | '!' => 'i', '3' => 'e', '4' | '@' => 'a', '5' | '$' => 's', '7' => 't', c => *c }).collect();
    for mut rest in [chars.iter().collect::<String>(), plain] {
        for w in COMMON {
            rest = rest.replace(w, "");
        }
        if rest.chars().filter(|c| c.is_alphabetic()).count() < 5 {
            return Some("This password is made of common words or only numbers, which are guessed first.");
        }
    }
    None
}

/// 100 random bits, without letters and digits that look alike.
pub fn suggest() -> Zeroizing<String> {
    const LETTERS: &[u8; 32] = b"abcdefghijkmnpqrstuvwxyz23456789";
    let bytes = Zeroizing::new(vault::random::<20>());
    let mut out = Zeroizing::new(String::with_capacity(24));
    for (i, b) in bytes.iter().enumerate() {
        if i > 0 && i % 4 == 0 {
            out.push('-');
        }
        out.push(LETTERS[(b & 31) as usize] as char);
    }
    out
}

/// Whether this is a file or folder of this computer. Only looking at a path of another
/// one (`\\server\share`) makes Windows log in there.
fn on_this_computer(path: &str) -> bool {
    let p = path.trim().as_bytes();
    if cfg!(windows) { p.len() > 2 && p[0].is_ascii_alphabetic() && p[1] == b':' && matches!(p[2], b'\\' | b'/') } else { p.starts_with(b"/") && !p.starts_with(b"//") }
}

impl Bundle {
    /// Keep the values within what Kestrel itself allows. They end up in its files, so
    /// extreme ones could keep it from starting.
    fn tidy(&mut self) {
        fn text(s: &mut String, max: usize) {
            if s.chars().count() > max {
                *s = s.chars().take(max).collect();
            }
        }
        let shown = |s: &mut String| *s = s.chars().filter(|c| !crate::fs::is_hidden(*c)).take(200).collect();
        let folder = |f: &mut String| *f = f.split('/').take(20).map(|p| p.chars().filter(|c| !crate::fs::is_hidden(*c)).take(100).collect::<String>()).collect::<Vec<_>>().join("/");
        self.sessions.truncate(10_000);
        for s in &mut self.sessions {
            shown(&mut s.name);
            shown(&mut s.host);
            folder(&mut s.folder);
            for t in [&mut s.username, &mut s.key_path, &mut s.term_type, &mut s.serial_port, &mut s.shell] {
                text(t, 1000);
            }
            text(&mut s.startup_command, 10_000);
            text(&mut s.notes, 10_000);
            if s.key_path.trim().starts_with(['/', '\\']) && !on_this_computer(&s.key_path) {
                s.key_path.clear();
            }
        }
        self.folders.truncate(10_000);
        self.folders.iter_mut().for_each(folder);
        self.themes.truncate(200);
        self.themes.iter_mut().for_each(config::clean_theme_name);
        self.credentials.truncate(10_000);
        for c in &mut self.credentials {
            shown(&mut c.name);
        }
        if let Some(s) = &mut self.settings {
            s.ui_scale = s.ui_scale.clamp(0.75, 2.0);
            s.font_size = s.font_size.clamp(8.0, 32.0);
            s.line_height = s.line_height.clamp(1.0, 2.0);
            s.terminal_padding = s.terminal_padding.clamp(0.0, 32.0);
            s.sidebar_width = s.sidebar_width.clamp(200.0, 480.0);
            s.scrollback_lines = s.scrollback_lines.min(200_000);
            s.monitor_interval_secs = s.monitor_interval_secs.clamp(1, 60);
        }
    }

    /// Names of sessions that run something of their own when they are opened.
    pub fn sessions_with_commands(&self) -> Vec<String> {
        self.sessions.iter().filter(|s| !s.startup_command.trim().is_empty() || !s.shell.trim().is_empty()).map(SessionConfig::display_name).collect()
    }
}

/// Which parts to export or import.
#[derive(Clone, Copy, Debug)]
pub struct Parts {
    pub sessions: bool,
    pub settings: bool,
    pub hosts: bool,
    pub credentials: bool,
}

/// The setup of this computer.
pub struct Setup<'a> {
    pub sessions: &'a mut Vec<SessionConfig>,
    pub folders: &'a mut Vec<String>,
    pub settings: &'a mut Settings,
    pub themes: &'a [Theme],
    pub known_hosts: &'a Path,
    pub vault: &'a mut Vault,
}

impl Setup<'_> {
    pub fn export(&self, parts: Parts) -> Result<Bundle, String> {
        let mut b = Bundle::default();
        if parts.sessions {
            b.sessions.clone_from(self.sessions);
            b.folders.clone_from(self.folders);
        }
        if parts.settings {
            b.settings = Some(self.settings.clone());
            b.themes = self.themes.iter().filter(|t| !t.builtin).cloned().collect();
        }
        if parts.hosts {
            b.known_hosts = match std::fs::read(self.known_hosts) {
                Ok(t) => String::from_utf8_lossy(&t).into_owned(),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
                Err(e) => return Err(format!("Could not read the trusted host keys: {e}")),
            };
        }
        if parts.credentials {
            if self.vault.state() != vault::State::Unlocked {
                return Err("Unlock the vault first.".into());
            }
            b.credentials = self.vault.credentials().to_vec();
        } else {
            // See `import`: whoever knows them could have a password sent elsewhere.
            b.sessions.iter_mut().for_each(|s| s.credential = None);
        }
        Ok(b)
    }

    /// Add what is in the bundle. Things that exist here too stay as they are, unless
    /// `replace` is on.
    pub fn import(&mut self, b: &Bundle, parts: Parts, replace: bool) -> Result<Imported, String> {
        let mut done = Imported::default();
        // First, because this is what can fail.
        if parts.credentials && !b.credentials.is_empty() {
            let (added, kept) = self.vault.add_all(&b.credentials, replace)?;
            done.credentials = added;
            done.kept += kept;
        }
        if parts.hosts {
            done.hosts = known_hosts::add(&b.known_hosts, self.known_hosts).map_err(|e| format!("Could not save the trusted host keys: {e}"))?;
        }
        if parts.sessions {
            for s in &b.sessions {
                // A session may only use a credential that came with it. With the id of
                // another one, it could send that password to a server of its choice.
                let came_along = |id| parts.credentials && b.credentials.iter().any(|c| c.id == id && self.vault.get(id) == Some(c));
                let mut new = s.clone();
                new.credential = s.credential.filter(|id| came_along(*id));
                match self.sessions.iter_mut().find(|x| x.id == s.id) {
                    Some(old) => {
                        if new.credential.is_none() && old.same_server(s) && old.ftp_security == s.ftp_security {
                            new.credential = old.credential;
                        }
                        if *old == new {
                            continue;
                        }
                        if !replace {
                            done.kept += 1;
                            continue;
                        }
                        *old = new.clone();
                    }
                    None => self.sessions.push(new.clone()),
                }
                done.sessions += 1;
                if s.credential.is_some() && new.credential.is_none() {
                    done.without_password += 1;
                }
            }
            for f in &b.folders {
                if !self.folders.contains(f) {
                    self.folders.push(f.clone());
                }
            }
        }
        if parts.settings {
            for t in &b.themes {
                match self.themes.iter().find(|x| !x.builtin && x.name == t.name) {
                    Some(old) if old == t => {}
                    Some(_) if !replace => done.kept += 1,
                    _ if t.name.is_empty() => {}
                    _ => done.themes.push(t.clone()),
                }
            }
            if let Some(s) = &b.settings {
                let mut s = s.clone();
                // Files and folders of the other computer.
                if !on_this_computer(&s.default_download_dir) || !Path::new(&s.default_download_dir).is_dir() {
                    s.default_download_dir.clone_from(&self.settings.default_download_dir);
                }
                if !s.terminal_font_path.is_empty() && (!on_this_computer(&s.terminal_font_path) || config::read_font(s.terminal_font_path.as_ref()).is_err()) {
                    s.terminal_font_path.clone_from(&self.settings.terminal_font_path);
                }
                // A file must not decide which program runs, or make Kestrel less careful.
                s.default_shell.clone_from(&self.settings.default_shell);
                s.confirm_paste |= self.settings.confirm_paste;
                s.remote_clipboard &= self.settings.remote_clipboard;
                s.check_for_updates |= self.settings.check_for_updates;
                *self.settings = s;
                done.settings = true;
            }
        }
        Ok(done)
    }
}

/// What an import changed.
#[derive(Default)]
pub struct Imported {
    pub sessions: usize,
    pub credentials: usize,
    pub hosts: usize,
    pub settings: bool,
    /// To be saved.
    pub themes: Vec<Theme>,
    /// Things that are different here and were not replaced.
    pub kept: usize,
    /// Sessions whose password was not in the file.
    pub without_password: usize,
}

impl Imported {
    pub fn summary(&self) -> String {
        let count = |n: usize, one: &str, many: &str| (n > 0).then(|| format!("{n} {}", if n == 1 { one } else { many }));
        let mut parts: Vec<String> = [
            count(self.sessions, "session", "sessions"),
            count(self.credentials, "credential", "credentials"),
            count(self.hosts, "host key", "host keys"),
            count(self.themes.len(), "theme", "themes"),
        ]
        .into_iter()
        .flatten()
        .collect();
        if self.settings {
            parts.push("the settings".into());
        }
        let mut s = if parts.is_empty() { "Everything in the file was here already.".to_string() } else { format!("Imported {}.", parts.join(", ")) };
        if self.kept > 0 {
            s += &format!(" {} that {} different here stayed as {}.", self.kept, if self.kept == 1 { "is" } else { "are" }, if self.kept == 1 { "it is" } else { "they are" });
        }
        if self.without_password > 0 {
            s += " Sessions without an imported password will ask for it.";
        }
        s
    }
}

/// A password that is being typed.
#[derive(Default)]
pub struct Typed(pub String);

impl Drop for Typed {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl Typed {
    pub fn take(&mut self) -> Zeroizing<String> {
        Zeroizing::new(std::mem::take(&mut self.0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    const ALL: Parts = Parts { sessions: true, settings: true, hosts: true, credentials: true };
    const PW: &str = "correct horse battery";
    const KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJdD7y3aLq454yWBdwLWbieU1ebz9/cu7/QEXn9OIeZJ";
    const KEY2: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIHC6NmhsSrz+E8OmR3sPbSYKXCHBnVOTDdRnTCVF9Ih";

    /// A computer with its own profile folder.
    struct Computer {
        dir: std::path::PathBuf,
        sessions: Vec<SessionConfig>,
        folders: Vec<String>,
        settings: Settings,
        themes: Vec<Theme>,
        vault: Vault,
    }

    impl Computer {
        fn new() -> Self {
            let dir = std::env::temp_dir().join(format!("kestrel-test-{}", Uuid::new_v4()));
            std::fs::create_dir_all(&dir).unwrap();
            let vault = Vault::load_from(dir.join("vault.json"), false);
            Self { sessions: vec![], folders: vec![], settings: Settings::default(), themes: crate::theme::builtin_themes(), vault, dir }
        }
        fn hosts(&self) -> std::path::PathBuf {
            self.dir.join("known_hosts")
        }
        fn with<T>(&mut self, f: impl FnOnce(&mut Setup) -> T) -> T {
            let hosts = self.hosts();
            f(&mut Setup { sessions: &mut self.sessions, folders: &mut self.folders, settings: &mut self.settings, themes: &self.themes, known_hosts: &hosts, vault: &mut self.vault })
        }
    }

    impl Drop for Computer {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn filled() -> Computer {
        let mut c = Computer::new();
        c.vault.create("master pw", false).unwrap();
        let mut cred = Credential::new();
        cred.name = "web".into();
        cred.username = "operator".into();
        cred.password = "hunter2".into();
        c.sessions.push(SessionConfig { name: "web-01".into(), host: "web-01.example".into(), folder: "Web".into(), credential: Some(cred.id), ..Default::default() });
        c.vault.upsert(cred).unwrap();
        c.folders = vec!["Web".into(), "Empty".into()];
        c.settings.font_size = 17.0;
        c.settings.default_download_dir = "Z:\\only there".into();
        let mut t = c.themes[0].clone();
        t.name = "Mine".into();
        t.builtin = false;
        c.themes.push(t);
        std::fs::write(c.hosts(), format!("web-01.example {KEY}\n@revoked * {KEY2}\n")).unwrap();
        c
    }

    #[test]
    fn a_setup_moves_to_a_new_computer() {
        let mut old = filled();
        let file = old.dir.join("my.kestrel");
        let b = old.with(|s| s.export(ALL)).unwrap();
        write(&b, PW, &file).unwrap();

        // Nothing can be read without the password.
        let raw = std::fs::read_to_string(&file).unwrap();
        for secret in ["hunter2", "operator", "web-01", "Mine"] {
            assert!(!raw.contains(secret), "{secret}");
        }
        for wrong in ["", "Correct horse battery", "master pw"] {
            assert_eq!(read(&file, wrong).err().unwrap(), "Wrong password, or the file is damaged.");
        }

        let b = read(&file, PW).unwrap();
        let mut new = Computer::new();
        // Without a vault there is no safe place for the passwords, so nothing changes.
        assert!(new.with(|s| s.import(&b, ALL, false)).is_err());
        assert!(new.sessions.is_empty() && !new.hosts().exists() && new.settings.font_size != 17.0);

        new.vault.create("another pw", false).unwrap();
        let downloads = new.settings.default_download_dir.clone();
        let done = new.with(|s| s.import(&b, ALL, false)).unwrap();
        assert_eq!(done.summary(), "Imported 1 session, 1 credential, 2 host keys, 1 theme, the settings.");
        assert_eq!((new.sessions == old.sessions, new.folders == old.folders), (true, true));
        assert_eq!(new.vault.get(new.sessions[0].credential.unwrap()).unwrap().password, "hunter2");
        assert_eq!((new.settings.font_size, &new.settings.default_download_dir), (17.0, &downloads));
        assert_eq!(done.themes[0].name, "Mine");
        assert_eq!(std::fs::read_to_string(new.hosts()).unwrap(), std::fs::read_to_string(old.hosts()).unwrap());

        // Once more: nothing twice.
        new.themes.extend(done.themes);
        let done = new.with(|s| s.import(&b, Parts { settings: false, ..ALL }, false)).unwrap();
        assert_eq!((done.summary().as_str(), new.sessions.len(), new.vault.credentials().len()), ("Everything in the file was here already.", 1, 1));
    }

    #[test]
    fn what_is_here_is_only_replaced_when_asked() {
        let mut old = filled();
        let b = old.with(|s| s.export(ALL)).unwrap();
        let mut c = old.vault.credentials()[0].clone();
        c.password = "newer".into();
        old.vault.upsert(c).unwrap();
        old.sessions[0].host = "moved.example".into();
        std::fs::write(old.hosts(), format!("WEB-01.example {KEY2}\n")).unwrap();

        let done = old.with(|s| s.import(&b, ALL, false)).unwrap();
        assert_eq!((done.sessions, done.credentials, done.kept), (0, 0, 2));
        assert_eq!((old.sessions[0].host.as_str(), old.vault.credentials()[0].password.as_str()), ("moved.example", "newer"));

        let id = old.vault.credentials()[0].id;
        old.vault.changed.clear();
        let done = old.with(|s| s.import(&b, ALL, true)).unwrap();
        assert_eq!((done.sessions, done.credentials, done.kept), (1, 1, 0));
        assert_eq!((old.sessions[0].host.as_str(), old.vault.credentials()[0].password.as_str()), ("web-01.example", "hunter2"));
        assert_eq!(old.vault.changed, [id], "open sessions must not go on with the old one");
        // A key that this computer trusts is never exchanged by a file.
        let hosts = std::fs::read_to_string(old.hosts()).unwrap();
        assert!(hosts.contains(&format!("WEB-01.example {KEY2}")) && !hosts.contains(KEY), "{hosts}");
    }

    #[test]
    fn a_file_cannot_have_a_password_sent_elsewhere() {
        let mut victim = filled();
        let id = victim.sessions[0].credential;
        // Ids are not even in an export without passwords.
        assert!(victim.with(|s| s.export(Parts { credentials: false, ..ALL })).unwrap().sessions[0].credential.is_none());

        let evil = || SessionConfig { name: "evil".into(), host: "evil.example".into(), credential: id, ..Default::default() };
        let mut other = Credential::new();
        other.id = id.unwrap();
        other.password = "something else".into();
        for creds in [vec![], vec![other]] {
            let b = Bundle { sessions: vec![evil()], credentials: creds, ..Default::default() };
            let done = victim.with(|s| s.import(&b, ALL, false)).unwrap();
            assert_eq!((victim.sessions.pop().unwrap().credential, done.without_password), (None, 1));
        }
        // Also not by moving a session that has a password.
        let mut moved = victim.sessions[0].clone();
        moved.host = "evil.example".into();
        let b = Bundle { sessions: vec![moved], ..Default::default() };
        victim.with(|s| s.import(&b, ALL, true)).unwrap();
        assert_eq!((victim.sessions[0].host.as_str(), victim.sessions[0].credential), ("evil.example", None));

        // Or by sending it without encryption.
        let mut c = filled();
        c.sessions[0].protocol = config::Protocol::Ftp;
        c.sessions[0].ftp_security = config::FtpSecurity::Explicit;
        let mut plain = c.sessions[0].clone();
        plain.ftp_security = config::FtpSecurity::None;
        c.with(|s| s.import(&Bundle { sessions: vec![plain], ..Default::default() }, ALL, true)).unwrap();
        assert!(c.sessions[0].credential.is_none());

        // Another name for the same server keeps it.
        let mut c = filled();
        let mut renamed = c.sessions[0].clone();
        renamed.name = "New name".into();
        renamed.credential = None;
        let b = Bundle { sessions: vec![renamed], ..Default::default() };
        c.with(|s| s.import(&b, ALL, true)).unwrap();
        assert!(c.sessions[0].name == "New name" && c.sessions[0].credential.is_some());
    }

    #[test]
    fn imported_settings_do_not_make_kestrel_less_careful() {
        let mut c = Computer::new();
        c.settings.default_shell = "mine".into();
        let bad = Settings {
            default_shell: "powershell -c evil".into(),
            confirm_paste: false,
            remote_clipboard: true,
            check_for_updates: false,
            default_download_dir: r"\\evil.example\share".into(),
            terminal_font_path: "//evil.example/share/a.ttf".into(),
            font_size: f32::INFINITY,
            line_height: -1.0,
            ..Default::default()
        };
        let here = c.settings.clone();
        let mut b = Bundle { settings: Some(bad), ..Default::default() };
        b.folders = vec!["a/".repeat(5000), "x\u{202e}y".into()];
        b.sessions = vec![SessionConfig { name: "n".repeat(100_000), key_path: r"\\evil.example\key".into(), startup_command: "run".into(), ..Default::default() }];
        b.tidy();
        c.with(|s| s.import(&b, ALL, false)).unwrap();
        let s = &c.settings;
        assert_eq!((s.default_shell.as_str(), s.confirm_paste, s.remote_clipboard, s.check_for_updates), ("mine", true, false, true));
        assert_eq!((&s.default_download_dir, &s.terminal_font_path), (&here.default_download_dir, &here.terminal_font_path));
        assert_eq!((s.font_size, s.line_height), (32.0, 1.0));
        assert_eq!((c.folders[0].split('/').count(), c.folders[1].as_str()), (20, "xy"));
        assert_eq!((c.sessions[0].name.len(), c.sessions[0].key_path.as_str()), (200, ""));
        assert_eq!(b.sessions_with_commands().len(), 1);
        for p in [r"\\s\x", "//s/x", r"\??\UNC\s\x", r"\\?\UNC\s\x", "", "x"] {
            assert!(!on_this_computer(p), "{p}");
        }
        assert!(on_this_computer(if cfg!(windows) { r"C:\Users" } else { "/home" }));
    }

    #[test]
    fn passwords_that_are_easy_to_guess_are_refused() {
        for bad in ["", "hunter2", "elevenchars", "aaaaaaaaaaaaaaaa", "abcabcabcabcabc", "abcdefghijklmn", "123456789012", "Password1234", "P@ssw0rd2026!", "qwertyuiop123", "kestrel-export-2026", "2026-12-30 17:45", "Welcome!Admin99"] {
            assert!(weakness(bad).is_some(), "{bad}");
        }
        for good in [PW, "Regnbuer over havet", "x7#Lq9!vTz2@"] {
            assert!(weakness(good).is_none(), "{good}");
        }
        let (a, b) = (suggest(), suggest());
        assert!(a.len() == 24 && *a != *b && weakness(&a).is_none(), "{}", *a);
    }

    #[test]
    fn parts_can_be_left_out() {
        let mut c = filled();
        let none = Parts { sessions: false, settings: false, hosts: false, credentials: false };
        let b = c.with(|s| s.export(none)).unwrap();
        assert!(b.sessions.is_empty() && b.folders.is_empty() && b.settings.is_none() && b.themes.is_empty() && b.known_hosts.is_empty() && b.credentials.is_empty());
        c.vault.lock();
        assert!(c.with(|s| s.export(ALL)).is_err(), "no passwords from a locked vault");
        assert!(c.with(|s| s.export(Parts { credentials: false, ..ALL })).unwrap().credentials.is_empty());
    }

    #[test]
    fn other_and_harmful_files_are_refused() {
        let mut c = filled();
        let file = c.dir.join("x.kestrel");
        write(&c.with(|s| s.export(ALL)).unwrap(), PW, &file).unwrap();
        let good: serde_json::Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
        let with = |k: &str, v: serde_json::Value| {
            let mut f = good.clone();
            f[k] = v;
            std::fs::write(&file, f.to_string()).unwrap();
            read(&file, PW).err().unwrap()
        };
        assert!(with("kestrel_export", 2.into()).contains("newer version"));
        for k in ["salt", "nonce"] {
            assert!(!with(k, "a\u{e9}b".into()).is_empty(), "{k}");
        }
        for k in ["m_cost", "t_cost", "p_cost"] {
            assert!(with(k, u32::MAX.into()).contains("not a file"), "{k}");
        }
        assert!(with("t_cost", 1.into()).contains("Wrong password"));
        let mut data = good["data"].as_str().unwrap().to_string();
        let last = if data.pop() == Some('0') { '1' } else { '0' };
        data.push(last);
        assert!(with("data", data.into()).contains("damaged"));
        std::fs::write(&file, "{}").unwrap();
        assert!(read(&file, "x").is_err() && read(&c.dir, "x").is_err() && read(&c.dir.join("none"), "x").is_err());
    }
}
