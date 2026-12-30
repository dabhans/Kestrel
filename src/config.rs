//! Persistent configuration: settings, saved sessions and user themes.
//! Everything lives as JSON under the platform config directory
//! (e.g. %APPDATA%\Kestrel on Windows, ~/.config/kestrel on Linux).

use crate::theme::{builtin_themes, Theme};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use uuid::Uuid;

/// Where settings, sessions and the vault live. `KESTREL_CONFIG_DIR` overrides the
/// default (portable installs, separate profiles).
pub fn config_dir() -> PathBuf {
    if let Some(d) = custom_config_dir() {
        let _ = std::fs::create_dir_all(&d);
        return d;
    }
    let base = dirs::config_dir().unwrap_or_else(|| PathBuf::from("."));
    let dir = if cfg!(windows) || cfg!(target_os = "macos") {
        base.join("Kestrel")
    } else {
        base.join("kestrel")
    };
    let _ = create_private_dir(&dir);
    dir
}

/// Create a folder that only this user can open. On Windows, folders in the user's
/// profile already are.
pub fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if std::fs::metadata(dir)?.permissions().mode() & 0o077 != 0 {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
        }
    }
    Ok(())
}

/// Create a new file that only this user can read.
pub fn create_private_file(path: &Path) -> std::io::Result<std::fs::File> {
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    // Left behind by a crash.
    let _ = std::fs::remove_file(path);
    o.open(path)
}

/// Replace a file in one step, so a crash never leaves half of it behind and
/// another window never reads half of it.
pub fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let tmp = path.with_extension(format!("{}.tmp", std::process::id()));
    let r = create_private_file(&tmp).and_then(|mut f| f.write_all(bytes).and_then(|_| f.sync_all())).and_then(|_| std::fs::rename(&tmp, path));
    if r.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    r
}

/// Keep other Kestrel windows from replacing `path` until the result is dropped. They
/// hold it for a moment only, so after a while it is better to go on without.
pub fn lock_file(path: &Path) -> Option<std::fs::File> {
    let f = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(path.with_extension("lock")).ok()?;
    for _ in 0..100 {
        if f.try_lock().is_ok() {
            return Some(f);
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    None
}

/// The config folder from `KESTREL_CONFIG_DIR`, if set.
pub fn custom_config_dir() -> Option<PathBuf> {
    std::env::var_os("KESTREL_CONFIG_DIR").filter(|v| !v.is_empty()).map(PathBuf::from)
}

pub fn themes_dir() -> PathBuf {
    let d = config_dir().join("themes");
    let _ = std::fs::create_dir_all(&d);
    d
}

pub fn known_hosts_path() -> PathBuf {
    config_dir().join("known_hosts")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Protocol {
    Ssh,
    Sftp,
    Ftp,
    Telnet,
    Serial,
    Local,
}

impl Protocol {
    pub const ALL: [Protocol; 6] = [
        Protocol::Ssh,
        Protocol::Sftp,
        Protocol::Ftp,
        Protocol::Telnet,
        Protocol::Serial,
        Protocol::Local,
    ];
    pub fn label(self) -> &'static str {
        match self {
            Protocol::Ssh => "SSH",
            Protocol::Sftp => "SFTP",
            Protocol::Ftp => "FTP",
            Protocol::Telnet => "Telnet",
            Protocol::Serial => "Serial",
            Protocol::Local => "Local shell",
        }
    }
    pub fn default_port(self) -> u16 {
        match self {
            Protocol::Ssh | Protocol::Sftp => 22,
            Protocol::Ftp => 21,
            Protocol::Telnet => 23,
            _ => 0,
        }
    }
    pub fn has_terminal(self) -> bool {
        !matches!(self, Protocol::Sftp | Protocol::Ftp)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum FtpSecurity {
    None,
    Explicit,
    Implicit,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Parity {
    None,
    Odd,
    Even,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum FlowControl {
    None,
    Software,
    Hardware,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct SessionConfig {
    pub id: Uuid,
    pub name: String,
    pub folder: String,
    pub protocol: Protocol,
    pub host: String,
    pub port: u16,
    pub username: String,
    /// Path to a private key (SSH/SFTP). Empty = try default keys.
    pub key_path: String,
    /// Linked vault credential (username, password and/or key).
    pub credential: Option<Uuid>,
    // SSH
    /// Also offer older, weaker algorithms, for servers that support nothing newer.
    pub legacy_algorithms: bool,
    pub keepalive_secs: u32,
    pub term_type: String,
    pub startup_command: String,
    /// The user hid the file browser next to the terminal.
    pub hide_browser: bool,
    // FTP
    pub ftp_security: FtpSecurity,
    pub ftp_passive: bool,
    // Serial
    pub serial_port: String,
    pub baud_rate: u32,
    pub data_bits: u8,
    pub parity: Parity,
    pub stop_bits: u8,
    pub flow_control: FlowControl,
    pub local_echo: bool,
    // Local shell
    pub shell: String,
    pub notes: String,
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            id: Uuid::new_v4(),
            name: String::new(),
            folder: String::new(),
            protocol: Protocol::Ssh,
            host: String::new(),
            port: 22,
            username: String::new(),
            key_path: String::new(),
            credential: None,
            legacy_algorithms: false,
            keepalive_secs: 30,
            term_type: "xterm-256color".into(),
            startup_command: String::new(),
            hide_browser: false,
            ftp_security: FtpSecurity::None,
            ftp_passive: true,
            serial_port: String::new(),
            baud_rate: 115200,
            data_bits: 8,
            parity: Parity::None,
            stop_bits: 1,
            flow_control: FlowControl::None,
            local_echo: false,
            shell: String::new(),
            notes: String::new(),
        }
    }
}

impl SessionConfig {
    /// Whether a login for one session is also right for the other.
    pub fn same_server(&self, b: &Self) -> bool {
        let ssh = |p| matches!(p, Protocol::Ssh | Protocol::Sftp);
        (self.protocol == b.protocol || ssh(self.protocol) && ssh(b.protocol)) && self.host.trim().eq_ignore_ascii_case(b.host.trim()) && self.port == b.port
    }

    /// A session the user is about to create. Unlike `default`, which also fills in
    /// what older session files lack, FTP starts out encrypted.
    pub fn blank() -> Self {
        Self { ftp_security: FtpSecurity::Explicit, ..Self::default() }
    }

    pub fn display_name(&self) -> String {
        if !self.name.trim().is_empty() {
            return self.name.clone();
        }
        match self.protocol {
            Protocol::Serial => format!("{} @ {}", self.serial_port, self.baud_rate),
            Protocol::Local => "Local shell".into(),
            _ if self.username.is_empty() => self.host.clone(),
            _ => format!("{}@{}", self.username, self.host),
        }
    }

    pub fn subtitle(&self) -> String {
        match self.protocol {
            Protocol::Serial => format!("Serial  {}  {} baud", self.serial_port, self.baud_rate),
            Protocol::Local => {
                format!("Local  {}", if self.shell.is_empty() { "default shell" } else { &self.shell })
            }
            p => format!("{}  {}:{}", p.label(), self.host, self.port),
        }
    }

    /// Parse "user@host:port" quick-connect strings. A password ("user:password@host")
    /// is dropped: it would otherwise be shown and saved as part of the user name.
    pub fn from_quick(s: &str) -> Option<Self> {
        let s = s.trim();
        if s.is_empty() {
            return None;
        }
        let (proto, rest) = match s.split_once("://") {
            Some((p, r)) => (
                match p.to_ascii_lowercase().as_str() {
                    "ssh" => Protocol::Ssh,
                    "sftp" => Protocol::Sftp,
                    "ftp" => Protocol::Ftp,
                    "telnet" => Protocol::Telnet,
                    _ => return None,
                },
                r,
            ),
            None => (Protocol::Ssh, s),
        };
        let (user, hostport) = match rest.rsplit_once('@') {
            Some((u, h)) => (u.split(':').next().unwrap_or(u).to_string(), h),
            None => (String::new(), rest),
        };
        let (host, port) = match hostport.rsplit_once(':') {
            Some((h, p)) if !h.contains(':') || h.starts_with('[') => {
                (h.trim_matches(['[', ']']).to_string(), p.parse().ok()?)
            }
            _ => (hostport.to_string(), proto.default_port()),
        };
        if host.is_empty() {
            return None;
        }
        Some(SessionConfig { protocol: proto, host, port, username: user, ..Self::blank() })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CursorShape {
    Block,
    Beam,
    Underline,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum BrowserSide {
    Left,
    Right,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub theme: String,
    pub ui_scale: f32,
    pub font_size: f32,
    pub line_height: f32,
    /// Optional path to a TTF/OTF monospace font for the terminal.
    pub terminal_font_path: String,
    pub scrollback_lines: usize,
    pub cursor_shape: CursorShape,
    pub cursor_blink: bool,
    pub bold_is_bright: bool,
    /// Color states, errors, addresses and interface names in plain remote output.
    pub highlight_output: bool,
    /// Stored under a new key: it used to be off by default, and settings files
    /// saved back then would otherwise keep it off.
    #[serde(rename = "copy_marked_text")]
    pub copy_on_select: bool,
    /// Programs in a session may put text on this computer's clipboard (OSC 52).
    pub remote_clipboard: bool,
    /// Ask before pasting text that would run as commands right away.
    pub confirm_paste: bool,
    pub right_click_paste: bool,
    /// Ctrl+V pastes; Ctrl+Shift+V always pastes.
    pub ctrl_v_paste: bool,
    pub backspace_sends_delete: bool,
    pub confirm_close_connected: bool,
    /// Look for a new version when Kestrel starts.
    pub check_for_updates: bool,
    pub terminal_padding: f32,
    pub show_sidebar: bool,
    pub show_toolbar: bool,
    pub show_status_bar: bool,
    pub sidebar_width: f32,
    pub browser_side: BrowserSide,
    /// No longer used: the file browser sizes itself to its content.
    /// Kept so existing settings files still load.
    pub browser_width: f32,
    pub show_hidden_files: bool,
    pub monitor_interval_secs: u32,
    pub default_shell: String,
    pub default_download_dir: String,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            theme: "Classic".into(),
            ui_scale: 1.0,
            font_size: 14.0,
            line_height: 1.15,
            terminal_font_path: String::new(),
            scrollback_lines: 10_000,
            cursor_shape: CursorShape::Block,
            cursor_blink: true,
            bold_is_bright: true,
            highlight_output: true,
            copy_on_select: true,
            remote_clipboard: false,
            confirm_paste: true,
            right_click_paste: true,
            ctrl_v_paste: true,
            backspace_sends_delete: true,
            confirm_close_connected: true,
            check_for_updates: true,
            terminal_padding: 4.0,
            show_sidebar: true,
            show_toolbar: true,
            show_status_bar: true,
            sidebar_width: 250.0,
            browser_side: BrowserSide::Left,
            browser_width: 300.0,
            show_hidden_files: false,
            monitor_interval_secs: 2,
            default_shell: String::new(),
            default_download_dir: dirs::download_dir()
                .map(|p| p.display().to_string())
                .unwrap_or_default(),
        }
    }
}

fn load_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Option<T> {
    let data = std::fs::read(path).ok()?;
    match serde_json::from_slice(&data) {
        Ok(v) => Some(v),
        Err(e) => {
            eprintln!("Failed to parse {}: {e}", path.display());
            None
        }
    }
}

fn save_json<T: Serialize + ?Sized>(path: &Path, v: &T) {
    if let Err(e) = serde_json::to_vec_pretty(v).map_err(std::io::Error::from).and_then(|s| write_private(path, &s)) {
        eprintln!("Failed to save {}: {e}", path.display());
    }
}

/// What this window knows to be in the files. Several Kestrel windows can be open, so
/// saving only writes what changed here and keeps what the others changed.
pub struct Saved {
    dir: PathBuf,
    sessions: Vec<SessionConfig>,
    /// "/"-separated paths. Folders that hold sessions are also derived from the
    /// sessions; this list keeps empty folders and their order.
    folders: Vec<String>,
    settings: Settings,
}

impl Saved {
    pub fn load() -> (Self, Vec<SessionConfig>, Vec<String>, Settings) {
        Self::load_from(config_dir())
    }

    fn load_from(dir: PathBuf) -> (Self, Vec<SessionConfig>, Vec<String>, Settings) {
        let sessions: Vec<SessionConfig> = load_json(&dir.join("sessions.json")).unwrap_or_default();
        let folders: Vec<String> = load_json(&dir.join("folders.json")).unwrap_or_default();
        let settings: Settings = load_json(&dir.join("settings.json")).unwrap_or_default();
        (Self { dir, sessions: sessions.clone(), folders: folders.clone(), settings: settings.clone() }, sessions, folders, settings)
    }

    pub fn save_sessions(&mut self, mine: &mut Vec<SessionConfig>) {
        merge_file(&self.dir.join("sessions.json"), &mut self.sessions, mine, |s| s.id);
    }

    pub fn save_folders(&mut self, mine: &mut Vec<String>) {
        merge_file(&self.dir.join("folders.json"), &mut self.folders, mine, |f| f.clone());
    }

    /// Changes from other windows stay in the file, but do not take effect here.
    pub fn save_settings(&mut self, mine: &Settings) {
        let path = self.dir.join("settings.json");
        let _only = lock_file(&path);
        let (Ok(mut new), Ok(old)) = (serde_json::to_value(mine), serde_json::to_value(&self.settings)) else { return };
        if let (Some(serde_json::Value::Object(disk)), Some(new)) = (load_json(&path), new.as_object_mut()) {
            for (k, v) in disk {
                if new.get(&k) == old.get(&k) {
                    new.insert(k, v);
                }
            }
        } else {
            set_damaged_aside(&path);
        }
        save_json(&path, &new);
        self.settings = mine.clone();
    }
}

/// Save `mine`, together with what another window changed in the file since `base`.
/// Afterwards both are what the file contains.
fn merge_file<T, K>(path: &Path, base: &mut Vec<T>, mine: &mut Vec<T>, key: impl Fn(&T) -> K)
where
    T: Clone + PartialEq + Serialize + for<'de> Deserialize<'de>,
    K: PartialEq,
{
    let _only = lock_file(path);
    match load_json::<Vec<T>>(path) {
        Some(disk) if disk != *base => *mine = merge(base, mine, disk, key),
        Some(_) => {}
        None => set_damaged_aside(path),
    }
    save_json(path, mine.as_slice());
    base.clone_from(mine);
}

fn merge<T: Clone + PartialEq, K: PartialEq>(base: &[T], mine: &[T], disk: Vec<T>, key: impl Fn(&T) -> K) -> Vec<T> {
    fn find<'a, T, K: PartialEq>(list: &'a [T], k: &K, key: &impl Fn(&T) -> K) -> Option<&'a T> {
        list.iter().find(|x| key(x) == *k)
    }
    let mut out = Vec::new();
    for d in &disk {
        let k = key(d);
        match (find(base, &k, &key), find(mine, &k, &key)) {
            // Deleted here.
            (Some(_), None) => {}
            (b, Some(m)) if b != Some(m) => out.push(m.clone()),
            _ => out.push(d.clone()),
        }
    }
    // New here, or changed here and deleted in the other window.
    for m in mine {
        let k = key(m);
        if find(&disk, &k, &key).is_none() && find(base, &k, &key) != Some(m) {
            out.push(m.clone());
        }
    }
    out
}

/// Keep a file that cannot be read, so that it can still be repaired.
fn set_damaged_aside(path: &Path) {
    if std::fs::read(path).is_ok_and(|b| !b.is_empty()) {
        let secs = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
        let _ = std::fs::rename(path, path.with_extension(format!("damaged-{secs}.json")));
    }
}

/// Largest font file that is loaded. Even fonts with all Chinese characters are smaller.
const MAX_FONT: u64 = 64 * 1024 * 1024;

/// Read a font file, after checking that it is one: a damaged font would end Kestrel
/// each time it starts.
pub fn read_font(path: &Path) -> Result<Vec<u8>, String> {
    use skrifa::MetadataProvider;
    let meta = std::fs::metadata(path).map_err(|e| e.to_string())?;
    if !meta.is_file() || meta.len() > MAX_FONT {
        return Err("This is not a font file that Kestrel can use.".into());
    }
    let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
    let font = skrifa::FontRef::from_index(&bytes, 0).map_err(|e| format!("This is not a font file that Kestrel can use ({e})."))?;
    let m = font.metrics(skrifa::instance::Size::unscaled(), skrifa::instance::LocationRef::default());
    if m.units_per_em == 0 || !m.ascent.is_finite() || font.charmap().map('M').is_none() {
        return Err("This font has no letters that Kestrel can use.".into());
    }
    Ok(bytes)
}

fn theme_file_name(name: &str) -> String {
    let safe: String = name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
        .collect();
    format!("{safe}.json")
}

/// Built-in themes followed by user themes from the themes directory.
/// A user theme with the same name as a built-in one overrides it.
pub fn load_themes() -> Vec<Theme> {
    let mut themes = builtin_themes();
    if let Ok(rd) = std::fs::read_dir(themes_dir()) {
        let mut user: Vec<Theme> = rd
            .flatten()
            .filter(|e| e.path().extension().is_some_and(|x| x == "json"))
            .filter_map(|e| load_json::<Theme>(&e.path()))
            .collect();
        user.sort_by(|a, b| a.name.cmp(&b.name));
        for mut t in user {
            t.builtin = false;
            if let Some(existing) = themes.iter_mut().find(|x| x.name == t.name) {
                *existing = t;
            } else {
                themes.push(t);
            }
        }
    }
    themes
}

pub fn save_theme(t: &Theme) {
    let mut t = t.clone();
    t.builtin = false;
    save_json(&themes_dir().join(theme_file_name(&t.name)), &t);
}

pub fn delete_theme(name: &str) {
    let _ = std::fs::remove_file(themes_dir().join(theme_file_name(name)));
}

pub fn export_theme(t: &Theme, path: &std::path::Path) -> std::io::Result<()> {
    let mut t = t.clone();
    t.builtin = false;
    std::fs::write(path, serde_json::to_vec_pretty(&t)?)
}

pub fn import_theme(path: &std::path::Path) -> Result<Theme, String> {
    if std::fs::metadata(path).map_err(|e| e.to_string())?.len() > 1024 * 1024 {
        return Err("the file is too large for a theme".into());
    }
    let data = std::fs::read(path).map_err(|e| e.to_string())?;
    let mut t: Theme = serde_json::from_slice(&data).map_err(|e| e.to_string())?;
    clean_theme_name(&mut t);
    Ok(t)
}

/// The name of a theme from elsewhere becomes a file name and has to fit in the settings.
pub fn clean_theme_name(t: &mut Theme) {
    t.name = t.name.chars().filter(|c| !crate::fs::is_hidden(*c)).take(60).collect::<String>().trim().to_string();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quick_connect_parsing() {
        let s = SessionConfig::from_quick("root@10.0.0.5:2200").unwrap();
        assert_eq!((s.protocol, s.username.as_str(), s.host.as_str(), s.port), (Protocol::Ssh, "root", "10.0.0.5", 2200));
        let s = SessionConfig::from_quick("example.org").unwrap();
        assert_eq!((s.host.as_str(), s.port), ("example.org", 22));
        let s = SessionConfig::from_quick("telnet://router").unwrap();
        assert_eq!((s.protocol, s.port), (Protocol::Telnet, 23));
        let s = SessionConfig::from_quick("ftp://user@files.local:2121").unwrap();
        assert_eq!((s.protocol, s.username.as_str(), s.port), (Protocol::Ftp, "user", 2121));
        assert_eq!(s.ftp_security, FtpSecurity::Explicit, "encrypted like other new sessions");
        let s = SessionConfig::from_quick("operator:p@ss:word@srv:2200").unwrap();
        assert_eq!((s.username.as_str(), s.host.as_str(), s.port), ("operator", "srv", 2200), "no password is kept");
        assert!(!serde_json::to_string(&s).unwrap().contains("word"));
        assert!(SessionConfig::from_quick("").is_none());
        assert!(SessionConfig::from_quick("gopher://x").is_none());
    }

    #[test]
    fn new_ftp_sessions_are_encrypted_and_saved_ones_stay_the_same() {
        assert_eq!(SessionConfig::blank().ftp_security, FtpSecurity::Explicit);
        let old: SessionConfig = serde_json::from_str(r#"{"protocol":"Ftp","host":"x"}"#).unwrap();
        assert_eq!(old.ftp_security, FtpSecurity::None);
    }

    #[test]
    fn two_windows_keep_each_others_changes() {
        let dir = std::env::temp_dir().join(format!("kestrel-test-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let named = |n: &str| SessionConfig { name: n.into(), ..Default::default() };
        let names = |l: &[SessionConfig]| l.iter().map(|s| s.name.clone()).collect::<Vec<_>>();
        let (mut a, mut list_a, ..) = Saved::load_from(dir.clone());
        list_a.extend([named("one"), named("two"), named("three")]);
        a.save_sessions(&mut list_a);

        let (mut b, mut list_b, _, mut set_b) = Saved::load_from(dir.clone());
        // Here one is renamed, one deleted and one added; there another is added and renamed.
        list_b[0].name = "ONE".into();
        list_b.remove(1);
        list_b.push(named("from b"));
        b.save_sessions(&mut list_b);
        list_a[2].name = "THREE".into();
        list_a.push(named("from a"));
        a.save_sessions(&mut list_a);
        assert_eq!(names(&list_a), ["ONE", "THREE", "from b", "from a"]);
        assert_eq!(names(&Saved::load_from(dir.clone()).1), names(&list_a));

        // Settings are kept one by one.
        let mut set_a = Settings::default();
        set_a.font_size = 20.0;
        a.save_settings(&set_a);
        set_b.confirm_paste = false;
        b.save_settings(&set_b);
        let s = Saved::load_from(dir.clone()).3;
        assert_eq!((s.font_size, s.confirm_paste), (20.0, false));

        // A damaged file is not lost.
        std::fs::write(dir.join("sessions.json"), "[ half").unwrap();
        a.save_sessions(&mut list_a);
        assert!(std::fs::read_dir(&dir).unwrap().flatten().any(|e| e.file_name().to_string_lossy().contains("damaged")));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn only_real_fonts_are_loaded() {
        let path = std::env::temp_dir().join(format!("kestrel-test-{}.ttf", Uuid::new_v4()));
        for bytes in [&b""[..], b"not a font", &[0, 1, 0, 0, 0, 9, 0, 0, 0, 0, 0, 0]] {
            std::fs::write(&path, bytes).unwrap();
            assert!(read_font(&path).is_err());
        }
        let fonts = egui::FontDefinitions::default();
        std::fs::write(&path, (*fonts.font_data["Hack"].font).as_ref()).unwrap();
        assert!(read_font(&path).is_ok());
        let _ = std::fs::remove_file(&path);
        assert!(read_font(&path).is_err() && read_font(&std::env::temp_dir()).is_err());
    }

    #[test]
    fn themes_roundtrip_json() {
        for t in crate::theme::builtin_themes() {
            let j = serde_json::to_string(&t).unwrap();
            let back: Theme = serde_json::from_str(&j).unwrap();
            assert_eq!(back, t);
        }
    }
}
