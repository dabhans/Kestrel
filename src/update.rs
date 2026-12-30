//! Updates from the releases page. An installed Kestrel downloads the new setup program,
//! checks it and lets it replace the files after the window is closed. A copy that was only
//! extracted from the zip file gets a link to the page instead.

use crate::theme::Theme;
use crate::ui_kit;
use crate::update_file::{self, Update, Version, setup_name};
use egui::RichText;
use egui_material_icons::icons::*;
use parking_lot::Mutex;
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

const RELEASES: &str = "https://github.com/dabhans/Kestrel/releases";
/// Updates have to be signed with the other half of this key.
const KEY: &str = "a4be23b7f5c69f5202e5f387c5b85892f5f37d537b8e88d12d867cdd37397f94";
const FILE: &str = "kestrel-update.txt";
const FOLDER: &str = "kestrel-update-";

#[derive(Clone, Debug, PartialEq)]
pub enum State {
    Idle,
    Checking,
    UpToDate,
    Available(Update),
    Downloading(Update, f32),
    Ready(Update, PathBuf),
    /// With the update if that is known, to try the download again.
    Failed(Option<Update>, String),
}

#[derive(Clone)]
pub struct Updater {
    state: Arc<Mutex<State>>,
    /// The setup program to start once the window is closed.
    install: Arc<Mutex<Option<PathBuf>>>,
    base: String,
    key: String,
    current: Version,
}

impl Updater {
    pub fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(State::Idle)),
            install: Default::default(),
            base: RELEASES.into(),
            key: KEY.into(),
            current: Version::parse(env!("CARGO_PKG_VERSION")).expect("a plain version"),
        }
    }

    pub fn state(&self) -> State {
        self.state.lock().clone()
    }

    /// Whether there is something for the user to do.
    pub fn waiting(&self) -> bool {
        matches!(*self.state.lock(), State::Available(_) | State::Ready(..))
    }

    /// Look for a new version, after `delay`.
    pub fn check(&self, ctx: &egui::Context, delay: Duration) {
        let (me, ctx) = (self.clone(), ctx.clone());
        std::thread::spawn(move || {
            std::thread::sleep(delay);
            {
                let mut s = me.state.lock();
                if matches!(*s, State::Checking | State::Downloading(..) | State::Ready(..)) {
                    return;
                }
                *s = State::Checking;
            }
            ctx.request_repaint();
            let new = match me.find() {
                Ok(Some(u)) => State::Available(u),
                Ok(None) => State::UpToDate,
                Err(e) => State::Failed(None, e),
            };
            *me.state.lock() = new;
            ctx.request_repaint();
        });
    }

    fn find(&self) -> Result<Option<Update>, String> {
        let mut text = String::new();
        let mut body = get(&format!("{}/latest/download/{FILE}", self.base), Duration::from_secs(30))?;
        body.as_reader().take(4096).read_to_string(&mut text).map_err(|_| INTERRUPTED)?;
        let u = update_file::read(&text, &self.key).ok_or("The update information is not signed by the makers of Kestrel, so it was not used.")?;
        Ok((u.version > self.current).then_some(u))
    }

    pub fn download(&self, ctx: &egui::Context) {
        let update = {
            let mut s = self.state.lock();
            let (State::Available(u) | State::Failed(Some(u), _)) = &*s else { return };
            let u = u.clone();
            *s = State::Downloading(u.clone(), 0.0);
            u
        };
        let (me, ctx) = (self.clone(), ctx.clone());
        std::thread::spawn(move || {
            let res = me.fetch(&update, |done| {
                *me.state.lock() = State::Downloading(update.clone(), done);
                ctx.request_repaint();
            });
            *me.state.lock() = match res {
                Ok(path) => State::Ready(update, path),
                Err(e) => State::Failed(Some(update), e),
            };
            ctx.request_repaint();
        });
    }

    fn fetch(&self, u: &Update, mut progress: impl FnMut(f32)) -> Result<PathBuf, String> {
        let unsaved = |e: std::io::Error| format!("Could not save the update: {e}");
        remove_old_downloads();
        let mut body = get(&format!("{}/download/v{}/{}", self.base, u.version, setup_name(u.version)), Duration::from_secs(3600))?;
        // A new folder: Windows also loads libraries from next to a program that is started.
        let dir = std::env::temp_dir().join(format!("{FOLDER}{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).map_err(unsaved)?;
        let path = dir.join(setup_name(u.version));
        let res = (|| {
            let mut file = std::fs::File::create_new(&path).map_err(unsaved)?;
            // One byte more than expected shows that it is not the right file.
            let mut from = body.as_reader().take(u.size + 1);
            let mut buf = vec![0; 64 << 10];
            let mut done = 0;
            loop {
                let n = from.read(&mut buf).map_err(|_| INTERRUPTED)?;
                if n == 0 {
                    break;
                }
                file.write_all(&buf[..n]).map_err(unsaved)?;
                done += n as u64;
                progress(done as f32 / u.size.max(1) as f32);
            }
            file.sync_all().map_err(unsaved)?;
            drop(file);
            intact(&path, u).then_some(()).ok_or("The downloaded file is not the right one, so it was deleted. Try again later.".to_string())
        })();
        if res.is_err() {
            let _ = std::fs::remove_dir_all(&dir);
        }
        res.map(|_| path)
    }

    /// Have the update installed once the window is closed.
    fn install_after_closing(&self) -> Result<(), String> {
        let State::Ready(u, path) = self.state() else { return Err("There is no update to install.".into()) };
        if !intact(&path, &u) {
            let e = "The downloaded file is gone or was changed. Download it again.".to_string();
            *self.state.lock() = State::Failed(Some(u), e.clone());
            return Err(e);
        }
        *self.install.lock() = Some(path);
        Ok(())
    }

    /// Called when the window is closed.
    pub fn start_install(&self) {
        let Some(setup) = self.install.lock().take() else { return };
        let Some(dir) = std::env::current_exe().ok().and_then(|e| Some(e.parent()?.to_path_buf())) else { return };
        if let Err(e) = installer(&setup, &dir).spawn() {
            rfd::MessageDialog::new()
                .set_level(rfd::MessageLevel::Error)
                .set_title("Kestrel")
                .set_description(format!("The update could not be installed: {e}"))
                .show();
        }
    }

    /// The part of the About window about updates. Returns true when Kestrel should close
    /// to install one. `lost` says what the user loses then.
    pub fn ui(&self, ui: &mut egui::Ui, t: &Theme, lost: Option<&str>) -> bool {
        let ctx = ui.ctx().clone();
        let muted = |s: &str| RichText::new(s).color(t.ui.text_muted.c32());
        let mut close = false;
        match self.state() {
            State::Idle => {
                if ui_kit::button(ui, t, ui_kit::Kind::Text, None, "Check for updates").clicked() {
                    self.check(&ctx, Duration::ZERO);
                }
            }
            State::Checking => {
                ui.label(muted("Checking for updates..."));
            }
            State::UpToDate => {
                ui.label(muted("This is the newest version."));
            }
            State::Available(u) => {
                ui.label(format!("Version {} is available.", u.version));
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    if installed() {
                        if ui_kit::filled(ui, t, Some(ICON_DOWNLOAD), "Download update").clicked() {
                            self.download(&ctx);
                        }
                        if ui_kit::text_button(ui, t, None, "What's new").clicked() {
                            let _ = open::that_detached(page(u.version));
                        }
                    } else if ui_kit::filled(ui, t, Some(ICON_OPEN_IN_NEW), "Open the download page").clicked() {
                        let _ = open::that_detached(page(u.version));
                    }
                });
            }
            State::Downloading(u, done) => {
                ui.label(format!("Downloading version {}...", u.version));
                ui.add_space(6.0);
                ui.add(egui::ProgressBar::new(done).desired_height(6.0).fill(t.ui.primary.c32()));
            }
            State::Ready(u, _) => {
                ui.label(format!("Version {} is ready to install.", u.version));
                if let Some(lost) = lost {
                    ui.label(RichText::new(lost).color(t.ui.warning.c32()));
                }
                let others = other_windows();
                if others {
                    ui.label(muted("Close the other Kestrel windows first."));
                    ctx.request_repaint_after(Duration::from_secs(1));
                }
                ui.add_space(6.0);
                let b = ui.add_enabled_ui(!others, |ui| ui_kit::filled(ui, t, Some(ICON_RESTART_ALT), "Restart and install")).inner;
                close = b.clicked() && self.install_after_closing().is_ok();
            }
            State::Failed(u, e) => {
                ui.label(RichText::new(e).color(t.ui.error.c32()));
                ui.add_space(6.0);
                if ui_kit::text_button(ui, t, None, "Try again").clicked() {
                    if u.is_some() { self.download(&ctx) } else { self.check(&ctx, Duration::ZERO) }
                }
            }
        }
        close
    }
}

const INTERRUPTED: &str = "The download was interrupted. Check the internet connection.";

fn page(v: Version) -> String {
    format!("{RELEASES}/tag/v{v}")
}

#[allow(deprecated)] // ring provider: no post-quantum key exchange needed for downloads
fn get(url: &str, limit: Duration) -> Result<ureq::Body, String> {
    let tls = ureq::tls::TlsConfig::builder().unversioned_rustls_crypto_provider(Arc::new(rustls::crypto::ring::default_provider())).build();
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .tls_config(tls)
        .https_only(!url.starts_with("http://127.0.0.1:"))
        .user_agent("Kestrel")
        .timeout_connect(Some(Duration::from_secs(20)))
        .timeout_global(Some(limit))
        .build()
        .into();
    match agent.get(url).call() {
        Ok(r) => Ok(r.into_body()),
        Err(ureq::Error::StatusCode(404)) => Err("No update has been published yet.".into()),
        Err(ureq::Error::StatusCode(code)) => Err(format!("The download page answered with error {code}. Try again later.")),
        Err(_) => Err("Could not reach the download page. Check the internet connection.".into()),
    }
}

fn intact(path: &Path, u: &Update) -> bool {
    std::fs::read(path).is_ok_and(|d| d.len() as u64 == u.size && Sha256::digest(&d)[..] == u.sha256)
}

fn remove_old_downloads() {
    for e in std::fs::read_dir(std::env::temp_dir()).into_iter().flatten().flatten() {
        let old = e.metadata().and_then(|m| m.modified()).is_ok_and(|t| t.elapsed().is_ok_and(|a| a > Duration::from_secs(24 * 3600)));
        if old && e.file_name().to_string_lossy().strip_prefix(FOLDER).is_some_and(|id| uuid::Uuid::parse_str(id).is_ok()) {
            let _ = std::fs::remove_dir_all(e.path());
        }
    }
}

/// The setup program waits until this Kestrel is closed, and starts the new one.
fn installer(setup: &Path, dir: &Path) -> std::process::Command {
    let mut c = std::process::Command::new(setup);
    c.args(["/SILENT", "/NORESTART", "/UPDATE"]).arg(format!("/DIR={}", dir.display()));
    c
}

/// Whether the setup program installed this copy: it leaves its uninstaller next to it.
fn installed() -> bool {
    cfg!(windows) && std::env::current_exe().is_ok_and(|e| e.with_file_name("unins000.exe").exists())
}

/// Let the setup program know that Kestrel is running, until this process ends.
pub fn announce() {
    #[cfg(windows)]
    unsafe {
        let name: Vec<u16> = "KestrelIsRunning\0".encode_utf16().collect();
        windows_sys::Win32::System::Threading::CreateMutexW(std::ptr::null(), 0, name.as_ptr());
    }
}

/// Whether this program is running more than once. Its file can't be replaced then.
#[cfg(windows)]
fn other_windows() -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::*;
    use windows_sys::Win32::System::Threading::*;
    let Ok(me) = std::env::current_exe() else { return false };
    let mut found = false;
    unsafe {
        let list = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if list == INVALID_HANDLE_VALUE {
            return false;
        }
        let mut p: PROCESSENTRY32W = std::mem::zeroed();
        p.dwSize = size_of::<PROCESSENTRY32W>() as u32;
        let mut more = Process32FirstW(list, &mut p);
        while more != 0 && !found {
            if p.th32ProcessID != std::process::id() {
                let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, p.th32ProcessID);
                if !h.is_null() {
                    let mut path = [0u16; 1024];
                    let mut len = path.len() as u32;
                    if QueryFullProcessImageNameW(h, 0, path.as_mut_ptr(), &mut len) != 0 {
                        found = String::from_utf16_lossy(&path[..len as usize]).eq_ignore_ascii_case(&me.to_string_lossy());
                    }
                    CloseHandle(h);
                }
            }
            more = Process32NextW(list, &mut p);
        }
        CloseHandle(list);
    }
    found
}

#[cfg(not(windows))]
fn other_windows() -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use data_encoding::{BASE64, HEXLOWER};
    use ed25519_dalek::{Signer, SigningKey};
    use std::collections::HashMap;
    use std::io::{BufRead, BufReader};

    fn key() -> SigningKey {
        SigningKey::from_bytes(&[7; 32])
    }

    fn signed(version: &str, setup: &[u8], key: &SigningKey) -> String {
        let c = update_file::Contents { version: version.into(), size: setup.len() as u64, sha256: HEXLOWER.encode(&Sha256::digest(setup)) };
        let c = serde_json::to_string(&c).unwrap();
        format!("{}\n{c}", BASE64.encode(&key.sign(&[update_file::PURPOSE, c.as_bytes()].concat()).to_bytes()))
    }

    /// A releases page with these files, and an updater of version 1.2.3 that uses it.
    fn page_with(files: &[(&str, &[u8])]) -> Updater {
        let files: HashMap<String, Vec<u8>> = files.iter().map(|(k, v)| (k.to_string(), v.to_vec())).collect();
        let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", server.local_addr().unwrap());
        std::thread::spawn(move || {
            for mut c in server.incoming().flatten() {
                let mut lines = BufReader::new(c.try_clone().unwrap()).lines().map_while(Result::ok);
                let path = lines.next().and_then(|l| l.split(' ').nth(1).map(String::from)).unwrap_or_default();
                lines.take_while(|l| !l.is_empty()).for_each(drop);
                let (status, body) = files.get(&path).map_or(("404 Not Found", &[][..]), |b| ("200 OK", b));
                let _ = write!(c, "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
                let _ = c.write_all(body);
            }
        });
        Updater { base, key: HEXLOWER.encode(key().verifying_key().as_bytes()), current: Version::parse("1.2.3").unwrap(), ..Updater::new() }
    }

    const LATEST: &str = "/latest/download/kestrel-update.txt";
    const SETUP: &str = "/download/v1.3.0/kestrel-1.3.0-setup.exe";

    #[test]
    fn only_plain_versions_count() {
        let v = |s| Version::parse(s);
        assert!(v("0.10.0") > v("0.9.9") && v("1.0.0") > v("0.99.99"));
        for bad in ["", "1.2", "1.2.3.4", "v1.2.3", "1.2.3-beta", "1.2.+3", "1..3", "1.2.99999999999", "1.2.3/../x"] {
            assert_eq!(v(bad), None, "{bad}");
        }
    }

    #[test]
    fn the_built_in_key_is_usable() {
        let k: [u8; 32] = HEXLOWER.decode(KEY.as_bytes()).unwrap().try_into().unwrap();
        assert!(ed25519_dalek::VerifyingKey::from_bytes(&k).is_ok_and(|k| !k.is_weak()));
    }

    #[test]
    fn an_update_is_found_and_downloaded() {
        let setup = vec![1u8; 200_000];
        let up = page_with(&[(LATEST, signed("1.3.0", &setup, &key()).as_bytes()), (SETUP, &setup)]);
        let u = up.find().unwrap().expect("newer");
        let mut last = 0.0;
        let path = up.fetch(&u, |p| last = p).unwrap();
        assert_eq!((last, std::fs::read(&path).unwrap() == setup), (1.0, true));

        // Changed on the disk after it was checked.
        *up.state.lock() = State::Ready(u, path.clone());
        up.install_after_closing().unwrap();
        assert_eq!(up.install.lock().take(), Some(path.clone()));
        std::fs::write(&path, b"other").unwrap();
        assert!(up.install_after_closing().is_err() && up.install.lock().is_none());
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn the_same_or_an_older_version_is_no_update() {
        for v in ["1.2.3", "1.2.2", "0.9.9"] {
            assert_eq!(page_with(&[(LATEST, signed(v, b"x", &key()).as_bytes())]).find(), Ok(None), "{v}");
        }
        assert!(page_with(&[]).find().is_err());
    }

    #[test]
    fn only_signed_updates_are_used() {
        let good = signed("1.3.0", b"setup", &key());
        let other = signed("1.3.0", b"setup", &SigningKey::from_bytes(&[8; 32]));
        let unsigned = good.split_once('\n').unwrap().1.to_string();
        let changed = good.replace("1.3.0", "1.4.0");
        for bad in [other, unsigned.clone(), format!("\n{unsigned}"), changed, String::new()] {
            assert!(page_with(&[(LATEST, bad.as_bytes())]).find().is_err(), "{bad}");
        }
        // The right information, but another program behind it.
        for bad in [&b"SETUP"[..], b"set", b"setup and more"] {
            let up = page_with(&[(LATEST, good.as_bytes()), (SETUP, bad)]);
            let u = up.find().unwrap().unwrap();
            assert!(up.fetch(&u, |_| {}).is_err());
        }
    }

    #[test]
    #[ignore = "only a second copy to find"]
    fn a_second_copy() {
        std::thread::sleep(Duration::from_secs(30));
    }

    #[cfg(windows)]
    #[test]
    fn a_second_copy_is_noticed() {
        let me = std::env::current_exe().unwrap();
        let mut other = std::process::Command::new(me).args(["--ignored", "--exact", "update::tests::a_second_copy"]).stdout(std::process::Stdio::null()).spawn().unwrap();
        let found = other_windows();
        let _ = other.kill();
        let _ = other.wait();
        assert!(found);
    }
}
