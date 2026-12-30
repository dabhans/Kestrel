//! Main application: title bar with tabs, session sidebar, content area,
//! dialogs, the credential vault and wiring of backends.

use crate::backend::{self, Start};
use crate::browser::{BrowserCtx, FileBrowser};
use crate::config::{self, BrowserSide, Protocol, SessionConfig, Settings};
use crate::fs::FsLink;
use crate::monitor::{self, MonitorData};
use crate::session::{Cancel, Input, Link, Prompt, PromptReply, Status, UiRequest};
use crate::session_editor::{EditorAction, SessionEditor, VaultView};
use crate::settings_ui::SettingsUi;
use crate::terminal::{self, Palette, TerminalView, TERM_FONT};
use crate::theme::Theme;
use crate::ui_kit::{self, semibold, Kind, WindowButton};
use crate::transfer::Setup;
use crate::transfer_ui::{TransferEvent, TransferUi};
use crate::update::Updater;
use crate::vault::{self, Credential, Secrets, Vault};
use crate::vault_ui::{VaultEvent, VaultUi};
use egui::{Align, Align2, Color32, FontId, Key, Layout, Modifiers, Rect, RichText, Sense, Stroke, UiBuilder, Vec2, ViewportCommand};
use egui_material_icons::icons::*;
use egui_material_icons::MaterialIcon;
use parking_lot::Mutex;
use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};
use tokio::sync::mpsc::{unbounded_channel, UnboundedSender};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

const TITLE_H: f32 = 30.0;
const MENU_H: f32 = 22.0;
const STATUS_H: f32 = 22.0;
const TAB_H: f32 = 26.0;
const ROW_H: f32 = 20.0;

pub struct Tab {
    id: u64,
    cfg: SessionConfig,
    status: Arc<Mutex<Status>>,
    input: Option<UnboundedSender<Input>>,
    term: Option<TerminalView>,
    browser: Option<FileBrowser>,
    monitor: Option<Arc<Mutex<MonitorData>>>,
    show_browser: bool,
    /// Ends a login that is still going on.
    cancel: Cancel,
}

impl Tab {
    fn status(&self) -> Status {
        self.status.lock().clone()
    }
    /// Names of edited files that are not on the server yet.
    fn unsaved(&self) -> String {
        self.browser.as_ref().map(|b| b.unsaved_edits().join(", ")).unwrap_or_default()
    }
    fn forget_secrets(&self) {
        if let Some(i) = &self.input {
            let _ = i.send(Input::ForgetSecrets);
        }
    }
    fn shutdown(&mut self) {
        self.cancel.cancel();
        if let Some(i) = self.input.take() {
            let _ = i.send(Input::Close);
        }
        // Dropping the browser stops its transfers and drops the command channel, which ends the worker.
        self.browser = None;
    }
}

struct PendingPrompt {
    p: Prompt,
    remember: bool,
    /// Reacts to the keyboard. Off until the user has stopped typing, so that keys
    /// meant for a terminal do not end up in a dialog that just appeared.
    ready: bool,
    /// When it appeared on screen.
    shown: Option<Instant>,
}

/// How long the keyboard must be quiet before a new prompt listens to it.
const PROMPT_QUIET: Duration = Duration::from_millis(500);

/// A typed password to save, for a session whose credential is used elsewhere too.
struct SharedSave {
    cfg: SessionConfig,
    username: String,
    password: Zeroizing<String>,
    /// Name and user name of the linked credential.
    name: String,
    old_username: String,
    /// Other sessions that use it.
    others: Vec<String>,
}

/// Work that waits for the vault to be unlocked.
enum AfterUnlock {
    Open(SessionConfig),
    Reconnect(u64),
    SaveCredential { cfg: SessionConfig, username: String, password: Zeroizing<String> },
    /// A session saved from the editor with a new vault password.
    EditorSave { cfg: SessionConfig, is_new: bool, username: String, password: Zeroizing<String>, connect: bool },
}

pub struct App {
    rt: tokio::runtime::Runtime,
    settings: Settings,
    saved: config::Saved,
    sessions: Vec<SessionConfig>,
    themes: Vec<Theme>,
    theme: Theme,
    palette: Palette,
    tabs: Vec<Tab>,
    active: usize,
    next_id: u64,
    req_tx: std::sync::mpsc::Sender<UiRequest>,
    req_rx: std::sync::mpsc::Receiver<UiRequest>,
    prompts: VecDeque<PendingPrompt>,
    editor: Option<SessionEditor>,
    settings_ui: SettingsUi,
    vault: Vault,
    vault_ui: VaultUi,
    /// Kestrel was opened with "unlock when Kestrel opens" on and is still locked.
    start_locked: bool,
    after_unlock: Vec<AfterUnlock>,
    /// The vault was unlocked when last looked at.
    vault_open: bool,
    /// Last mouse or keyboard input, and last keyboard input. The first one also by the
    /// clock, because on some systems the other time stands still while they sleep.
    last_input: Instant,
    last_input_clock: SystemTime,
    /// Events at the start of the next input that were already counted.
    counted: usize,
    last_key: Instant,
    pointer: Option<egui::Pos2>,
    shared_save: Option<SharedSave>,
    search: String,
    quick: String,
    confirm_close: Option<u64>,
    confirm_delete: Option<Uuid>,
    snack: Option<(String, f64)>,
    font_loaded: bool,
    /// Session selected in the session manager.
    selected: Option<Uuid>,
    /// Explicit folders ("/"-separated paths), including empty ones.
    folders: Vec<String>,
    folder_dialog: Option<FolderDialog>,
    confirm_folder_delete: Option<String>,
    show_about: bool,
    /// Where the close button of the window is, while the mouse is on it.
    close_hovered: Option<Rect>,
    updater: Updater,
    transfer: TransferUi,
    show_keys: bool,
    focus_host: bool,
}

enum FolderDialog {
    New { parent: String, name: String },
    Rename { path: String, name: String },
}

fn proto_icon(p: Protocol) -> MaterialIcon {
    match p {
        Protocol::Ssh => ICON_TERMINAL,
        Protocol::Sftp => ICON_FOLDER_SHARED,
        Protocol::Ftp => ICON_CLOUD_UPLOAD,
        Protocol::Telnet => ICON_LAN,
        Protocol::Serial => ICON_CABLE,
        Protocol::Local => ICON_COMPUTER,
    }
}

fn ic(i: MaterialIcon, text: &str) -> String {
    format!("{}  {text}", i.codepoint)
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() > max {
        s.chars().take(max - 1).collect::<String>() + "\u{2026}"
    } else {
        s.to_string()
    }
}

/// Right-aligned dialog actions: (accepted, cancelled).
fn dialog_actions(ui: &mut egui::Ui, t: &Theme, accept: &str, danger: bool) -> (bool, bool) {
    let (a, c) = dialog_buttons(ui, t, accept, danger, true);
    (a.clicked(), c)
}

/// The same with the button to accept, which may be off.
fn dialog_buttons(ui: &mut egui::Ui, t: &Theme, accept: &str, danger: bool, enabled: bool) -> (egui::Response, bool) {
    ui.add_space(16.0);
    ui.allocate_ui_with_layout(Vec2::new(ui.available_width(), 26.0), Layout::right_to_left(Align::Center), |ui| {
        let a = ui.add_enabled_ui(enabled, |ui| ui_kit::button(ui, t, if danger { Kind::Danger } else { Kind::Filled }, None, accept)).inner;
        (a, ui_kit::text_button(ui, t, None, "Cancel").clicked())
    })
    .inner
}

impl App {
    pub fn new(cc: &eframe::CreationContext<'_>, updater: Updater) -> Self {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .thread_name("kestrel-net")
            .build()
            .expect("tokio runtime");
        let (saved, sessions, folders, settings) = config::Saved::load();
        let themes = config::load_themes();
        let theme = themes
            .iter()
            .find(|t| t.name == settings.theme)
            .cloned()
            .unwrap_or_else(|| themes[0].clone());
        let (req_tx, req_rx) = std::sync::mpsc::channel();
        let vault = Vault::load();
        let mut app = Self {
            rt,
            palette: Palette::new(&theme.terminal),
            theme,
            themes,
            saved,
            sessions,
            settings,
            tabs: Vec::new(),
            active: 0,
            next_id: 1,
            req_tx,
            req_rx,
            prompts: VecDeque::new(),
            editor: None,
            settings_ui: SettingsUi::new(),
            start_locked: vault.unlocks_at_start(),
            vault,
            vault_ui: VaultUi::new(),
            after_unlock: Vec::new(),
            vault_open: false,
            last_input: Instant::now(),
            last_input_clock: SystemTime::now(),
            counted: 0,
            last_key: Instant::now(),
            pointer: None,
            shared_save: None,
            search: String::new(),
            quick: String::new(),
            confirm_close: None,
            confirm_delete: None,
            snack: None,
            font_loaded: false,
            selected: None,
            folders,
            folder_dialog: None,
            confirm_folder_delete: None,
            show_about: false,
            close_hovered: None,
            updater,
            transfer: TransferUi::default(),
            show_keys: false,
            focus_host: false,
        };
        std::thread::spawn(crate::fs::remove_leftover_edits);
        if app.settings.check_for_updates {
            app.updater.check(&cc.egui_ctx, Duration::from_secs(8));
        }
        app.load_fonts(&cc.egui_ctx);
        app.theme.apply(&cc.egui_ctx, app.settings.ui_scale);
        app
    }

    fn load_fonts(&mut self, ctx: &egui::Context) {
        let mut fd = egui::FontDefinitions::default();
        let mono = fd.families.get(&egui::FontFamily::Monospace).cloned().unwrap_or_default();
        self.font_loaded = false;
        let user = self.settings.terminal_font_path.trim().to_string();
        let mut candidates: Vec<String> = Vec::new();
        if !user.is_empty() {
            candidates.push(user.clone());
        }
        // A good system monospace font when the user has not chosen one.
        if cfg!(windows) {
            candidates.push("C:\\Windows\\Fonts\\CascadiaMono.ttf".into());
            candidates.push("C:\\Windows\\Fonts\\consola.ttf".into());
        } else if cfg!(target_os = "macos") {
            candidates.push("/System/Library/Fonts/SFNSMono.ttf".into());
            candidates.push("/System/Library/Fonts/Menlo.ttc".into());
        } else {
            candidates.push("/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf".into());
            candidates.push("/usr/share/fonts/TTF/DejaVuSansMono.ttf".into());
        }
        for path in candidates {
            match config::read_font(path.as_ref()) {
                Ok(bytes) => {
                    fd.font_data.insert("term".into(), Arc::new(egui::FontData::from_owned(bytes)));
                    let mut fam = vec!["term".to_string()];
                    fam.extend(mono.iter().cloned());
                    fd.families.insert(egui::FontFamily::Name(TERM_FONT.into()), fam);
                    self.font_loaded = true;
                    break;
                }
                Err(e) if path == user => eprintln!("Could not load terminal font {path}: {e}"),
                Err(_) => {}
            }
        }
        // Material Symbols for icons, as a low-priority fallback in the proportional family.
        let fi = egui_material_icons::font_insert();
        fd.font_data.insert(fi.name.clone(), Arc::new(fi.data));
        for f in fi.families {
            let list = fd.families.entry(f.family).or_default();
            match f.priority {
                egui::epaint::text::FontPriority::Highest => list.insert(0, fi.name.clone()),
                egui::epaint::text::FontPriority::Lowest => list.push(fi.name.clone()),
            }
        }
        ui_kit::install_ui_fonts(&mut fd);
        ctx.set_fonts(fd);
    }

    fn apply_theme(&mut self, ctx: &egui::Context) {
        if let Some(t) = self.themes.iter().find(|t| t.name == self.settings.theme) {
            self.theme = t.clone();
        }
        self.theme.apply(ctx, self.settings.ui_scale);
        self.palette = Palette::new(&self.theme.terminal);
    }

    fn settings_changed(&mut self) {
        self.saved.save_settings(&self.settings);
        for t in &self.tabs {
            if let Some(tv) = &t.term {
                terminal::apply_settings(&tv.shared, &self.settings);
            }
        }
    }

    fn save_sessions(&mut self) {
        self.saved.save_sessions(&mut self.sessions);
    }

    fn snackbar(&mut self, ctx: &egui::Context, msg: impl Into<String>) {
        let now = ctx.input(|i| i.time);
        self.snack = Some((msg.into(), now + 4.0));
    }

    // ----------------------------------------------------------- vault ----

    /// Secrets for a session, or None if the vault must be unlocked first.
    fn secrets_for(&self, cfg: &SessionConfig) -> Option<Secrets> {
        let Some(id) = cfg.credential else { return Some(Secrets::default()) };
        match self.vault.state() {
            vault::State::Unlocked => Some(self.vault.get(id).map(Secrets::from).unwrap_or_default()),
            vault::State::Locked => None,
            vault::State::Missing => Some(Secrets::default()),
        }
    }

    fn need_unlock(&mut self, job: AfterUnlock, reason: String) {
        self.after_unlock.push(job);
        if !self.vault_ui.unlock_pending() {
            self.vault_ui.request_unlock(&reason);
        }
    }

    fn run_after_unlock(&mut self, ctx: &egui::Context, unlocked: bool) {
        for job in std::mem::take(&mut self.after_unlock) {
            match job {
                AfterUnlock::Open(cfg) => {
                    let s = self.secrets_for(&cfg).unwrap_or_default();
                    self.open_with(ctx, cfg, s);
                }
                AfterUnlock::Reconnect(id) => {
                    if let Some(i) = self.tabs.iter().position(|t| t.id == id) {
                        let s = self.secrets_for(&self.tabs[i].cfg).unwrap_or_default();
                        self.reconnect_with(ctx, i, s);
                    }
                }
                AfterUnlock::SaveCredential { cfg, username, password } => {
                    if unlocked {
                        self.save_credential(ctx, &cfg, username, password);
                    }
                }
                AfterUnlock::EditorSave { cfg, is_new, username, password, connect } => {
                    if unlocked {
                        self.editor_save(ctx, cfg, Some((username, password)), connect);
                    } else {
                        // Back to the editor; nothing was stored.
                        self.editor = Some(SessionEditor::new(cfg, is_new));
                    }
                }
            }
        }
    }

    /// Store a password the user typed (and asked to keep) in the vault and link it to the session.
    fn save_credential(&mut self, ctx: &egui::Context, cfg: &SessionConfig, username: String, password: Zeroizing<String>) {
        match self.vault.state() {
            vault::State::Missing => {
                // First use: the vault has to be set up with a master password.
                self.after_unlock.push(AfterUnlock::SaveCredential { cfg: cfg.clone(), username, password });
                self.vault_ui.request_setup();
                return;
            }
            vault::State::Locked => {
                let reason = format!("Unlock to save the password for {}", cfg.display_name());
                self.need_unlock(AfterUnlock::SaveCredential { cfg: cfg.clone(), username, password }, reason);
                return;
            }
            vault::State::Unlocked => {}
        }
        if let Some(c) = cfg.credential.and_then(|id| self.vault.get(id)) {
            let others: Vec<String> =
                self.sessions.iter().filter(|s| s.id != cfg.id && s.credential == Some(c.id)).map(|s| s.display_name()).collect();
            if !others.is_empty() || (!c.username.is_empty() && c.username != username) {
                // Changing it would also change logins the user is not thinking of now.
                self.shared_save = Some(SharedSave { name: c.name.clone(), old_username: c.username.clone(), cfg: cfg.clone(), username, password, others });
                return;
            }
        }
        self.store_credential(ctx, cfg, username, password, cfg.credential);
    }

    /// Put a password in the vault, in credential `into` or a new one, and link it to the session.
    fn store_credential(&mut self, ctx: &egui::Context, cfg: &SessionConfig, username: String, password: Zeroizing<String>, into: Option<Uuid>) {
        let mut cred = into.and_then(|id| self.vault.get(id).cloned()).unwrap_or_else(|| {
            let mut c = Credential::new();
            c.name = cfg.display_name();
            c
        });
        cred.username = username;
        cred.password = password.to_string();
        let id = cred.id;
        if self.sessions.iter().any(|s| s.id == cfg.id && !s.same_server(cfg)) {
            self.snackbar(ctx, "The password was not saved, because the session now has another address.");
            return;
        }
        if let Err(e) = self.vault.upsert(cred) {
            self.snackbar(ctx, format!("Could not save to the vault: {e}"));
            return;
        }
        // This session has the new password already.
        self.forget_changed(Some(cfg.id));
        if let Some(s) = self.sessions.iter_mut().find(|s| s.id == cfg.id) {
            s.credential = Some(id);
            self.save_sessions();
        }
        for t in self.tabs.iter_mut().filter(|t| t.cfg.id == cfg.id && t.cfg.same_server(cfg)) {
            t.cfg.credential = Some(id);
        }
        self.snackbar(ctx, "Password saved to the vault");
    }

    /// Store a session from the editor, putting a newly typed password in the vault.
    fn editor_save(&mut self, ctx: &egui::Context, mut cfg: SessionConfig, new_credential: Option<(String, Zeroizing<String>)>, connect: bool) {
        if let Some((username, password)) = new_credential {
            let is_new = !self.sessions.iter().any(|s| s.id == cfg.id);
            match self.vault.state() {
                vault::State::Missing => {
                    self.editor = None;
                    self.after_unlock.push(AfterUnlock::EditorSave { cfg, is_new, username, password, connect });
                    self.vault_ui.request_setup();
                    return;
                }
                vault::State::Locked => {
                    self.editor = None;
                    let reason = format!("Unlock to save the password for {}", cfg.display_name());
                    self.need_unlock(AfterUnlock::EditorSave { cfg, is_new, username, password, connect }, reason);
                    return;
                }
                vault::State::Unlocked => {}
            }
            let mut c = Credential::new();
            c.name = cfg.display_name();
            c.username = username;
            c.password = password.to_string();
            let id = c.id;
            if let Err(e) = self.vault.upsert(c) {
                self.snackbar(ctx, format!("Could not save to the vault: {e}"));
                return;
            }
            cfg.credential = Some(id);
        }
        if let Some(existing) = self.sessions.iter_mut().find(|s| s.id == cfg.id) {
            *existing = cfg.clone();
        } else {
            self.sessions.push(cfg.clone());
        }
        self.save_sessions();
        self.editor = None;
        if connect {
            self.open(ctx, cfg);
        }
    }

    // ------------------------------------------------------------ tabs ----

    fn open(&mut self, ctx: &egui::Context, cfg: SessionConfig) {
        match self.secrets_for(&cfg) {
            Some(s) => self.open_with(ctx, cfg, s),
            None => {
                let reason = format!("Unlock to connect to {}", cfg.display_name());
                self.need_unlock(AfterUnlock::Open(cfg), reason);
            }
        }
    }

    fn open_with(&mut self, ctx: &egui::Context, cfg: SessionConfig, secrets: Secrets) {
        let tab = self.build_tab(ctx, cfg, secrets);
        self.tabs.push(tab);
        self.active = self.tabs.len() - 1;
    }

    fn build_tab(&mut self, ctx: &egui::Context, cfg: SessionConfig, secrets: Secrets) -> Tab {
        let id = self.next_id;
        self.next_id += 1;
        let status = Arc::new(Mutex::new(Status::Connecting));

        let (input, term) = if cfg.protocol.has_terminal() {
            let (tx, rx) = unbounded_channel();
            let shared = terminal::new_shared(ctx, tx.clone(), &self.settings);
            let mut view = TerminalView::new(shared, tx.clone());
            view.highlight = cfg.protocol != Protocol::Local;
            (Some((tx, rx)), Some(view))
        } else {
            (None, None)
        };

        // SSH tabs always get the SFTP side browser; it hides itself if the server has no SFTP.
        let wants_browser = matches!(cfg.protocol, Protocol::Ssh | Protocol::Sftp | Protocol::Ftp);
        let (fs, browser) = if wants_browser {
            let (cmd_tx, cmd_rx) = unbounded_channel();
            let (ev_tx, ev_rx) = std::sync::mpsc::channel();
            let transfers = Arc::new(Mutex::new(Vec::new()));
            let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let fl = FsLink { events: ev_tx, transfers: transfers.clone(), stop: stop.clone(), ctx: ctx.clone() };
            let b = FileBrowser::new(cmd_tx, ev_rx, transfers, stop, id, cfg.protocol != Protocol::Ftp);
            (Some((cmd_rx, fl)), Some(b))
        } else {
            (None, None)
        };

        // Remote monitoring is always tried on SSH; the bar only appears once data arrives.
        let monitor = (cfg.protocol == Protocol::Ssh)
            .then(|| Arc::new(Mutex::new(MonitorData::default())));

        let cancel = Cancel::default();
        let link = Link {
            tab_id: id,
            status: status.clone(),
            term: term.as_ref().map(|t: &TerminalView| t.shared.clone()),
            prompts: self.req_tx.clone(),
            cancel: cancel.clone(),
            ctx: ctx.clone(),
        };
        let (input_tx, input_rx) = match input {
            Some((tx, rx)) => (Some(tx), Some(rx)),
            None => (None, None),
        };
        backend::spawn(
            self.rt.handle(),
            Start {
                cfg: cfg.clone(),
                link,
                input: input_rx,
                fs,
                monitor: monitor.clone().map(|m| (m, self.settings.monitor_interval_secs)),
                default_shell: self.settings.default_shell.clone(),
                secrets,
            },
        );
        let show_browser = !cfg.hide_browser;
        Tab { id, cfg, status, input: input_tx, term, browser, monitor, show_browser, cancel }
    }

    fn reconnect(&mut self, ctx: &egui::Context, idx: usize) {
        // Pick up changes made to the saved session since the tab was opened.
        if let Some(s) = self.sessions.iter().find(|s| s.id == self.tabs[idx].cfg.id) {
            self.tabs[idx].cfg = s.clone();
        }
        match self.secrets_for(&self.tabs[idx].cfg) {
            Some(s) => self.reconnect_with(ctx, idx, s),
            None => {
                let reason = format!("Unlock to connect to {}", self.tabs[idx].cfg.display_name());
                let id = self.tabs[idx].id;
                self.need_unlock(AfterUnlock::Reconnect(id), reason);
            }
        }
    }

    fn reconnect_with(&mut self, ctx: &egui::Context, idx: usize, secrets: Secrets) {
        let cfg = self.tabs[idx].cfg.clone();
        let show = self.tabs[idx].show_browser;
        let old = self.tabs[idx].id;
        self.prompts.retain(|p| p.p.tab_id != old);
        self.tabs[idx].shutdown();
        let mut t = self.build_tab(ctx, cfg, secrets);
        t.show_browser = show;
        self.tabs[idx] = t;
    }

    fn close_tab(&mut self, id: u64) {
        if let Some(i) = self.tabs.iter().position(|t| t.id == id) {
            let was_active = i == self.active;
            self.tabs[i].shutdown();
            self.tabs.remove(i);
            // Prompts belonging to the closed tab are cancelled (reply dropped).
            self.prompts.retain(|p| p.p.tab_id != id);
            if self.active >= self.tabs.len() && !self.tabs.is_empty() {
                self.active = self.tabs.len() - 1;
            } else if i < self.active {
                self.active -= 1;
            }
            // A session in the background may end at any time. That must not move the
            // keyboard from what the user is typing in.
            if was_active && !self.vault_ui.is_open() && self.editor.is_none() {
                self.focus_active();
            }
        }
    }

    fn request_close(&mut self, id: u64) {
        let Some(t) = self.tabs.iter().find(|t| t.id == id) else { return };
        let connected = t.status() == Status::Connected;
        if connected && self.settings.confirm_close_connected || !t.unsaved().is_empty() {
            self.confirm_close = Some(id);
        } else {
            self.close_tab(id);
        }
    }

    fn local_shell(&mut self, ctx: &egui::Context) {
        let cfg = SessionConfig { protocol: Protocol::Local, name: "Local shell".into(), ..Default::default() };
        self.open(ctx, cfg);
    }

    fn new_session(&mut self) {
        self.editor = Some(SessionEditor::new(SessionConfig::blank(), true));
    }

    // ------------------------------------------------------- shortcuts ----

    fn shortcuts(&mut self, ctx: &egui::Context) {
        let cs = Modifiers::CTRL | Modifiers::SHIFT;
        let (new_local, close, next, prev, new_sess, settings, host) = ctx.input_mut(|i| {
            (
                i.consume_key(cs, Key::T),
                i.consume_key(cs, Key::W),
                i.consume_key(Modifiers::CTRL, Key::Tab),
                i.consume_key(cs, Key::Tab),
                i.consume_key(cs, Key::N),
                i.consume_key(Modifiers::CTRL, Key::Comma),
                i.consume_key(Modifiers::ALT, Key::R),
            )
        });
        if settings {
            self.settings_ui.open();
        }
        if host {
            self.focus_host = true;
            self.settings.show_toolbar = true;
        }
        if new_local {
            self.local_shell(ctx);
        }
        if close {
            self.run(ctx, Action::CloseTab);
        }
        if next {
            self.run(ctx, Action::NextTab);
        }
        if prev {
            self.run(ctx, Action::PrevTab);
        }
        if new_sess {
            self.new_session();
        }
    }

    fn focus_active(&mut self) {
        if let Some(t) = self.tabs.get_mut(self.active).and_then(|t| t.term.as_mut()) {
            t.request_focus = true;
        }
    }

    // --------------------------------------------------------- actions ----

    fn run(&mut self, ctx: &egui::Context, a: Action) {
        match a {
            Action::NewSession => self.new_session(),
            Action::NewSessionIn(folder) => {
                self.editor = Some(SessionEditor::new(SessionConfig { folder, ..SessionConfig::blank() }, true));
            }
            Action::NewFolder(parent) => self.folder_dialog = Some(FolderDialog::New { parent, name: String::new() }),
            Action::RenameFolder(path) => {
                let name = path.rsplit('/').next().unwrap_or("").to_string();
                self.folder_dialog = Some(FolderDialog::Rename { path, name });
            }
            Action::DeleteFolder(path) => self.confirm_folder_delete = Some(path),
            Action::LocalShell => self.local_shell(ctx),
            Action::Select(id) => self.selected = Some(id),
            Action::Connect(id) => {
                if let Some(cfg) = self.sessions.iter().find(|s| s.id == id).cloned() {
                    self.selected = Some(id);
                    self.open(ctx, cfg);
                }
            }
            Action::Edit(id) => {
                if let Some(cfg) = self.sessions.iter().find(|s| s.id == id).cloned() {
                    self.editor = Some(SessionEditor::new(cfg, false));
                }
            }
            Action::EditTab => {
                if let Some(cfg) = self.tabs.get(self.active).map(|t| t.cfg.clone()) {
                    // A quick connection has no saved session yet: offer to save it.
                    let saved = self.sessions.iter().find(|s| s.id == cfg.id).cloned();
                    let is_new = saved.is_none();
                    self.editor = Some(SessionEditor::new(saved.unwrap_or(cfg), is_new));
                }
            }
            Action::Duplicate(id) => {
                if let Some(mut c) = self.sessions.iter().find(|s| s.id == id).cloned() {
                    c.id = Uuid::new_v4();
                    c.name = format!("{} copy", c.display_name());
                    self.editor = Some(SessionEditor::new(c, true));
                }
            }
            Action::Delete(id) => self.confirm_delete = Some(id),
            Action::Move(id, folder) => {
                if let Some(s) = self.sessions.iter_mut().find(|s| s.id == id) {
                    if s.folder != folder {
                        s.folder = folder;
                        self.save_sessions();
                    }
                }
            }
            Action::Reconnect => {
                if !self.tabs.is_empty() {
                    let i = self.active;
                    self.reconnect(ctx, i);
                }
            }
            Action::Disconnect => {
                if let Some(t) = self.tabs.get_mut(self.active) {
                    t.shutdown();
                    let id = t.id;
                    self.prompts.retain(|p| p.p.tab_id != id);
                }
            }
            Action::CloseTab => {
                if let Some(t) = self.tabs.get(self.active) {
                    let id = t.id;
                    self.request_close(id);
                }
            }
            Action::Copy => {
                if let Some(tv) = self.tabs.get(self.active).and_then(|t| t.term.as_ref()) {
                    tv.copy_selection(ctx);
                }
            }
            Action::Paste => {
                if let (Some(tv), Some(s)) = (self.tabs.get_mut(self.active).and_then(|t| t.term.as_mut()), crate::clipboard::get()) {
                    tv.paste(&s, self.settings.confirm_paste);
                }
            }
            Action::SelectAll => {
                if let Some(tv) = self.tabs.get(self.active).and_then(|t| t.term.as_ref()) {
                    tv.select_all();
                }
            }
            Action::ClearScrollback => {
                if let Some(tv) = self.tabs.get(self.active).and_then(|t| t.term.as_ref()) {
                    tv.clear_scrollback();
                }
            }
            Action::ToggleSidebar => {
                self.settings.show_sidebar = !self.settings.show_sidebar;
                self.saved.save_settings(&self.settings);
            }
            Action::ToggleToolbar => {
                self.settings.show_toolbar = !self.settings.show_toolbar;
                self.saved.save_settings(&self.settings);
            }
            Action::ToggleStatusBar => {
                self.settings.show_status_bar = !self.settings.show_status_bar;
                self.saved.save_settings(&self.settings);
            }
            Action::ToggleBrowser => {
                if let Some(t) = self.tabs.get_mut(self.active) {
                    t.show_browser = !t.show_browser;
                    t.cfg.hide_browser = !t.show_browser;
                    // Saved sessions open the same way next time.
                    let (id, hide) = (t.cfg.id, t.cfg.hide_browser);
                    if let Some(s) = self.sessions.iter_mut().find(|s| s.id == id) {
                        s.hide_browser = hide;
                        self.save_sessions();
                    }
                }
                self.focus_active();
            }
            Action::NextTab => {
                if !self.tabs.is_empty() {
                    self.active = (self.active + 1) % self.tabs.len();
                    self.focus_active();
                }
            }
            Action::PrevTab => {
                if !self.tabs.is_empty() {
                    self.active = (self.active + self.tabs.len() - 1) % self.tabs.len();
                    self.focus_active();
                }
            }
            Action::Settings => self.settings_ui.open(),
            Action::Vault => self.vault_ui.open(),
            Action::LockVault => {
                self.vault.lock();
                self.snackbar(ctx, "Vault locked");
            }
            Action::Export => self.transfer.start_export(&self.sessions, &self.vault),
            Action::Import => self.transfer.start_import(),
            Action::About => {
                self.show_about = true;
                if !self.updater.waiting() {
                    self.updater.check(ctx, Duration::ZERO);
                }
            }
            Action::Keys => self.show_keys = true,
            Action::Exit => ctx.send_viewport_cmd(ViewportCommand::Close),
        }
    }

    // ------------------------------------------------------ window frame ---

    fn maximized(ctx: &egui::Context) -> bool {
        ctx.input(|i| i.viewport().maximized.unwrap_or(false))
    }

    /// Resize handles along the edges of the undecorated window.
    fn resize_edges(&self, ctx: &egui::Context) {
        if Self::maximized(ctx) {
            return;
        }
        let Some(pos) = ctx.input(|i| i.pointer.hover_pos()) else { return };
        let r = ctx.content_rect();
        let m = 8.0;
        let (l, rt, t, b) = (pos.x - r.left() < m, r.right() - pos.x < m, pos.y - r.top() < m, r.bottom() - pos.y < m);
        use egui::viewport::ResizeDirection as D;
        let dir = match (l, rt, t, b) {
            (true, _, true, _) => Some(D::NorthWest),
            (_, true, true, _) => Some(D::NorthEast),
            (true, _, _, true) => Some(D::SouthWest),
            (_, true, _, true) => Some(D::SouthEast),
            (true, ..) => Some(D::West),
            (_, true, ..) => Some(D::East),
            (_, _, true, _) => Some(D::North),
            (.., true) => Some(D::South),
            _ => None,
        };
        let Some(dir) = dir else { return };
        let icon = match dir {
            D::North | D::South => egui::CursorIcon::ResizeVertical,
            D::East | D::West => egui::CursorIcon::ResizeHorizontal,
            D::NorthWest | D::SouthEast => egui::CursorIcon::ResizeNwSe,
            D::NorthEast | D::SouthWest => egui::CursorIcon::ResizeNeSw,
        };
        ctx.set_cursor_icon(icon);
        if ctx.input(|i| i.pointer.primary_pressed()) {
            ctx.send_viewport_cmd(ViewportCommand::BeginResize(dir));
        }
    }

    /// Thin outline around the undecorated window.
    fn window_outline(&self, ctx: &egui::Context) {
        if Self::maximized(ctx) {
            return;
        }
        let p = ctx.layer_painter(egui::LayerId::new(egui::Order::Foreground, egui::Id::unique("window_outline")));
        let line = |p: &egui::Painter, width, color| p.rect_stroke(ctx.content_rect(), 0.0, Stroke::new(width, color), egui::StrokeKind::Inside);
        line(&p, 1.0, self.theme.ui.outline.c32());
        // The close button fills its corner up to the edge. Wider, because a line that
        // does not end between two pixels leaves a trace.
        if let Some(button) = self.close_hovered {
            line(&p.with_clip_rect(button), 2.0, self.theme.ui.error.c32());
        }
    }

    /// Everything shown until the vault is unlocked at startup: an empty window with
    /// the unlock dialog. No sessions, menus or shortcuts.
    fn start_lock(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        self.resize_edges(ctx);
        self.title_bar(ui);
        egui::CentralPanel::default().frame(egui::Frame::new().fill(self.theme.ui.background.c32())).show(ui, |_| {});
        if !self.vault_ui.unlock_pending() {
            self.vault_ui.request_start_unlock();
        }
        match self.vault_ui.show(ctx, &self.theme, &mut self.vault, &[]) {
            VaultEvent::None => {}
            VaultEvent::Unlocked => self.start_locked = false,
            VaultEvent::UnlockCancelled => ctx.send_viewport_cmd(ViewportCommand::Close),
        }
        self.window_outline(ctx);
    }

    /// Title bar: app name, window title and window controls.
    fn title_bar(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        let t = self.theme.clone();
        let maximized = Self::maximized(&ctx);
        egui::Panel::top("title_bar")
            .exact_size(TITLE_H)
            .frame(egui::Frame::new().fill(t.ui.surface.c32()))
            .show_separator_line(false)
            .show(ui, |ui| {
                let bar = ui.max_rect();
                let drag = ui.interact(bar, egui::Id::unique("title_drag"), Sense::click_and_drag());
                if drag.double_clicked() {
                    ctx.send_viewport_cmd(ViewportCommand::Maximized(!maximized));
                } else if drag.drag_started_by(egui::PointerButton::Primary) {
                    ctx.send_viewport_cmd(ViewportCommand::StartDrag);
                }

                // Window controls.
                let controls = Rect::from_min_max(egui::pos2(bar.right() - 46.0 * 3.0, bar.top()), bar.max);
                let mut cu = ui.new_child(UiBuilder::new().max_rect(controls).layout(Layout::left_to_right(Align::Min)));
                cu.spacing_mut().item_spacing.x = 0.0;
                if ui_kit::window_button(&mut cu, &t, WindowButton::Minimize, bar.height()).clicked() {
                    ctx.send_viewport_cmd(ViewportCommand::Minimized(true));
                }
                let mx = if maximized { WindowButton::Restore } else { WindowButton::Maximize };
                if ui_kit::window_button(&mut cu, &t, mx, bar.height()).clicked() {
                    ctx.send_viewport_cmd(ViewportCommand::Maximized(!maximized));
                }
                let close = ui_kit::window_button(&mut cu, &t, WindowButton::Close, bar.height());
                self.close_hovered = close.hovered().then_some(close.rect);
                if close.clicked() {
                    ctx.send_viewport_cmd(ViewportCommand::Close);
                }

                // App icon and window title, left aligned like a native caption.
                let left = Rect::from_min_max(egui::pos2(bar.left() + 10.0, bar.top()), egui::pos2(controls.left() - 8.0, bar.bottom()));
                let title = match self.tabs.get(self.active) {
                    Some(tab) => format!("{} - Kestrel", tab.cfg.display_name()),
                    None => "Kestrel".to_string(),
                };
                let p = ui.painter();
                p.text(egui::pos2(left.left() + 8.0, bar.center().y), Align2::CENTER_CENTER, ICON_TERMINAL.codepoint, FontId::new(16.0, ICON_TERMINAL.font_family()), t.ui.primary.c32());
                let font = FontId::proportional(12.0);
                let title = ui_kit::elide(p, &title, &font, left.width() - 26.0);
                ui_kit::paint_text(p, egui::pos2(left.left() + 24.0, bar.center().y), Align2::LEFT_CENTER, title, font, t.ui.text.c32());
            });
    }

    /// Menu row under the caption.
    fn menu_row(&mut self, ui: &mut egui::Ui, actions: &mut Vec<Action>) {
        let t = self.theme.clone();
        egui::Panel::top("menu_row")
            .exact_size(MENU_H)
            .frame(egui::Frame::new().fill(t.ui.surface.c32()).inner_margin(egui::Margin { left: 4, right: 4, top: 0, bottom: 0 }))
            .show_separator_line(false)
            .show(ui, |ui| {
                ui.spacing_mut().button_padding = egui::vec2(7.0, 2.0);
                ui.spacing_mut().item_spacing.x = 0.0;
                ui.horizontal_centered(|ui| self.menu_bar(ui, actions));
            });
    }

    fn menu_bar(&self, ui: &mut egui::Ui, actions: &mut Vec<Action>) {
        let has_tab = !self.tabs.is_empty();
        let tab = self.tabs.get(self.active);
        let has_term = tab.is_some_and(|t| t.term.is_some());
        let has_browser = tab.is_some_and(|t| t.browser.as_ref().is_some_and(|b| !b.is_unavailable()) && t.term.is_some());
        let item = |ui: &mut egui::Ui, text: &str, keys: &str, enabled: bool| -> bool {
            let b = egui::Button::new(text).shortcut_text(keys).min_size(Vec2::new(200.0, 0.0));
            ui.add_enabled(enabled, b).clicked()
        };
        let check = |ui: &mut egui::Ui, text: &str, on: bool| -> bool {
            let label = if on { format!("{}  {text}", ICON_CHECK.codepoint) } else { format!("{}  {text}", "\u{2003}") };
            ui.add(egui::Button::new(label).min_size(Vec2::new(200.0, 0.0))).clicked()
        };
        let bar_style = |s: &mut egui::Style| {
            egui::containers::menu::menu_style(s);
            ui_kit::mark_hovered(s);
            s.spacing.button_padding = egui::vec2(7.0, 2.0);
        };
        let sub_style = |s: &mut egui::Style| {
            egui::containers::menu::menu_style(s);
            ui_kit::mark_hovered(s);
            s.spacing.button_padding = egui::vec2(10.0, 3.0);
            s.spacing.item_spacing.y = 0.0;
        };
        let mut config = egui::containers::menu::MenuConfig::default();
        config.style = sub_style.into();
        config.submenu_gap = 0.0;
        egui::MenuBar::new().style(bar_style).config(config).ui(ui, |ui| {
            ui.menu_button("File", |ui| {
                if item(ui, "New session...", "Ctrl+Shift+N", true) {
                    actions.push(Action::NewSession);
                }
                if item(ui, "New folder...", "", true) {
                    actions.push(Action::NewFolder(String::new()));
                }
                if item(ui, "Local shell", "Ctrl+Shift+T", true) {
                    actions.push(Action::LocalShell);
                }
                ui.separator();
                if item(ui, "Import...", "", true) {
                    actions.push(Action::Import);
                }
                if item(ui, "Export...", "", true) {
                    actions.push(Action::Export);
                }
                ui.separator();
                if item(ui, "Reconnect", "", has_tab) {
                    actions.push(Action::Reconnect);
                }
                if item(ui, "Disconnect", "", has_tab) {
                    actions.push(Action::Disconnect);
                }
                if item(ui, "Close tab", "Ctrl+Shift+W", has_tab) {
                    actions.push(Action::CloseTab);
                }
                ui.separator();
                if item(ui, "Exit", "Alt+F4", true) {
                    actions.push(Action::Exit);
                }
            });
            ui.menu_button("Edit", |ui| {
                if item(ui, "Copy", "Ctrl+Shift+C", has_term) {
                    actions.push(Action::Copy);
                }
                if item(ui, "Paste", "Ctrl+Shift+V", has_term) {
                    actions.push(Action::Paste);
                }
                if item(ui, "Select all", "", has_term) {
                    actions.push(Action::SelectAll);
                }
                ui.separator();
                if item(ui, "Clear scrollback", "", has_term) {
                    actions.push(Action::ClearScrollback);
                }
            });
            ui.menu_button("View", |ui| {
                if check(ui, "Session manager", self.settings.show_sidebar) {
                    actions.push(Action::ToggleSidebar);
                }
                if check(ui, "Toolbar", self.settings.show_toolbar) {
                    actions.push(Action::ToggleToolbar);
                }
                if check(ui, "Status bar", self.settings.show_status_bar) {
                    actions.push(Action::ToggleStatusBar);
                }
                ui.separator();
                let shown = has_browser && tab.is_some_and(|t| t.show_browser);
                if ui.add_enabled_ui(has_browser, |ui| check(ui, "File browser", shown)).inner {
                    actions.push(Action::ToggleBrowser);
                }
                ui.separator();
                if item(ui, "Next tab", "Ctrl+Tab", has_tab) {
                    actions.push(Action::NextTab);
                }
                if item(ui, "Previous tab", "Ctrl+Shift+Tab", has_tab) {
                    actions.push(Action::PrevTab);
                }
            });
            ui.menu_button("Options", |ui| {
                if item(ui, "Settings...", "Ctrl+,", true) {
                    actions.push(Action::Settings);
                }
            });
            ui.menu_button("Tools", |ui| {
                if item(ui, "Credential vault...", "", true) {
                    actions.push(Action::Vault);
                }
                if item(ui, "Lock vault", "", self.vault.state() == vault::State::Unlocked) {
                    actions.push(Action::LockVault);
                }
            });
            ui.menu_button("Help", |ui| {
                if item(ui, "Keyboard shortcuts", "", true) {
                    actions.push(Action::Keys);
                }
                if item(ui, "About and updates...", "", true) {
                    actions.push(Action::About);
                }
            });
            if self.updater.waiting() && ui.button(RichText::new("Update available").color(self.theme.ui.primary.c32())).clicked() {
                actions.push(Action::About);
            }
        });
    }

    /// Toolbar with labelled buttons and the host entry field.
    fn toolbar(&mut self, ui: &mut egui::Ui, actions: &mut Vec<Action>) {
        let ctx = ui.ctx().clone();
        let t = self.theme.clone();
        let u = &t.ui;
        let tab = self.tabs.get(self.active);
        let has_tab = tab.is_some();
        let live = tab.is_some_and(|t| matches!(t.status(), Status::Connected | Status::Connecting));
        let has_term = tab.is_some_and(|t| t.term.is_some());
        let has_browser = tab.is_some_and(|t| t.browser.as_ref().is_some_and(|b| !b.is_unavailable()) && t.term.is_some());
        let selected = self.selected.filter(|id| self.sessions.iter().any(|s| s.id == *id));
        egui::Panel::top("toolbar")
            .exact_size(32.0)
            .frame(egui::Frame::new().fill(u.surface.c32()).inner_margin(egui::Margin::symmetric(4, 0)))
            .show(ui, |ui| {
                ui.horizontal_centered(|ui| {
                    ui.spacing_mut().item_spacing.x = 1.0;
                    let txt = u.text.c32();
                    if ui_kit::tool_button(ui, &t, ICON_ADD_BOX, u.primary.c32(), true, "New session (Ctrl+Shift+N)").clicked() {
                        actions.push(Action::NewSession);
                    }
                    if ui_kit::tool_button(ui, &t, ICON_PLAY_ARROW, u.success.c32(), selected.is_some(), "Connect to the selected session").clicked() {
                        if let Some(id) = selected {
                            actions.push(Action::Connect(id));
                        }
                    }
                    if ui_kit::tool_button(ui, &t, ICON_COMPUTER, txt, true, "New local shell (Ctrl+Shift+T)").clicked() {
                        actions.push(Action::LocalShell);
                    }
                    if ui_kit::tool_button(ui, &t, ICON_REFRESH, u.success.c32(), has_tab, "Reconnect the current tab").clicked() {
                        actions.push(Action::Reconnect);
                    }
                    if ui_kit::tool_button(ui, &t, ICON_LINK_OFF, u.error.c32(), live, "Disconnect the current tab").clicked() {
                        actions.push(Action::Disconnect);
                    }
                    ui.add_space(4.0);
                    let r = ui_kit::search_field(ui, &t, &mut self.quick, "Enter host <Alt+R>", ICON_ARROW_FORWARD, 150.0);
                    if self.focus_host {
                        r.request_focus();
                        self.focus_host = false;
                    }
                    if r.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                        if let Some(cfg) = SessionConfig::from_quick(&self.quick) {
                            let user = self.quick.rsplit_once('@').map_or("", |(u, _)| u.rsplit("://").next().unwrap_or(u));
                            if user.contains(':') {
                                self.snackbar(&ctx, "The password was left out. Kestrel asks for it when it is needed.");
                            }
                            self.quick.zeroize();
                            // It could bring a typed password back.
                            if let Some(mut st) = egui::TextEdit::load_state(&ctx, r.id) {
                                st.clear_undoer();
                                st.store(&ctx, r.id);
                            }
                            self.open(&ctx, cfg);
                        }
                    }
                    r.on_hover_text("user@host:port, sftp://host, ftp://host, telnet://host");
                    ui.add_space(4.0);
                    ui_kit::vsep(ui, &t, 20.0);
                    if ui_kit::tool_button(ui, &t, ICON_CONTENT_COPY, txt, has_term, "Copy selection (Ctrl+Shift+C)").clicked() {
                        actions.push(Action::Copy);
                    }
                    if ui_kit::tool_button(ui, &t, ICON_CONTENT_PASTE, txt, has_term, "Paste (Ctrl+Shift+V)").clicked() {
                        actions.push(Action::Paste);
                    }
                    ui_kit::vsep(ui, &t, 20.0);
                    if ui_kit::tool_button(ui, &t, ICON_FOLDER_OPEN, ui_kit::FOLDER_COLOR, has_browser, "Show or hide the file browser").clicked() {
                        actions.push(Action::ToggleBrowser);
                    }
                    if ui_kit::tool_button(ui, &t, ICON_KEY, txt, true, "Credential vault").clicked() {
                        actions.push(Action::Vault);
                    }
                    ui_kit::vsep(ui, &t, 20.0);
                    if ui_kit::tool_button(ui, &t, ICON_SETTINGS, txt, true, "Settings (Ctrl+,)").clicked() {
                        actions.push(Action::Settings);
                    }
                });
            });
    }

    /// Status bar: connection state, cursor position, size and terminal type.
    fn status_bar(&self, ui: &mut egui::Ui) {
        let t = &self.theme;
        let u = &t.ui;
        egui::Panel::bottom("status_bar")
            .exact_size(STATUS_H)
            .frame(egui::Frame::new().fill(u.surface.c32()).inner_margin(egui::Margin::symmetric(10, 0)))
            .show(ui, |ui| {
                ui.horizontal_centered(|ui| {
                    ui.spacing_mut().item_spacing.x = 4.0;
                    let small = |s: String| RichText::new(s).size(12.0);
                    let tab = self.tabs.get(self.active);
                    let status = match tab.map(|t| t.status()) {
                        None => small("Ready".into()),
                        Some(Status::Connected) => small("Connected".into()),
                        Some(Status::Connecting) => small("Connecting...".into()),
                        Some(Status::Exited) => small("Session ended".into()),
                        Some(Status::Disconnected(r)) => small(format!("Disconnected: {}", truncate(&r, 90))).color(u.error.c32()),
                        Some(Status::Failed(p)) => small(truncate(&p.summary, 100)).color(u.error.c32()),
                    };
                    ui.label(status);
                    let left = tab.and_then(|t| t.term.as_ref()).map_or(0, |tv| tv.paste_left());
                    if left > 0 {
                        ui_kit::vsep(ui, t, 14.0);
                        let lines = if left == 1 { "1 line".to_string() } else { format!("{left} lines") };
                        ui.label(small(format!("Pasting, {lines} left (Ctrl+C stops)")));
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.spacing_mut().item_spacing.x = 4.0;
                        let vault_text = match self.vault.state() {
                            vault::State::Missing => None,
                            vault::State::Locked => Some(format!("{}  Vault locked", ICON_LOCK.codepoint)),
                            vault::State::Unlocked => Some(format!("{}  Vault unlocked", ICON_LOCK_OPEN.codepoint)),
                        };
                        if let Some(v) = vault_text {
                            ui.label(small(v).color(u.text_muted.c32()));
                            ui_kit::vsep(ui, t, 14.0);
                        }
                        let Some(tab) = tab else { return };
                        if let Some(tv) = &tab.term {
                            let term = match tab.cfg.protocol {
                                Protocol::Serial => format!("{} baud", tab.cfg.baud_rate),
                                _ if tab.cfg.term_type.trim().is_empty() => "xterm-256color".to_string(),
                                _ => tab.cfg.term_type.trim().to_string(),
                            };
                            ui.label(small(term));
                            ui_kit::vsep(ui, t, 14.0);
                            let (cols, rows) = tv.shared.size();
                            ui.label(small(format!("{rows} Rows, {cols} Cols")));
                            ui_kit::vsep(ui, t, 14.0);
                            let (r, c) = tv.shared.cursor_pos();
                            ui.label(small(format!("{r}, {c}")));
                            ui_kit::vsep(ui, t, 14.0);
                        }
                        ui.label(small(tab.cfg.subtitle()));
                        ui_kit::vsep(ui, t, 14.0);
                    });
                });
            });
    }

    // -------------------------------------------------- session manager ---

    /// Every folder path: explicit folders, folders of sessions, and their parents.
    fn all_folders(&self) -> Vec<String> {
        let mut set = std::collections::BTreeSet::new();
        for f in self.folders.iter().chain(self.sessions.iter().map(|s| &s.folder)) {
            let mut p = String::new();
            for part in f.split('/').filter(|p| !p.trim().is_empty()) {
                if !p.is_empty() {
                    p.push('/');
                }
                p.push_str(part.trim());
                set.insert(p.clone());
            }
        }
        set.into_iter().collect()
    }

    fn save_folders(&mut self) {
        self.saved.save_folders(&mut self.folders);
    }

    fn create_folder(&mut self, parent: &str, name: &str) -> Result<(), String> {
        let name = name.trim();
        if name.is_empty() || name.contains('/') {
            return Err("Enter a name without \"/\"".into());
        }
        let path = if parent.is_empty() { name.to_string() } else { format!("{parent}/{name}") };
        if self.all_folders().contains(&path) {
            return Err("A folder with that name already exists".into());
        }
        self.folders.push(path);
        self.save_folders();
        Ok(())
    }

    fn rename_folder(&mut self, path: &str, name: &str) -> Result<(), String> {
        let name = name.trim();
        if name.is_empty() || name.contains('/') {
            return Err("Enter a name without \"/\"".into());
        }
        let parent = path.rsplit_once('/').map(|(p, _)| p).unwrap_or("");
        let new = if parent.is_empty() { name.to_string() } else { format!("{parent}/{name}") };
        if new == path {
            return Ok(());
        }
        if self.all_folders().contains(&new) {
            return Err("A folder with that name already exists".into());
        }
        let remap = |f: &str| -> Option<String> {
            if f == path {
                Some(new.clone())
            } else {
                f.strip_prefix(&format!("{path}/")).map(|rest| format!("{new}/{rest}"))
            }
        };
        let mut folders = self.all_folders();
        for f in folders.iter_mut() {
            if let Some(n) = remap(f) {
                *f = n;
            }
        }
        self.folders = folders;
        for s in self.sessions.iter_mut() {
            if let Some(n) = remap(&s.folder) {
                s.folder = n;
            }
        }
        self.save_folders();
        self.save_sessions();
        Ok(())
    }

    /// Delete a folder and its subfolders; their sessions move to the parent folder.
    fn delete_folder(&mut self, path: &str) {
        let parent = path.rsplit_once('/').map(|(p, _)| p.to_string()).unwrap_or_default();
        let inside = |f: &str| f == path || f.starts_with(&format!("{path}/"));
        self.folders = self.all_folders().into_iter().filter(|f| !inside(f)).collect();
        for s in self.sessions.iter_mut() {
            if inside(&s.folder) {
                s.folder = parent.clone();
            }
        }
        self.save_folders();
        self.save_sessions();
    }

    fn session_manager(&mut self, ui: &mut egui::Ui, actions: &mut Vec<Action>) {
        let t = self.theme.clone();
        let u = &t.ui;
        let resp = egui::Panel::left("sidebar")
            .resizable(true)
            .default_size(self.settings.sidebar_width)
            .size_range(200.0..=480.0)
            .frame(egui::Frame::new().fill(u.surface.c32()).inner_margin(egui::Margin { left: 6, right: 6, top: 4, bottom: 6 }))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 2.0;
                    ui.label(RichText::new("Session Manager").font(semibold(12.5)));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui_kit::icon_button_sized(ui, &t, ICON_CLOSE, "Hide session manager", 24.0, false).clicked() {
                            actions.push(Action::ToggleSidebar);
                        }
                    });
                });
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 2.0;
                    let sel = self.selected.filter(|id| self.sessions.iter().any(|s| s.id == *id));
                    if ui_kit::icon_button_sized(ui, &t, ICON_ADD_BOX, "New session", 26.0, false).clicked() {
                        actions.push(Action::NewSession);
                    }
                    if ui_kit::icon_button_sized(ui, &t, ICON_CREATE_NEW_FOLDER, "New folder", 26.0, false).clicked() {
                        actions.push(Action::NewFolder(String::new()));
                    }
                    ui_kit::vsep(ui, &t, 18.0);
                    let mut small = |ui: &mut egui::Ui, icon: MaterialIcon, tip: &str, a: Option<Action>| {
                        let enabled = a.is_some();
                        let r = ui.add_enabled_ui(enabled, |ui| ui_kit::icon_button_sized(ui, &t, icon, tip, 26.0, false)).inner;
                        if r.clicked() {
                            if let Some(a) = a {
                                actions.push(a);
                            }
                        }
                    };
                    small(ui, ICON_PLAY_ARROW, "Connect", sel.map(Action::Connect));
                    small(ui, ICON_EDIT, "Edit session", sel.map(Action::Edit));
                    small(ui, ICON_DELETE, "Delete session", sel.map(Action::Delete));
                });
                ui.add_space(2.0);
                let w = ui.available_width();
                ui_kit::search_field(ui, &t, &mut self.search, "Filter sessions", ICON_SEARCH, w);
                ui.add_space(4.0);

                let folders = self.all_folders();
                let q = self.search.trim().to_lowercase();
                let tree = Tree { theme: &t, sessions: &self.sessions, folders: &folders, selected: self.selected };
                let details = self.selected.and_then(|id| self.sessions.iter().find(|s| s.id == id)).map(session_details);
                let details_h = details.as_ref().map_or(0.0, |d| 2.0 * ui.spacing().item_spacing.y + 12.0 + d.len() as f32 * 19.0);
                let list_h = (ui.available_height() - details_h).max(60.0);
                egui::ScrollArea::vertical().max_height(list_h).auto_shrink([false, false]).show(ui, |ui| {
                    ui.spacing_mut().item_spacing.y = 0.0;
                    if self.sessions.is_empty() && folders.is_empty() {
                        // In the middle of the empty list; the text and button are about 50 high.
                        ui.add_space(((list_h - 50.0) / 2.0).max(16.0));
                        ui.vertical_centered(|ui| {
                            ui.label(RichText::new("No saved sessions").color(u.text_muted.c32()));
                            ui.add_space(6.0);
                            if ui_kit::tonal(ui, &t, Some(ICON_ADD), "New session").clicked() {
                                actions.push(Action::NewSession);
                            }
                        });
                    } else if !q.is_empty() {
                        let mut any = false;
                        for s in self.sessions.iter() {
                            let hay = format!("{} {} {} {}", s.display_name(), s.host, s.folder, s.serial_port).to_lowercase();
                            if hay.contains(&q) {
                                any = true;
                                tree.session_row(ui, s, 0, &[], true, true, actions);
                            }
                        }
                        if !any {
                            ui.add_space(8.0);
                            ui.label(RichText::new("  No matches").color(u.text_muted.c32()));
                        }
                    } else {
                        tree.folder_children(ui, "", 0, &[], actions);
                    }
                    // Empty space: drop target for the root and a context menu.
                    // Fill the rest of the view, rounded down so the list never
                    // overflows by a fraction of a pixel and shows a needless scroll bar.
                    let rest = ui.available_rect_before_wrap();
                    let h = (rest.height().floor() - 1.0).max(40.0);
                    let (rect, resp) = ui.allocate_exact_size(Vec2::new(rest.width(), h), Sense::click());
                    if resp.dnd_hover_payload::<Uuid>().is_some() {
                        ui.painter().rect_stroke(rect.shrink(1.0), ui_kit::RADIUS, Stroke::new(1.0, u.primary.c32()), egui::StrokeKind::Inside);
                    }
                    if let Some(id) = resp.dnd_release_payload::<Uuid>() {
                        actions.push(Action::Move(*id, String::new()));
                    }
                    resp.context_menu(|ui| {
                        ui_kit::menu_list(ui);
                        if ui.button(ic(ICON_ADD_BOX, "New session...")).clicked() {
                            actions.push(Action::NewSession);
                        }
                        if ui.button(ic(ICON_CREATE_NEW_FOLDER, "New folder...")).clicked() {
                            actions.push(Action::NewFolder(String::new()));
                        }
                    });
                });
                if let Some(rows) = details {
                    draw_session_details(ui, &t, &rows);
                }
                // Enter connects the selected session when the tree has no text focus.
                if let Some(id) = self.selected {
                    if ui.ctx().memory(|m| m.focused().is_none()) && self.tabs.is_empty() && ui.input(|i| i.key_pressed(Key::Enter)) {
                        actions.push(Action::Connect(id));
                    }
                }
            });
        let w = resp.response.rect.width();
        if (w - self.settings.sidebar_width).abs() > 1.0 && !ui.ctx().input(|i| i.pointer.any_down()) {
            self.settings.sidebar_width = w;
            self.saved.save_settings(&self.settings);
        }
    }

    // ------------------------------------------------------------- tabs ---

    fn tab_strip(&mut self, ui: &mut egui::Ui, card_fill: Color32, actions: &mut Vec<Action>) {
        let t = self.theme.clone();
        let u = &t.ui;
        let mut close: Option<u64> = None;
        let mut select: Option<usize> = None;
        let mut duplicate: Option<SessionConfig> = None;
        let ctx = ui.ctx().clone();
        let strip = ui.max_rect();
        let classic = ui_kit::Classic::new(&t);
        let mut active_x: Option<egui::Rangef> = None;
        egui::ScrollArea::horizontal()
            .id_salt("tabs_scroll")
            .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::AlwaysHidden)
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 0.0;
                    ui.add_space(2.0);
                    for (i, tab) in self.tabs.iter().enumerate() {
                        let active = i == self.active;
                        let title = truncate(&tab.cfg.display_name(), 28);
                        let font = if active { semibold(12.0) } else { FontId::proportional(12.0) };
                        let galley = ui.painter().layout_no_wrap(title, font, Color32::PLACEHOLDER);
                        let w = (galley.size().x + 50.0).max(80.0);
                        let (slot, resp) = ui.allocate_exact_size(egui::vec2(w, TAB_H), Sense::click());
                        // Classic tabs: the active one is raised, white and joins the page.
                        let rect = Rect::from_min_max(egui::pos2(slot.left(), slot.top() + if active { 2.0 } else { 4.0 }), slot.max);
                        let p = ui.painter();
                        // The active tab takes the colour of the page below it, so they join.
                        let fill = if active {
                            card_fill
                        } else if resp.hovered() {
                            classic.hover
                        } else {
                            u.surface.c32()
                        };
                        p.rect_filled(rect, 0.0, fill);
                        if active {
                            active_x = Some(rect.x_range());
                        }
                        let o = Stroke::new(1.0, classic.button_border);
                        let (l, r_, top, bottom) = (rect.left() + 0.5, rect.right() - 0.5, rect.top() + 0.5, rect.bottom());
                        p.line_segment([egui::pos2(l, bottom), egui::pos2(l, top)], o);
                        p.line_segment([egui::pos2(l, top), egui::pos2(r_, top)], o);
                        p.line_segment([egui::pos2(r_, top), egui::pos2(r_, bottom)], o);
                        let asks = self.prompts.iter().any(|p| p.p.tab_id == tab.id);
                        let (icon, color) = match tab.status() {
                            _ if asks => (ICON_HELP, u.primary.c32()),
                            Status::Connected => (ICON_CHECK, u.success.c32()),
                            Status::Connecting => (ICON_SCHEDULE, u.warning.c32()),
                            Status::Disconnected(_) | Status::Failed(_) => (ICON_BLOCK, u.error.c32()),
                            Status::Exited => (ICON_REMOVE_CIRCLE, u.text_muted.c32()),
                        };
                        p.text(egui::pos2(rect.left() + 12.0, rect.center().y), Align2::CENTER_CENTER, icon.codepoint, FontId::new(15.0, icon.font_family()), color);
                        let y = ui_kit::text_top(&galley, rect.center().y, 12.0);
                        let text_c = ui_kit::readable_on(fill, u.text.c32());
                        p.galley(egui::pos2(rect.left() + 23.0, y), galley, text_c);
                        let close_rect = Rect::from_center_size(egui::pos2(rect.right() - 12.0, rect.center().y), egui::vec2(16.0, 16.0));
                        let cr = ui.interact(close_rect, egui::Id::unique(("tab_close", tab.id)), Sense::click());
                        let p = ui.painter();
                        if active || resp.hovered() || cr.hovered() {
                            ui_kit::icon_highlight(p, &t, close_rect, &cr);
                            let xc = if cr.hovered() { u.text.c32() } else { u.text_muted.c32() };
                            p.text(close_rect.center(), Align2::CENTER_CENTER, ICON_CLOSE.codepoint, FontId::new(13.0, ICON_CLOSE.font_family()), xc);
                        }
                        if cr.clicked() || resp.middle_clicked() {
                            close = Some(tab.id);
                        } else if resp.clicked() {
                            select = Some(i);
                        }
                        let tip = match tab.status() {
                            Status::Disconnected(r) => format!("{}\nDisconnected: {r}", tab.cfg.subtitle()),
                            Status::Failed(p) => format!("{}\n{}", tab.cfg.subtitle(), p.text()),
                            _ if asks => format!("{}\nWaiting for your answer", tab.cfg.subtitle()),
                            _ => tab.cfg.subtitle(),
                        };
                        resp.on_hover_text(tip).context_menu(|ui| {
                            ui_kit::menu_list(ui);
                            if ui.button(ic(ICON_REFRESH, "Reconnect")).clicked() {
                                select = Some(i);
                                actions.push(Action::Reconnect);
                            }
                            if ui.button(ic(ICON_CONTENT_COPY, "Duplicate tab")).clicked() {
                                duplicate = Some(tab.cfg.clone());
                            }
                            ui.separator();
                            if ui.button(ic(ICON_CLOSE, "Close")).clicked() {
                                close = Some(tab.id);
                            }
                        });
                    }
                    ui.add_space(4.0);
                    let (_, plus) = ui.allocate_exact_size(egui::vec2(22.0, TAB_H), Sense::hover());
                    let r = Rect::from_center_size(plus.rect.center() + egui::vec2(0.0, 2.0), egui::vec2(20.0, 20.0));
                    let pr = ui.interact(r, egui::Id::unique("tab_plus"), Sense::click()).on_hover_text("New local shell (Ctrl+Shift+T)");
                    ui_kit::icon_highlight(ui.painter(), &t, r, &pr);
                    let plus_c = if pr.hovered() { u.text.c32() } else { u.text_muted.c32() };
                    ui.painter().text(r.center(), Align2::CENTER_CENTER, ICON_ADD.codepoint, FontId::new(16.0, ICON_ADD.font_family()), plus_c);
                    if pr.clicked() {
                        actions.push(Action::LocalShell);
                    }
                });
            });
        // Baseline under the tabs, interrupted by the active one.
        let y = strip.bottom() - 0.5;
        let line = Stroke::new(1.0, classic.button_border);
        match active_x {
            Some(r) => {
                ui.painter().hline(egui::Rangef::new(strip.left(), r.min + 0.5), y, line);
                ui.painter().hline(egui::Rangef::new(r.max - 0.5, strip.right()), y, line);
            }
            None => {
                ui.painter().hline(strip.x_range(), y, line);
            }
        }
        if let Some(i) = select {
            self.active = i;
            self.focus_active();
        }
        if let Some(cfg) = duplicate {
            self.open(&ctx, cfg);
        }
        if let Some(id) = close {
            self.request_close(id);
        }
    }

    // ------------------------------------------------------------ content --

    fn welcome(&mut self, ui: &mut egui::Ui, actions: &mut Vec<Action>) {
        let t = self.theme.clone();
        let u = &t.ui;
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            let width = (ui.available_width() - 48.0).clamp(200.0, 560.0);
            let pad = ((ui.available_width() - width) / 2.0).max(24.0);
            ui.add_space((ui.available_height() * 0.14).max(24.0));
            ui.horizontal(|ui| {
                ui.add_space(pad);
                ui.vertical(|ui| {
                    ui.set_width(width);
                    ui.horizontal(|ui| {
                        ui.label(ICON_TERMINAL.rich_text().size(30.0).color(u.primary.c32()));
                        ui.vertical(|ui| {
                            ui.label(RichText::new("Kestrel").font(semibold(22.0)));
                            ui.label(RichText::new("SSH, SFTP, FTP, Telnet, Serial and local shells").color(u.text_muted.c32()));
                        });
                    });
                    ui.add_space(18.0);
                    ui.horizontal(|ui| {
                        if ui_kit::tonal(ui, &t, Some(ICON_ADD_BOX), "New session").clicked() {
                            actions.push(Action::NewSession);
                        }
                        if ui_kit::tonal(ui, &t, Some(ICON_COMPUTER), "Local shell").clicked() {
                            actions.push(Action::LocalShell);
                        }
                        if ui_kit::tonal(ui, &t, Some(ICON_KEY), "Vault").clicked() {
                            actions.push(Action::Vault);
                        }
                    });
                    ui.add_space(20.0);
                    ui.label(RichText::new("Keyboard shortcuts").font(semibold(12.5)));
                    ui.add_space(4.0);
                    keys_grid(ui, &t);
                });
            });
        });
    }

    fn tab_content(&mut self, ui: &mut egui::Ui, card_fill: Color32, actions: &mut Vec<Action>) {
        let idx = self.active;
        let t = self.theme.clone();
        let u = &t.ui;
        let modal_open = self.active_prompt().is_some()
            || self.shared_save.is_some()
            || self.tabs.get(idx).and_then(|t| t.term.as_ref()).is_some_and(|t| t.pending_paste.is_some())
            || self.editor.is_some()
            || self.confirm_close.is_some()
            || self.confirm_delete.is_some()
            || self.folder_dialog.is_some()
            || self.confirm_folder_delete.is_some()
            || self.transfer.is_open()
            || self.vault_ui.unlock_pending();

        let font = terminal::term_font_id(self.settings.font_size, self.font_loaded);
        let Self { tabs, settings, theme, palette, .. } = self;
        let Some(tab) = tabs.get_mut(idx) else { return };
        let status = tab.status();

        if let Status::Disconnected(r) = &status {
            let text = format!("Disconnected: {}", truncate(r, 120));
            ui_kit::banner(ui, theme, ("disc_banner", idx), u.error.c32(), ICON_ERROR, &text, "", &mut |ui| {
                if ui_kit::filled(ui, theme, Some(ICON_REFRESH), "Reconnect").clicked() {
                    actions.push(Action::Reconnect);
                }
            });
        }
        if let Status::Failed(p) = &status {
            ui_kit::banner(ui, theme, ("fail_banner", idx), u.error.c32(), ICON_ERROR, &p.summary, &p.hint, &mut |ui| {
                if ui_kit::filled(ui, theme, Some(ICON_REFRESH), "Try again").clicked() {
                    actions.push(Action::Reconnect);
                }
                if ui_kit::tonal(ui, theme, Some(ICON_EDIT), "Edit session").clicked() {
                    actions.push(Action::EditTab);
                }
            });
        }
        if status == Status::Exited {
            let text = format!("The session ended, but these changes were not uploaded: {}", truncate(&tab.unsaved(), 120));
            ui_kit::banner(ui, theme, ("exit_banner", idx), u.warning.c32(), ICON_WARNING, &text, "Connect again to upload them by hand, or save the open files somewhere else.", &mut |ui| {
                if ui_kit::filled(ui, theme, Some(ICON_CLOSE), "Close tab").clicked() {
                    actions.push(Action::CloseTab);
                }
            });
        }
        if tab.term.is_none() {
            // Pure file-transfer tab.
            if let Some(b) = &mut tab.browser {
                egui::CentralPanel::default()
                    .frame(egui::Frame::new().fill(card_fill).inner_margin(egui::Margin::same(6)))
                    .show(ui, |ui| {
                        let dl = settings.default_download_dir.clone();
                        b.show(ui, BrowserCtx { theme, show_hidden: &mut settings.show_hidden_files, download_dir: &dl, hide: None });
                    });
            }
            return;
        }
        if let (Some(b), true) = (tab.browser.as_mut().filter(|b| !b.is_unavailable()), tab.show_browser) {
            let panel = match settings.browser_side {
                BrowserSide::Left => egui::Panel::left(egui::Id::unique(("browser_panel", tab.id))),
                BrowserSide::Right => egui::Panel::right(egui::Id::unique(("browser_panel", tab.id))),
            };
            // The file browser takes only the width its content needs (longest
            // visible name plus the other columns), up to 60% of the tab.
            let max_w = (ui.available_width() * 0.6).max(320.0);
            let fit = if b.fit_width > 0.0 { b.fit_width } else { 460.0 };
            panel
                .resizable(false)
                .exact_size(fit.clamp(320.0, max_w))
                .frame(egui::Frame::new().fill(u.surface.c32()).inner_margin(egui::Margin::same(6)))
                .show(ui, |ui| {
                    let dl = settings.default_download_dir.clone();
                    let mut hide = false;
                    b.show(ui, BrowserCtx { theme, show_hidden: &mut settings.show_hidden_files, download_dir: &dl, hide: Some(&mut hide) });
                    if hide {
                        actions.push(Action::ToggleBrowser);
                    }
                });
        }
        if let Some(m) = &tab.monitor {
            let data = m.lock().clone();
            let live = matches!(status, Status::Connected);
            // Only shown once the host actually returns stats; unsupported hosts never show it.
            if live && data.samples > 0 {
                egui::Panel::bottom(egui::Id::unique(("monitor", tab.id)))
                    .exact_size(28.0)
                    .frame(egui::Frame::new().fill(u.surface.c32()).inner_margin(egui::Margin::symmetric(10, 2)))
                    .show(ui, |ui| {
                        ui.horizontal_centered(|ui| monitor::draw_bar(ui, &data, theme));
                    });
            }
        }
        if let Some(tv) = &mut tab.term {
            egui::CentralPanel::default()
                .frame(egui::Frame::new().fill(card_fill).inner_margin(egui::Margin::same(2)))
                .show(ui, |ui| {
                    tv.show(ui, settings, palette, &font, !modal_open);
                });
        }
    }

    // ---------------------------------------------------------- dialogs ---

    fn dialogs(&mut self, ctx: &egui::Context) {
        // Requests from backends.
        while let Ok(req) = self.req_rx.try_recv() {
            match req {
                UiRequest::Prompt(p) => {
                    // In a background tab it waits until the user goes there: coming to the
                    // front, it could catch what the user types for something else.
                    if self.tabs.iter().any(|t| t.id == p.tab_id) {
                        self.prompts.push_back(PendingPrompt { p, remember: false, ready: false, shown: None });
                    }
                }
                UiRequest::SaveCredential { tab_id, username, password } => {
                    if let Some(cfg) = self.tabs.iter().find(|t| t.id == tab_id).map(|t| t.cfg.clone()) {
                        self.save_credential(ctx, &cfg, username, password);
                        // As long as it is not in an open vault, the session must not
                        // keep it for later either.
                        if self.vault.state() != vault::State::Unlocked || self.shared_save.is_some() {
                            self.tabs.iter().filter(|t| t.id == tab_id).for_each(Tab::forget_secrets);
                        }
                    }
                }
            }
        }
        if !self.vault_ui.unlock_pending() {
            self.prompt_dialog(ctx);
            self.paste_dialog(ctx);
            self.shared_save_dialog(ctx);
        }
        for t in self.tabs.iter_mut().filter_map(|t| t.term.as_mut()) {
            t.poll();
        }
        let refused = self.tabs.iter_mut().filter_map(|t| t.term.as_mut()).filter(|t| t.pending_paste.is_none()).any(|t| t.clipboard_was_refused());
        if refused {
            self.snackbar(ctx, "A program in the session tried to set your clipboard. You can allow that in Settings.");
        }

        let folders = self.all_folders();
        if let Some(ed) = &mut self.editor {
            let view = VaultView {
                state: self.vault.state(),
                creds: self.vault.credentials().iter().map(|c| (c.id, c.name.clone(), c.username.clone())).collect(),
            };
            let action = if self.vault_ui.unlock_pending() { EditorAction::None } else { ed.show(ctx, &self.theme, &folders, &view) };
            match action {
                EditorAction::None => {}
                EditorAction::Cancel => self.editor = None,
                EditorAction::UnlockVault => self.vault_ui.request_unlock("Unlock to choose a saved credential"),
                EditorAction::Save { cfg, new_credential, connect } => self.editor_save(ctx, cfg, new_credential, connect),
            }
        }

        if let Some(id) = self.confirm_close {
            let mut res = None;
            let unsaved = self.tabs.iter().find(|t| t.id == id).map(Tab::unsaved).unwrap_or_default();
            let t = self.theme.clone();
            egui::Modal::new(egui::Id::unique("confirm_close")).frame(crate::ui_kit::dialog_frame(&ctx)).show(ctx, |ui| {
                ui.set_width(360.0);
                ui.label(RichText::new("Close connected session?").font(semibold(14.0)));
                ui.add_space(8.0);
                ui.label(RichText::new("The connection will be terminated.").color(t.ui.text_muted.c32()));
                if !unsaved.is_empty() {
                    ui.add_space(6.0);
                    ui.label(RichText::new(format!("Changes to these files were not uploaded: {}", truncate(&unsaved, 200))).color(t.ui.error.c32()));
                }
                let (a, c) = dialog_actions(ui, &t, "Close", false);
                if a || unsaved.is_empty() && ui.input(|i| i.key_pressed(Key::Enter)) {
                    res = Some(true);
                }
                if c || ui.input(|i| i.key_pressed(Key::Escape)) {
                    res = Some(false);
                }
            });
            if let Some(ok) = res {
                self.confirm_close = None;
                if ok {
                    self.close_tab(id);
                }
            }
        }

        if let Some(id) = self.confirm_delete {
            let name = self.sessions.iter().find(|s| s.id == id).map(|s| s.display_name()).unwrap_or_default();
            let mut res = None;
            let t = self.theme.clone();
            egui::Modal::new(egui::Id::unique("confirm_delete_session")).frame(crate::ui_kit::dialog_frame(&ctx)).show(ctx, |ui| {
                ui.set_width(360.0);
                ui.label(RichText::new("Delete session?").font(semibold(14.0)));
                ui.add_space(8.0);
                ui.label(RichText::new(format!("'{name}' will be removed. Credentials in the vault are kept.")).color(t.ui.text_muted.c32()));
                let (a, c) = dialog_actions(ui, &t, "Delete", true);
                if a {
                    res = Some(true);
                }
                if c || ui.input(|i| i.key_pressed(Key::Escape)) {
                    res = Some(false);
                }
            });
            if let Some(ok) = res {
                self.confirm_delete = None;
                if ok {
                    self.sessions.retain(|s| s.id != id);
                    self.save_sessions();
                }
            }
        }

        self.folder_dialogs(ctx);
        self.info_dialogs(ctx);

        match self.vault_ui.show(ctx, &self.theme, &mut self.vault, &self.sessions) {
            VaultEvent::None => {}
            VaultEvent::Unlocked => self.run_after_unlock(ctx, true),
            VaultEvent::UnlockCancelled => self.run_after_unlock(ctx, false),
        }

        self.transfer.expire(ctx);
        // The vault window comes first: it was opened to unlock the vault for this.
        if !self.vault_ui.is_open() && !self.vault_ui.unlock_pending() {
            let hosts = config::known_hosts_path();
            let mut setup = Setup {
                sessions: &mut self.sessions,
                folders: &mut self.folders,
                settings: &mut self.settings,
                themes: &self.themes,
                known_hosts: &hosts,
                vault: &mut self.vault,
            };
            match self.transfer.show(ctx, &self.theme, &mut setup) {
                TransferEvent::None => {}
                TransferEvent::OpenVault => self.vault_ui.open(),
                TransferEvent::Exported(text) => self.snackbar(ctx, text),
                TransferEvent::Imported(done) => {
                    self.save_sessions();
                    self.save_folders();
                    done.themes.iter().for_each(config::save_theme);
                    if !done.themes.is_empty() {
                        self.themes = config::load_themes();
                    }
                    if done.settings {
                        self.settings_changed();
                        self.load_fonts(ctx);
                    }
                    self.apply_theme(ctx);
                    self.snackbar(ctx, done.summary());
                }
            }
        }

        let changed = self.settings_ui.show(ctx, &mut self.settings, &mut self.themes);
        if changed.settings || changed.font {
            self.settings_changed();
        }
        if changed.theme || changed.settings {
            self.apply_theme(ctx);
        }
        if changed.font {
            self.load_fonts(ctx);
        }
    }

    fn folder_dialogs(&mut self, ctx: &egui::Context) {
        let t = self.theme.clone();
        if let Some(dlg) = &mut self.folder_dialog {
            let (title, label, parent, accept) = match dlg {
                FolderDialog::New { parent, .. } => ("New folder", "Folder name", parent.clone(), "Create"),
                FolderDialog::Rename { path, .. } => ("Rename folder", "New name", path.rsplit_once('/').map(|(p, _)| p.to_string()).unwrap_or_default(), "Rename"),
            };
            let name = match dlg {
                FolderDialog::New { name, .. } | FolderDialog::Rename { name, .. } => name,
            };
            let mut res: Option<bool> = None;
            let err_id = egui::Id::unique("folder_dialog_error");
            egui::Modal::new(egui::Id::unique("folder_dialog")).frame(ui_kit::dialog_frame(ctx)).show(ctx, |ui| {
                let enter = ui.input(|i| i.key_pressed(Key::Enter));
                ui.set_width(340.0);
                ui.label(RichText::new(title).font(semibold(14.0)));
                ui.add_space(4.0);
                let where_ = if parent.is_empty() { "Top level".to_string() } else { parent.clone() };
                ui.label(RichText::new(format!("In: {where_}")).size(12.0).color(t.ui.text_muted.c32()));
                ui.add_space(8.0);
                ui.label(label);
                let r = ui.add(crate::ui_kit::line_edit(name).desired_width(f32::INFINITY));
                if !r.has_focus() && ui.ctx().memory(|m| m.focused().is_none()) {
                    r.request_focus();
                }
                if let Some(e) = ui.ctx().data(|d| d.get_temp::<String>(err_id)) {
                    ui.label(RichText::new(e).color(t.ui.error.c32()));
                }
                let (a, c) = dialog_actions(ui, &t, accept, false);
                if a || enter {
                    res = Some(true);
                }
                if c || ui.input(|i| i.key_pressed(Key::Escape)) {
                    res = Some(false);
                }
            });
            match res {
                Some(true) => {
                    let result = match self.folder_dialog.take().unwrap() {
                        FolderDialog::New { parent, name } => self.create_folder(&parent, &name).map_err(|e| (FolderDialog::New { parent, name }, e)),
                        FolderDialog::Rename { path, name } => self.rename_folder(&path, &name).map_err(|e| (FolderDialog::Rename { path, name }, e)),
                    };
                    match result {
                        Ok(()) => ctx.data_mut(|d| d.remove::<String>(err_id)),
                        Err((dlg, e)) => {
                            self.folder_dialog = Some(dlg);
                            ctx.data_mut(|d| d.insert_temp(err_id, e));
                        }
                    }
                }
                Some(false) => {
                    self.folder_dialog = None;
                    ctx.data_mut(|d| d.remove::<String>(err_id));
                }
                None => {}
            }
        }

        if let Some(path) = self.confirm_folder_delete.clone() {
            let inside = |f: &str| f == path || f.starts_with(&format!("{path}/"));
            let count = self.sessions.iter().filter(|s| inside(&s.folder)).count();
            let mut res = None;
            egui::Modal::new(egui::Id::unique("confirm_folder_delete")).frame(ui_kit::dialog_frame(ctx)).show(ctx, |ui| {
                ui.set_width(360.0);
                ui.label(RichText::new("Delete folder?").font(semibold(14.0)));
                ui.add_space(6.0);
                let text = if count == 0 {
                    format!("'{path}' and its subfolders will be removed.")
                } else {
                    format!("'{path}' will be removed. Its {count} session(s) move to the parent folder.")
                };
                ui.label(RichText::new(text).color(t.ui.text_muted.c32()));
                let (a, c) = dialog_actions(ui, &t, "Delete", true);
                if a {
                    res = Some(true);
                }
                if c || ui.input(|i| i.key_pressed(Key::Escape)) {
                    res = Some(false);
                }
            });
            if let Some(ok) = res {
                self.confirm_folder_delete = None;
                if ok {
                    self.delete_folder(&path);
                }
            }
        }
    }

    fn info_dialogs(&mut self, ctx: &egui::Context) {
        let t = self.theme.clone();
        if self.show_about {
            let lost = if self.tabs.iter().any(|t| !t.unsaved().is_empty()) {
                Some("Files that you edited are not uploaded yet, and open sessions will be closed.")
            } else if self.tabs.iter().any(|t| t.status() == Status::Connected) {
                Some("Open sessions will be closed.")
            } else {
                None
            };
            egui::Modal::new(egui::Id::unique("about")).frame(ui_kit::dialog_frame(ctx)).show(ctx, |ui| {
                ui.set_width(360.0);
                ui.horizontal(|ui| {
                    ui.label(ICON_TERMINAL.rich_text().size(32.0).color(t.ui.primary.c32()));
                    ui.vertical(|ui| {
                        ui.label(RichText::new("Kestrel").font(semibold(18.0)));
                        ui.label(RichText::new(format!("Version {}", env!("CARGO_PKG_VERSION"))).color(t.ui.text_muted.c32()));
                    });
                });
                ui.add_space(12.0);
                if self.updater.ui(ui, &t, lost) {
                    ctx.send_viewport_cmd(ViewportCommand::Close);
                }
                ui.add_space(12.0);
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui_kit::filled(ui, &t, None, "OK").clicked() || ui.input(|i| i.key_pressed(Key::Escape) || i.key_pressed(Key::Enter)) {
                        self.show_about = false;
                    }
                });
            });
        }
        if self.show_keys {
            egui::Modal::new(egui::Id::unique("keys")).frame(ui_kit::dialog_frame(ctx)).show(ctx, |ui| {
                ui.label(RichText::new("Keyboard shortcuts").font(semibold(14.0)));
                ui.add_space(8.0);
                keys_grid(ui, &t);
                ui.add_space(12.0);
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui_kit::filled(ui, &t, None, "Close").clicked() || ui.input(|i| i.key_pressed(Key::Escape) || i.key_pressed(Key::Enter)) {
                        self.show_keys = false;
                    }
                });
            });
        }
    }

    /// The first question from the tab the user looks at.
    fn active_prompt(&self) -> Option<usize> {
        let id = self.tabs.get(self.active)?.id;
        self.prompts.iter().position(|p| p.p.tab_id == id)
    }

    fn prompt_dialog(&mut self, ctx: &egui::Context) {
        let quiet = self.last_key.elapsed();
        let Some(at) = self.active_prompt() else { return };
        let pp = &mut self.prompts[at];
        // Nobody can have read it before that, so a click then was meant for something else.
        let seen = pp.shown.get_or_insert_with(Instant::now).elapsed();
        if seen < PROMPT_QUIET {
            ctx.request_repaint_after(PROMPT_QUIET - seen);
        }
        if quiet >= PROMPT_QUIET {
            pp.ready = true;
        } else if !pp.ready {
            ctx.request_repaint_after(PROMPT_QUIET - quiet);
        }
        let ready = pp.ready;
        let theme = &self.theme;
        let mut result: Option<bool> = None;
        let tab_name = self.tabs.iter().find(|t| t.id == pp.p.tab_id).map(|t| t.cfg.display_name()).unwrap_or_default();
        egui::Modal::new(egui::Id::unique(("prompt", pp.p.tab_id, pp.p.title.as_str()))).frame(crate::ui_kit::dialog_frame(ctx)).show(ctx, |ui| {
            ui.set_width(420.0);
            let enter = ready && ui.input(|i| i.key_pressed(Key::Enter));
            let (icon, icon_c) = if pp.p.danger { (ICON_WARNING, theme.ui.error.c32()) } else if pp.p.fields.iter().any(|f| f.secret) { (ICON_LOCK, theme.ui.primary.c32()) } else { (ICON_INFO, theme.ui.primary.c32()) };
            ui.label(icon.rich_text().size(26.0).color(icon_c));
            ui.add_space(2.0);
            let title = RichText::new(&pp.p.title).font(semibold(14.0));
            ui.label(if pp.p.danger { title.color(theme.ui.error.c32()) } else { title });
            ui.label(RichText::new(&tab_name).size(12.5).color(theme.ui.text_muted.c32()));
            ui.add_space(8.0);
            if !pp.p.message.trim().is_empty() {
                ui.label(&pp.p.message);
            }
            if !pp.p.detail.is_empty() {
                ui.add_space(6.0);
                egui::Frame::new()
                    .fill(theme.ui.surface_variant.c32())
                    .corner_radius(ui_kit::RADIUS)
                    .inner_margin(egui::Margin::same(10))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.add(egui::Label::new(RichText::new(&pp.p.detail).monospace()).selectable(true));
                    });
            }
            ui.add_space(8.0);
            let n = pp.p.fields.len();
            for (i, f) in pp.p.fields.iter_mut().enumerate() {
                if n > 1 || !f.label.eq_ignore_ascii_case("password") {
                    ui.label(RichText::new(&f.label).size(12.5).color(theme.ui.text_muted.c32()));
                }
                let r = ui.add_enabled(ready, ui_kit::Secret(ui_kit::line_edit(&mut f.value).password(f.secret).desired_width(f32::INFINITY).hint_text(&f.label)));
                if i == 0 && ready && !ui.ctx().memory(|m| m.focused().is_some()) {
                    r.request_focus();
                }
                if enter && i == n - 1 {
                    result = Some(true);
                }
            }
            if let Some(label) = &pp.p.remember {
                ui.add_space(4.0);
                crate::ui_kit::checkbox(ui, &mut pp.remember, label.as_str());
            }
            let (a, c) = dialog_buttons(ui, theme, &pp.p.accept_label, pp.p.danger, seen >= PROMPT_QUIET);
            // Without a field to fill in, the question is whether to trust something.
            // That takes a click, not a stray Enter or space bar.
            if if n == 0 { a.clicked_by(egui::PointerButton::Primary) } else { a.clicked() } {
                result = Some(true);
            }
            if c || (ready && ui.input(|i| i.key_pressed(Key::Escape))) {
                result = Some(false);
            }
        });
        if let Some(ok) = result {
            let Some(mut pp) = self.prompts.remove(at) else { return };
            let remember = pp.remember;
            let reply = ok.then(|| PromptReply { values: pp.p.fields.iter_mut().map(|f| std::mem::take(&mut f.value)).collect(), remember });
            let _ = pp.p.reply.send(reply);
            self.focus_active();
        }
    }

    /// Show text that would run as commands before pasting it.
    fn paste_dialog(&mut self, ctx: &egui::Context) {
        let Some(tab) = self.tabs.get_mut(self.active) else { return };
        let tab_name = tab.cfg.display_name();
        let Some(tv) = tab.term.as_mut() else { return };
        let Some(text) = &tv.pending_paste else { return };
        // Exactly what would be sent, so nothing in it can go unnoticed.
        let clean = terminal::clean_paste(text);
        let lines: Vec<&str> = clean.strip_suffix('\r').unwrap_or(&clean).split('\r').collect();
        const WIDTH: usize = 58;
        let mut rows: Vec<String> = Vec::new();
        for l in &lines {
            let shown: Vec<char> = l.chars().map(|c| if c == '\t' { '\u{2192}' } else if crate::fs::is_hidden(c) { '\u{fffd}' } else { c }).collect();
            rows.push(shown[..shown.len().min(WIDTH)].iter().collect());
            rows.extend(shown.get(WIDTH..).unwrap_or_default().chunks(WIDTH - 2).map(|c| format!("  {}", c.iter().collect::<String>())));
        }
        let t = &self.theme;
        let mut result = None;
        egui::Modal::new(egui::Id::unique("confirm_paste")).frame(ui_kit::dialog_frame(ctx)).show(ctx, |ui| {
            ui.set_width(480.0);
            let title = if lines.len() == 1 { "Paste and run this line?".to_string() } else { format!("Paste {} lines?", lines.len()) };
            ui.label(RichText::new(title).font(semibold(14.0)));
            ui.label(RichText::new(&tab_name).size(12.5).color(t.ui.text_muted.c32()));
            ui.add_space(8.0);
            let info = if clean.ends_with('\r') {
                "Each line can run as soon as it is pasted."
            } else {
                "The lines can run one after another. The last one waits until you press Enter."
            };
            ui.label(RichText::new(info).color(t.ui.text_muted.c32()));
            ui.add_space(8.0);
            egui::Frame::new().fill(t.ui.surface_variant.c32()).corner_radius(ui_kit::RADIUS).inner_margin(egui::Margin::same(10)).show(ui, |ui| {
                ui.set_width(ui.available_width());
                let h = ui.text_style_height(&egui::TextStyle::Monospace);
                egui::ScrollArea::vertical().max_height(260.0).auto_shrink([false, true]).show_rows(ui, h, rows.len(), |ui, range| {
                    for r in &rows[range] {
                        ui.add(egui::Label::new(RichText::new(r).monospace()).extend());
                    }
                });
            });
            let (a, c) = dialog_actions(ui, t, "Paste", false);
            if a {
                result = Some(true);
            }
            if c || ui.input(|i| i.key_pressed(Key::Escape)) {
                result = Some(false);
            }
        });
        if let Some(ok) = result {
            let text = tv.pending_paste.take();
            if let (true, Some(text)) = (ok, text) {
                tv.paste(&text, false);
            }
            self.focus_active();
        }
    }

    /// Ask what to do with a typed password when the linked credential is also used elsewhere.
    fn shared_save_dialog(&mut self, ctx: &egui::Context) {
        let Some(sh) = &self.shared_save else { return };
        enum Pick {
            Own,
            Shared,
            Not,
        }
        let t = &self.theme;
        let mut pick = None;
        egui::Modal::new(egui::Id::unique("shared_save")).frame(ui_kit::dialog_frame(ctx)).show(ctx, |ui| {
            ui.set_width(480.0);
            ui.label(RichText::new("Where should the password be saved?").font(semibold(14.0)));
            ui.add_space(8.0);
            let mut text = String::new();
            if !sh.others.is_empty() {
                let more = if sh.others.len() > 5 { format!(" and {} more", sh.others.len() - 5) } else { String::new() };
                let list = sh.others.iter().take(5).cloned().collect::<Vec<_>>().join(", ");
                text = format!("The credential \"{}\" is also used by: {list}{more}.", sh.name);
            }
            if !sh.old_username.is_empty() && sh.old_username != sh.username {
                let sep = if text.is_empty() { "" } else { "\n" };
                text += &format!("{sep}\"{}\" is for the user {}, but you logged in as {}.", sh.name, sh.old_username, sh.username);
            }
            ui.label(RichText::new(text).color(t.ui.text_muted.c32()));
            ui.add_space(16.0);
            ui.allocate_ui_with_layout(Vec2::new(ui.available_width(), 26.0), Layout::right_to_left(Align::Center), |ui| {
                if ui_kit::filled(ui, t, None, "New credential for this session").clicked() {
                    pick = Some(Pick::Own);
                }
                if ui.button(format!("Change \"{}\"", truncate(&sh.name, 24))).clicked() {
                    pick = Some(Pick::Shared);
                }
                if ui_kit::text_button(ui, t, None, "Don't save").clicked() || ui.input(|i| i.key_pressed(Key::Escape)) {
                    pick = Some(Pick::Not);
                }
            });
        });
        let Some(pick) = pick else { return };
        let Some(sh) = self.shared_save.take() else { return };
        let into = match pick {
            Pick::Not => return,
            Pick::Own => None,
            Pick::Shared => sh.cfg.credential,
        };
        if self.vault.state() == vault::State::Unlocked {
            self.store_credential(ctx, &sh.cfg, sh.username, sh.password, into);
        } else {
            // Locked in the meantime: unlock, then ask again.
            self.save_credential(ctx, &sh.cfg, sh.username, sh.password);
        }
    }

    /// Lock the vault when nobody has used Kestrel for the chosen time.
    fn auto_lock(&mut self, ctx: &egui::Context) {
        let minutes = self.vault.auto_lock_minutes();
        if minutes == 0 || self.vault.state() != vault::State::Unlocked {
            return;
        }
        let limit = Duration::from_secs(minutes as u64 * 60);
        let idle = self.last_input.elapsed().max(self.last_input_clock.elapsed().unwrap_or_default());
        match limit.checked_sub(idle) {
            Some(left) if !left.is_zero() => ctx.request_repaint_after(left),
            _ => {
                self.vault.lock();
                self.snackbar(ctx, format!("The vault was locked after {minutes} minutes without use"));
            }
        }
    }

    /// When the vault has been locked, whatever the reason, open sessions must
    /// not keep passwords from it.
    fn follow_vault(&mut self) {
        let open = self.vault.state() == vault::State::Unlocked;
        if self.vault_open && !open {
            for t in &self.tabs {
                t.forget_secrets();
                // A login that is still going on has them as well.
                if t.status() == Status::Connecting && t.cfg.credential.is_some() {
                    t.cancel.cancel();
                    self.prompts.retain(|p| p.p.tab_id != t.id);
                }
            }
            self.shared_save = None;
            // It may hold passwords that were read from a file.
            self.transfer.close();
            self.vault_ui.forget_unlocked_state();
        }
        self.vault_open = open;
        self.forget_changed(None);
    }

    /// Open sessions must not go on using a password that was changed or deleted in
    /// the vault. The session `except` is where the change came from.
    fn forget_changed(&mut self, except: Option<Uuid>) {
        let changed = std::mem::take(&mut self.vault.changed);
        for t in &self.tabs {
            if t.cfg.credential.is_some_and(|c| changed.contains(&c)) && Some(t.cfg.id) != except {
                t.forget_secrets();
            }
        }
    }

    fn used_now(&mut self) {
        self.last_input = Instant::now();
        self.last_input_clock = SystemTime::now();
    }

    /// Note when the user last did something. While the window is hidden the same
    /// events are handed over again and again, so they do not count.
    fn note_input(&mut self, raw: &egui::RawInput) {
        use egui::Event as E;
        let hidden = raw.viewports.get(&raw.viewport_id).is_some_and(|v| v.minimized == Some(true) || v.occluded == Some(true));
        if hidden {
            return;
        }
        // Not all systems tell that a window is hidden, so also skip what was counted.
        for e in raw.events.iter().skip(self.counted) {
            match e {
                E::Key { .. } | E::Text(_) | E::Paste(_) | E::Copy | E::Cut | E::Ime(_) => {
                    self.last_key = Instant::now();
                    self.used_now();
                }
                // Windows also reports the pointer when it has not moved.
                E::PointerMoved(p) if self.pointer != Some(*p) => {
                    self.pointer = Some(*p);
                    self.used_now();
                }
                E::PointerButton { .. } | E::MouseWheel { .. } | E::Touch { .. } => self.used_now(),
                _ => {}
            }
        }
    }

    fn draw_snackbar(&mut self, ctx: &egui::Context) {
        let Some((msg, until)) = &self.snack else { return };
        let now = ctx.input(|i| i.time);
        if now > *until {
            self.snack = None;
            return;
        }
        let t = &self.theme;
        egui::Area::new(egui::Id::unique("snackbar"))
            .anchor(Align2::CENTER_BOTTOM, egui::vec2(0.0, -28.0))
            .order(egui::Order::Tooltip)
            .interactable(false)
            .show(ctx, |ui| {
                egui::Frame::new()
                    .fill(t.ui.text.c32())
                    .corner_radius(ui_kit::RADIUS)
                    .inner_margin(egui::Margin::symmetric(18, 12))
                    .shadow(egui::Shadow { offset: [0, 4], blur: 16, spread: 0, color: Color32::from_black_alpha(80) })
                    .show(ui, |ui| {
                        let text = ui.painter().layout_no_wrap(msg.clone(), egui::TextStyle::Body.resolve(ui.style()), Color32::WHITE);
                        ui.set_min_width((text.size().x + 1.0).min(560.0));
                        ui.label(RichText::new(msg.as_str()).color(t.ui.background.c32()))
                    });
            });
        ctx.request_repaint_after(std::time::Duration::from_millis(250));
    }
}

impl eframe::App for App {
    /// Restore AltGr characters (reported as Ctrl+Alt on Windows) that the
    /// windowing layer drops, for both the terminal and text fields.
    fn raw_input_hook(&mut self, ctx: &egui::Context, raw: &mut egui::RawInput) {
        // First, so that the input that ends a long pause does not come too early.
        self.auto_lock(ctx);
        self.note_input(raw);
        self.counted = raw.events.len();
        if !cfg!(windows) || !raw.events.iter().any(|e| matches!(e, egui::Event::Key { modifiers, .. } if modifiers.ctrl && modifiers.alt)) {
            return;
        }
        let mut out = Vec::with_capacity(raw.events.len() + 1);
        for ev in raw.events.drain(..) {
            let extra = match &ev {
                egui::Event::Key { key, physical_key, pressed: true, modifiers, .. } if modifiers.ctrl && modifiers.alt => {
                    crate::keyboard::altgr_text(physical_key.unwrap_or(*key), modifiers.shift).map(egui::Event::Text)
                }
                _ => None,
            };
            match extra {
                // Replace the key event so Ctrl+Alt shortcuts don't fire as well.
                Some(text) => out.push(text),
                None => out.push(ev),
            }
        }
        raw.events = out;
        self.counted = raw.events.len();
    }

    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        // Another window may have locked things down, also while this one is not used.
        self.vault.follow_file();
        if self.vault.state() == vault::State::Unlocked {
            ctx.request_repaint_after(Duration::from_secs(3));
        }
        self.auto_lock(ctx);
        self.follow_vault();
    }

    fn clear_color(&self, _visuals: &egui::Visuals) -> [f32; 4] {
        self.theme.ui.surface.c32().to_normalized_gamma_f32()
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        // This frame uses up the input.
        self.counted = 0;

        // Tabs whose shell ended normally (e.g. `exit`) close themselves, unless files
        // that were edited there are not uploaded.
        let exited: Vec<u64> = self.tabs.iter().filter(|t| t.status() == Status::Exited && t.unsaved().is_empty()).map(|t| t.id).collect();
        for id in exited {
            self.close_tab(id);
        }
        if self.active >= self.tabs.len() {
            self.active = self.tabs.len().saturating_sub(1);
        }

        if self.start_locked {
            self.start_lock(ui, &ctx);
            return;
        }

        self.shortcuts(&ctx);
        self.resize_edges(&ctx);
        let mut actions = Vec::new();
        self.title_bar(ui);
        self.menu_row(ui, &mut actions);
        if self.settings.show_toolbar {
            self.toolbar(ui, &mut actions);
        }
        if self.settings.show_status_bar {
            self.status_bar(ui);
        }
        if self.settings.show_sidebar {
            self.session_manager(ui, &mut actions);
        }
        let card_fill = match self.tabs.get(self.active) {
            Some(t) if t.term.is_some() => self.palette.bg,
            _ => self.theme.ui.background.c32(),
        };
        let surface = self.theme.ui.surface.c32();
        egui::CentralPanel::default().frame(egui::Frame::new().fill(card_fill)).show(ui, |ui| {
            if self.tabs.is_empty() {
                self.welcome(ui, &mut actions);
            } else {
                egui::Panel::top("tab_strip")
                    .exact_size(TAB_H)
                    .show_separator_line(false)
                    .frame(egui::Frame::new().fill(surface))
                    .show(ui, |ui| self.tab_strip(ui, card_fill, &mut actions));
                self.tab_content(ui, card_fill, &mut actions);
            }
        });
        for a in actions {
            self.run(&ctx, a);
        }
        self.dialogs(&ctx);
        self.follow_vault();
        self.draw_snackbar(&ctx);

        self.window_outline(&ctx);
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        for t in &mut self.tabs {
            t.shutdown();
        }
        crate::fs::remove_edit_dir();
    }
}

/// Things the menus, toolbar, session manager and banners can ask for.
/// Collected while drawing and applied afterwards.
enum Action {
    NewSession,
    NewSessionIn(String),
    NewFolder(String),
    RenameFolder(String),
    DeleteFolder(String),
    LocalShell,
    Select(Uuid),
    Connect(Uuid),
    Edit(Uuid),
    /// Edit the session of the current tab, or save it as a new one.
    EditTab,
    Duplicate(Uuid),
    Delete(Uuid),
    Move(Uuid, String),
    Reconnect,
    Disconnect,
    CloseTab,
    Copy,
    Paste,
    SelectAll,
    ClearScrollback,
    ToggleSidebar,
    ToggleToolbar,
    ToggleStatusBar,
    ToggleBrowser,
    NextTab,
    PrevTab,
    Settings,
    Vault,
    LockVault,
    About,
    Import,
    Export,
    Keys,
    Exit,
}

/// Session manager tree drawing (folders and sessions).
struct Tree<'a> {
    theme: &'a Theme,
    sessions: &'a [SessionConfig],
    folders: &'a [String],
    selected: Option<Uuid>,
}

impl Tree<'_> {
    fn row(&self, ui: &mut egui::Ui, id: egui::Id, sense: Sense) -> (Rect, egui::Response) {
        let w = ui.available_width();
        let (rect, _) = ui.allocate_exact_size(Vec2::new(w, ROW_H), Sense::hover());
        let resp = ui.interact(rect, id, sense);
        (rect, resp)
    }

    fn highlight(&self, ui: &egui::Ui, rect: Rect, resp: &egui::Response, selected: bool, drop: bool) {
        ui_kit::row_highlight(ui.painter(), self.theme, rect, selected, resp.hovered());
        if drop {
            ui.painter().rect_stroke(rect, 0.0, Stroke::new(1.0, self.theme.ui.primary.c32()), egui::StrokeKind::Inside);
        }
    }

    fn has_children(&self, path: &str) -> bool {
        self.sessions.iter().any(|s| s.folder.trim_matches('/') == path)
            || self.folders.iter().any(|f| f.rsplit_once('/').is_some_and(|(parent, _)| parent == path))
    }

    /// Draw the subfolders and sessions directly inside `path` ("" = root).
    /// `more` holds, for each ancestor depth 1..depth, whether it has a later sibling.
    fn folder_children(&self, ui: &mut egui::Ui, path: &str, depth: usize, more: &[bool], actions: &mut Vec<Action>) {
        let subfolders: Vec<&String> = self
            .folders
            .iter()
            .filter(|f| match f.rsplit_once('/') {
                Some((parent, _)) => parent == path,
                None => path.is_empty(),
            })
            .collect();
        let mut sessions: Vec<&SessionConfig> = self.sessions.iter().filter(|s| s.folder.trim_matches('/') == path).collect();
        sessions.sort_by_key(|s| s.display_name().to_lowercase());
        let total = subfolders.len() + sessions.len();
        for (i, f) in subfolders.into_iter().enumerate() {
            self.folder_row(ui, f, depth, more, i + 1 == total, actions);
        }
        let offset = total - sessions.len();
        for (i, s) in sessions.into_iter().enumerate() {
            self.session_row(ui, s, depth, more, offset + i + 1 == total, false, actions);
        }
    }

    fn folder_row(&self, ui: &mut egui::Ui, path: &str, depth: usize, more: &[bool], last: bool, actions: &mut Vec<Action>) {
        let u = &self.theme.ui;
        let open_id = egui::Id::unique(("folder_open", path));
        let mut open = ui.ctx().data_mut(|d| *d.get_persisted_mut_or(open_id, true));
        let (rect, resp) = self.row(ui, egui::Id::unique(("folder_row", path)), Sense::click());
        let drop = resp.dnd_hover_payload::<Uuid>().is_some();
        // Same layout as the file browser tree: chevron column, icon, name.
        let left = rect.left() + 4.0;
        let x = left + depth as f32 * ui_kit::TREE_INDENT;
        self.highlight(ui, rect.with_min_x(x + ui_kit::TREE_INDENT - 1.0), &resp, false, drop);
        let p = ui.painter();
        let lines = ui_kit::tree_line_color(self.theme);
        ui_kit::tree_guides(p, rect, left, depth, more, last, x + 3.0, lines);
        let kids = open && self.has_children(path);
        ui_kit::tree_expander(p, egui::pos2(x + 8.0, rect.center().y), open, kids.then_some(rect.bottom()), self.theme);
        let fi = if open { ICON_FOLDER_OPEN } else { ICON_FOLDER };
        p.text(egui::pos2(x + 25.0, rect.center().y), Align2::CENTER_CENTER, fi.codepoint, FontId::new(16.0, fi.font_family()), ui_kit::FOLDER_COLOR);
        let name = path.rsplit('/').next().unwrap_or(path);
        let font = FontId::proportional(12.0);
        let name = ui_kit::elide(p, name, &font, rect.right() - 6.0 - (x + 38.0));
        ui_kit::paint_text(p, egui::pos2(x + 38.0, rect.center().y), Align2::LEFT_CENTER, name, font, u.text.c32());
        if resp.clicked() || resp.double_clicked() {
            open = !open;
            ui.ctx().data_mut(|d| d.insert_persisted(open_id, open));
        }
        if let Some(id) = resp.dnd_release_payload::<Uuid>() {
            actions.push(Action::Move(*id, path.to_string()));
        }
        resp.context_menu(|ui| {
            ui_kit::menu_list(ui);
            if ui.button(ic(ICON_ADD_BOX, "New session here...")).clicked() {
                actions.push(Action::NewSessionIn(path.to_string()));
            }
            if ui.button(ic(ICON_CREATE_NEW_FOLDER, "New subfolder...")).clicked() {
                actions.push(Action::NewFolder(path.to_string()));
            }
            ui.separator();
            if ui.button(ic(ICON_EDIT, "Rename...")).clicked() {
                actions.push(Action::RenameFolder(path.to_string()));
            }
            if ui.button(RichText::new(ic(ICON_DELETE, "Delete folder...")).color(u.error.c32())).clicked() {
                actions.push(Action::DeleteFolder(path.to_string()));
            }
        });
        if open {
            let mut child_more = more.to_vec();
            if depth > 0 {
                child_more.push(!last);
            }
            self.folder_children(ui, path, depth + 1, &child_more, actions);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn session_row(&self, ui: &mut egui::Ui, s: &SessionConfig, depth: usize, more: &[bool], last: bool, show_folder: bool, actions: &mut Vec<Action>) {
        let u = &self.theme.ui;
        let (rect, resp) = self.row(ui, egui::Id::unique(("session_row", s.id)), Sense::click_and_drag());
        let selected = self.selected == Some(s.id);
        // Inside a folder the tree's elbow runs through the chevron column to the icon,
        // lined up with folder icons; top-level sessions start at the edge (no empty column).
        let left = rect.left() + 4.0;
        let base = left + depth as f32 * ui_kit::TREE_INDENT;
        let x = if depth == 0 { base - ui_kit::TREE_INDENT } else { base };
        // The highlight starts at the icon and leaves the tree lines clear.
        let mark = rect.with_min_x((x + ui_kit::TREE_INDENT - 1.0).max(rect.left()));
        self.highlight(ui, mark, &resp, selected, false);
        let p = ui.painter();
        ui_kit::tree_guides(p, rect, left, depth, more, last, mark.left(), ui_kit::tree_line_color(self.theme));
        let icon = proto_icon(s.protocol);
        p.text(egui::pos2(x + 25.0, rect.center().y), Align2::CENTER_CENTER, icon.codepoint, FontId::new(15.0, icon.font_family()), u.primary.c32());
        // Text stops before the key column so it never runs under the icon.
        let key_w = if s.credential.is_some() { 22.0 } else { 0.0 };
        let right = rect.right() - 6.0 - key_w;
        let name_font = FontId::proportional(12.0);
        let name = ui_kit::elide(p, &s.display_name(), &name_font, right - (x + 38.0));
        let name_rect = ui_kit::paint_text(p, egui::pos2(x + 38.0, rect.center().y), Align2::LEFT_CENTER, name, name_font, u.text.c32());
        // Protocol and address are shown in the details box when the session is
        // selected; filter results add the folder to tell sessions apart.
        let extra = if show_folder { s.folder.clone() } else { String::new() };
        let extra_x = name_rect.right() + 8.0;
        if !extra.is_empty() && right - extra_x > 24.0 {
            let small = FontId::proportional(11.5);
            let extra = ui_kit::elide(p, &extra, &small, right - extra_x);
            ui_kit::paint_text(p, egui::pos2(extra_x, rect.center().y), Align2::LEFT_CENTER, extra, small, u.text_muted.c32());
        }
        if s.credential.is_some() {
            let kx = rect.right() - 6.0 - key_w / 2.0;
            p.text(egui::pos2(kx, rect.center().y), Align2::CENTER_CENTER, ICON_KEY.codepoint, FontId::new(13.0, ICON_KEY.font_family()), u.text_muted.c32());
        }
        if resp.drag_started() {
            resp.dnd_set_drag_payload(s.id);
        }
        if resp.dragged() {
            egui::Tooltip::always_open(ui.ctx().clone(), ui.layer_id(), egui::Id::unique("drag_session"), egui::PopupAnchor::Pointer)
                .show(|ui| ui.label(format!("{}  {}", ICON_DRIVE_FILE_MOVE.codepoint, s.display_name())));
        }
        let resp = if s.notes.trim().is_empty() { resp } else { resp.on_hover_text(&s.notes) };
        if resp.double_clicked() {
            actions.push(Action::Connect(s.id));
        } else if resp.clicked() || resp.secondary_clicked() {
            actions.push(Action::Select(s.id));
        }
        resp.context_menu(|ui| {
            ui_kit::menu_list(ui);
            if ui.button(ic(ICON_PLAY_ARROW, "Connect")).clicked() {
                actions.push(Action::Connect(s.id));
            }
            if ui.button(ic(ICON_EDIT, "Edit...")).clicked() {
                actions.push(Action::Edit(s.id));
            }
            if ui.button(ic(ICON_CONTENT_COPY, "Duplicate...")).clicked() {
                actions.push(Action::Duplicate(s.id));
            }
            ui.menu_button(ic(ICON_DRIVE_FILE_MOVE, "Move to"), |ui| {
                ui_kit::menu_list(ui);
                if ui.button("(Top level)").clicked() {
                    actions.push(Action::Move(s.id, String::new()));
                }
                for f in self.folders {
                    if ui.button(f.as_str()).clicked() {
                        actions.push(Action::Move(s.id, f.clone()));
                    }
                }
            });
            ui.separator();
            if ui.button(RichText::new(ic(ICON_DELETE, "Delete")).color(u.error.c32())).clicked() {
                actions.push(Action::Delete(s.id));
            }
        });
    }
}

/// Label/value lines describing a session, for the Session Manager details box.
fn session_details(s: &SessionConfig) -> Vec<(&'static str, String)> {
    let mut rows = vec![("Protocol", s.protocol.label().to_string())];
    match s.protocol {
        Protocol::Serial => {
            rows.push(("Port", s.serial_port.clone()));
            rows.push(("Speed", format!("{} baud", s.baud_rate)));
        }
        Protocol::Local => rows.push(("Shell", if s.shell.is_empty() { "Default shell".into() } else { s.shell.clone() })),
        _ => {
            rows.push(("Host", format!("{}:{}", s.host, s.port)));
            if !s.username.is_empty() {
                rows.push(("User", s.username.clone()));
            }
        }
    }
    if !s.folder.is_empty() {
        rows.push(("Folder", s.folder.clone()));
    }
    if s.credential.is_some() {
        rows.push(("Login", "Saved in vault".into()));
    }
    rows
}

fn draw_session_details(ui: &mut egui::Ui, t: &Theme, rows: &[(&'static str, String)]) {
    let u = &t.ui;
    ui.spacing_mut().item_spacing.y = 0.0;
    ui.add_space(4.0);
    let (line, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 1.0), Sense::hover());
    ui.painter().hline(line.x_range(), line.center().y, Stroke::new(1.0, u.outline.c32()));
    ui.add_space(4.0);
    let font = FontId::proportional(12.0);
    for (label, value) in rows {
        let (rect, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 19.0), Sense::hover());
        let p = ui.painter();
        let cy = rect.center().y;
        ui_kit::paint_text(p, egui::pos2(rect.left() + 6.0, cy), Align2::LEFT_CENTER, *label, font.clone(), u.text_muted.c32());
        let vx = rect.left() + 66.0;
        let shown = ui_kit::elide(p, value, &font, (rect.right() - 6.0 - vx).max(0.0));
        let elided = shown != *value;
        ui_kit::paint_text(p, egui::pos2(vx, cy), Align2::LEFT_CENTER, shown, font.clone(), u.text.c32());
        if elided {
            resp.on_hover_text(value.as_str());
        }
    }
}

fn keys_grid(ui: &mut egui::Ui, t: &Theme) {
    let keys = [
        ("Ctrl+Shift+N", "New session"),
        ("Ctrl+Shift+T", "Local shell"),
        ("Alt+R", "Enter host"),
        ("Ctrl+Shift+W", "Close tab"),
        ("Ctrl+Tab", "Next tab"),
        ("Ctrl+Shift+Tab", "Previous tab"),
        ("Ctrl+C", "Copy marked text"),
        ("Ctrl+Shift+V", "Paste"),
        ("Shift+PageUp/Down", "Scroll back"),
        ("Ctrl+,", "Settings"),
    ];
    egui::Grid::new("keys_grid").num_columns(4).spacing([12.0, 6.0]).show(ui, |ui| {
        for (n, (k, d)) in keys.into_iter().enumerate() {
            egui::Frame::new()
                .fill(t.ui.surface_variant.c32())
                .stroke(Stroke::new(1.0, t.ui.outline.c32()))
                .corner_radius(ui_kit::RADIUS)
                .inner_margin(egui::Margin::symmetric(6, 1))
                .show(ui, |ui| ui.label(RichText::new(k).size(11.5).monospace()));
            ui.label(RichText::new(d).size(12.5).color(t.ui.text_muted.c32()));
            if n % 2 == 1 {
                ui.end_row();
            }
        }
    });
}
