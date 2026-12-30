//! The windows for export and import.

use crate::config::SessionConfig;
use crate::theme::Theme;
use crate::transfer::{self, Bundle, Imported, Parts, Setup, Typed};
use crate::ui_kit::{self, checkbox, semibold};
use crate::vault::{State, Vault};
use egui::{vec2, Align, Key, Layout, RichText};
use std::path::PathBuf;
use std::time::{Duration, Instant};

pub enum TransferEvent {
    None,
    /// The user wants to unlock or create the vault first.
    OpenVault,
    Exported(String),
    Imported(Imported),
}

struct Export {
    parts: Parts,
    password: Typed,
    repeat: Typed,
    master: Typed,
    /// The password was suggested, so the user has to see it.
    suggested: bool,
    /// Sessions whose private key is a file on this computer.
    key_files: usize,
    error: Option<String>,
}

struct Import {
    path: PathBuf,
    password: Typed,
    /// Once the password was right.
    bundle: Option<Bundle>,
    opened: Instant,
    parts: Parts,
    replace: bool,
    error: Option<String>,
}

#[derive(Default)]
enum Window {
    #[default]
    Closed,
    Export(Box<Export>),
    Import(Box<Import>),
}

#[derive(Default)]
pub struct TransferUi(Window);

/// How long an opened file, with its passwords, waits for the user.
const KEEP_OPEN: Duration = Duration::from_secs(600);

const EVERYTHING: Parts = Parts { sessions: true, settings: true, hosts: true, credentials: true };

impl TransferUi {
    pub fn is_open(&self) -> bool {
        !matches!(self.0, Window::Closed)
    }

    pub fn close(&mut self) {
        self.0 = Window::Closed;
    }

    /// Close an opened file that nobody imports. Call in every frame.
    pub fn expire(&mut self, ctx: &egui::Context) {
        if let Window::Import(i) = &self.0 {
            match KEEP_OPEN.checked_sub(i.opened.elapsed()) {
                Some(left) if !left.is_zero() => ctx.request_repaint_after(left),
                _ => self.close(),
            }
        }
    }

    pub fn start_export(&mut self, sessions: &[SessionConfig], vault: &Vault) {
        self.0 = Window::Export(Box::new(Export {
            // Passwords only when the user asks for them.
            parts: Parts { credentials: vault.state() == State::Unlocked && !vault.credentials().is_empty(), ..EVERYTHING },
            password: Typed::default(),
            repeat: Typed::default(),
            master: Typed::default(),
            suggested: false,
            key_files: sessions.iter().filter(|s| !s.key_path.trim().is_empty()).count(),
            error: None,
        }));
    }

    pub fn start_import(&mut self) {
        if let Some(path) = rfd::FileDialog::new().add_filter("Kestrel export", &["kestrel"]).add_filter("All files", &["*"]).pick_file() {
            self.open_file(path);
        }
    }

    fn open_file(&mut self, path: PathBuf) {
        self.0 = Window::Import(Box::new(Import { path, password: Typed::default(), bundle: None, opened: Instant::now(), parts: EVERYTHING, replace: false, error: None }));
    }

    pub fn show(&mut self, ctx: &egui::Context, t: &Theme, setup: &mut Setup) -> TransferEvent {
        let (event, close) = match &mut self.0 {
            Window::Closed => return TransferEvent::None,
            Window::Export(e) => e.show(ctx, t, setup),
            Window::Import(i) => i.show(ctx, t, setup),
        };
        if close {
            self.close();
        }
        event
    }
}

fn hint(ui: &mut egui::Ui, t: &Theme, text: &str) {
    ui.label(RichText::new(text).size(12.0).color(t.ui.text_muted.c32()));
}

fn secret(ui: &mut egui::Ui, t: &Theme, label: &str, value: &mut Typed) -> egui::Response {
    hint(ui, t, label);
    let r = ui.add(ui_kit::Secret(ui_kit::line_edit(&mut value.0).password(true).desired_width(f32::INFINITY)));
    ui.add_space(4.0);
    r
}

fn problem(ui: &mut egui::Ui, t: &Theme, error: &Option<String>) {
    if let Some(e) = error {
        ui.add_space(4.0);
        ui.label(RichText::new(e).color(t.ui.error.c32()));
    }
}

/// The buttons at the bottom: (accepted, cancelled).
fn buttons(ui: &mut egui::Ui, t: &Theme, label: &str, enabled: bool) -> (bool, bool) {
    ui.add_space(12.0);
    ui.allocate_ui_with_layout(vec2(ui.available_width(), 26.0), Layout::right_to_left(Align::Center), |ui| {
        let ok = ui.add_enabled_ui(enabled, |ui| ui_kit::filled(ui, t, None, label).clicked()).inner;
        (ok, ui_kit::text_button(ui, t, None, "Cancel").clicked() || ui.input(|i| i.key_pressed(Key::Escape)))
    })
    .inner
}

fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

impl Export {
    fn show(&mut self, ctx: &egui::Context, t: &Theme, setup: &mut Setup) -> (TransferEvent, bool) {
        let mut event = TransferEvent::None;
        let mut close = false;
        egui::Modal::new(egui::Id::unique("export")).frame(ui_kit::dialog_frame(ctx)).show(ctx, |ui| {
            ui.set_width(420.0);
            ui.label(RichText::new("Export").font(semibold(14.0)));
            ui.add_space(4.0);
            hint(ui, t, "Saves your setup in one file, for example to move to another computer. The file is encrypted with the password you choose here.");
            ui.add_space(8.0);
            let p = &mut self.parts;
            checkbox(ui, &mut p.sessions, format!("Sessions and folders ({})", setup.sessions.len()));
            if p.sessions && self.key_files > 0 {
                hint(ui, t, &format!("{} a private key file on this computer. Copy those files yourself.", plural(self.key_files, "session uses", "sessions use")));
            }
            checkbox(ui, &mut p.settings, "Settings and your own themes");
            checkbox(ui, &mut p.hosts, "Trusted host keys");
            let unlocked = setup.vault.state() == State::Unlocked;
            if unlocked {
                checkbox(ui, &mut p.credentials, format!("Passwords and keys from the vault ({})", setup.vault.credentials().len()));
            } else {
                p.credentials = false;
                if setup.vault.state() == State::Locked {
                    ui.horizontal(|ui| {
                        hint(ui, t, "The vault is locked, so its passwords and keys are left out.");
                        if ui_kit::text_button(ui, t, None, "Unlock").clicked() {
                            event = TransferEvent::OpenVault;
                        }
                    });
                }
            }
            ui.add_space(8.0);
            let mut typed = secret(ui, t, "Password for the file (at least 12 characters)", &mut self.password).changed();
            typed |= secret(ui, t, "Repeat the password", &mut self.repeat).changed();
            self.suggested &= !typed;
            if self.suggested {
                hint(ui, t, "Write this password down, or keep it in a password manager:");
                ui.horizontal(|ui| {
                    ui.label(RichText::new(&self.password.0).monospace().size(14.0));
                    if ui_kit::text_button(ui, t, None, "Copy").clicked() {
                        ui.copy_text(self.password.0.clone());
                    }
                });
            } else if ui_kit::text_button(ui, t, None, "Suggest a password").clicked() {
                let new = transfer::suggest();
                self.password = Typed(new.to_string());
                self.repeat = Typed(new.to_string());
                self.suggested = true;
            }
            ui.add_space(6.0);
            let master = self.parts.credentials && setup.vault.has_master_password();
            if master {
                secret(ui, t, "Master password of the vault", &mut self.master);
            }
            hint(ui, t, "Without the password for the file, nobody can open it, not even you.");
            problem(ui, t, &self.error);
            let p = self.parts;
            let any = p.sessions || p.settings || p.hosts || p.credentials;
            let ready = any && !self.password.0.is_empty() && !self.repeat.0.is_empty() && (!master || !self.master.0.is_empty());
            let (ok, cancel) = buttons(ui, t, "Export...", ready);
            close = cancel;
            if ok {
                match self.run(setup) {
                    Ok(Some(text)) => {
                        event = TransferEvent::Exported(text);
                        close = true;
                    }
                    Ok(None) => {}
                    Err(e) => self.error = Some(e),
                }
            }
        });
        (event, close)
    }

    /// Returns None when the user did not choose a file.
    fn run(&mut self, setup: &mut Setup) -> Result<Option<String>, String> {
        self.check(setup.vault)?;
        self.error = None;
        let Some(path) = rfd::FileDialog::new().add_filter("Kestrel export", &["kestrel"]).set_file_name("My setup.kestrel").save_file() else { return Ok(None) };
        transfer::write(&setup.export(self.parts)?, &self.password.0, &path)?;
        Ok(Some(format!("Exported to {}", path.display())))
    }

    fn check(&mut self, vault: &Vault) -> Result<(), String> {
        if let Some(why) = transfer::weakness(&self.password.0) {
            return Err(format!("{why} Whoever gets the file can guess as often as they like."));
        }
        if self.password.0 != self.repeat.0 {
            return Err("The two passwords are not the same.".into());
        }
        // Someone at an unlocked computer must not be able to take all passwords along.
        if self.parts.credentials {
            let master = self.master.take();
            vault.check_master(&master)?;
            if *master == self.password.0 {
                return Err("Choose another password than your master password. Otherwise the file could give that away too.".into());
            }
        }
        Ok(())
    }
}

impl Import {
    fn show(&mut self, ctx: &egui::Context, t: &Theme, setup: &mut Setup) -> (TransferEvent, bool) {
        let mut event = TransferEvent::None;
        let mut close = false;
        egui::Modal::new(egui::Id::unique("import")).frame(ui_kit::dialog_frame(ctx)).show(ctx, |ui| {
            ui.set_width(420.0);
            ui.label(RichText::new("Import").font(semibold(14.0)));
            ui.add_space(4.0);
            let name = self.path.file_name().unwrap_or_default().to_string_lossy();
            hint(ui, t, &name.chars().filter(|c| !crate::fs::is_hidden(*c)).take(80).collect::<String>());
            ui.add_space(8.0);
            let Some(b) = &self.bundle else {
                let enter = ui.input(|i| i.key_pressed(Key::Enter));
                let r = secret(ui, t, "Password of the file", &mut self.password);
                let entered = enter && r.lost_focus() && !self.password.0.is_empty();
                if ctx.memory(|m| m.focused().is_none()) {
                    r.request_focus();
                }
                problem(ui, t, &self.error);
                let (ok, cancel) = buttons(ui, t, "Open", !self.password.0.is_empty());
                close = cancel;
                if ok || entered {
                    match transfer::read(&self.path, &self.password.take()) {
                        Ok(b) => {
                            self.parts = Parts { sessions: !b.sessions.is_empty() || !b.folders.is_empty(), settings: b.settings.is_some(), hosts: !b.known_hosts.trim().is_empty(), credentials: !b.credentials.is_empty() };
                            self.bundle = Some(b);
                            self.opened = Instant::now();
                            self.error = None;
                        }
                        Err(e) => self.error = Some(e),
                    }
                }
                return;
            };
            hint(ui, t, "Only import files from people you trust: sessions can contain commands and programs to run.");
            ui.add_space(8.0);
            let p = &mut self.parts;
            let part = |ui: &mut egui::Ui, there: bool, on: &mut bool, text: String| {
                if there {
                    checkbox(ui, on, text);
                }
            };
            part(ui, !b.sessions.is_empty() || !b.folders.is_empty(), &mut p.sessions, format!("Sessions and folders ({})", b.sessions.len()));
            let commands = b.sessions_with_commands();
            if p.sessions && !commands.is_empty() {
                let names: Vec<String> = commands.iter().take(5).map(|n| n.chars().take(40).collect()).collect();
                let more = if commands.len() > 5 { format!(" and {} more", commands.len() - 5) } else { String::new() };
                let text = format!("{} when opened: {}{more}. Look at them first if you did not make this file.", plural(commands.len(), "session runs a command or program", "sessions run a command or program"), names.join(", "));
                ui.label(RichText::new(text).size(12.0).color(t.ui.warning.c32()));
            }
            part(ui, b.settings.is_some(), &mut p.settings, "Settings and themes (instead of the settings here)".into());
            if p.settings && b.settings.is_some() {
                hint(ui, t, "The default shell and stricter safety settings of this computer stay.");
            }
            part(ui, !b.known_hosts.trim().is_empty(), &mut p.hosts, "Trusted host keys, for hosts that are new here".into());
            part(ui, !b.credentials.is_empty(), &mut p.credentials, format!("Passwords and keys ({})", b.credentials.len()));
            let state = setup.vault.state();
            let wait = p.credentials && !b.credentials.is_empty() && state != State::Unlocked;
            if wait {
                ui.horizontal(|ui| {
                    let (text, label) = if state == State::Locked { ("Passwords go into the vault, which is locked.", "Unlock") } else { ("Passwords go into the vault. Create one first.", "Create vault") };
                    hint(ui, t, text);
                    if ui_kit::text_button(ui, t, None, label).clicked() {
                        event = TransferEvent::OpenVault;
                    }
                });
            }
            ui.add_space(8.0);
            checkbox(ui, &mut self.replace, "Replace sessions, passwords and themes that are different here");
            problem(ui, t, &self.error);
            let p = self.parts;
            let (ok, cancel) = buttons(ui, t, "Import", !wait && (p.sessions || p.settings || p.hosts || p.credentials));
            close = cancel;
            if ok {
                match setup.import(b, p, self.replace) {
                    Ok(done) => {
                        event = TransferEvent::Imported(done);
                        close = true;
                    }
                    Err(e) => self.error = Some(e),
                }
            }
        });
        (event, close)
    }
}
