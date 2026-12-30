//! Credential vault UI: the unlock modal and the vault manager window.
//!
//! Secrets typed into this UI are zeroized when they are no longer needed
//! (drafts, password fields). Nothing in here logs or prints secret values.

use crate::config::SessionConfig;
use crate::theme::Theme;
use crate::fido;
use crate::vault::{Credential, NEEDS_SECURITY_KEY, State, Vault};
use std::sync::mpsc::{Receiver, TryRecvError};
use crate::ui_kit::IconButton;
use egui::{vec2, Align, Align2, Color32, CornerRadius, FontId, Layout, Pos2, RichText, Sense, TextEdit};
use egui_material_icons::icons::*;
use egui_material_icons::MaterialIcon;
use std::collections::HashMap;
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

/// Largest file accepted by "Load from file..." for private keys.
const MAX_KEY_FILE: u64 = 256 * 1024;
const LIST_WIDTH: f32 = 240.0;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VaultEvent {
    None,
    /// The vault was unlocked through the unlock modal.
    Unlocked,
    /// The user dismissed the unlock modal.
    UnlockCancelled,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum View {
    Credentials,
    Security,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Target {
    Existing(Uuid),
    New,
}

enum Msg {
    Ok(String),
    Warn(String),
    Err(String),
}

struct UnlockPrompt {
    reason: String,
    /// Shown while Kestrel itself is locked: declining means quitting.
    at_start: bool,
    password: String,
    error: Option<String>,
    /// Keep requesting keyboard focus for the password field until it has it.
    focus: bool,
    /// A security key request running on a worker thread.
    key_rx: Option<Receiver<Result<fido::Answer, String>>>,
    /// Master password already checked, waiting for the key (required mode).
    pending_pw: Option<Zeroizing<String>>,
}

impl Drop for UnlockPrompt {
    fn drop(&mut self) {
        self.password.zeroize();
    }
}

/// A change to who can open the vault, waiting for the master password.
#[derive(Clone, PartialEq)]
enum Change {
    Require(bool),
    RemoveKey(Uuid, String),
    AddKey,
    Keychain(bool),
    AtStart(bool),
}

/// Working copy of the credential being edited.
struct Draft {
    cred: Credential,
    is_new: bool,
}

impl Drop for Draft {
    fn drop(&mut self) {
        self.cred.zeroize();
    }
}

pub struct VaultUi {
    open: bool,
    /// Bumped on every open so the window starts centered again.
    opened: u32,
    view: View,
    unlock: Option<UnlockPrompt>,

    // First-time setup form.
    setup_pw: String,
    setup_confirm: String,
    setup_keychain: bool,
    setup_msg: Option<Msg>,

    // Credentials view.
    search: String,
    draft: Option<Draft>,
    /// Selection change waiting for "discard unsaved changes?" confirmation.
    pending_select: Option<Target>,
    setup_requested: bool,
    show_password: bool,
    show_passphrase: bool,
    show_key: bool,
    confirm_delete: bool,
    editor_msg: Option<Msg>,

    // Security view.
    current_pw: String,
    new_pw: String,
    new_pw_confirm: String,
    security_msg: Option<Msg>,

    // Security keys.
    key_name: String,
    reg_rx: Option<Receiver<Result<fido::Registered, String>>>,
    /// The master password, checked before the key is registered.
    reg_pw: Zeroizing<String>,
    change: Option<Change>,
    change_pw: String,
    change_error: Option<String>,
}

impl Drop for VaultUi {
    fn drop(&mut self) {
        self.setup_pw.zeroize();
        self.setup_confirm.zeroize();
        self.new_pw.zeroize();
        self.new_pw_confirm.zeroize();
        self.current_pw.zeroize();
        self.change_pw.zeroize();
    }
}

impl Default for VaultUi {
    fn default() -> Self {
        Self::new()
    }
}

impl VaultUi {
    pub fn new() -> Self {
        Self {
            open: false,
            opened: 0,
            view: View::Credentials,
            unlock: None,
            setup_pw: String::new(),
            setup_confirm: String::new(),
            setup_keychain: false,
            setup_msg: None,
            search: String::new(),
            draft: None,
            pending_select: None,
            setup_requested: false,
            show_password: false,
            show_passphrase: false,
            show_key: false,
            confirm_delete: false,
            editor_msg: None,
            current_pw: String::new(),
            new_pw: String::new(),
            new_pw_confirm: String::new(),
            security_msg: None,
            key_name: String::new(),
            reg_rx: None,
            reg_pw: Zeroizing::default(),
            change: None,
            change_pw: String::new(),
            change_error: None,
        }
    }

    /// Open the vault manager window.
    pub fn open(&mut self) {
        if !self.open {
            self.opened += 1;
        }
        self.open = true;
    }

    /// Show the unlock modal (only meaningful when the vault is Locked).
    /// `reason` is shown as a subtitle, e.g. "Unlock to connect to prod-db".
    pub fn request_unlock(&mut self, reason: &str) {
        match self.unlock.as_mut() {
            Some(p) => {
                p.reason = reason.to_string();
                p.focus = true;
            }
            None => {
                self.unlock = Some(UnlockPrompt {
                    reason: reason.to_string(),
                    at_start: false,
                    password: String::new(),
                    error: None,
                    focus: true,
                    key_rx: None,
                    pending_pw: None,
                });
            }
        }
    }

    /// Ask for the unlock that opens Kestrel. Reports UnlockCancelled for "Quit".
    pub fn request_start_unlock(&mut self) {
        self.request_unlock("Unlock the vault to open Kestrel");
        if let Some(p) = self.unlock.as_mut() {
            p.at_start = true;
        }
    }

    /// Open the manager on the setup screen because something wants to store a
    /// secret and there is no vault yet. Reports Unlocked once it is created, or
    /// UnlockCancelled when the window is closed without creating it.
    pub fn request_setup(&mut self) {
        self.setup_requested = true;
        self.open();
    }

    pub fn is_open(&self) -> bool {
        self.open
    }

    pub fn unlock_pending(&self) -> bool {
        self.unlock.is_some()
    }

    /// Draw the manager window and/or unlock modal. Call every frame.
    pub fn show(&mut self, ctx: &egui::Context, theme: &Theme, vault: &mut Vault, sessions: &[SessionConfig]) -> VaultEvent {
        if vault.state() != State::Unlocked {
            self.forget_unlocked_state();
        }
        let was_missing = vault.state() == State::Missing;
        if self.open {
            self.show_manager(ctx, theme, vault, sessions);
        }
        if self.setup_requested {
            if was_missing && vault.state() == State::Unlocked {
                self.setup_requested = false;
                return VaultEvent::Unlocked;
            }
            if !self.open {
                self.setup_requested = false;
                return VaultEvent::UnlockCancelled;
            }
        }
        if self.unlock.is_some() {
            return self.show_unlock(ctx, theme, vault);
        }
        if vault.state() == State::Unlocked && !vault.has_master_password() {
            self.show_protect(ctx, theme, vault);
        }
        VaultEvent::None
    }

    /// Vaults created before the master password became mandatory have to get
    /// one before they can be used.
    fn show_protect(&mut self, ctx: &egui::Context, theme: &Theme, vault: &mut Vault) {
        let u = &theme.ui;
        let mut submit = false;
        let mut lock = false;
        egui::Modal::new(egui::Id::unique("kestrel_vault_protect")).frame(crate::ui_kit::dialog_frame(ctx)).show(ctx, |ui| {
            let enter = ui.input(|i| i.key_pressed(egui::Key::Enter));
            ui.set_width(400.0);
            ui.horizontal(|ui| {
                ui.label(ICON_SHIELD.rich_text().size(28.0).color(u.primary.c32()));
                ui.add_space(4.0);
                ui.vertical(|ui| {
                    ui.label(RichText::new("Set a master password").size(14.0).strong().color(u.text.c32()));
                    ui.label(RichText::new("The vault now requires a master password.").color(u.text_muted.c32()));
                });
            });
            ui.add_space(10.0);
            ui.label(
                RichText::new(
                    "Your vault is only protected by your OS account. Choose a master password of at least 8 characters. \
                     Automatic unlock stays on if you use it.",
                )
                .color(u.text_muted.c32()),
            );
            ui.add_space(10.0);
            field_label(ui, theme, "Master password");
            let r1 = ui.add(crate::ui_kit::Secret(crate::ui_kit::line_edit(&mut self.new_pw).password(true).hint_text("Master password").desired_width(f32::INFINITY)));
            if ctx.memory(|m| m.focused().is_none()) {
                r1.request_focus();
            }
            ui.add_space(6.0);
            field_label(ui, theme, "Confirm master password");
            let r2 = ui.add(
                crate::ui_kit::Secret(crate::ui_kit::line_edit(&mut self.new_pw_confirm).password(true).hint_text("Repeat the master password").desired_width(f32::INFINITY)),
            );
            if enter && (r1.lost_focus() || r2.lost_focus()) {
                submit = true;
            }
            show_msg(ui, theme, &self.security_msg);
            ui.add_space(12.0);
            ui.allocate_ui_with_layout(vec2(ui.available_width(), 26.0), Layout::right_to_left(Align::Center), |ui| {
                if crate::ui_kit::filled(ui, theme, None, "Set master password").clicked() {
                    submit = true;
                }
                if crate::ui_kit::text_button(ui, theme, None, "Lock vault").clicked() {
                    lock = true;
                }
            });
        });
        if lock {
            vault.lock();
            self.forget_unlocked_state();
        } else if submit {
            self.security_msg = Some(if self.new_pw.chars().count() < MIN_MASTER_LEN {
                Msg::Err(format!("Use at least {MIN_MASTER_LEN} characters."))
            } else if self.new_pw != self.new_pw_confirm {
                Msg::Err("The master passwords do not match.".into())
            } else {
                match vault.set_master_password("", &self.new_pw) {
                    Ok(_) => {
                        self.new_pw.zeroize();
                        self.new_pw_confirm.zeroize();
                        Msg::Ok("Master password set.".into())
                    }
                    Err(e) => Msg::Err(e),
                }
            });
        }
    }

    /// Drop everything that only makes sense while the vault is unlocked.
    pub fn forget_unlocked_state(&mut self) {
        self.draft = None;
        self.pending_select = None;
        self.confirm_delete = false;
        self.editor_msg = None;
        self.security_msg = None;
        self.new_pw.zeroize();
        self.new_pw_confirm.zeroize();
        self.current_pw.zeroize();
        self.show_key = false;
        self.reg_rx = None;
        self.reg_pw.zeroize();
        self.change = None;
        self.change_pw.zeroize();
        self.change_error = None;
    }

    // ------------------------------------------------------------------
    // Unlock modal
    // ------------------------------------------------------------------

    fn show_unlock(&mut self, ctx: &egui::Context, theme: &Theme, vault: &mut Vault) -> VaultEvent {
        match vault.state() {
            State::Unlocked => {
                self.unlock = None;
                return VaultEvent::Unlocked;
            }
            State::Missing => {
                self.unlock = None;
                return VaultEvent::UnlockCancelled;
            }
            State::Locked => {}
        }
        // Answer from a security key request?
        let mut key_result = None;
        if let Some(p) = self.unlock.as_mut() {
            if let Some(rx) = &p.key_rx {
                match rx.try_recv() {
                    Ok(r) => key_result = Some(r),
                    Err(TryRecvError::Disconnected) => key_result = Some(Err("The security key request ended unexpectedly".into())),
                    Err(TryRecvError::Empty) => {}
                }
            }
        }
        if let Some(result) = key_result {
            let p = self.unlock.as_mut().expect("checked above");
            p.key_rx = None;
            let pending = p.pending_pw.take();
            let outcome = match result {
                Ok(a) => match &pending {
                    Some(pw) => vault.unlock_with_password_and_key(pw, &a.credential_id, &a.secret),
                    None => vault.unlock_with_security_key(&a.credential_id, &a.secret),
                },
                Err(e) if e == "Cancelled" => Err("Security key request cancelled.".into()),
                Err(e) => Err(e),
            };
            match outcome {
                Ok(()) => {
                    vault.auto_unlock_error = None;
                    self.unlock = None;
                    return VaultEvent::Unlocked;
                }
                Err(e) => {
                    p.error = Some(e);
                    p.focus = true;
                }
            }
        }

        let u = &theme.ui;
        let has_pw = vault.has_master_password();
        let required = vault.requires_security_key();
        let keychain = vault.uses_keychain() && !required;
        let challenge = vault.key_challenge();
        let auto_err = vault.auto_unlock_error.clone();
        let Some(p) = self.unlock.as_mut() else { return VaultEvent::None };
        let waiting = p.key_rx.is_some();
        if waiting {
            ctx.request_repaint_after(std::time::Duration::from_millis(200));
        }

        #[derive(PartialEq)]
        enum Act {
            None,
            Password,
            Keychain,
            SecurityKey,
            Cancel,
        }
        let mut act = Act::None;

        let at_start = p.at_start;
        let dialog = |ui: &mut egui::Ui| {
            // A focused singleline TextEdit consumes Enter, so sample keys first.
            let enter = ui.input(|i| i.key_pressed(egui::Key::Enter));
            let escape = ui.input(|i| i.key_pressed(egui::Key::Escape));
            ui.set_width(380.0);

            ui.horizontal(|ui| {
                ui.label(ICON_LOCK.rich_text().size(28.0).color(u.primary.c32()));
                ui.add_space(4.0);
                ui.vertical(|ui| {
                    ui.label(RichText::new("Unlock vault").size(14.0).strong().color(u.text.c32()));
                    if !p.reason.is_empty() {
                        ui.label(RichText::new(&p.reason).color(u.text_muted.c32()));
                    }
                });
            });
            ui.add_space(12.0);
            ui.add_enabled_ui(!waiting, |ui| {

            if challenge.is_some() && !required {
                if ui.add(IconButton::new(ICON_SECURITY_KEY, "Unlock with security key")).clicked() {
                    act = Act::SecurityKey;
                }
                ui.add_space(10.0);
            }

            if keychain {
                if let Some(e) = &auto_err {
                    notice(ui, theme, u.warning.c32(), ICON_WARNING, &format!("Automatic unlock with your OS account failed: {e}"));
                    ui.add_space(6.0);
                }
                let label = if auto_err.is_some() { "Try OS keychain again" } else { "Unlock with OS keychain" };
                let clicked = ui.add(IconButton::new(ICON_SHIELD, label)).clicked();
                if clicked {
                    act = Act::Keychain;
                }
                ui.add_space(10.0);
            }

            if has_pw {
                field_label(ui, theme, "Master password");
                let r = ui.add(
                    crate::ui_kit::Secret(crate::ui_kit::line_edit(&mut p.password)
                        .password(true)
                        .hint_text("Master password")
                        .desired_width(f32::INFINITY)),
                );
                if p.focus {
                    if r.has_focus() {
                        p.focus = false;
                    } else {
                        r.request_focus();
                    }
                }
                if enter && !p.password.is_empty() && !waiting {
                    act = Act::Password;
                }
                if required {
                    ui.add_space(4.0);
                    ui.label(RichText::new("This vault also needs one of your security keys.").small().color(u.text_muted.c32()));
                }
            } else {
                ui.label(
                    RichText::new("This vault has no master password. It can only be unlocked with your OS account.")
                        .color(u.text_muted.c32()),
                );
                if enter && keychain {
                    act = Act::Keychain;
                }
            }

            });

            if waiting {
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    ui.add(egui::Spinner::new().size(14.0));
                    ui.label(RichText::new("Touch your security key and follow the Windows Security prompt.").color(u.text.c32()));
                });
            } else if let Some(e) = &p.error {
                ui.add_space(6.0);
                ui.label(RichText::new(format!("{}  {e}", ICON_ERROR.codepoint)).color(u.error.c32()));
            }

            ui.add_space(14.0);
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if has_pw {
                    let ok = ui.add_enabled(!p.password.is_empty() && !waiting, egui::Button::new("Unlock"));
                    if ok.clicked() {
                        act = Act::Password;
                    }
                }
                // While Windows shows its dialog, cancel there.
                if ui.add_enabled(!waiting, egui::Button::new(if p.at_start { "Quit" } else { "Cancel" })).clicked() || (escape && !waiting && !p.at_start) {
                    act = Act::Cancel;
                }
            });
        };
        let id = egui::Id::unique("kestrel_vault_unlock");
        let frame = crate::ui_kit::dialog_frame(ctx);
        if at_start {
            // Nothing behind it to block, and the window must stay movable and closable.
            egui::Area::new(id).anchor(egui::Align2::CENTER_CENTER, vec2(0.0, 0.0)).show(ctx, |ui| frame.show(ui, dialog));
        } else {
            egui::Modal::new(id).frame(frame).show(ctx, dialog);
        }

        match act {
            Act::None => VaultEvent::None,
            Act::Cancel => {
                self.unlock = None;
                VaultEvent::UnlockCancelled
            }
            Act::SecurityKey => {
                if let Some(c) = challenge {
                    let hwnd = fido::foreground_window();
                    p.error = None;
                    p.key_rx = Some(fido::spawn(ctx.clone(), move || fido::unlock(hwnd, c.salt, c.credential_ids)));
                }
                VaultEvent::None
            }
            Act::Password => {
                let pw = Zeroizing::new(std::mem::take(&mut p.password));
                match vault.unlock(&pw) {
                    Ok(()) => {
                        vault.auto_unlock_error = None;
                        self.unlock = None;
                        VaultEvent::Unlocked
                    }
                    Err(e) if e == NEEDS_SECURITY_KEY => {
                        // Password is right; now the key.
                        match challenge {
                            Some(c) => {
                                let hwnd = fido::foreground_window();
                                p.error = None;
                                p.pending_pw = Some(pw);
                                p.key_rx = Some(fido::spawn(ctx.clone(), move || fido::unlock(hwnd, c.salt, c.credential_ids)));
                            }
                            None => p.error = Some("No security keys are registered with this vault".into()),
                        }
                        VaultEvent::None
                    }
                    Err(e) => {
                        p.error = Some(e);
                        p.focus = true;
                        VaultEvent::None
                    }
                }
            }
            Act::Keychain => match vault.unlock_with_keychain() {
                Ok(()) => {
                    vault.auto_unlock_error = None;
                    self.unlock = None;
                    VaultEvent::Unlocked
                }
                Err(e) => {
                    vault.auto_unlock_error = Some(e.clone());
                    p.error = Some(e);
                    VaultEvent::None
                }
            },
        }
    }

    // ------------------------------------------------------------------
    // Manager window
    // ------------------------------------------------------------------

    fn show_manager(&mut self, ctx: &egui::Context, theme: &Theme, vault: &mut Vault, sessions: &[SessionConfig]) {
        let mut open = true;
        // Never larger than the main window.
        let avail = ctx.content_rect().size() - vec2(40.0, 40.0);
        egui::Window::new("Vault")
            .pivot(egui::Align2::CENTER_CENTER)
            .default_pos(ctx.content_rect().center())
            .id(egui::Id::unique(("kestrel_vault_manager", self.opened, crate::ui_kit::run_nonce())))
            .title_bar(false)
            .default_size([780.0f32.min(avail.x), 580.0f32.min(avail.y)])
            .min_size([580.0f32.min(avail.x), 380.0f32.min(avail.y)])
            .max_size(avail)
            .resizable(true)
            .collapsible(false)
            .show(ctx, |ui| {
                let enter = ui.input(|i| i.key_pressed(egui::Key::Enter));
                ui.set_min_size(egui::vec2(680.0f32.min(avail.x - 32.0), 440.0f32.min(avail.y - 32.0)));
                let busy = self.confirm_delete
                    || self.pending_select.is_some()
                    || self.unlock.is_some()
                    || self.change.is_some()
                    || self.reg_rx.is_some()
                    || (vault.state() == State::Unlocked && !vault.has_master_password());
                if crate::ui_kit::window_header(ui, "Vault") || (!busy && ui.input(|i| i.key_pressed(egui::Key::Escape))) {
                    open = false;
                }
                match vault.state() {
                    State::Missing => self.ui_setup(ui, theme, vault, enter),
                    State::Locked => self.ui_locked(ui, theme, vault),
                    State::Unlocked => self.ui_unlocked(ui, theme, vault, sessions, enter),
                }
            });
        if !open {
            self.open = false;
            self.pending_select = None;
            self.confirm_delete = false;
        }
    }

    fn ui_setup(&mut self, ui: &mut egui::Ui, theme: &Theme, vault: &mut Vault, enter: bool) {
        let u = &theme.ui;
        let mut submit = false;
        egui::ScrollArea::vertical().id_salt("vault_setup").auto_shrink([false, false]).show(ui, |ui| {
            centered_column(ui, 440.0, |ui| {
                ui.add_space(16.0);
                ui.vertical_centered(|ui| {
                    ui.label(ICON_SHIELD.rich_text().size(44.0).color(u.primary.c32()));
                    ui.add_space(4.0);
                    ui.label(RichText::new("Set up the credential vault").size(14.0).strong().color(u.text.c32()));
                });
                ui.add_space(8.0);
                ui.label(
                    RichText::new(
                        "Kestrel keeps passwords and private keys in a vault that is encrypted on this computer. \
                         Sessions link to a saved credential, so you never have to retype passwords.",
                    )
                    .color(u.text_muted.c32()),
                );
                ui.add_space(14.0);
                if vault.is_damaged() {
                    notice(
                        ui,
                        theme,
                        u.warning.c32(),
                        ICON_WARNING,
                        "There is a vault file, but it is damaged and cannot be read. If you have a backup of vault.json, close Kestrel and restore it first. \
                         If you create a new vault, the damaged file is kept next to it.",
                    );
                    ui.add_space(10.0);
                }

                card(ui, theme, |ui| {
                    field_label(ui, theme, "Master password");
                    let r1 = ui.add(
                        crate::ui_kit::Secret(crate::ui_kit::line_edit(&mut self.setup_pw)
                            .password(true)
                            .hint_text("Master password")
                            .desired_width(f32::INFINITY)),
                    );
                    ui.add_space(6.0);
                    field_label(ui, theme, "Confirm master password");
                    let r2 = ui.add(
                        crate::ui_kit::Secret(crate::ui_kit::line_edit(&mut self.setup_confirm)
                            .password(true)
                            .hint_text("Repeat the master password")
                            .desired_width(f32::INFINITY)),
                    );
                    ui.label(
                        RichText::new(
                            "At least 8 characters. The vault key is derived from it with Argon2id. \
                             A forgotten master password cannot be recovered.",
                        )
                        .small()
                        .color(u.text_muted.c32()),
                    );
                    if enter && (r1.lost_focus() || r2.lost_focus()) {
                        submit = true;
                    }
                    ui.add_space(12.0);
                    crate::ui_kit::checkbox(ui, &mut self.setup_keychain, keychain_label());
                    ui.label(RichText::new(keychain_hint()).small().color(u.text_muted.c32()));
                });

                show_msg(ui, theme, &self.setup_msg);
                ui.add_space(12.0);
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.add(IconButton::new(ICON_LOCK, "Create vault")).clicked() {
                        submit = true;
                    }
                });
            });
        });

        if submit {
            self.setup_msg = None;
            if self.setup_pw != self.setup_confirm {
                self.setup_msg = Some(Msg::Err("The master passwords do not match.".into()));
            } else if self.setup_pw.chars().count() < MIN_MASTER_LEN {
                self.setup_msg = Some(Msg::Err(format!("Use at least {MIN_MASTER_LEN} characters for the master password.")));
            } else {
                match vault.create(&self.setup_pw, self.setup_keychain) {
                    Ok(()) => {
                        self.setup_pw.zeroize();
                        self.setup_confirm.zeroize();
                        self.view = View::Credentials;
                    }
                    Err(e) => self.setup_msg = Some(Msg::Err(e)),
                }
            }
        }
    }

    fn ui_locked(&mut self, ui: &mut egui::Ui, theme: &Theme, vault: &Vault) {
        let u = &theme.ui;
        centered_column(ui, 400.0, |ui| {
            ui.add_space(48.0);
            ui.vertical_centered(|ui| {
                ui.label(ICON_LOCK.rich_text().size(48.0).color(u.text_muted.c32()));
                ui.add_space(6.0);
                ui.label(RichText::new("The vault is locked").size(14.0).strong().color(u.text.c32()));
                ui.label(RichText::new("Unlock it to view and edit saved credentials.").color(u.text_muted.c32()));
                ui.add_space(14.0);
                if ui.add(IconButton::new(ICON_LOCK_OPEN, "Unlock")).clicked() {
                    self.request_unlock("Unlock to manage saved credentials");
                }
            });
            if let Some(e) = &vault.notice {
                ui.add_space(16.0);
                notice(ui, theme, u.warning.c32(), ICON_WARNING, e);
            }
            if vault.uses_keychain()
                && let Some(e) = &vault.auto_unlock_error
            {
                ui.add_space(16.0);
                notice(ui, theme, u.warning.c32(), ICON_WARNING, &format!("Automatic unlock failed: {e}"));
            }
        });
    }

    fn ui_unlocked(&mut self, ui: &mut egui::Ui, theme: &Theme, vault: &mut Vault, sessions: &[SessionConfig], enter: bool) {
        let u = &theme.ui;
        let mut lock = false;
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 4.0;
            segment(ui, theme, &mut self.view, View::Credentials, ICON_KEY, "Credentials");
            segment(ui, theme, &mut self.view, View::Security, ICON_SHIELD, "Security");
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui.add(IconButton::new(ICON_LOCK, "Lock now")).clicked() {
                    lock = true;
                }
                ui.add_space(6.0);
                ui.label(RichText::new(format!("{}  Unlocked", ICON_LOCK_OPEN.codepoint)).small().color(u.success.c32()));
            });
        });
        ui.separator();
        if lock {
            vault.lock();
            self.forget_unlocked_state();
            return;
        }
        match self.view {
            View::Credentials => self.ui_credentials(ui, theme, vault, sessions, enter),
            View::Security => {
                if self.ui_security(ui, theme, vault, enter) {
                    vault.lock();
                    self.forget_unlocked_state();
                }
            }
        }
    }

    // ------------------------------------------------------------------
    // Credentials view
    // ------------------------------------------------------------------

    fn selected_id(&self) -> Option<Uuid> {
        self.draft.as_ref().map(|d| d.cred.id)
    }

    fn is_dirty(&self, vault: &Vault) -> bool {
        match &self.draft {
            None => false,
            Some(d) if d.is_new => !is_blank(&d.cred),
            Some(d) => vault.get(d.cred.id).is_none_or(|c| !same(c, &d.cred)),
        }
    }

    fn select(&mut self, target: Target, vault: &Vault) {
        self.draft = match target {
            Target::Existing(id) => vault.get(id).map(|c| Draft { cred: c.clone(), is_new: false }),
            Target::New => Some(Draft { cred: Credential::new(), is_new: true }),
        };
        self.pending_select = None;
        self.show_password = false;
        self.show_passphrase = false;
        self.show_key = false;
        self.confirm_delete = false;
        self.editor_msg = None;
    }

    fn request_select(&mut self, target: Target, vault: &Vault) {
        if self.is_dirty(vault) {
            self.pending_select = Some(target);
        } else {
            self.select(target, vault);
        }
    }

    fn ui_credentials(&mut self, ui: &mut egui::Ui, theme: &Theme, vault: &mut Vault, sessions: &[SessionConfig], enter: bool) {
        // Drop a draft whose credential vanished (e.g. removed elsewhere).
        if let Some(d) = &self.draft
            && !d.is_new
            && vault.get(d.cred.id).is_none()
        {
            self.draft = None;
        }
        let mut usage: HashMap<Uuid, Vec<String>> = HashMap::new();
        for s in sessions {
            if let Some(id) = s.credential {
                usage.entry(id).or_default().push(s.display_name());
            }
        }

        let h = ui.available_height().max(300.0);
        ui.horizontal_top(|ui| {
            ui.allocate_ui_with_layout(vec2(LIST_WIDTH, h), Layout::top_down(Align::Min), |ui| {
                ui.set_min_size(vec2(LIST_WIDTH, h));
                self.ui_list(ui, theme, vault, &usage);
            });
            ui.separator();
            ui.vertical(|ui| {
                egui::ScrollArea::vertical().id_salt("vault_cred_editor").auto_shrink([false, false]).show(ui, |ui| {
                    ui.set_max_width(ui.available_width() - 10.0);
                    self.ui_editor(ui, theme, vault, &usage, enter);
                });
            });
        });
    }

    fn ui_list(&mut self, ui: &mut egui::Ui, theme: &Theme, vault: &Vault, usage: &HashMap<Uuid, Vec<String>>) {
        let u = &theme.ui;
        ui.add(
            crate::ui_kit::line_edit(&mut self.search)
                .hint_text(RichText::new(format!("{}  Search", ICON_SEARCH.codepoint)).color(u.text_muted.c32()))
                .desired_width(f32::INFINITY),
        );
        ui.add_space(6.0);
        let mut target = None;
        if crate::ui_kit::filled(ui, theme, Some(ICON_ADD), "Add credential").clicked() {
            target = Some(Target::New);
        }
        ui.add_space(6.0);

        let selected = self.selected_id();
        let q = self.search.trim().to_lowercase();
        egui::ScrollArea::vertical().id_salt("vault_cred_list").auto_shrink([false, false]).show(ui, |ui| {
            ui.spacing_mut().item_spacing.y = 2.0;
            // A credential being created is not listed until it is saved.
            let mut shown = 0;
            for c in vault.credentials() {
                if !q.is_empty() && !c.name.to_lowercase().contains(&q) && !c.username.to_lowercase().contains(&q) {
                    continue;
                }
                shown += 1;
                let sub = if c.username.is_empty() { c.kind().to_string() } else { format!("{}  ·  {}", c.username, c.kind()) };
                let n = usage.get(&c.id).map_or(0, |v| v.len());
                let sel = selected == Some(c.id);
                if cred_row(ui, theme, &c.name, &sub, n, sel).clicked() && !sel {
                    target = Some(Target::Existing(c.id));
                }
            }
            if shown == 0 {
                ui.add_space(12.0);
                let text = if vault.credentials().is_empty() { "No credentials yet" } else { "No matches" };
                ui.vertical_centered(|ui| ui.label(RichText::new(text).color(u.text_muted.c32())));
            }
        });

        if let Some(t) = target {
            self.request_select(t, vault);
        }
    }

    fn ui_editor(&mut self, ui: &mut egui::Ui, theme: &Theme, vault: &mut Vault, usage: &HashMap<Uuid, Vec<String>>, enter: bool) {
        let u = &theme.ui;
        let muted = u.text_muted.c32();
        let dirty = self.is_dirty(vault);

        // Pending selection change over unsaved edits.
        if let Some(target) = self.pending_select {
            let mut decision = None;
            let ctx = ui.ctx().clone();
            egui::Modal::new(egui::Id::unique("kestrel_vault_unsaved")).frame(crate::ui_kit::dialog_frame(&ctx)).show(&ctx, |ui| {
                ui.set_width(360.0);
                ui.label(RichText::new("Discard changes?").size(14.0).strong().color(u.text.c32()));
                ui.add_space(6.0);
                ui.label(RichText::new("The credential you are editing has unsaved changes.").color(u.text_muted.c32()));
                ui.add_space(12.0);
                ui.allocate_ui_with_layout(vec2(ui.available_width(), 26.0), Layout::right_to_left(Align::Center), |ui| {
                    if crate::ui_kit::button(ui, theme, crate::ui_kit::Kind::Danger, None, "Discard").clicked() {
                        decision = Some(true);
                    }
                    if crate::ui_kit::text_button(ui, theme, None, "Keep editing").clicked() || ui.input(|i| i.key_pressed(egui::Key::Escape)) {
                        decision = Some(false);
                    }
                });
            });
            match decision {
                Some(true) => self.select(target, vault),
                Some(false) => self.pending_select = None,
                None => {}
            }
        }

        let Some(d) = self.draft.as_mut() else {
            ui.add_space(80.0);
            ui.vertical_centered(|ui| {
                ui.label(ICON_KEY.rich_text().size(40.0).color(muted));
                ui.add_space(4.0);
                ui.label(RichText::new("Select a credential or add a new one.").color(muted));
            });
            return;
        };

        enum Act {
            None,
            Save,
            Revert,
            Delete,
            Discard,
            LoadKey,
        }
        let mut act = Act::None;

        // Header.
        let title = if d.is_new {
            "New credential".to_string()
        } else if d.cred.name.trim().is_empty() {
            "Untitled".to_string()
        } else {
            d.cred.name.clone()
        };
        ui.horizontal(|ui| {
            ui.label(ICON_KEY.rich_text().size(22.0).color(u.primary.c32()));
            ui.label(RichText::new(title).size(14.0).strong().color(u.text.c32()));
            if dirty {
                ui.label(RichText::new("Unsaved").small().color(u.warning.c32()));
            }
        });
        let used: &[String] = usage.get(&d.cred.id).map_or(&[], |v| v.as_slice());
        let used_text = match used.len() {
            0 => "Not used by any session".to_string(),
            1 => format!("Used by {}", used[0]),
            n if n <= 3 => format!("Used by {} sessions: {}", n, used.join(", ")),
            n => format!("Used by {} sessions: {}, ...", n, used[..3].join(", ")),
        };
        ui.label(RichText::new(used_text).small().color(muted));
        ui.add_space(10.0);

        // Fields.
        field_label(ui, theme, "Name");
        let r = ui.add(crate::ui_kit::line_edit(&mut d.cred.name).id_salt(("cred_name", d.cred.id)).hint_text("e.g. Production servers").desired_width(f32::INFINITY));
        let mut enter_save = enter && r.lost_focus();
        ui.add_space(6.0);

        field_label(ui, theme, "Username");
        let r = ui.add(crate::ui_kit::line_edit(&mut d.cred.username).id_salt(("cred_user", d.cred.id)).hint_text("Login name").desired_width(f32::INFINITY));
        enter_save |= enter && r.lost_focus();
        ui.add_space(6.0);

        field_label(ui, theme, "Password");
        let r = secret_field(ui, theme, &mut d.cred.password, &mut self.show_password, "Password", "password");
        enter_save |= enter && r.lost_focus();
        ui.add_space(6.0);

        ui.horizontal(|ui| {
            field_label(ui, theme, "Private key");
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui
                    .add_enabled(!d.cred.private_key.is_empty(), IconButton::new(ICON_CLOSE, "Clear"))
                    .clicked()
                {
                    d.cred.private_key.zeroize();
                }
                if ui.add(IconButton::new(ICON_FOLDER_OPEN, "Load from file...")).clicked() {
                    act = Act::LoadKey;
                }
            });
        });
        if self.show_key || d.cred.private_key.is_empty() {
            // What is being pasted or typed stays visible until another credential is chosen.
            self.show_key = true;
            ui.add(
                crate::ui_kit::Secret(TextEdit::multiline(&mut d.cred.private_key).margin(egui::Margin::symmetric(6, 4))
                    .code_editor()
                    .desired_rows(6)
                    .hint_text("Paste an OpenSSH or PEM private key")
                    .desired_width(f32::INFINITY)),
            );
        } else {
            ui.horizontal(|ui| {
                ui.label(RichText::new("A private key is saved.").color(muted));
                if ui.add(IconButton::new(ICON_VISIBILITY, "Show key")).clicked() {
                    self.show_key = true;
                }
            });
        }
        ui.add_space(6.0);

        field_label(ui, theme, "Key passphrase");
        let r = secret_field(ui, theme, &mut d.cred.key_passphrase, &mut self.show_passphrase, "Only if the key is encrypted", "passphrase");
        enter_save |= enter && r.lost_focus();
        ui.add_space(6.0);

        field_label(ui, theme, "Notes");
        ui.add(TextEdit::multiline(&mut d.cred.notes).id_salt(("cred_notes", d.cred.id)).margin(egui::Margin::symmetric(6, 4)).desired_rows(3).desired_width(f32::INFINITY));

        show_msg(ui, theme, &self.editor_msg);
        ui.add_space(12.0);

        // Actions.
        ui.horizontal(|ui| {
            let save = IconButton::new(ICON_SAVE, "Save");
            if ui.add_enabled(dirty || d.is_new, save).clicked() || (enter_save && (dirty || d.is_new)) {
                act = Act::Save;
            }
            if !d.is_new && dirty && ui.button("Revert").clicked() {
                act = Act::Revert;
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if d.is_new {
                    if ui.add(IconButton::new(ICON_DELETE, "Discard").color(u.error.c32())).clicked() {
                        act = Act::Discard;
                    }
                } else if !self.confirm_delete
                    && ui.add(IconButton::new(ICON_DELETE, "Delete").color(u.error.c32())).clicked()
                {
                    self.confirm_delete = true;
                }
            });
        });

        if self.confirm_delete && !d.is_new {
            let ctx = ui.ctx().clone();
            let uses = usage.get(&d.cred.id).map(|v| v.len()).unwrap_or(0);
            egui::Modal::new(egui::Id::unique("kestrel_vault_delete")).frame(crate::ui_kit::dialog_frame(&ctx)).show(&ctx, |ui| {
                ui.set_width(380.0);
                ui.label(RichText::new("Delete credential?").size(14.0).strong().color(u.text.c32()));
                ui.add_space(6.0);
                let extra = if uses > 0 { format!(" {uses} session(s) use it and will ask for credentials instead.") } else { String::new() };
                ui.label(RichText::new(format!("'{}' will be removed from the vault.{extra} This cannot be undone.", d.cred.name.trim())).color(u.text_muted.c32()));
                ui.add_space(12.0);
                ui.allocate_ui_with_layout(vec2(ui.available_width(), 26.0), Layout::right_to_left(Align::Center), |ui| {
                    if crate::ui_kit::button(ui, theme, crate::ui_kit::Kind::Danger, None, "Delete").clicked() {
                        act = Act::Delete;
                    }
                    if crate::ui_kit::text_button(ui, theme, None, "Cancel").clicked() || ui.input(|i| i.key_pressed(egui::Key::Escape)) {
                        self.confirm_delete = false;
                    }
                });
            });
        }

        match act {
            Act::None => {}
            Act::Save => {
                let name = d.cred.name.trim().to_string();
                if name.is_empty() {
                    self.editor_msg = Some(Msg::Err("Give the credential a name.".into()));
                } else {
                    d.cred.name = name;
                    match vault.upsert(d.cred.clone()) {
                        Ok(()) => {
                            d.is_new = false;
                            self.editor_msg = Some(Msg::Ok("Saved".into()));
                        }
                        Err(e) => self.editor_msg = Some(Msg::Err(e)),
                    }
                }
            }
            Act::Revert => {
                let id = d.cred.id;
                self.select(Target::Existing(id), vault);
            }
            Act::Discard => {
                self.draft = None;
                self.editor_msg = None;
            }
            Act::Delete => {
                let id = d.cred.id;
                match vault.remove(id) {
                    Ok(()) => {
                        self.draft = None;
                        self.editor_msg = None;
                    }
                    Err(e) => self.editor_msg = Some(Msg::Err(e)),
                }
                self.confirm_delete = false;
            }
            Act::LoadKey => match load_key_file() {
                Ok(None) => {}
                Ok(Some((mut text, warning))) => {
                    d.cred.private_key.zeroize();
                    d.cred.private_key = std::mem::take(&mut text);
                    self.show_key = false;
                    self.editor_msg = warning.map(Msg::Warn);
                }
                Err(e) => self.editor_msg = Some(Msg::Err(e)),
            },
        }
    }

    // ------------------------------------------------------------------
    // Security view
    // ------------------------------------------------------------------

    /// Returns true if the user asked to lock the vault.
    fn ui_security(&mut self, ui: &mut egui::Ui, theme: &Theme, vault: &mut Vault, enter: bool) -> bool {
        let u = &theme.ui;
        let muted = u.text_muted.c32();
        let has_pw = vault.has_master_password();
        let keychain = vault.uses_keychain();
        let required = vault.requires_security_key();
        let at_start = vault.unlocks_at_start();
        let keys = vault.security_keys();
        let mut lock = false;
        self.poll_registration(ui.ctx(), vault);
        self.change_dialog(ui.ctx(), theme, vault);

        egui::ScrollArea::vertical().id_salt("vault_security").auto_shrink([false, false]).show(ui, |ui| {
            ui.set_max_width(ui.available_width() - 10.0);
            show_msg(ui, theme, &self.security_msg);
            ui.add_space(6.0);

            // Status + lock.
            card(ui, theme, |ui| {
                section_title(ui, theme, ICON_SHIELD, "Protection");
                status_row(ui, theme, "Master password", if has_pw { "Set" } else { "Not set" }, has_pw);
                status_row(ui, theme, "Automatic unlock with your OS account", if keychain { "On" } else { "Off" }, keychain);
                status_row(ui, theme, "Unlock when Kestrel opens", if at_start { "On" } else { "Off" }, at_start);
                let keys_value = match (keys.len(), required) {
                    (0, _) => "None".to_string(),
                    (n, true) => format!("{n} registered, required"),
                    (n, false) => format!("{n} registered"),
                };
                status_row(ui, theme, "Security keys", &keys_value, !keys.is_empty());
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui.add(IconButton::new(ICON_LOCK, "Lock now")).clicked() {
                        lock = true;
                    }
                    ui.label(RichText::new("Clears decrypted credentials from memory.").small().color(muted));
                });
            });
            ui.add_space(10.0);

            // Startup.
            card(ui, theme, |ui| {
                section_title(ui, theme, ICON_LOCK, "When Kestrel opens");
                let mut ask = at_start;
                if ui.add_enabled_ui(has_pw, |ui| crate::ui_kit::checkbox(ui, &mut ask, "Unlock the vault before Kestrel can be used")).inner.changed() {
                    self.ask_change(Change::AtStart(ask));
                }
                let how = if required {
                    "Asks for your master password and a security key."
                } else if keys.is_empty() {
                    "Asks for your master password."
                } else {
                    "Asks for your master password or a security key."
                };
                ui.label(RichText::new(format!("{how} Your sessions stay hidden until then.")).small().color(muted));
                ui.add_space(8.0);
                let mut kc = keychain;
                if ui.add_enabled_ui(!required && !at_start, |ui| crate::ui_kit::checkbox(ui, &mut kc, keychain_label())).inner.changed() {
                    self.ask_change(Change::Keychain(kc));
                }
                let hint = if required {
                    "Not available while a security key is required."
                } else if at_start {
                    "Not available while Kestrel asks you to unlock when it opens."
                } else {
                    keychain_hint()
                };
                ui.label(RichText::new(hint).small().color(muted));
            });
            ui.add_space(10.0);

            // Automatic locking.
            card(ui, theme, |ui| {
                section_title(ui, theme, ICON_LOCK, "Lock automatically");
                let name = |m: u32| if m == 0 { "Never".to_string() } else { format!("After {m} minutes") };
                let old = vault.auto_lock_minutes();
                let mut minutes = old;
                ui.add_enabled_ui(!keychain, |ui| {
                    egui::ComboBox::from_id_salt("vault_auto_lock").width(160.0).selected_text(name(minutes)).show_ui(ui, |ui| {
                        crate::ui_kit::mark_hovered(ui.style_mut());
                        for m in [5, 15, 30, 60, 0] {
                            ui.selectable_value(&mut minutes, m, name(m));
                        }
                    });
                });
                if minutes != old {
                    self.security_msg = Some(match vault.set_auto_lock_minutes(minutes) {
                        Ok(()) if minutes == 0 => Msg::Ok("The vault stays unlocked until you lock it or close Kestrel.".into()),
                        Ok(()) => Msg::Ok(format!("The vault locks after {minutes} minutes without use.")),
                        Err(e) => Msg::Err(e),
                    });
                }
                let hint = if keychain {
                    "Not used with automatic unlock, because anyone at this computer could unlock the vault again."
                } else {
                    "Counts from the last time you used the mouse or keyboard in Kestrel. Open connections stay open."
                };
                ui.label(RichText::new(hint).small().color(muted));
            });
            ui.add_space(10.0);

            self.ui_security_keys(ui, theme, &keys, required);
            ui.add_space(10.0);

            // Master password.
            card(ui, theme, |ui| {
                section_title(ui, theme, ICON_PASSWORD, if has_pw { "Change master password" } else { "Set a master password" });
                let mut submit = false;
                if has_pw {
                    field_label(ui, theme, "Current master password");
                    let r = ui.add(
                        crate::ui_kit::Secret(crate::ui_kit::line_edit(&mut self.current_pw).password(true).hint_text("Current master password").desired_width(f32::INFINITY)),
                    );
                    submit |= enter && r.lost_focus();
                    ui.add_space(6.0);
                }
                field_label(ui, theme, "New master password");
                let r1 = ui.add(
                    crate::ui_kit::Secret(crate::ui_kit::line_edit(&mut self.new_pw).password(true).hint_text("New master password").desired_width(f32::INFINITY)),
                );
                ui.add_space(6.0);
                field_label(ui, theme, "Confirm new master password");
                let r2 = ui.add(
                    crate::ui_kit::Secret(crate::ui_kit::line_edit(&mut self.new_pw_confirm)
                        .password(true)
                        .hint_text("Repeat the new master password")
                        .desired_width(f32::INFINITY)),
                );
                ui.add_space(8.0);
                submit |= enter && (r1.lost_focus() || r2.lost_focus());
                ui.horizontal(|ui| {
                    let label = if has_pw { "Change master password" } else { "Set master password" };
                    if ui.button(label).clicked() {
                        submit = true;
                    }
                });

                if submit {
                    self.security_msg = if self.new_pw.chars().count() < MIN_MASTER_LEN {
                        Some(Msg::Err(format!("Use at least {MIN_MASTER_LEN} characters.")))
                    } else if self.new_pw != self.new_pw_confirm {
                        Some(Msg::Err("The master passwords do not match.".into()))
                    } else {
                        match vault.set_master_password(&self.current_pw, &self.new_pw) {
                            Ok(weak) => {
                                self.current_pw.zeroize();
                                self.new_pw.zeroize();
                                self.new_pw_confirm.zeroize();
                                done(if has_pw { "Master password changed." } else { "Master password set." }, &weak)
                            }
                            Err(e) => Some(Msg::Err(e)),
                        }
                    };
                }

            });
        });
        lock
    }

    fn ui_security_keys(&mut self, ui: &mut egui::Ui, theme: &Theme, keys: &[(Uuid, String)], required: bool) {
        let u = &theme.ui;
        let muted = u.text_muted.c32();
        card(ui, theme, |ui| {
            section_title(ui, theme, ICON_SECURITY_KEY, "Security keys");
            if let Err(e) = fido::available() {
                ui.label(RichText::new(e).color(muted));
                return;
            }
            ui.label(
                RichText::new("Unlock the vault with a FIDO2 security key such as a YubiKey. Register a spare key too, in case one is lost.")
                    .color(muted),
            );
            ui.add_space(8.0);

            for (id, name) in keys {
                ui.horizontal(|ui| {
                    ui.set_min_height(ui.spacing().interact_size.y);
                    ui.label(ICON_KEY.rich_text().size(16.0).color(u.primary.c32()));
                    ui.label(RichText::new(name).color(u.text.c32()));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if crate::ui_kit::text_button(ui, theme, Some(ICON_DELETE), "Remove").clicked() {
                            self.ask_change(Change::RemoveKey(*id, name.clone()));
                        }
                    });
                });
            }
            if !keys.is_empty() {
                ui.add_space(6.0);
            }

            let busy = self.reg_rx.is_some();
            field_label(ui, theme, "Name for a new key");
            ui.horizontal(|ui| {
                ui.add_enabled(
                    !busy,
                    crate::ui_kit::line_edit(&mut self.key_name).hint_text("e.g. YubiKey 5C").desired_width(ui.available_width() - 170.0),
                );
                if ui.add_enabled(!busy, IconButton::new(ICON_ADD, "Add security key")).clicked() {
                    self.ask_change(Change::AddKey);
                }
            });
            if busy {
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.add(egui::Spinner::new().size(14.0));
                    ui.label(RichText::new("Follow the Windows Security prompts. You will touch the key twice.").color(u.text.c32()));
                });
                ui.ctx().request_repaint_after(std::time::Duration::from_millis(200));
            }

            ui.add_space(10.0);
            let mut req = required;
            if ui.add_enabled_ui(!keys.is_empty() && !busy, |ui| crate::ui_kit::checkbox(ui, &mut req, "Require a security key to unlock")).inner.changed() {
                self.ask_change(Change::Require(req));
            }
            let hint = if required {
                "The vault needs the master password and one of these keys. A key alone cannot open it."
            } else {
                "Off: any of these keys opens the vault on its own, and the master password still works. \
                 On: both the master password and a key are needed; automatic unlock with your OS account is turned off."
            };
            ui.label(RichText::new(hint).small().color(muted));
        });
    }

    fn poll_registration(&mut self, ctx: &egui::Context, vault: &mut Vault) {
        let Some(rx) = &self.reg_rx else { return };
        let result = match rx.try_recv() {
            Ok(r) => r,
            Err(TryRecvError::Empty) => return,
            Err(TryRecvError::Disconnected) => Err("The security key request ended unexpectedly".into()),
        };
        self.reg_rx = None;
        let master = std::mem::take(&mut self.reg_pw);
        self.security_msg = Some(match result {
            Ok(reg) => match vault.add_security_key(&self.key_name, &reg.credential_id, &reg.secret, &master) {
                Ok(()) => {
                    self.key_name.clear();
                    Msg::Ok("Security key added.".into())
                }
                Err(e) => Msg::Err(e),
            },
            Err(e) if e == "Cancelled" => Msg::Warn("Adding the security key was cancelled.".into()),
            Err(e) => Msg::Err(e),
        });
        ctx.request_repaint();
    }

    fn ask_change(&mut self, c: Change) {
        self.change = Some(c);
        self.change_pw.zeroize();
        self.change_error = None;
    }

    /// Ask for the master password and then make the change. An unlocked vault that was
    /// left alone must not be enough to change who can open it.
    fn change_dialog(&mut self, ctx: &egui::Context, theme: &Theme, vault: &mut Vault) {
        let u = &theme.ui;
        let Some(change) = self.change.clone() else { return };
        let (title, text, label) = match &change {
            Change::RemoveKey(_, name) => (
                "Remove security key?",
                format!("\"{name}\" will no longer unlock the vault. The vault is encrypted again without that key."),
                "Remove",
            ),
            Change::Require(true) => (
                "Require a security key",
                "From now on the vault opens only with your master password and one of your security keys. \
                 If you lose every registered key, the vault cannot be opened. Automatic unlock is turned off."
                    .into(),
                "Require key",
            ),
            Change::Require(false) => (
                "Stop requiring a security key",
                "The master password alone will open the vault again, and any registered key will too.".into(),
                "Stop requiring",
            ),
            Change::AddKey => ("Add security key", "The key will be able to unlock the vault. Windows then asks you to touch it.".into(), "Continue"),
            Change::Keychain(true) => ("Turn on automatic unlock", "Anyone who can use your account on this computer will be able to open the vault.".into(), "Turn on"),
            Change::Keychain(false) => ("Turn off automatic unlock", "The vault is encrypted again, so the key kept in your OS account no longer opens it.".into(), "Turn off"),
            Change::AtStart(true) => (
                "Unlock when Kestrel opens",
                if vault.uses_keychain() { "Kestrel will ask you to unlock when it opens. Automatic unlock is turned off." } else { "Kestrel will ask you to unlock when it opens." }.into(),
                "Turn on",
            ),
            Change::AtStart(false) => ("Open Kestrel without unlocking", "Your sessions will be visible without unlocking the vault.".into(), "Turn off"),
        };
        let mut close = false;
        let mut submit = false;
        egui::Modal::new(egui::Id::unique("kestrel_vault_change")).frame(crate::ui_kit::dialog_frame(ctx)).show(ctx, |ui| {
            let enter = ui.input(|i| i.key_pressed(egui::Key::Enter));
            ui.set_width(400.0);
            ui.label(RichText::new(title).size(14.0).strong().color(u.text.c32()));
            ui.add_space(6.0);
            ui.label(RichText::new(text).color(u.text_muted.c32()));
            ui.add_space(10.0);
            field_label(ui, theme, "Master password");
            let r = ui.add(crate::ui_kit::Secret(crate::ui_kit::line_edit(&mut self.change_pw).password(true).hint_text("Master password").desired_width(f32::INFINITY)));
            // Before the field gets the focus back.
            if enter && r.lost_focus() && !self.change_pw.is_empty() {
                submit = true;
            }
            if ctx.memory(|m| m.focused().is_none()) {
                r.request_focus();
            }
            if let Some(e) = &self.change_error {
                ui.add_space(6.0);
                ui.label(RichText::new(format!("{}  {e}", ICON_ERROR.codepoint)).color(u.error.c32()));
            }
            ui.add_space(14.0);
            ui.allocate_ui_with_layout(vec2(ui.available_width(), 26.0), Layout::right_to_left(Align::Center), |ui| {
                if ui.add_enabled(!self.change_pw.is_empty(), egui::Button::new(label)).clicked() {
                    submit = true;
                }
                if crate::ui_kit::text_button(ui, theme, None, "Cancel").clicked() || ui.input(|i| i.key_pressed(egui::Key::Escape)) {
                    close = true;
                }
            });
        });
        if submit {
            let pw = Zeroizing::new(std::mem::take(&mut self.change_pw));
            let result = match &change {
                Change::RemoveKey(id, _) => vault.remove_security_key(*id, &pw).map(|w| done("Security key removed.", &w)),
                Change::Require(on) => {
                    let text = if *on { "A security key is now required to unlock." } else { "A security key is no longer required." };
                    vault.set_require_security_key(*on, &pw).map(|w| done(text, &w))
                }
                Change::Keychain(on) => {
                    let text = if *on { "Automatic unlock turned on." } else { "Automatic unlock turned off." };
                    vault.set_keychain(*on, &pw).map(|w| done(text, &w))
                }
                Change::AtStart(on) => {
                    let text = if *on { "Kestrel will ask you to unlock when it opens." } else { "Kestrel will open without asking." };
                    vault.set_unlock_at_start(*on, &pw).map(|w| done(text, &w))
                }
                Change::AddKey => vault.check_master(&pw).and_then(|_| vault.registration_salt()).map(|salt| {
                    let exclude = vault.key_challenge().map(|c| c.credential_ids).unwrap_or_default();
                    let hwnd = fido::foreground_window();
                    self.reg_pw = pw.clone();
                    self.reg_rx = Some(fido::spawn(ctx.clone(), move || fido::register(hwnd, salt, exclude)));
                    None
                }),
            };
            match result {
                Ok(msg) => {
                    self.security_msg = msg;
                    close = true;
                }
                Err(e) => self.change_error = Some(e),
            }
        }
        if close {
            self.change = None;
            self.change_pw.zeroize();
            self.change_error = None;
        }
    }
}

/// Report a change, with a warning if old copies of the file stay useful because of
/// the security keys named in `weak`.
fn done(text: &str, weak: &[String]) -> Option<Msg> {
    Some(if weak.is_empty() {
        Msg::Ok(text.into())
    } else {
        Msg::Warn(format!(
            "{text} But whoever has an old copy of the vault file and could open it may still be able to open this one, because of security keys \
             that an older version of Kestrel registered: {}. To prevent that, remove each of them and add it again, then change the master password.",
            weak.join(", ")
        ))
    })
}

// ----------------------------------------------------------------------
// Helpers
// ----------------------------------------------------------------------

/// Minimum length of the vault master password.
pub const MIN_MASTER_LEN: usize = 8;

fn keychain_label() -> &'static str {
    if cfg!(windows) { "Unlock automatically with my Windows account" } else { "Unlock automatically with my OS account" }
}

fn keychain_hint() -> &'static str {
    if cfg!(windows) {
        "The vault key is kept in Windows Credential Manager, so the vault opens when you sign in to Windows."
    } else {
        "The vault key is kept in your system keychain, so the vault opens when you sign in."
    }
}

fn same(a: &Credential, b: &Credential) -> bool {
    a.name == b.name
        && a.username == b.username
        && a.password == b.password
        && a.private_key == b.private_key
        && a.key_passphrase == b.key_passphrase
        && a.notes == b.notes
}

fn is_blank(c: &Credential) -> bool {
    c.name.is_empty()
        && c.username.is_empty()
        && c.password.is_empty()
        && c.private_key.is_empty()
        && c.key_passphrase.is_empty()
        && c.notes.is_empty()
}

/// Ask for a private key file. Ok(None) if the dialog was cancelled.
/// Returns the file text plus an optional warning.
fn load_key_file() -> Result<Option<(String, Option<String>)>, String> {
    let mut dlg = rfd::FileDialog::new().set_title("Select private key");
    if let Some(ssh) = dirs::home_dir().map(|h| h.join(".ssh")).filter(|p| p.is_dir()) {
        dlg = dlg.set_directory(ssh);
    }
    let Some(path) = dlg.pick_file() else { return Ok(None) };
    let len = std::fs::metadata(&path).map_err(|e| format!("Cannot read file: {e}"))?.len();
    if len > MAX_KEY_FILE {
        return Err("That file is too large to be a private key.".into());
    }
    let text = std::fs::read_to_string(&path).map_err(|e| format!("Cannot read file: {e}"))?;
    let trimmed = text.trim_start();
    let is_pub = path.extension().is_some_and(|e| e.eq_ignore_ascii_case("pub"))
        || trimmed.starts_with("ssh-")
        || trimmed.starts_with("ecdsa-");
    if is_pub {
        let mut text = text;
        text.zeroize();
        return Err("That looks like a public key. Choose the private key file (usually the one without .pub).".into());
    }
    let warning = (!text.contains("PRIVATE KEY"))
        .then(|| "This file does not look like an OpenSSH or PEM private key. Check it before saving.".to_string());
    Ok(Some((text, warning)))
}

fn field_label(ui: &mut egui::Ui, theme: &Theme, text: &str) {
    ui.label(RichText::new(text).size(12.0).color(theme.ui.text_muted.c32()));
}

fn section_title(ui: &mut egui::Ui, theme: &Theme, icon: MaterialIcon, text: &str) {
    ui.horizontal(|ui| {
        ui.label(icon.rich_text().size(18.0).color(theme.ui.primary.c32()));
        ui.label(RichText::new(text).size(14.5).strong().color(theme.ui.text.c32()));
    });
    ui.add_space(6.0);
}

fn status_row(ui: &mut egui::Ui, theme: &Theme, label: &str, value: &str, on: bool) {
    let u = &theme.ui;
    ui.horizontal(|ui| {
        let (icon, col) = if on { (ICON_CHECK_CIRCLE, u.success.c32()) } else { (ICON_CANCEL, u.text_muted.c32()) };
        ui.label(icon.rich_text().size(16.0).color(col));
        ui.label(RichText::new(label).color(u.text.c32()));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.label(RichText::new(value).color(col));
        });
    });
}

fn card<R>(ui: &mut egui::Ui, theme: &Theme, add: impl FnOnce(&mut egui::Ui) -> R) -> R {
    egui::Frame::new()
        .stroke(egui::Stroke::new(1.0, theme.ui.outline.c32()))
        .corner_radius(CornerRadius::same(crate::ui_kit::RADIUS))
        .inner_margin(egui::Margin::same(12))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add(ui)
        })
        .inner
}

/// A frame tinted with `color`, used for inline confirmations and warnings.
fn tinted_frame(color: Color32) -> egui::Frame {
    egui::Frame::new()
        .fill(color.gamma_multiply(0.12))
        .stroke(egui::Stroke::new(1.0, color.gamma_multiply(0.6)))
        .corner_radius(CornerRadius::same(crate::ui_kit::RADIUS))
        .inner_margin(egui::Margin::same(10))
}

fn notice(ui: &mut egui::Ui, theme: &Theme, color: Color32, icon: MaterialIcon, text: &str) {
    tinted_frame(color).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal_wrapped(|ui| {
            ui.label(icon.rich_text().size(16.0).color(color));
            ui.label(RichText::new(text).color(theme.ui.text.c32()));
        });
    });
}

fn show_msg(ui: &mut egui::Ui, theme: &Theme, msg: &Option<Msg>) {
    let u = &theme.ui;
    let (icon, text, col) = match msg {
        None => return,
        Some(Msg::Ok(t)) => (ICON_CHECK_CIRCLE, t, u.success.c32()),
        Some(Msg::Warn(t)) => (ICON_WARNING, t, u.warning.c32()),
        Some(Msg::Err(t)) => (ICON_ERROR, t, u.error.c32()),
    };
    ui.add_space(8.0);
    ui.horizontal_wrapped(|ui| {
        ui.label(icon.rich_text().size(16.0).color(col));
        ui.label(RichText::new(text).color(col));
    });
}

/// Password-style single line field with a show/hide toggle.
fn secret_field(ui: &mut egui::Ui, theme: &Theme, text: &mut String, show: &mut bool, hint: &str, what: &str) -> egui::Response {
    ui.horizontal(|ui| {
        let w = (ui.available_width() - 34.0).max(60.0);
        let r = ui.add(crate::ui_kit::Secret(crate::ui_kit::line_edit(text).password(!*show).hint_text(hint).desired_width(w)));
        let icon = if *show { ICON_VISIBILITY_OFF } else { ICON_VISIBILITY };
        let tip = if *show { format!("Hide {what}") } else { format!("Show {what}") };
        let b = egui::Button::new(icon.rich_text().size(18.0).color(theme.ui.text_muted.c32()))
            .frame(false)
            .min_size(vec2(28.0, 24.0));
        if ui.add(b).on_hover_text(tip).clicked() {
            *show = !*show;
        }
        r
    })
    .inner
}

/// Segmented tab button.
fn segment(ui: &mut egui::Ui, theme: &Theme, value: &mut View, this: View, icon: MaterialIcon, label: &str) {
    let sel = *value == this;
    let text = format!("{}  {label}", icon.codepoint);
    let mut b = egui::Button::new(text);
    if sel {
        b = b.fill(crate::ui_kit::Classic::new(theme).selected).stroke(egui::Stroke::new(1.0, theme.ui.primary.c32()));
    }
    if ui.add(b).clicked() {
        *value = this;
    }
}

/// Lay out `add` in a column of at most `width`, centered horizontally.
fn centered_column(ui: &mut egui::Ui, width: f32, add: impl FnOnce(&mut egui::Ui)) {
    let avail = ui.available_width();
    let w = width.min(avail);
    let pad = ((avail - w) / 2.0).max(0.0);
    ui.horizontal_top(|ui| {
        ui.add_space(pad);
        ui.vertical(|ui| {
            ui.set_width(w);
            add(ui);
        });
    });
}

/// One row of the credential list: name, "username · kind", and usage count.
fn cred_row(ui: &mut egui::Ui, theme: &Theme, name: &str, sub: &str, uses: usize, selected: bool) -> egui::Response {
    let u = &theme.ui;
    let w = ui.available_width();
    let (rect, resp) = ui.allocate_exact_size(vec2(w, 48.0), Sense::click());
    let fill = if selected {
        u.primary.c32().gamma_multiply(0.22)
    } else if resp.hovered() {
        ui.visuals().widgets.hovered.weak_bg_fill
    } else {
        Color32::TRANSPARENT
    };
    let p = ui.painter();
    p.rect_filled(rect, CornerRadius::same(crate::ui_kit::RADIUS), fill);
    if selected {
        let bar = egui::Rect::from_min_size(rect.left_top() + vec2(0.0, 10.0), vec2(3.0, rect.height() - 20.0));
        p.rect_filled(bar, CornerRadius::same(2), u.primary.c32());
    }
    let icon_col = if selected { u.primary.c32() } else { u.text_muted.c32() };
    p.text(
        Pos2::new(rect.left() + 12.0, rect.center().y),
        Align2::LEFT_CENTER,
        ICON_KEY.codepoint,
        FontId::new(18.0, ICON_KEY.font_family()),
        icon_col,
    );

    // Usage count on the right (painted first so the name can be clipped before it).
    let mut right = rect.right() - 10.0;
    if uses > 0 {
        let label = if uses == 1 { "1 session".to_string() } else { format!("{uses} sessions") };
        let r = crate::ui_kit::paint_text(p, Pos2::new(right, rect.top() + 17.0), Align2::RIGHT_CENTER, label, FontId::proportional(11.0), u.text_muted.c32());
        right = r.left() - 8.0;
    }

    let x = rect.left() + 38.0;
    let name_font = FontId::proportional(13.5);
    let name = crate::ui_kit::elide(p, if name.is_empty() { "Untitled" } else { name }, &name_font, right - x);
    crate::ui_kit::paint_text(p, Pos2::new(x, rect.top() + 17.0), Align2::LEFT_CENTER, name, name_font, u.text.c32());
    let sub_font = FontId::proportional(11.5);
    let sub = crate::ui_kit::elide(p, sub, &sub_font, rect.right() - 10.0 - x);
    crate::ui_kit::paint_text(p, Pos2::new(x, rect.top() + 33.0), Align2::LEFT_CENTER, sub, sub_font, u.text_muted.c32());
    resp.on_hover_cursor(egui::CursorIcon::PointingHand)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn collect(s: &egui::Shape, text: &mut String) {
        match s {
            egui::Shape::Text(t) => *text += &format!("{}\n", t.galley.text()),
            egui::Shape::Vec(v) => v.iter().for_each(|s| collect(s, text)),
            _ => {}
        }
    }

    /// Draw the window for some frames and return every text in it.
    fn frames(ui: &mut VaultUi, vault: &mut Vault, ctx: &egui::Context, theme: &Theme, events: Vec<egui::Event>) -> String {
        let mut text = String::new();
        for events in [vec![], events, vec![], vec![]] {
            let input = egui::RawInput { screen_rect: Some(egui::Rect::from_min_size(Pos2::ZERO, vec2(1000.0, 1600.0))), events, ..Default::default() };
            let mut out = ctx.clone().run_ui(input, |root| {
                ui.show(root.ctx(), theme, vault, &[]);
            });
            out.textures_delta.clear();
            text.clear();
            out.shapes.iter().for_each(|s| collect(&s.shape, &mut text));
        }
        text
    }

    #[test]
    fn protection_only_changes_with_the_master_password() {
        let dir = std::env::temp_dir().join(format!("kestrel-test-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut vault = Vault::load_from(dir.join("vault.json"), false);
        vault.create("master pw", false).unwrap();
        let mut cred = Credential::new();
        cred.name = "prod".into();
        cred.private_key = "-----BEGIN SECRET-----".into();
        let id = cred.id;
        vault.upsert(cred).unwrap();

        let ctx = egui::Context::default();
        let mut fonts = egui::FontDefinitions::default();
        crate::ui_kit::install_ui_fonts(&mut fonts);
        ctx.set_fonts(fonts);
        let theme = crate::theme::builtin_themes().remove(0);
        let mut ui = VaultUi::new();
        ui.open();

        // A saved key is not shown before the user asks for it.
        ui.select(Target::Existing(id), &vault);
        let text = frames(&mut ui, &mut vault, &ctx, &theme, vec![]);
        assert!(text.contains("A private key is saved.") && !text.contains("BEGIN SECRET"), "{text}");
        ui.show_key = true;
        assert!(frames(&mut ui, &mut vault, &ctx, &theme, vec![]).contains("BEGIN SECRET"));

        ui.view = View::Security;
        let enter = || vec![egui::Event::Key { key: egui::Key::Enter, physical_key: None, pressed: true, repeat: false, modifiers: Default::default() }];
        ui.ask_change(Change::AtStart(true));
        let typed = |s: &str| vec![egui::Event::Text(s.into())];
        frames(&mut ui, &mut vault, &ctx, &theme, typed("wrong"));
        let text = frames(&mut ui, &mut vault, &ctx, &theme, enter());
        assert!(text.contains("Wrong master password"), "{text}");
        assert!(!vault.unlocks_at_start());
        frames(&mut ui, &mut vault, &ctx, &theme, typed("master pw"));
        frames(&mut ui, &mut vault, &ctx, &theme, enter());
        assert!(vault.unlocks_at_start() && ui.change.is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
