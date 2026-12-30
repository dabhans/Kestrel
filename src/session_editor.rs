//! Dialog for creating and editing saved sessions.

use crate::ui_kit::{self, semibold};
use crate::vault::State as VaultState;
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};
use crate::config::{FlowControl, FtpSecurity, Parity, Protocol, SessionConfig};
use crate::theme::Theme;
use egui::RichText;

pub struct SessionEditor {
    pub cfg: SessionConfig,
    pub is_new: bool,
    /// Credential choice: None, an existing vault entry, or a new one typed here.
    cred: CredChoice,
    new_password: String,
    ports: Vec<String>,
    error: Option<String>,
}

#[derive(Clone, Copy, PartialEq)]
enum CredChoice {
    Ask,
    Existing(Uuid),
    New,
}

/// What the editor needs to know about the vault.
pub struct VaultView {
    pub state: VaultState,
    /// (id, name, username) of every credential; empty while locked.
    pub creds: Vec<(Uuid, String, String)>,
}

pub enum EditorAction {
    None,
    Cancel,
    UnlockVault,
    /// `new_credential` is (username, password) to store in the vault and link.
    Save { cfg: SessionConfig, new_credential: Option<(String, Zeroizing<String>)>, connect: bool },
}

impl Drop for SessionEditor {
    fn drop(&mut self) {
        self.new_password.zeroize();
    }
}

impl SessionEditor {
    pub fn new(cfg: SessionConfig, is_new: bool) -> Self {
        Self {
            is_new,
            cred: match cfg.credential {
                Some(id) => CredChoice::Existing(id),
                None => CredChoice::Ask,
            },
            new_password: String::new(),
            cfg,
            ports: crate::backend::serial::list_ports(),
            error: None,
        }
    }

    pub fn show(&mut self, ctx: &egui::Context, theme: &Theme, folders: &[String], vault: &VaultView) -> EditorAction {
        let mut action = EditorAction::None;
        let muted = theme.ui.text_muted.c32();
        egui::Modal::new(egui::Id::unique("session_editor")).frame(crate::ui_kit::dialog_frame(&ctx)).show(ctx, |ui| {
            ui.set_width(540.0);
            ui.label(RichText::new(if self.is_new { "New session" } else { "Edit session" }).font(semibold(14.0)));
            ui.add_space(14.0);

            // Protocol selector: segmented control.
            let n = Protocol::ALL.len() as f32;
            let (row, _) = ui.allocate_exact_size(egui::vec2(ui.available_width(), 30.0), egui::Sense::hover());
            let seg_w = row.width() / n;
            ui.painter().rect_stroke(row, ui_kit::RADIUS as f32, egui::Stroke::new(1.0, theme.ui.outline.c32()), egui::StrokeKind::Inside);
            for (i, p) in Protocol::ALL.into_iter().enumerate() {
                let r = egui::Rect::from_min_size(egui::pos2(row.left() + seg_w * i as f32, row.top()), egui::vec2(seg_w, row.height()));
                let resp = ui.interact(r, egui::Id::unique(("proto_seg", i)), egui::Sense::click());
                let sel = self.cfg.protocol == p;
                let radius = egui::CornerRadius {
                    nw: if i == 0 { ui_kit::RADIUS } else { 0 },
                    sw: if i == 0 { ui_kit::RADIUS } else { 0 },
                    ne: if i + 1 == Protocol::ALL.len() { ui_kit::RADIUS } else { 0 },
                    se: if i + 1 == Protocol::ALL.len() { ui_kit::RADIUS } else { 0 },
                };
                let painter = ui.painter();
                if sel {
                    painter.rect_filled(r.shrink(1.0), radius, ui_kit::container(theme));
                }
                painter.rect_filled(r.shrink(1.0), radius, ui_kit::state_layer(theme, &resp));
                if i > 0 {
                    painter.vline(r.left(), r.y_range(), egui::Stroke::new(1.0, theme.ui.outline.c32()));
                }
                let color = if sel { theme.ui.text.c32() } else { theme.ui.text_muted.c32() };
                ui_kit::paint_text(painter, egui::pos2(r.center().x, ui_kit::middle(painter, r)), egui::Align2::CENTER_CENTER, p.label(), if sel { semibold(13.0) } else { egui::FontId::proportional(13.0) }, color);
                if resp.on_hover_cursor(egui::CursorIcon::PointingHand).clicked() && !sel {
                    let old_default = self.cfg.protocol.default_port();
                    self.cfg.protocol = p;
                    if self.cfg.port == old_default || self.cfg.port == 0 {
                        self.cfg.port = p.default_port();
                    }
                }
            }
            ui.add_space(16.0);

            let c = &mut self.cfg;
            let cred = &mut self.cred;
            let new_password = &mut self.new_password;
            let mut unlock = false;
            egui::ScrollArea::vertical().max_height(ctx.content_rect().height() * 0.6).auto_shrink([false, true]).show(ui, |ui| {
            egui::Grid::new("sess_grid").num_columns(2).spacing([16.0, 10.0]).min_col_width(110.0).show(ui, |ui| {
                lbl(ui, "Name");
                ui.add(crate::ui_kit::line_edit(&mut c.name).hint_text("Optional display name").desired_width(f32::INFINITY));
                ui.end_row();

                lbl(ui, "Folder");
                ui.horizontal(|ui| {
                    ui.add(crate::ui_kit::line_edit(&mut c.folder).hint_text("None").desired_width(ui.available_width() - if folders.is_empty() { 0.0 } else { 52.0 }));
                    if !folders.is_empty() {
                        ui_kit::combo(ui, "folder_pick", "", Some(30.0), |ui| {
                            for f in folders {
                                ui_kit::choice(ui, &mut c.folder, f.clone(), f);
                            }
                        });
                    }
                });
                ui.end_row();

                match c.protocol {
                    Protocol::Ssh | Protocol::Sftp | Protocol::Ftp | Protocol::Telnet => {
                        lbl(ui, "Host");
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            let h = ui.spacing().interact_size.y;
                            ui.add_sized(egui::vec2(64.0, h), crate::ui_kit::Level(egui::DragValue::new(&mut c.port).range(1..=65535)));
                            ui.label("Port");
                            ui.add(crate::ui_kit::line_edit(&mut c.host).hint_text("hostname or IP").desired_width(ui.available_width()));
                        });
                        ui.end_row();
                    }
                    _ => {}
                }

                match c.protocol {
                    Protocol::Ssh | Protocol::Sftp | Protocol::Ftp => {
                        lbl(ui, "Username");
                        let hint = if matches!(*cred, CredChoice::Existing(_)) { "From credential" } else if c.protocol == Protocol::Ftp { "anonymous" } else { "Ask on connect" };
                        ui.add(crate::ui_kit::line_edit(&mut c.username).hint_text(hint).desired_width(f32::INFINITY));
                        ui.end_row();

                        lbl(ui, "Credential");
                        ui.vertical(|ui| {
                            let label = |id: Uuid| {
                                vault
                                    .creds
                                    .iter()
                                    .find(|x| x.0 == id)
                                    .map(|x| if x.2.is_empty() { x.1.clone() } else { format!("{}  ({})", x.1, x.2) })
                            };
                            let selected = match *cred {
                                CredChoice::Ask => "None, ask when connecting".to_string(),
                                CredChoice::New => "New password in vault".to_string(),
                                CredChoice::Existing(id) => label(id).unwrap_or_else(|| {
                                    if vault.state == VaultState::Locked { "Saved in vault (locked)".into() } else { "Missing credential".into() }
                                }),
                            };
                            ui_kit::combo(ui, "cred_pick", &selected, Some(ui.available_width()), |ui| {
                                ui_kit::choice(ui, cred, CredChoice::Ask, "None, ask when connecting");
                                ui_kit::choice(ui, cred, CredChoice::New, "New password in vault");
                                if !vault.creds.is_empty() {
                                    ui.separator();
                                }
                                for (id, name, user) in &vault.creds {
                                    let text = if user.is_empty() { name.clone() } else { format!("{name}  ({user})") };
                                    ui_kit::choice(ui, cred, CredChoice::Existing(*id), text);
                                }
                            });
                            match *cred {
                                CredChoice::New => {
                                    ui.add(
                                        crate::ui_kit::Secret(crate::ui_kit::line_edit(new_password)
                                            .password(true)
                                            .hint_text("Password")
                                            .desired_width(f32::INFINITY)),
                                    );
                                    let note = match vault.state {
                                        VaultState::Missing => "Stored encrypted in a new vault. You will choose a master password next.",
                                        _ => "Stored encrypted in the vault, not in the session file",
                                    };
                                    ui.label(RichText::new(note).size(12.0).color(muted));
                                }
                                CredChoice::Existing(_) => {
                                    ui.label(RichText::new("Username, password and key come from the vault").size(12.0).color(muted));
                                }
                                CredChoice::Ask => {
                                    ui.label(RichText::new("You can save it to the vault when you log in").size(12.0).color(muted));
                                }
                            }
                            if vault.state == VaultState::Locked {
                                ui.horizontal(|ui| {
                                    ui.label(RichText::new("The vault is locked.").size(12.0).color(muted));
                                    if ui.link("Unlock to pick a saved credential").clicked() {
                                        unlock = true;
                                    }
                                });
                            }
                        });
                        ui.end_row();
                    }
                    _ => {}
                }

                match c.protocol {
                    Protocol::Ssh | Protocol::Sftp => {
                        lbl(ui, "Private key");
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.add(ui_kit::push("Browse")).clicked() {
                                let mut d = rfd::FileDialog::new();
                                if let Some(h) = dirs::home_dir() {
                                    d = d.set_directory(h.join(".ssh"));
                                }
                                if let Some(p) = d.pick_file() {
                                    c.key_path = p.display().to_string();
                                }
                            }
                            ui.add(crate::ui_kit::line_edit(&mut c.key_path).hint_text("Default keys in ~/.ssh").desired_width(ui.available_width()));
                        });
                        ui.end_row();
                    }
                    _ => {}
                }

                if c.protocol == Protocol::Ssh {
                    lbl(ui, "Keepalive");
                    ui.horizontal(|ui| {
                        ui.add(crate::ui_kit::Level(egui::DragValue::new(&mut c.keepalive_secs).range(0..=3600).suffix(" s")));
                        ui.label(RichText::new("0 disables").size(12.0).color(muted));
                    });
                    ui.end_row();
                }

                if matches!(c.protocol, Protocol::Ssh | Protocol::Sftp) {
                    lbl(ui, "Encryption");
                    ui.vertical(|ui| {
                        ui_kit::checkbox(ui, &mut c.legacy_algorithms, "Allow older algorithms").on_hover_text(
                            "Also offers diffie-hellman-group14-sha1, group-exchange-sha1 and group1-sha1, AES-CBC and 3DES, HMAC-SHA1 and DSA host keys. \
                             They are only used if the server supports nothing newer.",
                        );
                        ui.label(RichText::new("Less secure. Only for older switches, routers and servers that need it.").size(12.0).color(muted));
                    });
                    ui.end_row();
                }

                if c.protocol == Protocol::Telnet {
                    lbl(ui, "Security");
                    ui.label(RichText::new("Not encrypted: others on the network can read all you type.").size(12.0).color(theme.ui.error.c32()));
                    ui.end_row();
                }

                if c.protocol == Protocol::Ftp {
                    lbl(ui, "Security");
                    ui_kit::segmented(ui, &mut c.ftp_security, &[(FtpSecurity::None, "Plain FTP"), (FtpSecurity::Explicit, "Explicit TLS"), (FtpSecurity::Implicit, "Implicit TLS")]);
                    ui.end_row();
                    if c.ftp_security == FtpSecurity::None {
                        lbl(ui, "");
                        ui.label(RichText::new("Not encrypted: others on the network can read your password and files.").size(12.0).color(theme.ui.error.c32()));
                        ui.end_row();
                    }
                    lbl(ui, "Mode");
                    crate::ui_kit::checkbox(ui, &mut c.ftp_passive, "Passive mode");
                    ui.end_row();
                }

                if c.protocol == Protocol::Serial {
                    ui.label("Port");
                    ui.horizontal(|ui| {
                        let port = if c.serial_port.is_empty() { "Select".to_string() } else { c.serial_port.clone() };
                        ui_kit::combo(ui, "serial_port", &port, Some(ui.available_width() - 92.0), |ui| {
                                if self.ports.is_empty() {
                                    ui.label("No ports found");
                                }
                                for p in &self.ports {
                                    ui_kit::choice(ui, &mut c.serial_port, p.clone(), p);
                                }
                            });
                        if ui.add(ui_kit::push("Rescan")).clicked() {
                            self.ports = crate::backend::serial::list_ports();
                        }
                    });
                    ui.end_row();
                    lbl(ui, "");
                    ui.add(crate::ui_kit::line_edit(&mut c.serial_port).hint_text("or type a device path").desired_width(f32::INFINITY));
                    ui.end_row();
                    lbl(ui, "Baud rate");
                    ui_kit::combo(ui, "baud", &c.baud_rate.to_string(), None, |ui| {
                        for b in [300u32, 1200, 2400, 4800, 9600, 19200, 38400, 57600, 115200, 230400, 460800, 921600, 1000000, 1500000] {
                            ui_kit::choice(ui, &mut c.baud_rate, b, b.to_string());
                        }
                    });
                    ui.end_row();
                    lbl(ui, "Data bits");
                    ui.horizontal(|ui| {
                        for b in [5u8, 6, 7, 8] {
                            ui_kit::choice(ui, &mut c.data_bits, b, b.to_string());
                        }
                    });
                    ui.end_row();
                    lbl(ui, "Parity");
                    ui_kit::segmented(ui, &mut c.parity, &[(Parity::None, "None"), (Parity::Odd, "Odd"), (Parity::Even, "Even")]);
                    ui.end_row();
                    lbl(ui, "Stop bits");
                    ui_kit::segmented(ui, &mut c.stop_bits, &[(1, "1"), (2, "2")]);
                    ui.end_row();
                    lbl(ui, "Flow control");
                    ui_kit::segmented(ui, &mut c.flow_control, &[(FlowControl::None, "None"), (FlowControl::Software, "XON/XOFF"), (FlowControl::Hardware, "RTS/CTS")]);
                    ui.end_row();
                }

                if matches!(c.protocol, Protocol::Serial | Protocol::Telnet) {
                    lbl(ui, "Local echo");
                    crate::ui_kit::checkbox(ui, &mut c.local_echo, "Echo typed characters locally");
                    ui.end_row();
                }

                if c.protocol == Protocol::Local {
                    lbl(ui, "Shell");
                    ui.add(crate::ui_kit::line_edit(&mut c.shell).hint_text("Default from settings").desired_width(f32::INFINITY));
                    ui.end_row();
                }

                if c.protocol.has_terminal() && c.protocol != Protocol::Serial {
                    lbl(ui, "Terminal type");
                    ui.add(crate::ui_kit::line_edit(&mut c.term_type).desired_width(f32::INFINITY));
                    ui.end_row();
                    lbl(ui, "Startup command");
                    ui.add(crate::ui_kit::line_edit(&mut c.startup_command).hint_text("Run after login").desired_width(f32::INFINITY));
                    ui.end_row();
                }

                lbl(ui, "Notes");
                ui.add(egui::TextEdit::multiline(&mut c.notes).margin(egui::Margin::symmetric(6, 4)).desired_rows(2).desired_width(f32::INFINITY));
                ui.end_row();
            });
            });
            if unlock {
                action = EditorAction::UnlockVault;
            }

            if let Some(e) = &self.error {
                ui.add_space(6.0);
                ui.label(RichText::new(e).color(theme.ui.error.c32()));
            }
            ui.add_space(18.0);
            let mut submit_with: Option<bool> = None;
            ui.allocate_ui_with_layout(egui::vec2(ui.available_width(), 36.0), egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui_kit::filled(ui, theme, None, "Save and connect").clicked() {
                    submit_with = Some(true);
                }
                if ui_kit::tonal(ui, theme, None, "Save").clicked() {
                    submit_with = Some(false);
                }
                if ui_kit::text_button(ui, theme, None, "Cancel").clicked() || ui.input(|i| i.key_pressed(egui::Key::Escape)) {
                    action = EditorAction::Cancel;
                }
            });
            if let Some(connect) = submit_with {
                let c = &self.cfg;
                let needs_host = matches!(c.protocol, Protocol::Ssh | Protocol::Sftp | Protocol::Ftp | Protocol::Telnet);
                let uses_cred = matches!(c.protocol, Protocol::Ssh | Protocol::Sftp | Protocol::Ftp);
                if needs_host && c.host.trim().is_empty() {
                    self.error = Some("Host is required".into());
                } else if c.protocol == Protocol::Serial && c.serial_port.trim().is_empty() {
                    self.error = Some("Select a serial port".into());
                } else if uses_cred && self.cred == CredChoice::New && self.new_password.is_empty() {
                    self.error = Some("Enter the password to save, or choose another credential option".into());
                } else if uses_cred && self.cred == CredChoice::New && c.username.trim().is_empty() {
                    self.error = Some("A username is needed to save a password".into());
                } else {
                    let mut cfg = self.cfg.clone();
                    cfg.host = cfg.host.trim().to_string();
                    cfg.folder = cfg.folder.trim().to_string();
                    cfg.username = cfg.username.trim().to_string();
                    let mut new_credential = None;
                    cfg.credential = None;
                    if uses_cred {
                        match self.cred {
                            CredChoice::Ask => {}
                            CredChoice::Existing(id) => cfg.credential = Some(id),
                            CredChoice::New => new_credential = Some((cfg.username.clone(), Zeroizing::new(std::mem::take(&mut self.new_password)))),
                        }
                    }
                    action = EditorAction::Save { cfg, new_credential, connect };
                }
            }
        });
        action
    }
}

/// Grid label that lines up with the text of a 32 px high field next to it,
/// even when the field cell is taller (hints, checkboxes).
fn lbl(ui: &mut egui::Ui, text: &str) {
    ui_kit::field_label(ui, text);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_lists_in_the_editor_can_be_used() {
        let theme = crate::theme::builtin_themes()[0].clone();
        let id = Uuid::new_v4();
        let vault = VaultView { state: VaultState::Unlocked, creds: vec![(id, "switches".into(), "admin".into())] };
        let mut e = SessionEditor::new(SessionConfig::blank(), true);
        crate::ui_kit::tests::click_on(&["None, ask when connecting", "switches  (admin)", "Serial", "115200", "57600", "7"], &mut |ui| {
            e.show(ui.ctx(), &theme, &[], &vault);
        });
        assert!(e.cred == CredChoice::Existing(id));
        assert!(e.cfg.protocol == Protocol::Serial);
        assert_eq!((e.cfg.baud_rate, e.cfg.data_bits), (57600, 7));
    }
}
