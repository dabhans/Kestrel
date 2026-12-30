//! Settings window: general / terminal / file browser / monitoring pages and
//! the theme gallery + theme editor.

use crate::config::{self, BrowserSide, CursorShape, Settings};
use crate::theme::{Rgb, Theme};
use crate::ui_kit::IconButton;
use egui::{Align, Align2, Color32, CornerRadius, FontId, Layout, Pos2, Rect, RichText, Sense, Stroke, StrokeKind, Vec2, vec2};
use egui_material_icons::icons::*;
use std::collections::HashMap;
use std::time::{Duration, Instant};

const FALLBACK_THEME: &str = "Material Dark";
const SAVE_DELAY: Duration = Duration::from_millis(500);
const ANSI_NAMES: [&str; 8] = ["Black", "Red", "Green", "Yellow", "Blue", "Magenta", "Cyan", "White"];

#[derive(Default)]
pub struct SettingsChanged {
    pub settings: bool,
    pub theme: bool,
    pub font: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Page {
    General,
    Terminal,
    Browser,
    Monitor,
    Themes,
}

impl Page {
    const ALL: [Page; 5] = [Page::General, Page::Terminal, Page::Browser, Page::Monitor, Page::Themes];
    fn label(self) -> &'static str {
        match self {
            Page::General => "General",
            Page::Terminal => "Terminal",
            Page::Browser => "File browser",
            Page::Monitor => "Monitoring",
            Page::Themes => "Appearance",
        }
    }
    fn icon(self) -> &'static str {
        match self {
            Page::General => ICON_TUNE.codepoint,
            Page::Terminal => ICON_TERMINAL.codepoint,
            Page::Browser => ICON_FOLDER.codepoint,
            Page::Monitor => ICON_MONITOR_HEART.codepoint,
            Page::Themes => ICON_PALETTE.codepoint,
        }
    }
}

pub struct SettingsUi {
    open: bool,
    /// Bumped on every open so the window starts centered again.
    opened: u32,
    page: Page,
    /// Name of the user theme currently open in the editor.
    editing: Option<String>,
    name_buf: String,
    name_error: Option<String>,
    /// Text buffers of the hex fields, keyed by color slot.
    hex: HashMap<String, String>,
    confirm_delete: Option<String>,
    status: Option<(String, bool)>,
    /// Theme with unsaved edits and the time of the last edit (debounced save).
    pending_save: Option<(String, Instant)>,
    /// UI scale while the slider is being dragged (committed on release).
    scale_edit: Option<f32>,
    font_path_dirty: bool,
    /// Why the chosen font is not used.
    font_error: Option<String>,
}

impl Default for SettingsUi {
    fn default() -> Self {
        Self::new()
    }
}

impl SettingsUi {
    pub fn new() -> Self {
        Self {
            open: false,
            opened: 0,
            page: Page::General,
            editing: None,
            name_buf: String::new(),
            name_error: None,
            hex: HashMap::new(),
            confirm_delete: None,
            status: None,
            pending_save: None,
            scale_edit: None,
            font_path_dirty: false,
            font_error: None,
        }
    }

    pub fn open(&mut self) {
        if !self.open {
            self.opened += 1;
        }
        self.open = true;
    }

    #[allow(dead_code)]
    pub fn is_open(&self) -> bool {
        self.open
    }

    pub fn show(&mut self, ctx: &egui::Context, settings: &mut Settings, themes: &mut Vec<Theme>) -> SettingsChanged {
        let mut ch = SettingsChanged::default();
        if !self.open {
            return ch;
        }
        let mut open = true;
        // Never larger than the main window.
        let avail = ctx.content_rect().size() - vec2(40.0, 40.0);
        egui::Window::new("Settings")
            .id(egui::Id::unique(("kestrel_settings", self.opened, crate::ui_kit::run_nonce())))
            .pivot(Align2::CENTER_CENTER)
            .default_pos(ctx.content_rect().center())
            .title_bar(false)
            .default_size([820.0f32.min(avail.x), 540.0f32.min(avail.y)])
            .min_size([620.0f32.min(avail.x), 400.0f32.min(avail.y)])
            .max_size(avail)
            .resizable(true)
            .collapsible(false)
            .show(ctx, |ui| {
                ui.set_min_width(820.0f32.min(avail.x - 32.0));
                let escape = self.confirm_delete.is_none() && ui.input(|i| i.key_pressed(egui::Key::Escape));
                if crate::ui_kit::window_header(ui, "Settings") || escape {
                    open = false;
                }
                let h = ui.available_height().max(360.0);
                ui.horizontal_top(|ui| {
                    ui.allocate_ui_with_layout(vec2(156.0, h), Layout::top_down(Align::Min), |ui| {
                        ui.set_min_size(vec2(156.0, h));
                        for p in Page::ALL {
                            if nav_item(ui, p.icon(), p.label(), self.page == p).clicked() && self.page != p {
                                self.flush_save(themes);
                                self.page = p;
                                self.confirm_delete = None;
                            }
                        }
                    });
                    ui.separator();
                    ui.vertical(|ui| {
                        egui::ScrollArea::vertical()
                            .id_salt("settings_content")
                            .auto_shrink([false, false])
                            .show(ui, |ui| {
                                ui.set_max_width(ui.available_width() - 12.0);
                                match self.page {
                                    Page::General => self.page_general(ui, settings, &mut ch),
                                    Page::Terminal => self.page_terminal(ui, settings, &mut ch),
                                    Page::Browser => page_browser(ui, settings, &mut ch),
                                    Page::Monitor => page_monitor(ui, settings, &mut ch),
                                    Page::Themes => self.page_themes(ui, settings, themes, &mut ch),
                                }
                            });
                    });
                });
            });
        if !open {
            self.open = false;
            self.confirm_delete = None;
            self.flush_save(themes);
            self.commit_font(&mut ch);
        }
        // Debounced theme save: write once the user paused editing.
        if let Some(elapsed) = self.pending_save.as_ref().map(|(_, at)| at.elapsed()) {
            if elapsed >= SAVE_DELAY && !ctx.input(|i| i.pointer.any_down()) {
                self.flush_save(themes);
            } else {
                ctx.request_repaint_after(SAVE_DELAY.saturating_sub(elapsed).max(Duration::from_millis(50)));
            }
        }
        ch
    }

    fn flush_save(&mut self, themes: &[Theme]) {
        if let Some((name, _)) = self.pending_save.take() {
            if let Some(t) = themes.iter().find(|t| t.name == name && !t.builtin) {
                config::save_theme(t);
            }
        }
    }

    fn commit_font(&mut self, ch: &mut SettingsChanged) {
        if std::mem::take(&mut self.font_path_dirty) {
            ch.font = true;
        }
    }

    // ---------------------------------------------------------------- pages

    fn page_general(&mut self, ui: &mut egui::Ui, s: &mut Settings, ch: &mut SettingsChanged) {
        page_header(ui, "General", "Interface behaviour and defaults.");
        let mut c = false;
        settings_grid(ui, "general", |ui| {
            grid_label(ui, "UI scale");
            let mut v = self.scale_edit.unwrap_or(s.ui_scale);
            let r = ui.add(crate::ui_kit::Level(egui::Slider::new(&mut v, 0.75..=2.0).step_by(0.05).fixed_decimals(2).suffix("x")));
            if r.changed() {
                self.scale_edit = Some(v);
            }
            // Apply only on release: changing the zoom mid-drag makes the slider jump.
            if !r.dragged() {
                if let Some(v) = self.scale_edit.take() {
                    if v != s.ui_scale {
                        s.ui_scale = v;
                        c = true;
                    }
                }
            }
            ui.end_row();

            grid_label(ui, "Tabs");
            c |= crate::ui_kit::checkbox(ui, &mut s.confirm_close_connected, "Confirm before closing connected tabs").changed();
            ui.end_row();

            grid_label(ui, "Updates");
            ui.vertical(|ui| {
                c |= crate::ui_kit::checkbox(ui, &mut s.check_for_updates, "Look for a new version when Kestrel starts").changed();
                hint(ui, "Asks GitHub, where the releases are. Nothing is installed without asking you.");
            });
            ui.end_row();

            grid_label(ui, "Layout");
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 0.0;
                c |= crate::ui_kit::checkbox(ui, &mut s.show_sidebar, "Show session manager").changed();
                c |= crate::ui_kit::checkbox(ui, &mut s.show_toolbar, "Show toolbar").changed();
                c |= crate::ui_kit::checkbox(ui, &mut s.show_status_bar, "Show status bar").changed();
            });
            ui.end_row();

            grid_label(ui, "Default local shell");
            ui.vertical(|ui| {
                c |= ui
                    .add(crate::ui_kit::line_edit(&mut s.default_shell).hint_text("auto").desired_width(f32::INFINITY))
                    .changed();
                hint(ui, "Program used for local shell tabs. Leave empty to detect automatically.");
            });
            ui.end_row();

            grid_label(ui, "Download folder");
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui.add(IconButton::new(ICON_FOLDER_OPEN, "Browse")).clicked() {
                    let mut d = rfd::FileDialog::new();
                    if !s.default_download_dir.is_empty() {
                        d = d.set_directory(&s.default_download_dir);
                    }
                    if let Some(p) = d.pick_folder() {
                        s.default_download_dir = p.display().to_string();
                        c = true;
                    }
                }
                c |= ui
                    .add(crate::ui_kit::line_edit(&mut s.default_download_dir).desired_width(ui.available_width()))
                    .changed();
            });
            ui.end_row();
        });
        ch.settings |= c;
    }

    fn page_terminal(&mut self, ui: &mut egui::Ui, s: &mut Settings, ch: &mut SettingsChanged) {
        page_header(ui, "Terminal", "Font, cursor and input behaviour of terminal tabs.");
        let mut c = false;
        settings_grid(ui, "terminal", |ui| {
            grid_label(ui, "Font size");
            c |= ui.add(crate::ui_kit::Level(egui::Slider::new(&mut s.font_size, 8.0..=32.0).step_by(0.5).suffix(" pt"))).changed();
            ui.end_row();

            grid_label(ui, "Line height");
            c |= ui.add(crate::ui_kit::Level(egui::Slider::new(&mut s.line_height, 1.0..=2.0).step_by(0.05).fixed_decimals(2))).changed();
            ui.end_row();

            grid_label(ui, "Font file");
            ui.vertical(|ui| {
                ui.allocate_ui_with_layout(vec2(ui.available_width(), ui.spacing().interact_size.y), Layout::right_to_left(Align::Center), |ui| {
                    if ui.add_enabled(!s.terminal_font_path.is_empty(), crate::ui_kit::push("Clear")).clicked() {
                        s.terminal_font_path.clear();
                        c = true;
                        ch.font = true;
                    }
                    if ui.add(IconButton::new(ICON_FOLDER_OPEN, "Browse")).clicked() {
                        if let Some(p) = rfd::FileDialog::new().add_filter("Font", &["ttf", "otf"]).pick_file() {
                            match config::read_font(&p) {
                                Ok(_) => {
                                    s.terminal_font_path = p.display().to_string();
                                    c = true;
                                    ch.font = true;
                                    self.font_error = None;
                                }
                                Err(e) => self.font_error = Some(e),
                            }
                        }
                    }
                    let r = ui.add(
                        crate::ui_kit::line_edit(&mut s.terminal_font_path)
                            .hint_text("System monospace font")
                            .desired_width(ui.available_width()),
                    );
                    if r.changed() {
                        c = true;
                        self.font_path_dirty = true;
                    }
                    if !r.has_focus() {
                        if self.font_path_dirty {
                            let path = s.terminal_font_path.trim();
                            self.font_error = if path.is_empty() { None } else { config::read_font(path.as_ref()).err() };
                        }
                        self.commit_font(ch);
                    }
                });
                if let Some(e) = &self.font_error {
                    ui.label(RichText::new(e).size(12.0).color(ui.visuals().error_fg_color));
                }
                hint(ui, "Optional TTF/OTF monospace font. Empty uses the system monospace font.");
            });
            ui.end_row();

            grid_label(ui, "Scrollback");
            c |= ui
                .add(crate::ui_kit::Level(egui::DragValue::new(&mut s.scrollback_lines).range(0..=200_000).speed(100).suffix(" lines")))
                .changed();
            ui.end_row();

            grid_label(ui, "Cursor shape");
            c |= crate::ui_kit::segmented(ui, &mut s.cursor_shape, &[(CursorShape::Block, "Block"), (CursorShape::Beam, "Beam"), (CursorShape::Underline, "Underline")]);
            ui.end_row();

            grid_label(ui, "Cursor");
            c |= crate::ui_kit::checkbox(ui, &mut s.cursor_blink, "Blink").changed();
            ui.end_row();

            grid_label(ui, "Text");
            c |= crate::ui_kit::checkbox(ui, &mut s.bold_is_bright, "Show bold text in bright colors").changed();
            ui.end_row();

            grid_label(ui, "Colors");
            c |= crate::ui_kit::checkbox(ui, &mut s.highlight_output, "Color plain text from remote sessions")
                .on_hover_text("Colors states (up, down, error), addresses, interface names and prompts in SSH, Telnet and Serial output that has no colors of its own. The colors come from the theme.")
                .changed();
            ui.end_row();

            grid_label(ui, "Padding");
            c |= ui.add(crate::ui_kit::Level(egui::Slider::new(&mut s.terminal_padding, 0.0..=32.0).step_by(1.0).suffix(" px"))).changed();
            ui.end_row();

            grid_label(ui, "Clipboard");
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 0.0;
                c |= crate::ui_kit::checkbox(ui, &mut s.copy_on_select, "Copy on select").changed();
                c |= crate::ui_kit::checkbox(ui, &mut s.right_click_paste, "Right click pastes").changed();
                c |= crate::ui_kit::checkbox(ui, &mut s.ctrl_v_paste, "Ctrl+V pastes (Ctrl+Shift+V always pastes)").changed();
                c |= crate::ui_kit::checkbox(ui, &mut s.confirm_paste, "Ask before pasting several lines")
                    .on_hover_text("Pasted lines run as commands, one after another. Not asked in editors and other programs where pasted text is only inserted.")
                    .changed();
                c |= crate::ui_kit::checkbox(ui, &mut s.remote_clipboard, "Let sessions set the clipboard")
                    .on_hover_text("Some programs, such as editors on a server, can copy text to this computer's clipboard. Any server you connect to could then replace what you paste next.")
                    .changed();
            });
            ui.end_row();

            grid_label(ui, "Backspace sends");
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 18.0;
                c |= crate::ui_kit::radio_value(ui, &mut s.backspace_sends_delete, true, "DEL (^?)").changed();
                c |= crate::ui_kit::radio_value(ui, &mut s.backspace_sends_delete, false, "Ctrl+H (^H)").changed();
            });
            ui.end_row();
        });
        ch.settings |= c;
    }

    fn page_themes(
        &mut self,
        ui: &mut egui::Ui,
        s: &mut Settings,
        themes: &mut Vec<Theme>,
        ch: &mut SettingsChanged,
    ) {
        if let Some(name) = self.editing.clone() {
            match themes.iter().position(|t| t.name == name && !t.builtin) {
                Some(idx) => return self.theme_editor(ui, s, themes, idx, ch),
                None => self.editing = None,
            }
        }
        page_header(ui, "Appearance", "Pick a theme, or duplicate one to customise its colors.");

        let active = themes.iter().position(|t| t.name == s.theme);
        let cur = active.map(|i| themes[i].clone());

        // Toolbar acting on the active theme.
        ui.horizontal_wrapped(|ui| {
            if let Some(cur) = &cur {
                if cur.builtin {
                    if ui.add(IconButton::new(ICON_EDIT, "Duplicate to edit")).clicked() {
                        self.create_theme(s, themes, cur, &format!("{} copy", cur.name), true, ch);
                    }
                } else if ui.add(IconButton::new(ICON_EDIT, "Edit")).clicked() {
                    self.start_editing(&cur.name);
                }
                if ui.add(IconButton::new(ICON_CONTENT_COPY, "Duplicate")).clicked() {
                    self.create_theme(s, themes, cur, &format!("{} copy", cur.name), true, ch);
                }
                if ui.add(IconButton::new(ICON_ADD, "New")).clicked() {
                    self.create_theme(s, themes, cur, "Custom theme", true, ch);
                }
                if ui.add(IconButton::new(ICON_FILE_UPLOAD, "Export")).clicked() {
                    let file = format!("{}.json", cur.name.replace(['/', '\\', ':'], "_"));
                    if let Some(p) = rfd::FileDialog::new().add_filter("Theme", &["json"]).set_file_name(file).save_file() {
                        self.status = Some(match config::export_theme(cur, &p) {
                            Ok(()) => (format!("Exported to {}", p.display()), false),
                            Err(e) => (format!("Export failed: {e}"), true),
                        });
                    }
                }
                if !cur.builtin
                    && ui
                        .add(IconButton::new(ICON_DELETE, "Delete").color(ui.visuals().error_fg_color))
                        .clicked()
                {
                    self.confirm_delete = Some(cur.name.clone());
                }
            }
            if ui.add(IconButton::new(ICON_FILE_DOWNLOAD, "Import")).clicked() {
                if let Some(p) = rfd::FileDialog::new().add_filter("Theme", &["json"]).pick_file() {
                    match config::import_theme(&p) {
                        Ok(mut t) => {
                            t.builtin = false;
                            let base = if t.name.trim().is_empty() { "Imported theme".to_string() } else { t.name.trim().to_string() };
                            t.name = unique_name(themes, &base);
                            config::save_theme(&t);
                            self.status = Some((format!("Imported \"{}\"", t.name), false));
                            s.theme = t.name.clone();
                            themes.push(t);
                            ch.settings = true;
                            ch.theme = true;
                        }
                        Err(e) => self.status = Some((format!("Import failed: {e}"), true)),
                    }
                }
            }
        });

        // Delete confirmation.
        if let Some(name) = self.confirm_delete.clone() {
            let active = themes.iter().find(|t| t.name == s.theme).or(themes.first()).cloned();
            let mut decision = None;
            let ctx = ui.ctx().clone();
            egui::Modal::new(egui::Id::unique("delete_theme")).frame(crate::ui_kit::dialog_frame(&ctx)).show(&ctx, |ui| {
                ui.set_width(360.0);
                ui.label(RichText::new("Delete theme?").font(crate::ui_kit::semibold(14.0)));
                ui.add_space(6.0);
                ui.label(RichText::new(format!("\"{name}\" will be deleted. This cannot be undone.")).color(ui.visuals().weak_text_color()));
                ui.add_space(12.0);
                ui.allocate_ui_with_layout(vec2(ui.available_width(), 26.0), egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if let Some(t) = &active {
                        if crate::ui_kit::button(ui, t, crate::ui_kit::Kind::Danger, None, "Delete").clicked() {
                            decision = Some(true);
                        }
                        if crate::ui_kit::text_button(ui, t, None, "Cancel").clicked() {
                            decision = Some(false);
                        }
                    }
                });
                if ui.input(|i| i.key_pressed(egui::Key::Escape)) {
                    decision = Some(false);
                }
            });
            match decision {
                Some(true) => {
                    config::delete_theme(&name);
                    themes.retain(|t| t.builtin || t.name != name);
                    if s.theme == name {
                        s.theme = FALLBACK_THEME.into();
                        ch.settings = true;
                        ch.theme = true;
                    }
                    if self.pending_save.as_ref().is_some_and(|(n, _)| *n == name) {
                        self.pending_save = None;
                    }
                    self.status = Some((format!("Deleted \"{name}\""), false));
                    self.confirm_delete = None;
                }
                Some(false) => self.confirm_delete = None,
                None => {}
            }
        }

        if let Some((msg, err)) = &self.status {
            ui.add_space(4.0);
            let col = if *err { ui.visuals().error_fg_color } else { ui.visuals().weak_text_color() };
            ui.label(RichText::new(msg).color(col).small());
        }
        ui.add_space(8.0);

        // Theme gallery.
        let mut select = None;
        let mut edit = None;
        for (i, t) in themes.iter().enumerate() {
            let r = theme_row(ui, t, Some(i) == active);
            if r.clicked() {
                select = Some(t.name.clone());
            }
            if r.double_clicked() && !t.builtin {
                edit = Some(t.name.clone());
            }
        }
        if let Some(name) = select {
            if s.theme != name {
                s.theme = name;
                ch.settings = true;
                ch.theme = true;
                self.confirm_delete = None;
            }
        }
        if let Some(name) = edit {
            self.start_editing(&name);
        }

        ui.add_space(10.0);
        ui.separator();
        ui.label(RichText::new("Themes folder").strong());
        let dir = config::themes_dir().display().to_string();
        ui.horizontal_wrapped(|ui| {
            ui.add(egui::Label::new(RichText::new(&dir).monospace().small()).selectable(true));
            if ui.add(IconButton::new(ICON_CONTENT_COPY, "Copy")).clicked() {
                ui.ctx().copy_text(dir.clone());
            }
            if ui.add(IconButton::new(ICON_FOLDER_OPEN, "Open")).clicked() {
                open_folder(&dir);
            }
        });
        hint(ui, "Themes are plain JSON files with hex colors; edits made outside Kestrel load on restart.");
    }

    fn start_editing(&mut self, name: &str) {
        self.editing = Some(name.to_string());
        self.name_buf = name.to_string();
        self.name_error = None;
        self.confirm_delete = None;
        self.hex.clear();
    }

    /// Create a user theme copied from `base`, save it, make it active and open the editor.
    fn create_theme(&mut self, s: &mut Settings, themes: &mut Vec<Theme>, base: &Theme, name: &str, edit: bool, ch: &mut SettingsChanged) {
        self.flush_save(themes);
        let mut t = base.clone();
        t.builtin = false;
        t.name = unique_name(themes, name);
        config::save_theme(&t);
        s.theme = t.name.clone();
        ch.settings = true;
        ch.theme = true;
        if edit {
            self.start_editing(&t.name);
        }
        self.status = Some((format!("Created \"{}\"", t.name), false));
        themes.push(t);
    }

    fn theme_editor(&mut self, ui: &mut egui::Ui, s: &mut Settings, themes: &mut [Theme], idx: usize, ch: &mut SettingsChanged) {
        ui.horizontal(|ui| {
            if ui.add(IconButton::new(ICON_ARROW_BACK, "Themes")).clicked() {
                self.flush_save(themes);
                self.editing = None;
            }
            ui.add_space(4.0);
            ui.label(RichText::new("Edit theme").heading());
        });
        if self.editing.is_none() {
            return;
        }
        ui.add_space(8.0);

        // Name (rename is applied when the field loses focus / Enter).
        let old = themes[idx].name.clone();
        ui.horizontal(|ui| {
            ui.label("Name");
            let r = ui.add(crate::ui_kit::line_edit(&mut self.name_buf).desired_width(240.0));
            if r.lost_focus() && self.name_buf.trim() != old {
                let new = self.name_buf.trim().to_string();
                let key = file_key(&new);
                if new.is_empty() {
                    self.name_error = Some("Name cannot be empty".into());
                } else if themes.iter().enumerate().any(|(i, t)| i != idx && (t.name.eq_ignore_ascii_case(&new) || file_key(&t.name) == key)) {
                    self.name_error = Some("Another theme already uses this name".into());
                } else {
                    self.pending_save = None;
                    config::delete_theme(&old);
                    themes[idx].name = new.clone();
                    config::save_theme(&themes[idx]);
                    if s.theme == old {
                        s.theme = new.clone();
                        ch.settings = true;
                    }
                    self.editing = Some(new.clone());
                    self.name_buf = new;
                    self.name_error = None;
                }
            } else if r.changed() {
                self.name_error = None;
            }
            ui.add_space(12.0);
            let mut dark = themes[idx].dark;
            if crate::ui_kit::checkbox(ui, &mut dark, "Dark theme").changed() {
                themes[idx].dark = dark;
                self.mark_edited(&themes[idx], s, ch);
            }
        });
        if let Some(e) = &self.name_error {
            ui.label(RichText::new(e).color(ui.visuals().error_fg_color).small());
        }
        if themes[idx].name != s.theme {
            ui.horizontal(|ui| {
                hint(ui, "This theme is not active.");
                if ui.add(crate::ui_kit::push("Use it").small()).clicked() {
                    s.theme = themes[idx].name.clone();
                    ch.settings = true;
                    ch.theme = true;
                }
            });
        }

        ui.add_space(8.0);
        terminal_preview(ui, &themes[idx]);
        ui.add_space(12.0);

        let mut edited = false;
        let t = &mut themes[idx];

        section(ui, "Interface");
        {
            let u = &mut t.ui;
            let rows: [(&str, &mut Rgb); 11] = [
                ("Background", &mut u.background),
                ("Surface", &mut u.surface),
                ("Surface variant", &mut u.surface_variant),
                ("Outline", &mut u.outline),
                ("Primary", &mut u.primary),
                ("On primary", &mut u.on_primary),
                ("Text", &mut u.text),
                ("Muted text", &mut u.text_muted),
                ("Success", &mut u.success),
                ("Warning", &mut u.warning),
                ("Error", &mut u.error),
            ];
            edited |= color_grid(ui, &mut self.hex, "ui", rows);
        }

        ui.add_space(10.0);
        section(ui, "Terminal");
        {
            let tc = &mut t.terminal;
            let rows: [(&str, &mut Rgb); 4] = [
                ("Foreground", &mut tc.foreground),
                ("Background", &mut tc.background),
                ("Cursor", &mut tc.cursor),
                ("Selection", &mut tc.selection),
            ];
            edited |= color_grid(ui, &mut self.hex, "term", rows);
        }

        ui.add_space(10.0);
        section(ui, "ANSI colors");
        for (row, title) in [(0usize, "Normal"), (1, "Bright")] {
            ui.label(RichText::new(title).color(ui.visuals().weak_text_color()).small());
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                for col in 0..8 {
                    let i = row * 8 + col;
                    ui.vertical(|ui| {
                        ui.set_width(64.0);
                        let name = if row == 0 { ANSI_NAMES[col].to_string() } else { format!("Br. {}", ANSI_NAMES[col]) };
                        ui.label(RichText::new(name).small());
                        edited |= color_button(ui, &mut t.terminal.ansi[i]);
                        edited |= hex_field(ui, &mut self.hex, &format!("ansi{i}"), &mut t.terminal.ansi[i], 80.0);
                    });
                }
            });
            ui.add_space(4.0);
        }

        if edited {
            self.mark_edited(&themes[idx], s, ch);
        }
    }

    fn mark_edited(&mut self, t: &Theme, s: &Settings, ch: &mut SettingsChanged) {
        if t.name == s.theme {
            ch.theme = true;
        }
        self.pending_save = Some((t.name.clone(), Instant::now()));
    }
}

fn page_browser(ui: &mut egui::Ui, s: &mut Settings, ch: &mut SettingsChanged) {
    page_header(ui, "File browser", "Layout of the SFTP / FTP / local file panel.");
    let mut c = false;
    settings_grid(ui, "browser", |ui| {
        grid_label(ui, "Panel side");
        c |= crate::ui_kit::segmented(ui, &mut s.browser_side, &[(BrowserSide::Left, "Left"), (BrowserSide::Right, "Right")]);
        ui.end_row();

        grid_label(ui, "Hidden files");
        c |= crate::ui_kit::checkbox(ui, &mut s.show_hidden_files, "Show hidden files (dotfiles)").changed();
        ui.end_row();
    });
    ch.settings |= c;
}

fn page_monitor(ui: &mut egui::Ui, s: &mut Settings, ch: &mut SettingsChanged) {
    page_header(ui, "Remote monitoring", "CPU, memory, disk and network stats of connected hosts.");
    let mut c = false;
    settings_grid(ui, "monitor", |ui| {
        grid_label(ui, "Update interval");
        c |= ui.add(crate::ui_kit::Level(egui::Slider::new(&mut s.monitor_interval_secs, 1..=60).suffix(" s"))).changed();
        ui.end_row();
    });
    hint(ui, "Applies to new connections; reconnect a tab to use the new interval.");
    ch.settings |= c;
}

// ------------------------------------------------------------------ widgets

fn page_header(ui: &mut egui::Ui, title: &str, sub: &str) {
    ui.label(RichText::new(title).heading().strong());
    hint(ui, sub);
    ui.add_space(12.0);
}

fn section(ui: &mut egui::Ui, title: &str) {
    ui.label(RichText::new(title).strong());
    ui.add_space(2.0);
}

fn hint(ui: &mut egui::Ui, text: &str) {
    ui.label(RichText::new(text).small().color(ui.visuals().weak_text_color()));
}

fn settings_grid(ui: &mut egui::Ui, id: &str, add: impl FnOnce(&mut egui::Ui)) {
    egui::Grid::new(("settings_grid", id))
        .num_columns(2)
        .spacing([28.0, 12.0])
        .min_col_width(140.0)
        .show(ui, add);
}

fn nav_item(ui: &mut egui::Ui, icon: &str, label: &str, selected: bool) -> egui::Response {
    let w = ui.available_width();
    let (rect, resp) = ui.allocate_exact_size(vec2(w, 34.0), Sense::click());
    let v = ui.visuals();
    let fill = if selected {
        v.selection.bg_fill
    } else if resp.hovered() {
        v.widgets.hovered.weak_bg_fill
    } else {
        Color32::TRANSPARENT
    };
    let p = ui.painter();
    p.rect_filled(rect, CornerRadius::same(crate::ui_kit::RADIUS), fill);
    let col = if selected { v.strong_text_color() } else { v.text_color() };
    let y = crate::ui_kit::middle(p, rect);
    p.text(Pos2::new(rect.left() + 12.0, y), Align2::LEFT_CENTER, icon, FontId::proportional(18.0), col);
    crate::ui_kit::paint_text(p, Pos2::new(rect.left() + 40.0, y), Align2::LEFT_CENTER, label, FontId::proportional(13.5), col);
    resp.on_hover_cursor(egui::CursorIcon::PointingHand)
}

fn theme_row(ui: &mut egui::Ui, t: &Theme, active: bool) -> egui::Response {
    let w = ui.available_width();
    let (rect, resp) = ui.allocate_exact_size(vec2(w, 52.0), Sense::click());
    let v = ui.visuals();
    let fill = if active {
        v.selection.bg_fill
    } else if resp.hovered() {
        v.widgets.hovered.weak_bg_fill
    } else {
        Color32::TRANSPARENT
    };
    let p = ui.painter();
    p.rect_filled(rect, CornerRadius::same(crate::ui_kit::RADIUS), fill);
    let sw = Rect::from_min_size(rect.left_top() + vec2(8.0, 7.0), vec2(68.0, 38.0));
    paint_swatch(p, sw, t);
    let x = sw.right() + 14.0;
    crate::ui_kit::paint_text(p, Pos2::new(x, rect.top() + 18.0), Align2::LEFT_CENTER, &t.name, FontId::proportional(13.5), v.strong_text_color());
    let kind = format!("{} · {}", if t.builtin { "Built-in" } else { "Custom" }, if t.dark { "Dark" } else { "Light" });
    crate::ui_kit::paint_text(p, Pos2::new(x, rect.top() + 35.0), Align2::LEFT_CENTER, kind, FontId::proportional(11.5), v.weak_text_color());
    if active {
        p.text(
            Pos2::new(rect.right() - 14.0, rect.center().y),
            Align2::RIGHT_CENTER,
            ICON_CHECK.codepoint,
            FontId::proportional(20.0),
            v.selection.stroke.color,
        );
    }
    let resp = resp.on_hover_cursor(egui::CursorIcon::PointingHand);
    if t.builtin { resp } else { resp.on_hover_text("Double-click to edit") }
}

/// Paint a small preview of a theme: terminal background with text bars,
/// a few ANSI colors and the UI primary color. Returns the click response.
#[allow(dead_code)]
pub fn theme_swatch(ui: &mut egui::Ui, t: &Theme, size: Vec2) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(size, Sense::click());
    paint_swatch(ui.painter(), rect, t);
    resp.on_hover_text(&t.name)
}

fn paint_swatch(p: &egui::Painter, r: Rect, t: &Theme) {
    let tc = &t.terminal;
    let rad = CornerRadius::same(crate::ui_kit::RADIUS);
    p.rect_filled(r, rad, tc.background.c32());
    let (w, h) = (r.width(), r.height());
    let pad = (h * 0.16).clamp(3.0, 8.0);
    let bar = (h * 0.09).clamp(2.0, 4.0);
    let bar_rect = |y: f32, frac: f32| Rect::from_min_size(Pos2::new(r.left() + pad, y), vec2((w - 2.0 * pad) * frac, bar));
    p.rect_filled(bar_rect(r.top() + pad, 0.55), CornerRadius::same(1), tc.ansi[2].c32());
    p.rect_filled(bar_rect(r.top() + pad + bar * 2.0, 0.38), CornerRadius::same(1), tc.foreground.c32());
    // ANSI dots: red, green, yellow, blue, magenta, cyan.
    let d = ((w - 2.0 * pad) / 9.0).min(h * 0.22);
    let y = r.bottom() - pad - d;
    for (k, i) in [1usize, 2, 3, 4, 5, 6].into_iter().enumerate() {
        let dr = Rect::from_min_size(Pos2::new(r.left() + pad + k as f32 * d * 1.25, y), vec2(d, d));
        p.rect_filled(dr, CornerRadius::same(2), tc.ansi[i].c32());
    }
    // UI primary accent in the corner.
    let c = Pos2::new(r.right() - pad - d * 0.5, r.top() + pad + d * 0.5);
    p.circle_filled(c, d * 0.55, t.ui.primary.c32());
    p.rect_stroke(r, rad, Stroke::new(1.0, t.ui.outline.c32()), StrokeKind::Inside);
}

/// Painted terminal mock-up showing the theme's terminal palette.
fn terminal_preview(ui: &mut egui::Ui, t: &Theme) {
    let tc = &t.terminal;
    let line_h = 19.0;
    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), line_h * 5.0 + 34.0), Sense::hover());
    let p = ui.painter_at(rect);
    p.rect_filled(rect, CornerRadius::same(crate::ui_kit::RADIUS), tc.background.c32());
    p.rect_stroke(rect, CornerRadius::same(crate::ui_kit::RADIUS), Stroke::new(1.0, t.ui.outline.c32()), StrokeKind::Inside);
    let font = FontId::monospace(13.0);
    let a = |i: usize| tc.ansi[i].c32();
    let fg = tc.foreground.c32();
    let mut y = rect.top() + 12.0;
    let x0 = rect.left() + 14.0;
    let mut line = |segs: &[(&str, Color32, Option<Color32>)]| {
        let mut x = x0;
        for (text, col, bg) in segs {
            let g = p.layout_no_wrap(text.to_string(), font.clone(), *col);
            let sz = g.size();
            if let Some(bg) = bg {
                p.rect_filled(Rect::from_min_size(Pos2::new(x, y), vec2(sz.x, line_h)), CornerRadius::ZERO, *bg);
            }
            p.galley(Pos2::new(x, y + (line_h - sz.y) * 0.5), g, *col);
            x += sz.x;
        }
        y += line_h;
        x
    };
    line(&[("user@kestrel", a(2), None), (":", fg, None), ("~/projects", a(4), None), ("$ ls --color", fg, None)]);
    line(&[
        ("src/", a(12), None),
        ("  ", fg, None),
        ("build.sh", a(10), None),
        ("  ", fg, None),
        ("current", a(6), None),
        ("  ", fg, None),
        ("logo.png", a(5), None),
        ("  ", fg, None),
        ("backup.tar", a(1), None),
        ("  README.md", fg, None),
    ]);
    line(&[
        ("warning:", a(3), None),
        (" unused value  ", fg, None),
        ("error:", a(9), None),
        (" not found  ", fg, None),
        ("selected text", fg, Some(tc.selection.c32())),
    ]);
    line(&[("[ok]", a(10), None), (" 3 passed ", fg, None), ("[skip]", a(11), None), (" 1 ", fg, None), ("# comment", a(8), None)]);
    let end = line(&[("user@kestrel", a(2), None), (":", fg, None), ("~", a(4), None), ("$ ", fg, None)]);
    // Block cursor after the last prompt.
    let cw = p.layout_no_wrap("M".into(), font.clone(), fg).size().x;
    p.rect_filled(Rect::from_min_size(Pos2::new(end, y - line_h + 2.0), vec2(cw, line_h - 4.0)), CornerRadius::ZERO, tc.cursor.c32());
    // Palette strip.
    let sq = ((rect.width() - 28.0) / 16.0).min(18.0);
    for i in 0..16 {
        let r = Rect::from_min_size(Pos2::new(x0 + i as f32 * sq, rect.bottom() - 12.0 - 12.0), vec2(sq, 12.0));
        p.rect_filled(r, CornerRadius::ZERO, a(i));
    }
}

/// Grid of labelled color pickers, two entries per row. Returns true on change.
fn color_grid<const N: usize>(ui: &mut egui::Ui, hex: &mut HashMap<String, String>, prefix: &str, rows: [(&str, &mut Rgb); N]) -> bool {
    let mut changed = false;
    egui::Grid::new(("color_grid", prefix)).num_columns(6).spacing([10.0, 8.0]).show(ui, |ui| {
        for (i, (label, rgb)) in rows.into_iter().enumerate() {
            ui.label(label);
            changed |= color_button(ui, rgb);
            changed |= hex_field(ui, hex, &format!("{prefix}.{label}"), rgb, 86.0);
            if i % 2 == 1 {
                ui.end_row();
            }
        }
    });
    changed
}

fn color_button(ui: &mut egui::Ui, rgb: &mut Rgb) -> bool {
    let mut c = [rgb.0, rgb.1, rgb.2];
    let changed = ui.color_edit_button_srgb(&mut c).changed();
    let new = Rgb(c[0], c[1], c[2]);
    if changed && new != *rgb {
        *rgb = new;
        true
    } else {
        false
    }
}

/// Hex text field bound to a color; keeps its own buffer while focused so
/// partial input is possible. Valid input is applied live.
fn hex_field(ui: &mut egui::Ui, bufs: &mut HashMap<String, String>, key: &str, rgb: &mut Rgb, width: f32) -> bool {
    let id = ui.make_persistent_id(("hex", key));
    let focused = ui.memory(|m| m.has_focus(id));
    let buf = bufs.entry(key.to_string()).or_default();
    if !focused {
        *buf = rgb.to_hex();
    }
    let r = ui.add_sized(
        egui::vec2(width, 22.0),
        crate::ui_kit::line_edit(buf)
            .id(id)
            .font(egui::TextStyle::Monospace)
            .char_limit(7)
            .desired_width(width),
    );
    if r.changed() {
        if let Some(v) = Rgb::parse(buf) {
            if v != *rgb {
                *rgb = v;
                return true;
            }
        }
    }
    false
}

/// Pick a theme name not used by any theme (case-insensitive, file-name safe).
fn unique_name(themes: &[Theme], base: &str) -> String {
    let taken = |n: &str| themes.iter().any(|t| t.name.eq_ignore_ascii_case(n) || file_key(&t.name) == file_key(n));
    if !taken(base) {
        return base.to_string();
    }
    (2..).map(|i| format!("{base} {i}")).find(|n| !taken(n)).unwrap()
}

/// Mirrors config's theme file naming so two names never map to the same file.
fn file_key(name: &str) -> String {
    name.chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c.to_ascii_lowercase() } else { '_' })
        .collect()
}

fn open_folder(path: &str) {
    // By its full path: a plain name is looked up next to kestrel.exe first.
    let explorer = std::env::var("SystemRoot").map_or("explorer".into(), |r| format!("{r}\\explorer.exe"));
    let cmd = if cfg!(windows) {
        explorer.as_str()
    } else if cfg!(target_os = "macos") {
        "open"
    } else {
        "xdg-open"
    };
    let _ = std::process::Command::new(cmd).arg(path).spawn();
}

/// Grid label aligned with the text of a 32 px field, even in taller rows.
fn grid_label(ui: &mut egui::Ui, text: &str) {
    crate::ui_kit::field_label(ui, text);
}
