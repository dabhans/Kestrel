//! Remote file browser panel (SSH side panel, SFTP and FTP tabs): a dense
//! folder tree, multi-selection, keyboard control, double-click to expand folders or edit files with the default app.

use crate::fs::{self as rfs, EditCopy, FsCmd, FsEntry, FsEvent, Transfer};
use crate::theme::Theme;
use crate::ui_kit;
use egui::{Align, Align2, Color32, CornerRadius, FontId, Key, Layout, Rect, RichText, Sense, Stroke, Vec2};
use egui_material_icons::icons::*;
use egui_material_icons::MaterialIcon;
use parking_lot::Mutex;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::SystemTime;
use tokio::sync::mpsc::UnboundedSender;

const ROW_H: f32 = 20.0;
/// Indent per tree level.
const INDENT: f32 = 16.0;
/// Width of the expand/collapse chevron column.
const CHEVRON_W: f32 = 16.0;

#[derive(Clone, Copy, PartialEq)]
enum SortCol {
    Name,
    Size,
    Modified,
}

/// One entry shown in the tree.
#[derive(Clone)]
struct Row {
    e: FsEntry,
    /// Absolute remote path of the entry.
    path: String,
    /// Folder that contains it.
    dir: String,
    depth: usize,
}

/// One drawn line of the list.
enum Line {
    /// ".." to go to the parent of the root folder.
    Parent,
    /// Index into the visible rows.
    Item(usize),
    /// "Loading..." / "Empty folder" under an expanded folder.
    Note(usize, &'static str),
}

/// A local copy being edited; changes can be uploaded back.
struct Watched {
    copy: EditCopy,
    name: String,
    /// When the copy was last changed, as far as seen.
    mtime: Option<SystemTime>,
    /// The same for the contents that are also on the server.
    saved: Option<SystemTime>,
    /// Being uploaded, with the time of its last change when that started.
    sending: Option<Option<SystemTime>>,
    /// Changed, and the user has not decided yet what to do about it.
    changed: bool,
    /// The file on the server is not the one that was opened.
    conflict: bool,
}

fn modified(p: &std::path::Path) -> Option<SystemTime> {
    std::fs::metadata(p).and_then(|m| m.modified()).ok()
}

/// What the question before deleting says about one entry.
struct ToDelete {
    path: String,
    is_dir: bool,
    is_link: bool,
}

pub struct FileBrowser {
    /// Width the panel needs to show every column and the longest visible
    /// name, measured on the last frame; the side panel sizes itself to it.
    pub fit_width: f32,
    pub cmd: UnboundedSender<FsCmd>,
    events: std::sync::mpsc::Receiver<FsEvent>,
    pub transfers: Arc<Mutex<Vec<Transfer>>>,
    /// Tells the backend to stop all transfers.
    stop: Arc<AtomicBool>,
    id: egui::Id,
    tab_id: u64,
    supports_chmod: bool,
    path: String,
    path_edit: String,
    home: String,
    /// Entries of the root folder (`path`).
    entries: Vec<FsEntry>,
    /// Loaded contents of expanded folders, by absolute path.
    children: HashMap<String, Vec<FsEntry>>,
    /// Expanded folders, by absolute path.
    expanded: BTreeSet<String>,
    /// Folder listings requested for expansion.
    expand_pending: HashSet<String>,
    /// Root folder requested by navigation.
    nav_pending: Option<String>,
    loading: bool,
    ready: bool,
    unavailable: Option<String>,
    error: Option<String>,
    /// Selected entries, by absolute path.
    sel: BTreeSet<String>,
    /// Index (in the visible rows) where a Shift selection starts.
    anchor: Option<usize>,
    filter: String,
    sort: SortCol,
    sort_asc: bool,
    back: Vec<String>,
    /// (path, new name)
    rename: Option<(String, String)>,
    /// (parent folder, name)
    new_folder: Option<(String, String)>,
    confirm_delete: Option<Vec<ToDelete>>,
    /// A file that may run as a program, waiting for "open anyway".
    confirm_open: Option<Row>,
    /// Downloads that would replace something on this computer.
    confirm_replace: Vec<(Row, PathBuf)>,
    /// (path, octal mode)
    chmod: Option<(String, String)>,
    watched: Vec<Watched>,
    last_watch: f64,
}

pub struct BrowserCtx<'a> {
    pub theme: &'a Theme,
    pub show_hidden: &'a mut bool,
    pub download_dir: &'a str,
    /// Set when the user hides the panel; None where it is all the tab has.
    pub hide: Option<&'a mut bool>,
}

/// What a row or menu asked for; applied after drawing.
enum Act {
    Navigate(String),
    Up,
    Toggle(String),
    Expand(String),
    Collapse(String),
    OpenFile(Row),
    Download(Vec<Row>, bool),
    Rename(Row),
    Chmod(Row),
    Delete(Vec<Row>),
    CopyPaths(Vec<String>),
    NewFolder(String),
    UploadFiles(String),
    UploadFolder,
    Refresh,
}

impl Drop for FileBrowser {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        // Remove temporary copies, but none with changes that are not on the server.
        let keep: Vec<PathBuf> = self.watched.iter().filter(|w| modified(&w.copy.local) != w.saved).filter_map(|w| w.copy.local.parent().map(PathBuf::from)).collect();
        for dir in std::fs::read_dir(self.temp_dir()).into_iter().flatten().flatten().map(|e| e.path()) {
            if !keep.contains(&dir) {
                let _ = std::fs::remove_dir_all(dir);
            }
        }
        if keep.is_empty() {
            let _ = std::fs::remove_dir_all(self.temp_dir());
        }
    }
}

impl FileBrowser {
    pub fn new(
        cmd: UnboundedSender<FsCmd>,
        events: std::sync::mpsc::Receiver<FsEvent>,
        transfers: Arc<Mutex<Vec<Transfer>>>,
        stop: Arc<AtomicBool>,
        tab_id: u64,
        supports_chmod: bool,
    ) -> Self {
        Self {
            stop,
            fit_width: 0.0,
            cmd,
            events,
            transfers,
            id: egui::Id::unique(("browser", tab_id)),
            tab_id,
            supports_chmod,
            path: String::new(),
            path_edit: String::new(),
            home: String::new(),
            entries: Vec::new(),
            children: HashMap::new(),
            expanded: BTreeSet::new(),
            expand_pending: HashSet::new(),
            nav_pending: None,
            loading: true,
            ready: false,
            unavailable: None,
            error: None,
            sel: BTreeSet::new(),
            anchor: None,
            filter: String::new(),
            sort: SortCol::Name,
            sort_asc: true,
            back: Vec::new(),
            rename: None,
            new_folder: None,
            confirm_delete: None,
            confirm_open: None,
            confirm_replace: Vec::new(),
            chmod: None,
            watched: Vec::new(),
            last_watch: 0.0,
        }
    }

    /// The server has no SFTP (or the FTP connection failed to open).
    pub fn is_unavailable(&self) -> bool {
        self.unavailable.is_some()
    }

    /// Files that were edited here and wait for an answer or their upload.
    pub fn unsaved_edits(&self) -> Vec<&str> {
        self.watched.iter().filter(|w| w.changed || w.conflict || w.sending.is_some() || modified(&w.copy.local) != w.mtime).map(|w| w.name.as_str()).collect()
    }

    fn temp_dir(&self) -> PathBuf {
        rfs::edit_dir().join(self.tab_id.to_string())
    }

    fn navigate(&mut self, path: String) {
        if !self.path.is_empty() && self.path != path {
            self.back.push(self.path.clone());
            if self.back.len() > 50 {
                self.back.remove(0);
            }
        }
        self.request_list(path);
    }

    /// List a folder as the new root.
    fn request_list(&mut self, path: String) {
        self.loading = true;
        self.error = None;
        self.nav_pending = Some(path.clone());
        let _ = self.cmd.send(FsCmd::List(path));
    }

    /// List an expanded folder.
    fn request_children(&mut self, path: String) {
        self.expand_pending.insert(path.clone());
        let _ = self.cmd.send(FsCmd::List(path));
    }

    /// Reload the root and every expanded folder under it.
    fn refresh(&mut self) {
        let p = self.path.clone();
        self.request_list(p);
        for d in self.expanded.clone() {
            if is_under(&d, &self.path) {
                self.request_children(d);
            }
        }
    }

    fn expand(&mut self, path: String) {
        if self.expanded.insert(path.clone()) {
            self.request_children(path);
        }
    }

    fn collapse(&mut self, path: &str) {
        self.expanded.remove(path);
        // A selection hidden inside the collapsed folder moves to the folder.
        let before = self.sel.len();
        self.sel.retain(|s| s == path || !is_under(s, path));
        if self.sel.len() != before {
            self.sel.insert(path.to_string());
        }
    }

    /// Drop expansion state for sub-folders of `dir` that no longer exist.
    fn prune(&mut self, dir: &str, entries: &[FsEntry]) {
        let removed: Vec<String> = self
            .expanded
            .iter()
            .filter(|p| rfs::parent(p) == rfs::parent(&rfs::join(dir, "x")))
            .filter(|p| !entries.iter().any(|e| e.is_dir && e.name == rfs::file_name(p)))
            .cloned()
            .collect();
        for r in removed {
            self.expanded.retain(|p| !is_under(p, &r));
            self.children.retain(|p, _| !is_under(p, &r));
        }
    }

    /// Does `path` still exist in the loaded tree?
    fn exists(&self, path: &str) -> bool {
        let dir = rfs::parent(path);
        let name = rfs::file_name(path);
        let list = if dir == self.path { Some(&self.entries) } else { self.children.get(&dir) };
        list.is_some_and(|l| l.iter().any(|e| e.name == name))
    }

    fn keep_existing_selection(&mut self) {
        let sel: Vec<String> = self.sel.iter().cloned().collect();
        self.sel = sel.into_iter().filter(|p| self.exists(p)).collect();
    }

    fn poll(&mut self) {
        while let Ok(ev) = self.events.try_recv() {
            match ev {
                FsEvent::Ready { home } => {
                    self.ready = true;
                    self.home = home.clone();
                    self.request_list(home);
                }
                FsEvent::Listing { path, mut entries } => {
                    let is_nav = self.nav_pending.as_deref() == Some(path.as_str());
                    if !is_nav && self.expand_pending.remove(&path) {
                        sort_list(&mut entries, self.sort, self.sort_asc);
                        self.prune(&path, &entries);
                        self.children.insert(path, entries);
                        self.keep_existing_selection();
                        continue;
                    }
                    if is_nav {
                        self.nav_pending = None;
                    }
                    if path != self.path {
                        self.sel.clear();
                        self.anchor = None;
                        self.expanded.clear();
                        self.children.clear();
                        self.expand_pending.clear();
                    }
                    self.prune(&path, &entries);
                    self.path = path.clone();
                    self.path_edit = path;
                    self.entries = entries;
                    self.sort_entries();
                    self.keep_existing_selection();
                    self.loading = false;
                }
                FsEvent::Opened(copy) => self.opened(copy),
                FsEvent::Uploaded(copy) => {
                    if let Some(w) = self.watched.iter_mut().find(|w| w.copy.local == copy.local) {
                        w.saved = w.sending.take().flatten();
                        w.copy = copy;
                    }
                }
                FsEvent::Conflict(copy) => {
                    if let Some(w) = self.watched.iter_mut().find(|w| w.copy.local == copy.local) {
                        w.sending = None;
                        w.conflict = true;
                    }
                }
                FsEvent::UploadFailed { copy, error } => {
                    if let Some(w) = self.watched.iter_mut().find(|w| w.copy.local == copy.local) {
                        w.sending = None;
                        w.changed = true;
                    }
                    self.error = Some(error);
                }
                FsEvent::Error(e) => {
                    // A failed expansion shows the folder as empty.
                    let failed: Vec<String> = self.expand_pending.iter().filter(|p| e.starts_with(&format!("{p}:"))).cloned().collect();
                    for p in failed {
                        self.expand_pending.remove(&p);
                        self.children.insert(p, Vec::new());
                    }
                    // A folder can hold several files with unusable names.
                    let several = e.starts_with(rfs::NOT_DOWNLOADED) && self.error.as_ref().is_some_and(|old| old.starts_with(rfs::NOT_DOWNLOADED) && *old != e);
                    self.error = Some(if several { format!("{} several files, because their names are not safe on this computer.", rfs::NOT_DOWNLOADED) } else { e });
                    self.loading = false;
                }
                FsEvent::Changed(dir) => {
                    let d = dir.trim_end_matches('/');
                    if d == self.path.trim_end_matches('/') {
                        let p = self.path.clone();
                        self.request_list(p);
                    } else if let Some(p) = self.expanded.iter().find(|p| p.trim_end_matches('/') == d).cloned() {
                        self.request_children(p);
                    }
                }
                FsEvent::Unavailable(m) => {
                    self.unavailable = Some(m);
                    self.loading = false;
                }
            }
        }
    }

    /// A file was downloaded to be opened.
    fn opened(&mut self, copy: EditCopy) {
        let name = rfs::file_name(&copy.remote);
        rfs::mark_downloaded(&copy.local);
        if let Err(e) = open::that_detached(&copy.local) {
            self.error = Some(format!("Could not open {}: {e}", rfs::shown_name(&name)));
        }
        let mtime = modified(&copy.local);
        self.watched.push(Watched { copy, name, mtime, saved: mtime, sending: None, changed: false, conflict: false });
    }

    /// Check edited copies for changes.
    fn poll_edits(&mut self, ctx: &egui::Context) {
        if !self.watched.is_empty() {
            let now = ctx.input(|i| i.time);
            if now - self.last_watch > 1.0 {
                self.last_watch = now;
                for w in &mut self.watched {
                    let m = modified(&w.copy.local);
                    if m.is_some() && m != w.mtime {
                        w.mtime = m;
                        w.changed = true;
                    }
                }
            }
            ctx.request_repaint_after(std::time::Duration::from_secs(1));
        }
    }

    fn upload_edited(&mut self, i: usize, force: bool) {
        let w = &mut self.watched[i];
        w.changed = false;
        w.conflict = false;
        w.mtime = modified(&w.copy.local);
        w.sending = Some(w.mtime);
        if self.cmd.send(FsCmd::UploadEdited { copy: w.copy.clone(), force }).is_err() {
            w.sending = None;
            w.changed = true;
            self.error = Some(format!("Not uploaded, because the session is closed. The edited copy is {}", w.copy.local.display()));
        }
    }

    fn sort_entries(&mut self) {
        let (col, asc) = (self.sort, self.sort_asc);
        sort_list(&mut self.entries, col, asc);
        for v in self.children.values_mut() {
            sort_list(v, col, asc);
        }
    }

    /// Where a download into `dir` goes, or None if the server's name for the file
    /// cannot be used here.
    fn local_path(&mut self, r: &Row, dir: &std::path::Path) -> Option<PathBuf> {
        match rfs::local_name(&r.e.name) {
            Ok(name) => Some(dir.join(name)),
            Err(e) => {
                self.error = Some(e);
                None
            }
        }
    }

    fn download(&self, r: &Row, local: PathBuf, replace: bool) {
        let _ = self.cmd.send(FsCmd::Download { remote: r.path.clone(), local, is_dir: r.e.is_dir, replace });
    }

    pub fn upload_paths(&self, paths: Vec<PathBuf>) {
        self.upload_paths_to(paths, self.path.clone());
    }

    fn upload_paths_to(&self, paths: Vec<PathBuf>, remote_dir: String) {
        for p in paths {
            let _ = self.cmd.send(FsCmd::Upload { local: p, remote_dir: remote_dir.clone() });
        }
    }

    /// Download a file to a temporary folder and open it with the default app.
    fn open_file(&mut self, r: &Row) {
        // A folder of its own, so files with the same name don't replace each other.
        let dir = self.temp_dir().join(uuid::Uuid::new_v4().to_string());
        if let Err(err) = crate::config::create_private_dir(&dir) {
            self.error = Some(format!("Could not create a temporary folder: {err}"));
            return;
        }
        let Some(local) = self.local_path(r, &dir) else { return };
        let _ = self.cmd.send(FsCmd::Open(EditCopy { local, remote: r.path.clone(), stamp: None }));
    }

    /// Flatten the tree into visible rows and drawn lines.
    fn build(&self, show_hidden: bool) -> (Vec<Row>, Vec<Line>) {
        let filter = self.filter.to_lowercase();
        let mut rows = Vec::new();
        let mut lines = Vec::new();
        self.walk(&self.path, &self.entries, 0, show_hidden, &filter, &mut rows, &mut lines);
        (rows, lines)
    }

    /// Add `entries` of `dir` and, recursively, expanded folders. Returns whether
    /// anything was added (a folder stays visible when something inside matches the filter).
    #[allow(clippy::too_many_arguments)]
    fn walk(&self, dir: &str, entries: &[FsEntry], depth: usize, show_hidden: bool, filter: &str, rows: &mut Vec<Row>, lines: &mut Vec<Line>) -> bool {
        let mut any = false;
        for e in entries {
            if !show_hidden && e.name.starts_with('.') {
                continue;
            }
            let path = rfs::join(dir, &e.name);
            let open = e.is_dir && self.expanded.contains(&path);
            let (mut sub_rows, mut sub_lines) = (Vec::new(), Vec::new());
            let mut inner = false;
            if open {
                match self.children.get(&path) {
                    Some(ch) => {
                        inner = self.walk(&path, ch, depth + 1, show_hidden, filter, &mut sub_rows, &mut sub_lines);
                        if !inner && filter.is_empty() {
                            sub_lines.push(Line::Note(depth + 1, "Empty folder"));
                        }
                    }
                    None => sub_lines.push(Line::Note(depth + 1, "Loading...")),
                }
            }
            let matches = filter.is_empty() || e.name.to_lowercase().contains(filter);
            if !(matches || inner) {
                continue;
            }
            any = true;
            rows.push(Row { e: e.clone(), path, dir: dir.to_string(), depth });
            lines.push(Line::Item(rows.len() - 1));
            let base = rows.len();
            rows.append(&mut sub_rows);
            lines.extend(sub_lines.into_iter().map(|l| match l {
                Line::Item(i) => Line::Item(i + base),
                other => other,
            }));
        }
        any
    }

    fn selected_rows(&self, rows: &[Row]) -> Vec<Row> {
        rows.iter().filter(|r| self.sel.contains(&r.path)).cloned().collect()
    }

    /// Apply a click on row `i` with the current modifiers.
    fn click_row(&mut self, rows: &[Row], i: usize, mods: egui::Modifiers) {
        let Some(path) = rows.get(i).map(|r| r.path.clone()) else { return };
        if mods.command {
            if !self.sel.remove(&path) {
                self.sel.insert(path);
            }
            self.anchor = Some(i);
        } else if mods.shift {
            let a = self.anchor.unwrap_or(i).min(rows.len().saturating_sub(1));
            let (lo, hi) = if a <= i { (a, i) } else { (i, a) };
            self.sel = rows[lo..=hi].iter().map(|r| r.path.clone()).collect();
        } else {
            self.sel.clear();
            self.sel.insert(path);
            self.anchor = Some(i);
        }
    }

    pub fn show(&mut self, ui: &mut egui::Ui, bc: BrowserCtx<'_>) {
        self.poll();
        self.poll_edits(ui.ctx());
        let t = bc.theme;
        let u = &t.ui;
        let muted = u.text_muted.c32();

        if let Some(msg) = &self.unavailable {
            ui.add_space(12.0);
            ui.vertical_centered(|ui| {
                ui.label(ICON_FOLDER_OFF.rich_text().size(28.0).color(muted));
                ui.label(RichText::new("File browser unavailable").strong());
                ui.label(RichText::new(msg).color(muted).size(12.0));
            });
            return;
        }
        if !self.ready {
            ui.add_space(12.0);
            ui.vertical_centered(|ui| {
                ui.spinner();
                ui.label(RichText::new("Opening file browser").color(muted));
            });
            return;
        }

        let mut acts: Vec<Act> = Vec::new();
        let (visible, lines) = self.build(*bc.show_hidden);
        // The list can have become shorter since the last click.
        self.anchor = self.anchor.filter(|_| !visible.is_empty()).map(|a| a.min(visible.len() - 1));
        // Guide line flags per drawn line (computed before ".." is added).
        let mut guides = ui_kit::tree_guide_flags(
            &lines
                .iter()
                .map(|l| match l {
                    Line::Item(i) => visible[*i].depth,
                    Line::Note(d, _) => *d,
                    Line::Parent => 0,
                })
                .collect::<Vec<_>>(),
        );

        // Toolbar.
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 1.0;
            let btn = |ui: &mut egui::Ui, icon: MaterialIcon, tip: &str, enabled: bool| -> bool {
                ui.add_enabled_ui(enabled, |ui| ui_kit::icon_button_sized(ui, t, icon, tip, 26.0, false)).inner.clicked()
            };
            if btn(ui, ICON_ARROW_BACK, "Back", !self.back.is_empty()) {
                if let Some(p) = self.back.pop() {
                    self.request_list(p);
                }
            }
            if btn(ui, ICON_ARROW_UPWARD, "Parent folder (Backspace)", self.path != "/") {
                acts.push(Act::Up);
            }
            if btn(ui, ICON_HOME, "Home folder", true) {
                acts.push(Act::Navigate(self.home.clone()));
            }
            if btn(ui, ICON_REFRESH, "Refresh (F5)", true) {
                acts.push(Act::Refresh);
            }
            ui_kit::vsep(ui, t, 18.0);
            // New folders and uploads go into the selected folder, else the root.
            let target = match self.selected_rows(&visible).as_slice() {
                [r] if r.e.is_dir => r.path.clone(),
                [r] => r.dir.clone(),
                _ => self.path.clone(),
            };
            if btn(ui, ICON_CREATE_NEW_FOLDER, "New folder", true) {
                acts.push(Act::NewFolder(target.clone()));
            }
            if btn(ui, ICON_UPLOAD_FILE, "Upload files", true) {
                acts.push(Act::UploadFiles(target));
            }
            if btn(ui, ICON_DRIVE_FOLDER_UPLOAD, "Upload folder", true) {
                acts.push(Act::UploadFolder);
            }
            let sel = self.selected_rows(&visible);
            if btn(ui, ICON_DOWNLOAD, "Download selected", !sel.is_empty()) {
                acts.push(Act::Download(sel.clone(), false));
            }
            if btn(ui, ICON_DELETE, "Delete selected (Del)", !sel.is_empty()) {
                acts.push(Act::Delete(sel));
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if let Some(hide) = bc.hide
                    && ui_kit::icon_button_sized(ui, t, ICON_CLOSE, "Hide file browser (View > File browser shows it again)", 26.0, false).clicked()
                {
                    *hide = true;
                }
                let hid = if *bc.show_hidden { ICON_VISIBILITY } else { ICON_VISIBILITY_OFF };
                if ui_kit::icon_button_sized(ui, t, hid, "Show hidden files", 26.0, *bc.show_hidden).clicked() {
                    *bc.show_hidden = !*bc.show_hidden;
                }
            });
        });

        // Path bar: Enter navigates, Escape reverts.
        let r = ui.add(crate::ui_kit::line_edit(&mut self.path_edit).desired_width(f32::INFINITY).font(egui::TextStyle::Monospace).hint_text("Path"));
        if r.has_focus() && ui.input(|i| i.key_pressed(Key::Escape)) {
            self.path_edit = self.path.clone();
            r.surrender_focus();
        }
        if r.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
            let p = self.path_edit.trim().to_string();
            if !p.is_empty() {
                acts.push(Act::Navigate(p));
            }
        }
        let w = ui.available_width();
        ui_kit::search_field(ui, t, &mut self.filter, "Filter", ICON_SEARCH, w);

        if let Some(e) = self.error.clone() {
            ui.horizontal(|ui| {
                ui.label(ICON_ERROR.rich_text().color(u.error.c32()));
                ui.label(RichText::new(e).color(u.error.c32()).size(12.0));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui_kit::icon_button_sized(ui, t, ICON_CLOSE, "Dismiss", 20.0, false).clicked() {
                        self.error = None;
                    }
                });
            });
        }

        // Edited files that changed locally.
        let mut upload_idx: Option<usize> = None;
        let mut ignore_idx: Option<usize> = None;
        for (i, w) in self.watched.iter().enumerate().filter(|(_, w)| w.changed) {
            egui::Frame::new()
                .fill(u.surface.mix(u.primary, 0.14).c32())
                .stroke(Stroke::new(1.0, u.primary.c32().gamma_multiply(0.5)))
                .corner_radius(ui_kit::RADIUS)
                .inner_margin(egui::Margin::symmetric(6, 4))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(RichText::new(format!("{} was changed locally", rfs::shown_name(&w.name))).size(12.5));
                    ui.horizontal(|ui| {
                        if ui_kit::filled(ui, t, Some(ICON_UPLOAD), "Upload").clicked() {
                            upload_idx = Some(i);
                        }
                        if ui_kit::text_button(ui, t, None, "Ignore").clicked() {
                            ignore_idx = Some(i);
                        }
                    });
                });
        }
        if let Some(i) = upload_idx {
            self.upload_edited(i, false);
        }
        if let Some(i) = ignore_idx {
            self.watched[i].changed = false;
        }

        // Column header.
        let width = ui.available_width();
        let size_w = 64.0;
        // Drop the Permissions, then the Modified column when the panel is too narrow.
        let bar_w = ui.spacing().scroll.bar_width + ui.spacing().scroll.bar_outer_margin;
        let date_w = if width >= 140.0 + size_w + 112.0 + 8.0 + bar_w { 112.0 } else { 0.0 };
        let perm_w = if width >= 140.0 + size_w + 112.0 + 84.0 + 8.0 + bar_w { 84.0 } else { 0.0 };
        // The name column is as wide as its longest entry (like a details view),
        // so the other columns sit next to the names instead of at the far edge.
        // Leave room for the list's scroll bar so the last column never sits under it.
        let max_name_w = (width - size_w - date_w - perm_w - 8.0 - bar_w).max(80.0);
        let name_font = FontId::proportional(12.0);
        let content_w = lines
            .iter()
            .take(5000)
            .map(|l| match l {
                Line::Parent => 0.0,
                Line::Note(d, text) => 4.0 + *d as f32 * INDENT + CHEVRON_W + ui.painter().layout_no_wrap(text.to_string(), name_font.clone(), Color32::WHITE).size().x,
                Line::Item(i) => {
                    let r = &visible[*i];
                    4.0 + r.depth as f32 * INDENT + CHEVRON_W + 22.0 + ui.painter().layout_no_wrap(rfs::short_name(&r.e.name).to_string(), name_font.clone(), Color32::WHITE).size().x
                }
            })
            .fold(0.0f32, f32::max);
        let name_w = (content_w + 16.0).clamp(140.0_f32.min(max_name_w), max_name_w).round();
        // All four columns at their natural size, plus scroll bar and panel margins.
        self.fit_width = ((content_w + 16.0).max(140.0) + 64.0 + 112.0 + 84.0 + 8.0 + bar_w + 24.0).ceil();
        let (hrect, _) = ui.allocate_exact_size(Vec2::new(width, 20.0), Sense::hover());
        ui.painter().rect_filled(hrect, 0.0, u.surface_variant.c32());
        ui.painter().hline(hrect.x_range(), hrect.bottom() - 0.5, Stroke::new(1.0, u.outline.c32()));
        let mut col_x = hrect.left();
        for (label, col, w, right) in [
            ("Name", Some(SortCol::Name), name_w, false),
            ("Size", Some(SortCol::Size), size_w, true),
            ("Modified (UTC)", Some(SortCol::Modified), date_w, true),
            ("Permissions", None, perm_w, true),
        ] {
            if w <= 0.0 {
                continue;
            }
            let r = Rect::from_min_size(egui::pos2(col_x, hrect.top()), Vec2::new(w, hrect.height()));
            col_x += w;
            let resp = ui.interact(r, self.id.with(("hdr", label)), if col.is_some() { Sense::click() } else { Sense::hover() });
            if resp.hovered() && col.is_some() {
                ui.painter().rect_filled(r, 0.0, ui_kit::Classic::new(t).hover);
            }
            let arrow = match col {
                Some(c) if c == self.sort => if self.sort_asc { "  \u{2191}" } else { "  \u{2193}" },
                _ => "",
            };
            let (pos, align) = if right { (egui::pos2(r.right() - 6.0, r.center().y), Align2::RIGHT_CENTER) } else { (egui::pos2(r.left() + 6.0, r.center().y), Align2::LEFT_CENTER) };
            ui_kit::paint_text(ui.painter(), pos, align, format!("{label}{arrow}"), FontId::proportional(12.0), u.text.c32());
            if r.left() > hrect.left() {
                ui.painter().vline(r.left(), r.y_range().shrink(3.0), Stroke::new(1.0, u.outline.c32()));
            }
            if let (Some(c), true) = (col, resp.clicked()) {
                if self.sort == c {
                    self.sort_asc = !self.sort_asc;
                } else {
                    self.sort = c;
                    self.sort_asc = true;
                }
                self.sort_entries();
            }
        }

        // Close the last column so the empty area to its right reads as filler.
        if col_x < hrect.right() - 1.0 {
            ui.painter().vline(col_x, hrect.y_range().shrink(3.0), Stroke::new(1.0, u.outline.c32()));
        }

        let transfers_h = {
            let tr = self.transfers.lock();
            let n = tr.iter().filter(|x| !x.finished || x.error.is_some()).count().min(4);
            if n > 0 { n as f32 * 38.0 + 30.0 } else { 0.0 }
        };
        let list_h = (ui.available_height() - transfers_h).max(60.0);
        let list_rect = Rect::from_min_size(ui.cursor().min, Vec2::new(width, list_h));
        let list_id = self.id.with("bg");

        // Background first, so the rows drawn later receive their own clicks.
        let bg = ui.interact(list_rect, self.id.with("bg"), Sense::click());
        if bg.clicked() {
            self.sel.clear();
            self.anchor = None;
            ui.memory_mut(|m| m.request_focus(list_id));
        }
        bg.context_menu(|ui| {
            ui_kit::menu_list(ui);
            if ui.button(format!("{}  New folder...", ICON_CREATE_NEW_FOLDER.codepoint)).clicked() {
                acts.push(Act::NewFolder(self.path.clone()));
            }
            if ui.button(format!("{}  Upload files here...", ICON_UPLOAD_FILE.codepoint)).clicked() {
                acts.push(Act::UploadFiles(self.path.clone()));
            }
            if ui.button(format!("{}  Refresh", ICON_REFRESH.codepoint)).clicked() {
                acts.push(Act::Refresh);
            }
            if !self.expanded.is_empty() && ui.button(format!("{}  Collapse all", ICON_UNFOLD_LESS.codepoint)).clicked() {
                self.expanded.clear();
            }
            ui.separator();
            let label = if *bc.show_hidden { "Hide hidden files" } else { "Show hidden files" };
            if ui.button(format!("{}  {label}", ICON_VISIBILITY.codepoint)).clicked() {
                *bc.show_hidden = !*bc.show_hidden;
            }
        });

        let mods = ui.input(|i| i.modifiers);
        let mut clicked_row: Option<usize> = None;
        // Any click on a row (also double-clicks and chevrons) gives the list keyboard focus.
        let mut focus_list = false;
        let mut drop_target: Option<String> = None;
        let dragging_files = ui.input(|i| !i.raw.hovered_files.is_empty());
        let hover_pos = ui.input(|i| i.pointer.hover_pos());
        let has_parent = self.path != "/" && !self.path.is_empty();
        let mut lines = lines;
        if has_parent {
            lines.insert(0, Line::Parent);
            guides.insert(0, (Vec::new(), true));
        }
        let guide_color = ui_kit::tree_line_color(t);
        let n_rows = lines.len();
        let line_of = |row: usize| lines.iter().position(|l| matches!(l, Line::Item(i) if *i == row));
        let mut scroll_to: Option<usize> = None;

        // Keyboard control while the list has focus.
        if ui.memory(|m| m.has_focus(list_id)) {
            ui.memory_mut(|m| {
                m.set_focus_lock_filter(list_id, egui::EventFilter { tab: false, horizontal_arrows: true, vertical_arrows: true, escape: false })
            });
            let cur = self.anchor;
            let (left, right) = ui.input_mut(|i| (i.consume_key(egui::Modifiers::NONE, Key::ArrowLeft), i.consume_key(egui::Modifiers::NONE, Key::ArrowRight)));
            let (up, down, enter, back, del, f2, f5, all) = ui.input_mut(|i| {
                (
                    i.consume_key(egui::Modifiers::NONE, Key::ArrowUp) || i.consume_key(egui::Modifiers::SHIFT, Key::ArrowUp),
                    i.consume_key(egui::Modifiers::NONE, Key::ArrowDown) || i.consume_key(egui::Modifiers::SHIFT, Key::ArrowDown),
                    i.consume_key(egui::Modifiers::NONE, Key::Enter),
                    i.consume_key(egui::Modifiers::NONE, Key::Backspace),
                    i.consume_key(egui::Modifiers::NONE, Key::Delete),
                    i.consume_key(egui::Modifiers::NONE, Key::F2),
                    i.consume_key(egui::Modifiers::NONE, Key::F5),
                    i.consume_key(egui::Modifiers::COMMAND, Key::A),
                )
            });
            if !visible.is_empty() && (up || down) {
                let next = match (cur, up) {
                    (None, _) => 0,
                    (Some(c), true) => c.saturating_sub(1),
                    (Some(c), false) => (c + 1).min(visible.len() - 1),
                };
                if mods.shift {
                    let a = self.sel_anchor_start(&visible).unwrap_or(next);
                    let (lo, hi) = if a <= next { (a, next) } else { (next, a) };
                    self.sel = visible[lo..=hi].iter().map(|r| r.path.clone()).collect();
                    self.anchor = Some(next);
                } else {
                    self.click_row(&visible, next, egui::Modifiers::NONE);
                }
                scroll_to = line_of(next);
            }
            let sel = self.selected_rows(&visible);
            // Right expands (or steps into) a folder; Left collapses or steps out.
            if (left || right) && sel.len() == 1 {
                let r = &sel[0];
                let idx = visible.iter().position(|x| x.path == r.path);
                let open = r.e.is_dir && self.expanded.contains(&r.path);
                let target = if right && r.e.is_dir && !open {
                    acts.push(Act::Expand(r.path.clone()));
                    None
                } else if right && open {
                    idx.map(|i| i + 1).filter(|&j| visible.get(j).is_some_and(|c| c.dir == r.path))
                } else if left && open {
                    acts.push(Act::Collapse(r.path.clone()));
                    None
                } else if left {
                    visible.iter().position(|x| x.path == r.dir)
                } else {
                    None
                };
                if let Some(j) = target {
                    self.click_row(&visible, j, egui::Modifiers::NONE);
                    scroll_to = line_of(j);
                }
            }
            if enter && sel.len() == 1 {
                let r = sel[0].clone();
                acts.push(if r.e.is_dir { Act::Toggle(r.path) } else { Act::OpenFile(r) });
            }
            if back && has_parent {
                acts.push(Act::Up);
            }
            if del && !sel.is_empty() {
                acts.push(Act::Delete(sel.clone()));
            }
            if f2 && sel.len() == 1 {
                acts.push(Act::Rename(sel[0].clone()));
            }
            if f5 {
                acts.push(Act::Refresh);
            }
            if all {
                self.sel = visible.iter().map(|r| r.path.clone()).collect();
            }
        }

        let mut sa = egui::ScrollArea::vertical().id_salt(self.id.with("list")).max_height(list_h).auto_shrink([false, false]);
        if let Some(r) = scroll_to {
            let view = ui.ctx().data(|d| d.get_temp::<f32>(self.id.with("scroll_y"))).unwrap_or(0.0);
            let y = r as f32 * ROW_H;
            if y < view || y + ROW_H > view + list_h {
                sa = sa.vertical_scroll_offset((y - list_h / 2.0).max(0.0));
            }
        }
        let out = sa.show_rows(ui, ROW_H, n_rows.max(1), |ui, range| {
            ui.spacing_mut().item_spacing.y = 0.0;
            if n_rows == 0 {
                ui.add_space(6.0);
                ui.label(RichText::new(if self.loading { "  Loading..." } else { "  Empty folder" }).color(muted));
                return;
            }
            for row in range {
                // Rows take the scroll area's width (less its scroll bar), not the
                // panel's: anything wider makes the resizable panel grow every frame.
                let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), ROW_H), Sense::hover());
                let p = ui.painter();
                let ri = match &lines[row] {
                    Line::Parent => {
                        let resp = ui.interact(rect, self.id.with("parent_row"), Sense::click());
                        ui_kit::row_highlight(p, t, rect, false, resp.hovered());
                        let x = rect.left() + 4.0 + CHEVRON_W;
                        p.text(egui::pos2(x + 9.0, rect.center().y), Align2::CENTER_CENTER, ICON_DRIVE_FOLDER_UPLOAD.codepoint, FontId::new(15.0, ICON_DRIVE_FOLDER_UPLOAD.font_family()), ui_kit::FOLDER_COLOR);
                        ui_kit::paint_text(p, egui::pos2(x + 22.0, rect.center().y), Align2::LEFT_CENTER, "..", FontId::proportional(12.0), u.text.c32());
                        if resp.double_clicked() {
                            acts.push(Act::Up);
                        } else if resp.clicked() {
                            ui.memory_mut(|m| m.request_focus(list_id));
                        }
                        continue;
                    }
                    Line::Note(depth, text) => {
                        let (more, last) = &guides[row];
                        let x = rect.left() + 4.0 + *depth as f32 * INDENT + CHEVRON_W;
                        ui_kit::tree_guides(p, rect, rect.left() + 4.0, *depth, more, *last, x - 3.0, guide_color);
                        ui_kit::paint_text(p, egui::pos2(x, rect.center().y), Align2::LEFT_CENTER, *text, FontId::proportional(12.0), muted);
                        continue;
                    }
                    Line::Item(i) => *i,
                };
                let r = &visible[ri];
                let e = &r.e;
                let resp = ui.interact(rect, self.id.with(("row", &r.path)), Sense::click());
                let is_sel = self.sel.contains(&r.path);
                let is_drop = dragging_files && e.is_dir && hover_pos.is_some_and(|hp| rect.contains(hp));
                if is_drop {
                    drop_target = Some(r.path.clone());
                }
                let r0 = CornerRadius::ZERO;
                // The tree lines stay clear of the highlight, as in the session manager.
                let mark = rect.with_min_x(rect.left() + 4.0 + r.depth as f32 * INDENT + CHEVRON_W - 1.0);
                ui_kit::row_highlight(p, t, mark, is_sel, is_drop || resp.hovered());
                if is_drop {
                    p.rect_stroke(mark, r0, Stroke::new(1.0, u.primary.c32()), egui::StrokeKind::Inside);
                }
                let cy = rect.center().y;
                let x = rect.left() + 4.0 + r.depth as f32 * INDENT;
                let open = e.is_dir && self.expanded.contains(&r.path);
                let (more, last) = &guides[row];
                let stub_to = if e.is_dir { x + 3.0 } else { mark.left() };
                ui_kit::tree_guides(p, rect, rect.left() + 4.0, r.depth, more, *last, stub_to, guide_color);
                let chevron = Rect::from_min_size(egui::pos2(x, rect.top()), Vec2::new(CHEVRON_W, ROW_H));
                if e.is_dir {
                    let has_kids = open && lines.get(row + 1).is_some_and(|l| match l {
                        Line::Item(j) => visible[*j].depth > r.depth,
                        Line::Note(d, _) => *d > r.depth,
                        Line::Parent => false,
                    });
                    ui_kit::tree_expander(p, chevron.center(), open, has_kids.then_some(rect.bottom()), t);
                }
                let (icon, color) = if e.is_dir {
                    (if e.is_link { ICON_FOLDER_SPECIAL } else if open { ICON_FOLDER_OPEN } else { ICON_FOLDER }, ui_kit::FOLDER_COLOR)
                } else if e.is_link {
                    (ICON_LINK, muted)
                } else {
                    (ICON_DESCRIPTION, muted)
                };
                let ix = x + CHEVRON_W;
                p.text(egui::pos2(ix + 9.0, cy), Align2::CENTER_CENTER, icon.codepoint, FontId::new(15.0, icon.font_family()), color);
                let name_left = ix + 22.0;
                let name_right = rect.left() + name_w - 4.0;
                let name_font = FontId::proportional(12.0);
                let name = ui_kit::elide(p, rfs::short_name(&e.name), &name_font, (name_right - name_left).max(0.0));
                ui_kit::paint_text(p, egui::pos2(name_left, cy), Align2::LEFT_CENTER, name, name_font, u.text.c32());
                let small = FontId::proportional(12.0);
                if !e.is_dir {
                    ui_kit::paint_text(p, egui::pos2(rect.left() + name_w + size_w - 6.0, cy), Align2::RIGHT_CENTER, rfs::human_size(e.size), small.clone(), muted);
                }
                if date_w > 0.0 {
                    if let Some(tm) = e.modified {
                        ui_kit::paint_text(p, egui::pos2(rect.left() + name_w + size_w + date_w - 6.0, cy), Align2::RIGHT_CENTER, fmt_time(tm), small.clone(), muted);
                    }
                }
                if perm_w > 0.0 {
                    if let Some(m) = e.perms {
                        ui_kit::paint_text(p, egui::pos2(rect.left() + name_w + size_w + date_w + perm_w - 6.0, cy), Align2::RIGHT_CENTER, rfs::perms_string(m, e.is_dir), FontId::monospace(11.5), muted);
                    }
                }
                let resp = if e.owner.is_empty() { resp } else { resp.on_hover_text(format!("{}\nowner {}", r.path, e.owner)) };
                let on_chevron = e.is_dir && resp.interact_pointer_pos().is_some_and(|pp| chevron.contains(pp));
                if resp.clicked() || resp.double_clicked() || resp.secondary_clicked() {
                    focus_list = true;
                }
                if resp.clicked() && on_chevron {
                    acts.push(Act::Toggle(r.path.clone()));
                } else if resp.double_clicked() {
                    acts.push(if e.is_dir { Act::Toggle(r.path.clone()) } else { Act::OpenFile(r.clone()) });
                } else if resp.clicked() {
                    clicked_row = Some(ri);
                } else if resp.secondary_clicked() && !is_sel {
                    self.sel.clear();
                    self.sel.insert(r.path.clone());
                    self.anchor = Some(ri);
                }
                resp.context_menu(|ui| {
                    ui_kit::menu_list(ui);
                    let sel: Vec<Row> = visible.iter().filter(|x| self.sel.contains(&x.path)).cloned().collect();
                    let one = sel.len() == 1;
                    if one && e.is_dir {
                        let (label, ic) = if open { ("Collapse", ICON_EXPAND_LESS) } else { ("Expand", ICON_EXPAND_MORE) };
                        if ui.button(format!("{}  {label}", ic.codepoint)).clicked() {
                            acts.push(Act::Toggle(r.path.clone()));
                        }
                        if ui.button(format!("{}  Open as root", ICON_FOLDER_OPEN.codepoint)).clicked() {
                            acts.push(Act::Navigate(r.path.clone()));
                        }
                    }
                    if one && !e.is_dir && ui.button(format!("{}  Open with default app", ICON_OPEN_IN_NEW.codepoint)).clicked() {
                        acts.push(Act::OpenFile(r.clone()));
                    }
                    if ui.button(format!("{}  Download", ICON_DOWNLOAD.codepoint)).clicked() {
                        acts.push(Act::Download(sel.clone(), false));
                    }
                    if ui.button(format!("{}  Download to...", ICON_SAVE_AS.codepoint)).clicked() {
                        acts.push(Act::Download(sel.clone(), true));
                    }
                    if e.is_dir && one {
                        if ui.button(format!("{}  Upload files here...", ICON_UPLOAD_FILE.codepoint)).clicked() {
                            acts.push(Act::UploadFiles(r.path.clone()));
                        }
                        if ui.button(format!("{}  New folder here...", ICON_CREATE_NEW_FOLDER.codepoint)).clicked() {
                            acts.push(Act::NewFolder(r.path.clone()));
                        }
                    }
                    ui.separator();
                    if ui.add_enabled(one, egui::Button::new(format!("{}  Rename", ICON_EDIT.codepoint)).shortcut_text("F2")).clicked() {
                        acts.push(Act::Rename(r.clone()));
                    }
                    if self.supports_chmod && ui.add_enabled(one && !e.is_link, egui::Button::new(format!("{}  Permissions...", ICON_LOCK.codepoint))).clicked() {
                        acts.push(Act::Chmod(r.clone()));
                    }
                    if ui.button(format!("{}  Copy path", ICON_CONTENT_COPY.codepoint)).clicked() {
                        acts.push(Act::CopyPaths(sel.iter().map(|x| x.path.clone()).collect()));
                    }
                    if ui.button(format!("{}  Refresh", ICON_REFRESH.codepoint)).clicked() {
                        acts.push(Act::Refresh);
                    }
                    ui.separator();
                    let del = egui::Button::new(RichText::new(format!("{}  Delete", ICON_DELETE.codepoint)).color(u.error.c32())).shortcut_text("Del");
                    if ui.add(del).clicked() {
                        acts.push(Act::Delete(sel.clone()));
                    }
                });
            }
        });
        ui.ctx().data_mut(|d| d.insert_temp(self.id.with("scroll_y"), out.state.clamped_offset().y));
        if let Some(i) = clicked_row {
            self.click_row(&visible, i, mods);
        }
        if focus_list || clicked_row.is_some() {
            ui.memory_mut(|m| m.request_focus(list_id));
        }

        // Drag and drop from the file manager uploads here or into a folder row.
        let (hovering, dropped) = ui.input(|i| {
            let over = i.pointer.hover_pos().is_some_and(|p| list_rect.contains(p));
            (!i.raw.hovered_files.is_empty() && over, if over || i.pointer.hover_pos().is_none() { i.raw.dropped_files.clone() } else { vec![] })
        });
        if hovering && drop_target.is_none() {
            ui.painter().rect_stroke(list_rect.shrink(1.0), ui_kit::RADIUS, Stroke::new(2.0, u.primary.c32()), egui::StrokeKind::Inside);
        }
        let paths: Vec<PathBuf> = dropped.into_iter().map(|f| f.path().to_path_buf()).filter(|p| !p.as_os_str().is_empty()).collect();
        if !paths.is_empty() {
            let dir = drop_target.unwrap_or_else(|| self.path.clone());
            self.upload_paths_to(paths, dir);
        }

        for a in acts {
            self.apply(a, bc.download_dir, ui.ctx());
        }
        self.draw_transfers(ui, t);
        self.dialogs(ui, t);
    }

    /// First selected index in the visible list (start of a Shift range).
    fn sel_anchor_start(&self, visible: &[Row]) -> Option<usize> {
        visible.iter().position(|r| self.sel.contains(&r.path))
    }

    fn apply(&mut self, a: Act, download_dir: &str, ctx: &egui::Context) {
        match a {
            Act::Navigate(p) => self.navigate(p),
            Act::Up => {
                let p = rfs::parent(&self.path);
                self.navigate(p);
            }
            Act::Toggle(p) => {
                if self.expanded.contains(&p) {
                    self.collapse(&p);
                } else {
                    self.expand(p);
                }
            }
            Act::Expand(p) => self.expand(p),
            Act::Collapse(p) => self.collapse(&p),
            Act::OpenFile(r) if !rfs::only_shown(&r.e.name) => self.confirm_open = Some(r),
            Act::OpenFile(r) => self.open_file(&r),
            Act::Download(items, ask) => {
                let dir = if ask || download_dir.is_empty() {
                    rfd::FileDialog::new().set_directory(download_dir).pick_folder()
                } else {
                    Some(PathBuf::from(download_dir))
                };
                if let Some(dir) = dir {
                    for r in items {
                        match self.local_path(&r, &dir) {
                            Some(local) if local.symlink_metadata().is_ok() => self.confirm_replace.push((r, local)),
                            Some(local) => self.download(&r, local, false),
                            None => {}
                        }
                    }
                }
            }
            Act::Rename(r) => self.rename = Some((r.path, r.e.name)),
            Act::Chmod(r) => self.chmod = Some((r.path, format!("{:o}", r.e.perms.unwrap_or(0o644) & 0o7777))),
            Act::Delete(items) => {
                if !items.is_empty() {
                    self.confirm_delete = Some(items.into_iter().map(|r| ToDelete { path: r.path, is_dir: r.e.is_dir && !r.e.is_link, is_link: r.e.is_link }).collect());
                }
            }
            Act::CopyPaths(p) => {
                let (text, refused) = rfs::paths_to_copy(&p);
                if refused > 0 {
                    self.error = Some(format!("Not copied: {refused} of the names contain hidden characters, which could run commands when pasted."));
                }
                if !text.is_empty() {
                    ctx.copy_text(text);
                }
            }
            Act::NewFolder(dir) => {
                // Show where the new folder will appear.
                if dir != self.path {
                    self.expand(dir.clone());
                }
                self.new_folder = Some((dir, String::new()));
            }
            Act::UploadFiles(dir) => {
                if let Some(files) = rfd::FileDialog::new().pick_files() {
                    if dir != self.path {
                        self.expand(dir.clone());
                    }
                    self.upload_paths_to(files, dir);
                }
            }
            Act::UploadFolder => {
                if let Some(dir) = rfd::FileDialog::new().pick_folder() {
                    self.upload_paths(vec![dir]);
                }
            }
            Act::Refresh => self.refresh(),
        }
    }

    fn draw_transfers(&mut self, ui: &mut egui::Ui, theme: &Theme) {
        let mut tr = self.transfers.lock();
        let shown: Vec<Transfer> = tr.iter().filter(|x| !x.finished || x.error.is_some()).rev().take(4).cloned().collect();
        if shown.is_empty() {
            return;
        }
        let u = &theme.ui;
        ui.separator();
        ui.horizontal(|ui| {
            ui.label(RichText::new("Transfers").size(12.0).color(u.text_muted.c32()));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui.small_button("Clear").clicked() {
                    tr.retain(|x| !x.finished);
                }
            });
        });
        for x in shown {
            ui.horizontal(|ui| {
                let icon = if x.upload { ICON_UPLOAD } else { ICON_DOWNLOAD };
                ui.label(icon.rich_text().size(14.0).color(u.text_muted.c32()));
                ui.label(RichText::new(rfs::short_name(&x.name)).size(12.0));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if let Some(err) = &x.error {
                        ui.label(RichText::new("failed").size(11.0).color(u.error.c32())).on_hover_text(err);
                    } else {
                        let total = if x.total > 0 { format!(" / {}", rfs::human_size(x.total)) } else { String::new() };
                        ui.label(RichText::new(format!("{}{total}", rfs::human_size(x.done))).size(11.0).color(u.text_muted.c32()));
                    }
                });
            });
            let frac = if x.total > 0 { x.done as f32 / x.total as f32 } else { 0.0 };
            ui.add(egui::ProgressBar::new(frac).desired_height(4.0).fill(u.primary.c32()));
        }
    }

    fn dialogs(&mut self, ui: &mut egui::Ui, theme: &Theme) {
        let ctx = ui.ctx().clone();
        let actions = |ui: &mut egui::Ui, accept: &str, danger: bool| -> (bool, bool) {
            let (mut a, mut c) = (false, false);
            ui.add_space(12.0);
            ui.allocate_ui_with_layout(Vec2::new(ui.available_width(), 26.0), Layout::right_to_left(Align::Center), |ui| {
                let kind = if danger { ui_kit::Kind::Danger } else { ui_kit::Kind::Filled };
                a = ui_kit::button(ui, theme, kind, None, accept).clicked();
                c = ui_kit::text_button(ui, theme, None, "Cancel").clicked();
            });
            (a, c)
        };
        if let Some((dir, name)) = &mut self.new_folder {
            let mut done = None;
            egui::Modal::new(self.id.with("mkdir")).frame(ui_kit::dialog_frame(&ctx)).show(&ctx, |ui| {
                ui.set_width(320.0);
                let enter = ui.input(|i| i.key_pressed(Key::Enter));
                ui.heading("New folder");
                ui.label(RichText::new(format!("in {dir}")).color(theme.ui.text_muted.c32()));
                ui.add_space(6.0);
                ui.add(crate::ui_kit::line_edit(name).desired_width(f32::INFINITY).hint_text("Folder name")).request_focus();
                let (a, c) = actions(ui, "Create", false);
                if a || enter {
                    done = Some(true);
                }
                if c || ui.input(|i| i.key_pressed(Key::Escape)) {
                    done = Some(false);
                }
            });
            if let Some(ok) = done {
                if ok && !name.trim().is_empty() {
                    let _ = self.cmd.send(FsCmd::Mkdir(rfs::join(dir, name.trim())));
                }
                self.new_folder = None;
            }
        }
        if let Some((from, new)) = &mut self.rename {
            let mut done = None;
            egui::Modal::new(self.id.with("rename")).frame(ui_kit::dialog_frame(&ctx)).show(&ctx, |ui| {
                ui.set_width(320.0);
                let enter = ui.input(|i| i.key_pressed(Key::Enter));
                ui.heading("Rename");
                ui.add_space(6.0);
                ui.add(crate::ui_kit::line_edit(new).desired_width(f32::INFINITY)).request_focus();
                let (a, c) = actions(ui, "Rename", false);
                if a || enter {
                    done = Some(true);
                }
                if c || ui.input(|i| i.key_pressed(Key::Escape)) {
                    done = Some(false);
                }
            });
            if let Some(ok) = done {
                if ok && !new.trim().is_empty() && rfs::file_name(from) != new.trim() {
                    let to = rfs::join(&rfs::parent(from), new.trim());
                    let _ = self.cmd.send(FsCmd::Rename { from: from.clone(), to });
                }
                self.rename = None;
            }
        }
        if let Some((path, mode)) = &mut self.chmod {
            let mut done = None;
            egui::Modal::new(self.id.with("chmod")).frame(ui_kit::dialog_frame(&ctx)).show(&ctx, |ui| {
                ui.set_width(320.0);
                ui.heading("Permissions");
                ui.label(RichText::new(path.as_str()).color(theme.ui.text_muted.c32()));
                ui.add_space(6.0);
                let mut bits = u32::from_str_radix(mode.trim(), 8).unwrap_or(0);
                egui::Grid::new("perm_grid").spacing([16.0, 4.0]).show(ui, |ui| {
                    ui.label("");
                    ui.label("Read");
                    ui.label("Write");
                    ui.label("Execute");
                    ui.end_row();
                    for (who, shift) in [("Owner", 6), ("Group", 3), ("Others", 0)] {
                        ui.label(who);
                        for b in [4u32, 2, 1] {
                            let mut on = bits & (b << shift) != 0;
                            if crate::ui_kit::checkbox(ui, &mut on, "").changed() {
                                bits ^= b << shift;
                            }
                        }
                        ui.end_row();
                    }
                });
                if u32::from_str_radix(mode.trim(), 8).ok() != Some(bits) {
                    *mode = format!("{:o}", bits);
                }
                ui.horizontal(|ui| {
                    ui.label("Octal");
                    ui.add(crate::ui_kit::line_edit(mode).desired_width(60.0).font(egui::TextStyle::Monospace));
                });
                let (a, c) = actions(ui, "Apply", false);
                if a {
                    done = Some(true);
                }
                if c || ui.input(|i| i.key_pressed(Key::Escape)) {
                    done = Some(false);
                }
            });
            if let Some(ok) = done {
                if ok {
                    if let Ok(m) = u32::from_str_radix(mode.trim(), 8) {
                        let _ = self.cmd.send(FsCmd::Chmod { path: path.clone(), mode: m });
                    }
                }
                self.chmod = None;
            }
        }
        if let Some(r) = self.confirm_open.clone() {
            let mut done = None;
            egui::Modal::new(self.id.with("open")).frame(ui_kit::dialog_frame(&ctx)).show(&ctx, |ui| {
                ui.set_width(420.0);
                ui.heading("Open this file?");
                ui.add_space(6.0);
                ui.add(egui::Label::new(RichText::new(r.e.name.escape_debug().to_string()).monospace()).wrap());
                ui.add_space(6.0);
                ui.label("Files of this type may be able to run a program on this computer. Only open it if you trust the server and everyone who can change files there.");
                let (a, c) = actions(ui, "Open anyway", true);
                if a {
                    done = Some(true);
                }
                if c || ui.input(|i| i.key_pressed(Key::Escape)) {
                    done = Some(false);
                }
            });
            if let Some(ok) = done {
                self.confirm_open = None;
                if ok {
                    self.open_file(&r);
                }
            }
        }

        if !self.confirm_replace.is_empty() {
            let mut done = None;
            egui::Modal::new(self.id.with("replace")).frame(ui_kit::dialog_frame(&ctx)).show(&ctx, |ui| {
                ui.set_width(420.0);
                ui.heading("Replace what is already there?");
                ui.add_space(6.0);
                for (_, local) in self.confirm_replace.iter().take(8) {
                    ui.add(egui::Label::new(RichText::new(local.display().to_string()).monospace()).wrap());
                }
                if self.confirm_replace.len() > 8 {
                    ui.label(format!("and {} more", self.confirm_replace.len() - 8));
                }
                ui.add_space(6.0);
                ui.label("The download has the same name. Files are replaced; in folders, that goes for every file inside that has the same name.");
                let (a, c) = actions(ui, "Replace", true);
                if a {
                    done = Some(true);
                }
                if c || ui.input(|i| i.key_pressed(Key::Escape)) {
                    done = Some(false);
                }
            });
            if let Some(ok) = done {
                for (r, local) in std::mem::take(&mut self.confirm_replace) {
                    if ok {
                        self.download(&r, local, true);
                    }
                }
            }
        }

        if let Some(i) = self.watched.iter().position(|w| w.conflict) {
            let mut done = None;
            egui::Modal::new(self.id.with("conflict")).frame(ui_kit::dialog_frame(&ctx)).show(&ctx, |ui| {
                ui.set_width(420.0);
                ui.heading("Replace the file on the server?");
                ui.add_space(6.0);
                ui.add(egui::Label::new(RichText::new(rfs::shown_name(&self.watched[i].copy.remote)).monospace()).wrap());
                ui.add_space(6.0);
                ui.label("It is not the file you opened any more, or the server does not say. Someone may have changed it, or put another file or a link in its place. Uploading replaces what is there now.");
                let (a, c) = actions(ui, "Upload anyway", true);
                if a {
                    done = Some(true);
                }
                if c || ui.input(|i| i.key_pressed(Key::Escape)) {
                    done = Some(false);
                }
            });
            match done {
                Some(true) => self.upload_edited(i, true),
                Some(false) => {
                    self.watched[i].conflict = false;
                    self.watched[i].changed = true;
                }
                None => {}
            }
        }

        if let Some(items) = &self.confirm_delete {
            let mut done = None;
            egui::Modal::new(self.id.with("delete")).frame(ui_kit::dialog_frame(&ctx)).show(&ctx, |ui| {
                ui.set_width(360.0);
                let (title, text) = if items.len() == 1 {
                    let ToDelete { path, is_dir, is_link } = &items[0];
                    let name = rfs::shown_name(&rfs::file_name(path));
                    let (title, more) = match (is_dir, is_link) {
                        (_, true) => ("Delete link?", "? What it points to is kept."),
                        (true, _) => ("Delete folder?", " and everything inside it?"),
                        _ => ("Delete file?", "?"),
                    };
                    (title, format!("Permanently delete '{name}'{more} This cannot be undone."))
                } else {
                    ("Delete items?", format!("Permanently delete {} selected items? Folders are deleted with everything inside; of links, only the link itself. This cannot be undone.", items.len()))
                };
                ui.heading(title);
                ui.add_space(6.0);
                ui.label(text);
                let (a, c) = actions(ui, "Delete", true);
                if a {
                    done = Some(true);
                }
                if c || ui.input(|i| i.key_pressed(Key::Escape)) {
                    done = Some(false);
                }
            });
            if let Some(ok) = done {
                if ok {
                    for d in items {
                        let _ = self.cmd.send(FsCmd::Delete { path: d.path.clone(), is_dir: d.is_dir });
                    }
                    self.sel.clear();
                }
                self.confirm_delete = None;
            }
        }
    }
}


fn sort_list(v: &mut [FsEntry], col: SortCol, asc: bool) {
    v.sort_by(|a, b| {
        let dirs = b.is_dir.cmp(&a.is_dir);
        if dirs != std::cmp::Ordering::Equal {
            return dirs;
        }
        let o = match col {
            SortCol::Name => a.name.to_lowercase().cmp(&b.name.to_lowercase()),
            SortCol::Size => a.size.cmp(&b.size),
            SortCol::Modified => a.modified.cmp(&b.modified),
        };
        if asc { o } else { o.reverse() }
    });
}

/// Is `path` the same as `dir` or inside it?
fn is_under(path: &str, dir: &str) -> bool {
    let d = dir.trim_end_matches('/');
    if d.is_empty() {
        return path.starts_with('/');
    }
    path == d || (path.len() > d.len() && path.starts_with(d) && path.as_bytes()[d.len()] == b'/')
}

/// Format a unix timestamp as "YYYY-MM-DD HH:MM" (UTC).
pub fn fmt_time(t: i64) -> String {
    let days = t.div_euclid(86400);
    let secs = t.rem_euclid(86400);
    // Civil-from-days (Howard Hinnant).
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02}", secs / 3600, (secs % 3600) / 60)
}
