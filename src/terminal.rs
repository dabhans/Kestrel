//! Terminal widget: wraps `alacritty_terminal` (VT parsing + grid) and renders
//! it with egui. Backends feed bytes from their own threads through
//! [`TermShared::feed`]; the UI thread only locks the grid to draw it.

use crate::config::{CursorShape as CfgCursor, Settings};
use crate::highlight::{self, Kind};
use crate::session::{Input, Reply};
use crate::term_filter::{Filter, Part, MAX_COMBINING};
use crate::theme::{Rgb, TermColors};
use alacritty_terminal::event::{Event, EventListener, WindowSize};
use alacritty_terminal::grid::{Dimensions, Scroll};
use alacritty_terminal::index::{Column, Line, Point, Side};
use alacritty_terminal::selection::{Selection, SelectionType};
use alacritty_terminal::term::cell::Flags;
use alacritty_terminal::term::{self, Config as TermConfig, Term, TermMode};
use alacritty_terminal::vte::ansi::{Color, CursorShape, CursorStyle, NamedColor, Processor};
use egui::text::LayoutJob;
use egui::{Color32, FontFamily, FontId, Key, Modifiers, Pos2, Rect, Sense, Stroke, Vec2};
use parking_lot::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::Arc;
use std::collections::VecDeque;
use std::time::{Duration, Instant};
use tokio::sync::mpsc::UnboundedSender;

pub const TERM_FONT: &str = "kestrel-term";

#[derive(Clone, Copy)]
struct Size {
    cols: usize,
    rows: usize,
}

impl Dimensions for Size {
    fn total_lines(&self) -> usize {
        self.rows
    }
    fn screen_lines(&self) -> usize {
        self.rows
    }
    fn columns(&self) -> usize {
        self.cols
    }
}

/// Receives events from the terminal state machine (title changes, replies
/// to device queries, clipboard requests, bell).
pub struct Proxy {
    input: UnboundedSender<Input>,
    /// Bytes of answers to the session that are not sent yet.
    unsent: Arc<AtomicUsize>,
    /// What the session put on the clipboard last, until the next frame.
    clipboard: Mutex<Option<String>>,
    /// The saved password can be used at the prompt on screen.
    offer: Mutex<Option<Offer>>,
    /// Programs in the session may set this computer's clipboard.
    allow_clipboard: AtomicBool,
    /// One tried to while that was not allowed.
    clipboard_refused: AtomicBool,
    cell_w: AtomicU32,
    cell_h: AtomicU32,
    cols_rows: AtomicU32,
    ctx: egui::Context,
}

/// An offer to type a saved password, drawn by Kestrel and not by the session.
#[derive(Clone)]
pub struct Offer {
    pub id: u64,
    pub text: String,
}

/// Most bytes of answers that may wait. A session that asks without reading the
/// answers would fill the memory.
const MAX_UNSENT: usize = 64 * 1024;

impl Proxy {
    /// Answer a question of the terminal's user program, such as the cursor position.
    fn answer(&self, s: String) {
        if self.unsent.load(Ordering::Relaxed) + s.len() <= MAX_UNSENT {
            let _ = self.input.send(Input::Reply(Reply::new(s.into_bytes(), self.unsent.clone())));
        }
    }
}

#[derive(Clone)]
pub struct ProxyRef(Arc<Proxy>);

impl EventListener for ProxyRef {
    fn send_event(&self, event: Event) {
        let p = &self.0;
        match event {
            Event::PtyWrite(s) => p.answer(s),
            // OSC 52 copy only; reading the clipboard from remote is never allowed.
            Event::ClipboardStore(_, s) => {
                if p.allow_clipboard.load(Ordering::Relaxed) {
                    *p.clipboard.lock() = Some(s);
                } else {
                    p.clipboard_refused.store(true, Ordering::Relaxed);
                }
            }
            Event::TextAreaSizeRequest(f) => {
                let cr = p.cols_rows.load(Ordering::Relaxed);
                let (cols, rows) = ((cr >> 16) as u16, (cr & 0xffff) as u16);
                let cw = p.cell_w.load(Ordering::Relaxed) as u16;
                let ch = p.cell_h.load(Ordering::Relaxed) as u16;
                let ws = WindowSize { num_lines: rows, num_cols: cols, cell_width: cw, cell_height: ch };
                p.answer(f(ws));
            }
            _ => {}
        }
        p.ctx.request_repaint();
    }
}

pub struct TermInner {
    pub term: Term<ProxyRef>,
    parser: Processor,
    filter: Filter,
    /// Line feeds received so far, and when output last arrived.
    newlines: u64,
    last_output: Instant,
    /// Times a program began to read input that marks pasted text. Shells do so
    /// for every prompt, and stop while a command runs.
    prompts: u64,
    /// How much of `MARKS_PASTES` the output so far ends with.
    marks_seen: usize,
}

/// Turns on "bracketed paste".
const MARKS_PASTES: &[u8] = b"\x1b[?2004h";

impl TermInner {
    fn parse(&mut self, bytes: &[u8]) {
        let cols = self.term.columns();
        let Self { term, parser, filter, .. } = self;
        filter.feed(bytes, cols, |part| match part {
            Part::Bytes(b) => parser.advance(term, b),
            Part::Combining(b) => {
                // It goes to the cell before the cursor, or to the one under it at
                // the end of a line. Neither may collect them without an end.
                let grid = term.grid();
                let p = grid.cursor.point;
                let full = |c: usize| grid[p.line][Column(c)].zerowidth().is_some_and(|z| z.len() >= MAX_COMBINING);
                if !(0..=2).any(|back| full(p.column.0.saturating_sub(back))) {
                    parser.advance(term, b);
                }
            }
        });
    }

    fn count_prompts(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.marks_seen = if b == MARKS_PASTES[self.marks_seen] { self.marks_seen + 1 } else { usize::from(b == MARKS_PASTES[0]) };
            if self.marks_seen == MARKS_PASTES.len() {
                self.marks_seen = 0;
                self.prompts += 1;
            }
        }
    }

    /// Text of the line the cursor is on, up to the cursor, and of the line above.
    fn cursor_lines(&self) -> (String, String) {
        let grid = self.term.grid();
        let p = grid.cursor.point;
        let text = |line: Line, cols: usize| (0..cols).map(|c| grid[line][Column(c)].c).collect::<String>().trim_end().to_string();
        let above = if p.line > grid.topmost_line() { text(p.line - 1, grid.columns()) } else { String::new() };
        (text(p.line, p.column.0), above)
    }
}

/// Shared between the backend thread (writer) and the UI (reader).
pub struct TermShared {
    pub inner: Mutex<TermInner>,
    pub proxy: Arc<Proxy>,
    ctx: egui::Context,
}

impl TermShared {
    /// Feed bytes received from the remote side.
    pub fn feed(&self, bytes: &[u8]) {
        // In pieces, so the window can be drawn in between.
        for bytes in bytes.chunks(2048) {
            let mut g = self.inner.lock();
            g.newlines += bytes.iter().filter(|b| **b == b'\n').count() as u64;
            g.last_output = Instant::now();
            g.count_prompts(bytes);
            g.parse(bytes);
            parking_lot::MutexGuard::unlock_fair(g);
        }
        self.ctx.request_repaint();
    }

    /// Offer to type a saved password, or take the offer back.
    pub fn set_offer(&self, offer: Option<Offer>) {
        *self.proxy.offer.lock() = offer;
        self.ctx.request_repaint();
    }

    /// Print a local status line (e.g. "Connecting...") in a muted color.
    pub fn status_line(&self, msg: &str) {
        // Parts of it can come from the server, even before it is known to be the right one.
        let msg: String = msg.chars().filter(|c| *c == '\n' || !crate::fs::is_hidden(*c)).collect();
        let s = format!("\r\n\x1b[2m{}\x1b[0m\r\n", msg.replace('\n', "\r\n"));
        self.feed(s.as_bytes());
    }

    /// Cursor position (row, column), 1-based.
    pub fn cursor_pos(&self) -> (usize, usize) {
        let g = self.inner.lock();
        let p = g.term.grid().cursor.point;
        ((p.line.0.max(0) as usize) + 1, p.column.0 + 1)
    }

    pub fn size(&self) -> (u16, u16) {
        let cr = self.proxy.cols_rows.load(Ordering::Relaxed);
        ((cr >> 16) as u16, (cr & 0xffff) as u16)
    }
}

pub fn new_shared(
    ctx: &egui::Context,
    input: UnboundedSender<Input>,
    settings: &Settings,
) -> Arc<TermShared> {
    let proxy = Arc::new(Proxy {
        input,
        unsent: Default::default(),
        clipboard: Mutex::new(None),
        offer: Mutex::new(None),
        allow_clipboard: AtomicBool::new(settings.remote_clipboard),
        clipboard_refused: AtomicBool::new(false),
        cell_w: AtomicU32::new(8),
        cell_h: AtomicU32::new(16),
        cols_rows: AtomicU32::new((80 << 16) | 24),
        ctx: ctx.clone(),
    });
    let config = term_config(settings);
    let term = Term::new(config, &Size { cols: 80, rows: 24 }, ProxyRef(proxy.clone()));
    Arc::new(TermShared {
        inner: Mutex::new(TermInner { term, parser: Processor::new(), filter: Filter::default(), newlines: 0, last_output: Instant::now(), prompts: 0, marks_seen: 0 }),
        proxy,
        ctx: ctx.clone(),
    })
}

fn term_config(s: &Settings) -> TermConfig {
    let shape = match s.cursor_shape {
        CfgCursor::Block => CursorShape::Block,
        CfgCursor::Beam => CursorShape::Beam,
        CfgCursor::Underline => CursorShape::Underline,
    };
    TermConfig {
        scrolling_history: s.scrollback_lines.min(200_000),
        default_cursor_style: CursorStyle { shape, blinking: s.cursor_blink },
        ..Default::default()
    }
}

pub fn apply_settings(shared: &TermShared, s: &Settings) {
    shared.proxy.allow_clipboard.store(s.remote_clipboard, Ordering::Relaxed);
    shared.inner.lock().term.set_options(term_config(s));
}

/// Per-tab UI state for a terminal view.
pub struct TerminalView {
    pub shared: Arc<TermShared>,
    input: UnboundedSender<Input>,
    grid_size: (usize, usize),
    scroll_accum: f32,
    last_click: Option<(Instant, Pos2, u8)>,
    selecting: bool,
    blink_epoch: Instant,
    mouse_down_button: Option<u8>,
    pub request_focus: bool,
    /// Color plain output (remote sessions; local shells do it themselves).
    pub highlight: bool,
    /// Text waiting for the user to confirm that it may be pasted.
    pub pending_paste: Option<String>,
    /// The offer to use a saved password that is on screen, and since when.
    offer_seen: Option<(u64, Instant)>,
    /// When a key was last pressed.
    last_key: Option<Instant>,
    /// Pasted lines that wait for the device to finish the one before.
    paste_queue: Arc<Mutex<PasteQueue>>,
    /// A switch or router prompt was seen, so its commands are colored too.
    device: bool,
    told_clipboard: bool,
}

pub struct Palette {
    fg: Color32,
    pub bg: Color32,
    cursor: Color32,
    selection: Color32,
    table: [Color32; 269],
    /// Colors for highlighted text, by ANSI number 0-7.
    vivid: [Color32; 8],
    /// The same for switches and routers.
    device: [Color32; 8],
}

#[rustfmt::skip]
const DEVICE_COLORS: [Color32; 8] = [
    Color32::from_rgb(128, 128, 128), Color32::from_rgb(255, 96, 96), Color32::from_rgb(14, 177, 108), Color32::from_rgb(190, 190, 18),
    Color32::from_rgb(18, 150, 190), Color32::from_rgb(255, 77, 255), Color32::from_rgb(84, 204, 239), Color32::from_rgb(204, 204, 204),
];

impl Palette {
    pub fn new(t: &TermColors) -> Self {
        let mut table = [Color32::BLACK; 269];
        for (i, c) in t.ansi.iter().enumerate() {
            table[i] = c.c32();
        }
        // 6x6x6 color cube.
        for i in 0..216 {
            let lv = |v: usize| if v == 0 { 0 } else { (v * 40 + 55) as u8 };
            table[16 + i] = Color32::from_rgb(lv(i / 36), lv((i / 6) % 6), lv(i % 6));
        }
        for i in 0..24 {
            let v = (8 + i * 10) as u8;
            table[232 + i] = Color32::from_rgb(v, v, v);
        }
        table[NamedColor::Foreground as usize] = t.foreground.c32();
        table[NamedColor::Background as usize] = t.background.c32();
        table[NamedColor::Cursor as usize] = t.cursor.c32();
        for i in 0..8 {
            table[NamedColor::DimBlack as usize + i] = t.ansi[i].mix(t.background, 0.35).c32();
        }
        table[NamedColor::BrightForeground as usize] = t.foreground.mix(Rgb(255, 255, 255), 0.15).c32();
        table[NamedColor::DimForeground as usize] = t.foreground.mix(t.background, 0.35).c32();
        // On each background, the variant of a color that stands out more.
        let lum = |c: Rgb| 0.299 * c.0 as f32 + 0.587 * c.1 as f32 + 0.114 * c.2 as f32;
        let bg = lum(t.background);
        let vivid = std::array::from_fn(|i| {
            let (a, b) = (t.ansi[i], t.ansi[i + 8]);
            let mut c = if (lum(b) - bg).abs() > (lum(a) - bg).abs() { b } else { a };
            // Dark blue or magenta on black is hard to read, so move it towards the text color.
            for _ in 0..8 {
                if (lum(c) - bg).abs() >= 105.0 {
                    break;
                }
                c = c.mix(t.foreground, 0.12);
            }
            c.c32()
        });
        Self {
            vivid,
            // Soft shades that read well on dark backgrounds; light themes use their own.
            device: if bg < 100.0 { DEVICE_COLORS } else { vivid },
            fg: t.foreground.c32(),
            bg: t.background.c32(),
            cursor: t.cursor.c32(),
            selection: t.selection.c32(),
            table,
        }
    }

    fn kind(&self, k: Kind, device: bool) -> Color32 {
        let colors = if device { &self.device } else { &self.vivid };
        colors[k.ansi(device)]
    }
}

#[derive(Default)]
struct PasteQueue {
    lines: VecDeque<String>,
    /// A thread is sending them.
    running: bool,
    /// Lines that were not sent, because the session is on another device now.
    held: Option<String>,
}

/// The pasted line that was sent last.
struct Sent {
    text: String,
    /// Line feeds received before it was sent.
    newlines: u64,
    /// `TermInner::prompts` at that time.
    prompts: u64,
    at: Instant,
    /// Sent to a shell, not to a switch or router.
    shell: bool,
}

impl Sent {
    /// Whether the shell waits for a command again. Anything else that waits, such
    /// as a password question or an editor, is the user's to answer.
    fn shell_done(&self, g: &TermInner, now: Instant) -> bool {
        let quiet = |ms| now.saturating_duration_since(g.last_output) >= Duration::from_millis(ms);
        let mode = g.term.mode();
        if mode.contains(TermMode::ALT_SCREEN) || g.last_output <= self.at {
            return false;
        }
        if mode.contains(TermMode::BRACKETED_PASTE) {
            // Without a new prompt, the shell took the line as part of a longer command.
            return quiet(if g.prompts > self.prompts { 50 } else { 400 });
        }
        let line = g.cursor_lines().0;
        g.newlines > self.newlines && quiet(100) && (highlight::is_prompt(&line) || highlight::ends_like_shell_prompt(&line) || line == ">")
    }

    /// Whether the device is ready for the next line.
    fn done(&self, g: &TermInner, now: Instant) -> bool {
        // Longest wait for a device that shows neither a prompt nor a question.
        const GIVE_UP: Duration = Duration::from_secs(15);
        if self.shell {
            return self.shell_done(g, now);
        }
        let quiet = now.saturating_duration_since(g.last_output.max(self.at));
        if g.newlines == self.newlines {
            return quiet >= GIVE_UP;
        }
        let (line, above) = g.cursor_lines();
        if highlight::is_prompt(&line) {
            return true;
        }
        let lower = line.to_lowercase();
        if lower.contains("--") && lower.contains("more") {
            // The user pages through the output; the rest follows after that.
            return false;
        }
        // The next line answers a question, or continues text such as a banner,
        // where the device shows nothing but what was sent.
        let question = line.ends_with(['?', ':', ']']);
        let tail: String = self.text.chars().skip(self.text.chars().count().saturating_sub(10)).collect();
        let text_entry = line.is_empty() && (above.ends_with(&tail) || above.to_lowercase().contains("enter text"));
        quiet >= if question || text_entry { Duration::from_millis(400) } else { GIVE_UP }
    }
}

#[derive(Clone, Copy, PartialEq)]
struct Style {
    fg: Color32,
    bold: bool,
    italic: bool,
    underline: bool,
    strike: bool,
}

impl TerminalView {
    pub fn new(shared: Arc<TermShared>, input: UnboundedSender<Input>) -> Self {
        Self {
            shared,
            input,
            grid_size: (0, 0),
            scroll_accum: 0.0,
            last_click: None,
            selecting: false,
            blink_epoch: Instant::now(),
            mouse_down_button: None,
            request_focus: true,
            highlight: true,
            pending_paste: None,
            offer_seen: None,
            last_key: None,
            paste_queue: Default::default(),
            device: false,
            told_clipboard: false,
        }
    }

    fn send(&self, data: impl Into<Vec<u8>>) {
        let data = data.into();
        if data == [0x03] {
            self.paste_queue.lock().lines.clear();
        }
        let _ = self.input.send(Input::Data(data));
    }

    /// Pasted lines that are still waiting to be sent.
    pub fn paste_left(&self) -> usize {
        self.paste_queue.lock().lines.len()
    }

    /// Send lines one by one, each when the shell or device is done with the one
    /// before. That keeps each output below its command, and commands such as `ping`
    /// on a switch throw away what arrives while they run.
    fn paste_paced(&self, text: &str) {
        let mut q = self.paste_queue.lock();
        q.lines.extend(text.split_inclusive('\r').map(String::from));
        if std::mem::replace(&mut q.running, true) {
            return;
        }
        drop(q);
        let (queue, shared, input) = (self.paste_queue.clone(), self.shared.clone(), self.input.clone());
        std::thread::spawn(move || {
            let mut sent: Option<Sent> = None;
            // The device the lines are meant for.
            let mut device: Option<String> = None;
            loop {
                let ready = {
                    let g = shared.inner.lock();
                    sent.as_ref().is_none_or(|s| s.done(&g, Instant::now())).then(|| {
                        let (line, above) = g.cursor_lines();
                        let marks = g.term.mode().contains(TermMode::BRACKETED_PASTE);
                        let shell = marks
                            || !highlight::is_prompt(&line)
                                && (highlight::is_shell_prompt(&line) || sent.as_ref().is_some_and(|s| s.shell));
                        // Before the first line, that text is from an earlier login.
                        let left = sent.is_some() && above.starts_with("Connection to ") && above.ends_with(" closed.");
                        (g.newlines, g.prompts, marks, shell, highlight::prompt_host(&line), left)
                    })
                };
                let mut q = queue.lock();
                if input.is_closed() {
                    q.lines.clear();
                }
                if q.lines.is_empty() {
                    q.running = false;
                    break;
                }
                let waited = ready.is_some();
                if let Some((newlines, prompts, marks, shell, host, left)) = ready
                    && let Some(line) = q.lines.pop_front()
                {
                    // A login on another device ended or began, but not by a pasted line.
                    let moved = left || matches!((&device, &host), (Some(a), Some(b)) if a != b);
                    if moved && !sent.as_ref().is_some_and(|s| changes_device(&s.text)) {
                        q.lines.push_front(line);
                        q.held = Some(q.lines.drain(..).collect());
                        q.running = false;
                        break;
                    }
                    device = host.or(device);
                    sent = Some(Sent { text: line.trim().to_string(), newlines, prompts, at: Instant::now(), shell });
                    let text = line.trim_end_matches('\r');
                    let data = if marks && !text.is_empty() {
                        // Marked, so that a tab in it does not complete a name.
                        format!("\x1b[200~{text}\x1b[201~{}", &line[text.len()..])
                    } else {
                        line
                    };
                    let _ = input.send(Input::Data(data.into_bytes()));
                }
                drop(q);
                if waited {
                    shared.ctx.request_repaint();
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            shared.ctx.request_repaint();
        });
    }

    /// Paste text. At the prompt of a shell or device, several lines run one after
    /// another. Elsewhere they may run as soon as they arrive, even if the session said
    /// that it marks pasted text ("bracketed paste"): any output can say that, also a
    /// file. With `ask` the user confirms what would run.
    pub fn paste(&mut self, text: &str, ask: bool) {
        let (bracketed, alt, at_prompt) = {
            let g = self.shared.inner.lock();
            let (mode, line) = (g.term.mode(), g.cursor_lines().0);
            let prompt = highlight::is_prompt(&line) || highlight::is_shell_prompt(&line);
            let alt = mode.contains(TermMode::ALT_SCREEN);
            (mode.contains(TermMode::BRACKETED_PASTE), alt, prompt && !alt)
        };
        let one_by_one = at_prompt || self.paste_left() > 0;
        let mut s = clean_paste(text);
        let one_line = s.trim_end_matches('\r').len();
        if bracketed && !alt && !s[..one_line].contains('\r') {
            // A single line waits for Enter where pasted text is marked. It is sent
            // without its line break, because any output can turn the marking on.
            s.truncate(one_line);
        }
        // Editors and other full-screen programs only insert what is marked.
        let runs = s.contains('\r') && !(bracketed && alt);
        if ask && runs {
            self.pending_paste = Some(text.to_string());
            return;
        }
        if runs && one_by_one {
            self.paste_paced(&s);
        } else {
            if bracketed {
                s = format!("\x1b[200~{s}\x1b[201~");
            }
            self.send(s.into_bytes());
        }
        self.scroll_to_bottom();
    }

    /// Do what the session or the paste thread asked for since the last frame.
    pub fn poll(&mut self) {
        if let Some(s) = self.shared.proxy.clipboard.lock().take() {
            self.shared.ctx.copy_text(s);
        }
        if self.pending_paste.is_none()
            && let Some(rest) = self.paste_queue.lock().held.take()
        {
            self.pending_paste = Some(rest);
        }
    }

    /// True once per tab, when the session was kept from setting the clipboard.
    pub fn clipboard_was_refused(&mut self) -> bool {
        let refused = self.shared.proxy.clipboard_refused.swap(false, Ordering::Relaxed);
        refused && !std::mem::replace(&mut self.told_clipboard, true)
    }

    pub fn copy_selection(&self, ctx: &egui::Context) -> bool {
        match self.selected_text() {
            Some(text) => {
                ctx.copy_text(text);
                true
            }
            None => false,
        }
    }

    /// The marked text, if any. Releases the terminal lock before returning,
    /// so callers may lock it again (e.g. to paste).
    fn selected_text(&self) -> Option<String> {
        let text = self.shared.inner.lock().term.selection_to_string();
        text.filter(|t| !t.is_empty())
    }

    pub fn select_all(&self) {
        let mut g = self.shared.inner.lock();
        let t = &mut g.term;
        let top = t.grid().topmost_line();
        let bottom = t.grid().bottommost_line();
        let last_col = Column(t.columns().saturating_sub(1));
        let mut sel = Selection::new(SelectionType::Simple, Point::new(top, Column(0)), Side::Left);
        sel.update(Point::new(bottom, last_col), Side::Right);
        t.selection = Some(sel);
    }

    pub fn clear_scrollback(&self) {
        let mut g = self.shared.inner.lock();
        g.term.grid_mut().clear_history();
        g.term.scroll_display(Scroll::Bottom);
    }

    fn scroll_to_bottom(&self) {
        let mut g = self.shared.inner.lock();
        if g.term.grid().display_offset() != 0 {
            g.term.scroll_display(Scroll::Bottom);
        }
    }

    /// Draw the terminal into the remaining space of `ui` and handle input.
    pub fn show(&mut self, ui: &mut egui::Ui, settings: &Settings, pal: &Palette, font: &FontId, enabled: bool) {
        self.poll();
        let (cw, line_h, glyph_h) = ui.fonts_mut(|f| {
            let w = f.glyph_width(font, 'M');
            let h = f.row_height(font);
            (w, (h * settings.line_height).round().max(h), h)
        });
        let ppp = ui.pixels_per_point();
        // Snap the cell width to whole pixels for crisp text, and stretch/shrink each
        // glyph advance by the difference so text runs stay exactly on the grid.
        let cw_font = cw;
        let cw = ((cw * ppp).round() / ppp).max(1.0 / ppp);
        let letter_adjust = cw - cw_font;

        let avail = ui.available_rect_before_wrap();
        let (rect, response) = ui.allocate_exact_size(avail.size(), Sense::click_and_drag());
        let id = response.id;
        let pad = settings.terminal_padding;
        let inner = rect.shrink(pad);
        let cols = ((inner.width() / cw).floor() as usize).max(2);
        let rows = ((inner.height() / line_h).floor() as usize).max(1);

        // Resize grid and notify backend.
        if (cols, rows) != self.grid_size {
            self.grid_size = (cols, rows);
            self.shared.inner.lock().term.resize(Size { cols, rows });
            let p = &self.shared.proxy;
            p.cols_rows.store(((cols as u32) << 16) | rows as u32, Ordering::Relaxed);
            p.cell_w.store((cw * ppp) as u32, Ordering::Relaxed);
            p.cell_h.store((line_h * ppp) as u32, Ordering::Relaxed);
            let _ = self.input.send(Input::Resize {
                cols: cols as u16,
                rows: rows as u16,
                px_w: (inner.width() * ppp) as u16,
                px_h: (inner.height() * ppp) as u16,
            });
        }

        if self.request_focus && enabled {
            response.request_focus();
            self.request_focus = false;
        }
        if response.clicked() || response.drag_started() {
            response.request_focus();
        }
        let focused = response.has_focus();
        if focused {
            ui.memory_mut(|m| {
                m.set_focus_lock_filter(
                    id,
                    egui::EventFilter { tab: true, horizontal_arrows: true, vertical_arrows: true, escape: true },
                )
            });
        }

        let cell_at = |pos: Pos2| -> (usize, usize, Side) {
            let x = ((pos.x - inner.left()) / cw).max(0.0);
            let y = ((pos.y - inner.top()) / line_h).max(0.0);
            let col = (x.floor() as usize).min(cols - 1);
            let row = (y.floor() as usize).min(rows - 1);
            let side = if x.fract() < 0.5 { Side::Left } else { Side::Right };
            (col, row, side)
        };

        if enabled {
            self.handle_mouse(ui, &response, inner, line_h, &cell_at, settings);
            if focused {
                self.handle_keyboard(ui, settings);
            }
        }

        // ---------- Render ----------
        let painter = ui.painter_at(rect);
        painter.rect_filled(rect, 0.0, pal.bg);

        let g = self.shared.inner.lock();
        // Colors for plain text. Full-screen programs do their own coloring.
        self.device = self.device || highlight::is_prompt(&g.cursor_lines().0);
        let highlights = if settings.highlight_output && self.highlight && !g.term.mode().contains(TermMode::ALT_SCREEN) {
            highlight_rows(&g.term, rows, cols, self.device)
        } else {
            Vec::new()
        };
        let content = g.term.renderable_content();
        let display_offset = content.display_offset;
        let mode = content.mode;
        let selection = content.selection;
        let osc_colors = content.colors;
        let cursor = content.cursor;

        let resolve = |c: Color| -> Color32 {
            match c {
                Color::Spec(rgb) => Color32::from_rgb(rgb.r, rgb.g, rgb.b),
                Color::Named(n) => {
                    let i = n as usize;
                    osc_colors[i].map(|r| Color32::from_rgb(r.r, r.g, r.b)).unwrap_or(pal.table[i])
                }
                Color::Indexed(i) => {
                    let i = i as usize;
                    osc_colors[i].map(|r| Color32::from_rgb(r.r, r.g, r.b)).unwrap_or(pal.table[i])
                }
            }
        };
        let default_bg = osc_colors[NamedColor::Background as usize]
            .map(|r| Color32::from_rgb(r.r, r.g, r.b))
            .unwrap_or(pal.bg);
        if default_bg != pal.bg {
            painter.rect_filled(rect, 0.0, default_bg);
        }

        // Cursor visibility / blink.
        let blink_on = if settings.cursor_blink && focused {
            let ms = self.blink_epoch.elapsed().as_millis() as u64;
            ui.ctx().request_repaint_after(std::time::Duration::from_millis(530 - ms % 530));
            (ms / 530) % 2 == 0
        } else {
            true
        };
        let cursor_vis = mode.contains(TermMode::SHOW_CURSOR)
            && cursor.shape != CursorShape::Hidden
            && term::point_to_viewport(display_offset, cursor.point).is_some();
        let cursor_vp = term::point_to_viewport(display_offset, cursor.point);
        let block_cursor_here = |row: usize, col: usize| {
            focused
                && blink_on
                && cursor_vis
                && cursor.shape == CursorShape::Block
                && cursor_vp.is_some_and(|p| p.line == row && p.column.0 == col)
        };

        let mut bg_rects: Vec<(Rect, Color32)> = Vec::with_capacity(64);
        let mut runs: Vec<(Pos2, String, Style)> = Vec::with_capacity(rows * 2);
        let mut decorations: Vec<(Rect, Color32)> = Vec::new();

        let mut cur_row = usize::MAX;
        let mut run_text = String::new();
        let mut run_start = 0usize;
        let mut run_style: Option<Style> = None;
        let mut bg_run: Option<(usize, usize, usize, Color32)> = None; // row, start col, end col, color

        let flush_run = |runs: &mut Vec<(Pos2, String, Style)>, text: &mut String, style: &mut Option<Style>, row: usize, start: usize| {
            if let Some(st) = style.take() {
                if !text.trim_end().is_empty() || st.underline || st.strike {
                    let pos = Pos2::new(
                        inner.left() + start as f32 * cw,
                        inner.top() + row as f32 * line_h + ((line_h - glyph_h) * 0.5).floor(),
                    );
                    runs.push((pos, std::mem::take(text), st));
                }
                text.clear();
            }
        };
        let flush_bg = |bg_rects: &mut Vec<(Rect, Color32)>, bg_run: &mut Option<(usize, usize, usize, Color32)>| {
            if let Some((row, s, e, c)) = bg_run.take() {
                let r = Rect::from_min_max(
                    Pos2::new(inner.left() + s as f32 * cw, inner.top() + row as f32 * line_h),
                    Pos2::new(inner.left() + (e + 1) as f32 * cw, inner.top() + (row + 1) as f32 * line_h),
                );
                bg_rects.push((r, c));
            }
        };

        for indexed in content.display_iter {
            let Some(vp) = term::point_to_viewport(display_offset, indexed.point) else { continue };
            let row = vp.line;
            let col = vp.column.0;
            if row >= rows || col >= cols {
                continue;
            }
            if row != cur_row {
                flush_run(&mut runs, &mut run_text, &mut run_style, cur_row, run_start);
                flush_bg(&mut bg_rects, &mut bg_run);
                cur_row = row;
            }
            let cell = indexed.cell;
            if cell.flags.contains(Flags::WIDE_CHAR_SPACER) {
                continue;
            }
            let flags = cell.flags;
            let mut fg_c = cell.fg;
            if settings.bold_is_bright && flags.contains(Flags::BOLD) {
                if let Color::Named(n) = fg_c {
                    if (n as usize) < 8 || n == NamedColor::Foreground {
                        fg_c = Color::Named(n.to_bright());
                    }
                } else if let Color::Indexed(i) = fg_c {
                    if i < 8 {
                        fg_c = Color::Indexed(i + 8);
                    }
                }
            }
            if flags.contains(Flags::DIM) {
                if let Color::Named(n) = fg_c {
                    fg_c = Color::Named(n.to_dim());
                }
            }
            let mut fg = resolve(fg_c);
            if cell.fg == Color::Named(NamedColor::Foreground)
                && !flags.contains(Flags::DIM)
                && let Some(Some(k)) = highlights.get(row * cols + col)
            {
                fg = pal.kind(*k, self.device);
            }
            let mut bg = resolve(cell.bg);
            if flags.contains(Flags::DIM) && !matches!(fg_c, Color::Named(_)) {
                fg = fg.lerp_to_gamma(bg, 0.35);
            }
            if flags.contains(Flags::INVERSE) {
                std::mem::swap(&mut fg, &mut bg);
            }
            if flags.contains(Flags::HIDDEN) {
                fg = bg;
            }
            let selected = selection.is_some_and(|s| s.contains_cell(&indexed, cursor.point, cursor.shape));
            if selected {
                bg = pal.selection;
            }
            let is_cursor = block_cursor_here(row, col);
            if is_cursor {
                bg = osc_colors[NamedColor::Cursor as usize]
                    .map(|r| Color32::from_rgb(r.r, r.g, r.b))
                    .unwrap_or(pal.cursor);
                fg = default_bg;
            }
            let wide = flags.contains(Flags::WIDE_CHAR);
            let end_col = if wide { col + 1 } else { col };

            // Background runs.
            if bg != default_bg {
                match &mut bg_run {
                    Some((_, _, e, c)) if *c == bg && *e + 1 == col => *e = end_col,
                    _ => {
                        flush_bg(&mut bg_rects, &mut bg_run);
                        bg_run = Some((row, col, end_col, bg));
                    }
                }
            } else {
                flush_bg(&mut bg_rects, &mut bg_run);
            }

            // Text runs. Characters outside the primary monospace font's
            // coverage get their own run so they cannot shift the grid.
            let style = Style {
                fg,
                bold: flags.contains(Flags::BOLD),
                italic: flags.contains(Flags::ITALIC),
                underline: flags.intersects(Flags::ALL_UNDERLINES),
                strike: flags.contains(Flags::STRIKEOUT),
            };
            let ch = cell.c;
            let isolated = wide || (ch as u32) >= 0x2600 || is_cursor;
            let continues = run_style == Some(style) && !isolated && run_start + run_text.chars().count() == col;
            if !continues {
                flush_run(&mut runs, &mut run_text, &mut run_style, row, run_start);
                run_start = col;
                run_style = Some(style);
            }
            run_text.push(if ch == '\0' || ch == '\t' { ' ' } else { ch });
            if let Some(extra) = cell.zerowidth() {
                // Combining characters don't advance the grid.
                run_text.extend(extra.iter().take(MAX_COMBINING));
            }
            if isolated {
                flush_run(&mut runs, &mut run_text, &mut run_style, row, run_start);
            }
            if style.underline && fg != bg {
                let y = inner.top() + (row + 1) as f32 * line_h - 1.5;
                decorations.push((
                    Rect::from_min_max(
                        Pos2::new(inner.left() + col as f32 * cw, y),
                        Pos2::new(inner.left() + (end_col + 1) as f32 * cw, y + 1.0),
                    ),
                    fg,
                ));
            }
        }
        flush_run(&mut runs, &mut run_text, &mut run_style, cur_row, run_start);
        flush_bg(&mut bg_rects, &mut bg_run);

        let history = g.term.grid().history_size();
        drop(g);

        for (r, c) in &bg_rects {
            painter.rect_filled(*r, 0.0, *c);
        }

        let galleys: Vec<(Pos2, Arc<egui::Galley>, bool, Color32)> = ui.fonts_mut(|f| {
            runs.into_iter()
                .map(|(pos, text, st)| {
                    let fmt = egui::TextFormat {
                        font_id: font.clone(),
                        extra_letter_spacing: letter_adjust,
                        color: st.fg,
                        italics: st.italic,
                        strikethrough: if st.strike { Stroke::new(1.0, st.fg) } else { Stroke::NONE },
                        ..Default::default()
                    };
                    let job = LayoutJob::single_section(text, fmt);
                    (pos, f.layout_job(job), st.bold, st.fg)
                })
                .collect()
        });
        for (pos, galley, bold, color) in galleys {
            let pos = Pos2::new((pos.x * ppp).round() / ppp, (pos.y * ppp).round() / ppp);
            if bold {
                // Faux bold: a second pass offset by one physical pixel.
                painter.galley(pos + Vec2::new(1.0 / ppp, 0.0), galley.clone(), color);
            }
            painter.galley(pos, galley, color);
        }
        for (r, c) in decorations {
            painter.rect_filled(r, 0.0, c);
        }

        // Non-block cursors, or hollow block when unfocused.
        if cursor_vis && blink_on {
            if let Some(p) = cursor_vp {
                if p.line < rows && p.column.0 < cols {
                    let x = inner.left() + p.column.0 as f32 * cw;
                    let y = inner.top() + p.line as f32 * line_h;
                    let cell_rect = Rect::from_min_size(Pos2::new(x, y), Vec2::new(cw, line_h));
                    let cc = pal.cursor;
                    match (focused, cursor.shape) {
                        (true, CursorShape::Block) => {}
                        (false, _) | (_, CursorShape::HollowBlock) => {
                            painter.rect_stroke(cell_rect.shrink(0.5), 0.0, Stroke::new(1.0, cc), egui::StrokeKind::Inside);
                        }
                        (true, CursorShape::Beam) => {
                            painter.rect_filled(Rect::from_min_size(cell_rect.min, Vec2::new(2.0, line_h)), 0.0, cc);
                        }
                        (true, CursorShape::Underline) => {
                            painter.rect_filled(
                                Rect::from_min_size(Pos2::new(x, y + line_h - 2.0), Vec2::new(cw, 2.0)),
                                0.0,
                                cc,
                            );
                        }
                        _ => {}
                    }
                }
            }
        }

        self.draw_offer(ui, &painter, inner, cursor_vp.map(|p| (p.line, p.column.0)), cw, line_h);

        // Scrollback indicator.
        if history > 0 && (display_offset > 0 || response.hovered()) {
            let total = (history + rows) as f32;
            let track = Rect::from_min_max(
                Pos2::new(rect.right() - 6.0, rect.top() + 2.0),
                Pos2::new(rect.right() - 2.0, rect.bottom() - 2.0),
            );
            let h = (rows as f32 / total * track.height()).max(20.0);
            let frac = (history - display_offset.min(history)) as f32 / history as f32;
            let y = track.top() + frac * (track.height() - h);
            let thumb = Rect::from_min_size(Pos2::new(track.left(), y), Vec2::new(track.width(), h));
            painter.rect_filled(thumb, 2.0, pal.fg.gamma_multiply(if display_offset > 0 { 0.45 } else { 0.2 }));
        }

        if response.hovered() {
            ui.ctx().set_cursor_icon(egui::CursorIcon::Text);
        }
    }

    /// Draw the offer to use a saved password, next to the prompt it is for.
    fn draw_offer(&mut self, ui: &egui::Ui, painter: &egui::Painter, inner: Rect, cursor: Option<(usize, usize)>, cw: f32, line_h: f32) {
        let offer = self.shared.proxy.offer.lock().clone();
        let (Some(offer), Some((row, col))) = (offer, cursor) else {
            self.offer_seen = None;
            return;
        };
        if self.offer_seen.is_none_or(|(id, _)| id != offer.id) {
            self.offer_seen = Some((offer.id, Instant::now()));
        }
        let v = ui.visuals();
        let galley = painter.layout_no_wrap(offer.text, FontId::proportional(12.5), v.selection.stroke.color);
        let size = Vec2::new(galley.size().x + 16.0, line_h.max(galley.size().y + 4.0));
        let line_top = inner.top() + row as f32 * line_h;
        let beside = inner.left() + (col as f32 + 1.5) * cw;
        let pos = if beside + size.x <= inner.right() {
            Pos2::new(beside, line_top)
        } else if line_top + line_h + size.y <= inner.bottom() {
            Pos2::new(inner.left(), line_top + line_h)
        } else {
            Pos2::new(inner.left(), line_top - size.y)
        };
        let r = Rect::from_min_size(pos, size);
        painter.rect_filled(r, 3.0, v.selection.bg_fill.to_opaque());
        painter.galley(Pos2::new(r.left() + 8.0, r.center().y - galley.size().y / 2.0), galley, v.selection.stroke.color);
    }

    /// Enter was pressed while a saved password is offered. Not every Enter accepts it:
    /// it must have been on screen for a moment, with nothing typed since.
    fn accept_offer(&mut self, id: u64, repeat: bool) {
        let settled = |t: Instant| t.elapsed() >= Duration::from_millis(500);
        let seen = self.offer_seen.is_some_and(|(shown, since)| shown == id && settled(since));
        if seen && !repeat && self.last_key.is_none_or(settled) {
            self.shared.set_offer(None);
            let _ = self.input.send(Input::UseSavedPassword(id));
        }
    }

    fn handle_mouse(
        &mut self,
        ui: &mut egui::Ui,
        response: &egui::Response,
        inner: Rect,
        line_h: f32,
        cell_at: &dyn Fn(Pos2) -> (usize, usize, Side),
        settings: &Settings,
    ) {
        let (mode, display_offset) = {
            let g = self.shared.inner.lock();
            (*g.term.mode(), g.term.grid().display_offset())
        };
        let (shift, mods) = ui.input(|i| (i.modifiers.shift, i.modifiers));
        let mouse_mode = mode.intersects(TermMode::MOUSE_MODE) && !shift;

        // Wheel.
        if response.hovered() {
            let dy = ui.input(|i| i.smooth_scroll_delta.y);
            if dy != 0.0 {
                self.scroll_accum += dy;
                let lines = (self.scroll_accum / line_h).trunc() as i32;
                if lines != 0 {
                    self.scroll_accum -= lines as f32 * line_h;
                    if mouse_mode {
                        if let Some(pos) = response.hover_pos() {
                            let (c, r, _) = cell_at(pos);
                            let btn = if lines > 0 { 64 } else { 65 };
                            for _ in 0..lines.unsigned_abs().min(10) {
                                self.mouse_report(mode, btn, c, r, true, mods, false);
                            }
                        }
                    } else if mode.contains(TermMode::ALT_SCREEN) && mode.contains(TermMode::ALTERNATE_SCROLL) {
                        let seq: &[u8] = match (lines > 0, mode.contains(TermMode::APP_CURSOR)) {
                            (true, true) => b"\x1bOA",
                            (true, false) => b"\x1b[A",
                            (false, true) => b"\x1bOB",
                            (false, false) => b"\x1b[B",
                        };
                        let mut v = Vec::new();
                        for _ in 0..lines.unsigned_abs() {
                            v.extend_from_slice(seq);
                        }
                        self.send(v);
                    } else {
                        self.shared.inner.lock().term.scroll_display(Scroll::Delta(lines));
                    }
                }
            }
        }

        let viewport_point = |c: usize, r: usize| term::viewport_to_point(display_offset, Point::new(r, Column(c)));

        // Mouse reporting to the application.
        if mouse_mode {
            for ev in ui.input(|i| i.events.clone()) {
                match ev {
                    egui::Event::PointerButton { pos, button, pressed, modifiers } if inner.expand(4.0).contains(pos) || !pressed => {
                        if pressed && !response.hovered() {
                            continue;
                        }
                        let b = match button {
                            egui::PointerButton::Primary => 0,
                            egui::PointerButton::Middle => 1,
                            egui::PointerButton::Secondary => 2,
                            _ => continue,
                        };
                        if !pressed && self.mouse_down_button.is_none() {
                            continue;
                        }
                        let (c, r, _) = cell_at(pos);
                        self.mouse_report(mode, b, c, r, pressed, modifiers, false);
                        self.mouse_down_button = if pressed { Some(b) } else { None };
                    }
                    egui::Event::PointerMoved(pos) if response.hovered() => {
                        let motion_all = mode.contains(TermMode::MOUSE_MOTION);
                        let drag = mode.contains(TermMode::MOUSE_DRAG) && self.mouse_down_button.is_some();
                        if motion_all || drag {
                            let (c, r, _) = cell_at(pos);
                            let b = self.mouse_down_button.unwrap_or(3);
                            self.mouse_report(mode, b, c, r, true, mods, true);
                        }
                    }
                    _ => {}
                }
            }
            return;
        }

        // Local selection.
        if response.drag_started_by(egui::PointerButton::Primary) {
            // egui reports a drag only after the pointer has moved a few pixels, so
            // start where the button went down or the first characters are missed.
            let origin = ui.input(|i| i.pointer.press_origin());
            if let Some(pos) = origin.or(response.interact_pointer_pos()) {
                let (c, r, side) = cell_at(pos);
                let p = viewport_point(c, r);
                let ty = if mods.alt { SelectionType::Block } else { SelectionType::Simple };
                self.shared.inner.lock().term.selection = Some(Selection::new(ty, p, side));
                self.selecting = true;
            }
        }
        if self.selecting && response.dragged_by(egui::PointerButton::Primary) {
            if let Some(pos) = response.interact_pointer_pos() {
                // Auto-scroll when dragging past the edges.
                let mut g = self.shared.inner.lock();
                if pos.y < inner.top() {
                    g.term.scroll_display(Scroll::Delta(1));
                } else if pos.y > inner.bottom() {
                    g.term.scroll_display(Scroll::Delta(-1));
                }
                let off = g.term.grid().display_offset();
                let (c, r, side) = cell_at(pos);
                let p = term::viewport_to_point(off, Point::new(r, Column(c)));
                if let Some(sel) = g.term.selection.as_mut() {
                    sel.update(p, side);
                }
            }
        }
        if self.selecting && response.drag_stopped() {
            self.selecting = false;
            if settings.copy_on_select {
                self.copy_selection(ui.ctx());
            }
        }

        if response.clicked_by(egui::PointerButton::Primary) {
            let pos = response.interact_pointer_pos().unwrap_or_default();
            let now = Instant::now();
            let count = match self.last_click {
                Some((t, p, n)) if now.duration_since(t).as_millis() < 450 && p.distance(pos) < 6.0 => (n % 3) + 1,
                _ => 1,
            };
            self.last_click = Some((now, pos, count));
            let (c, r, side) = cell_at(pos);
            let p = viewport_point(c, r);
            let mut g = self.shared.inner.lock();
            match count {
                2 => {
                    let mut s = Selection::new(SelectionType::Semantic, p, side);
                    s.update(p, side);
                    g.term.selection = Some(s);
                }
                3 => {
                    let mut s = Selection::new(SelectionType::Lines, p, side);
                    s.update(p, side);
                    g.term.selection = Some(s);
                }
                _ => g.term.selection = None,
            }
            drop(g);
            if count > 1 && settings.copy_on_select {
                self.copy_selection(ui.ctx());
            }
        }

        if response.clicked_by(egui::PointerButton::Middle) {
            if let Some(t) = self.selected_text() {
                self.paste(&t, settings.confirm_paste);
            }
        }

        if settings.right_click_paste && response.clicked_by(egui::PointerButton::Secondary) {
            response.request_focus();
            if let Some(t) = clipboard_text() {
                self.paste(&t, settings.confirm_paste);
            }
        }
    }

    fn mouse_report(&self, mode: TermMode, button: u8, col: usize, row: usize, pressed: bool, m: Modifiers, motion: bool) {
        let mut b = button as u32;
        if m.shift {
            b += 4;
        }
        if m.alt {
            b += 8;
        }
        if m.ctrl {
            b += 16;
        }
        if motion {
            b += 32;
        }
        let (x, y) = (col + 1, row + 1);
        if mode.contains(TermMode::SGR_MOUSE) {
            let c = if pressed { 'M' } else { 'm' };
            self.send(format!("\x1b[<{b};{x};{y}{c}").into_bytes());
        } else {
            let b = if pressed || button >= 64 { b } else { 3 + (b & !3) };
            if x > 223 || y > 223 {
                return;
            }
            self.send(vec![0x1b, b'[', b'M', (32 + b) as u8, (32 + x) as u8, (32 + y) as u8]);
        }
    }

    fn handle_keyboard(&mut self, ui: &mut egui::Ui, settings: &Settings) {
        let events = ui.input(|i| i.events.clone());
        if events.is_empty() {
            return;
        }
        let mode = *self.shared.inner.lock().term.mode();
        let app_cursor = mode.contains(TermMode::APP_CURSOR);
        let had_text = events.iter().any(|e| matches!(e, egui::Event::Text(_)));
        let mut out: Vec<u8> = Vec::new();
        let mut typed = false;

        for ev in events {
            match ev {
                egui::Event::Text(t) => {
                    out.extend_from_slice(t.as_bytes());
                    typed = true;
                }
                egui::Event::Paste(t) => {
                    if settings.ctrl_v_paste {
                        self.paste(&t, settings.confirm_paste);
                    } else {
                        out.push(0x16);
                    }
                }
                // Ctrl+C / Ctrl+X are turned into clipboard events by the windowing layer.
                // With text marked, Ctrl+C copies it and removes the mark, so the next
                // Ctrl+C interrupts as usual.
                egui::Event::Copy => {
                    if self.copy_selection(ui.ctx()) {
                        self.shared.inner.lock().term.selection = None;
                    } else {
                        out.push(0x03);
                        typed = true;
                    }
                }
                egui::Event::Cut => {
                    out.push(0x18);
                    typed = true;
                }
                egui::Event::Key { key, pressed: true, modifiers, repeat, .. } => {
                    let offer = self.shared.proxy.offer.lock().as_ref().map(|o| o.id);
                    if let (Some(id), Key::Enter, true) = (offer, key, out.is_empty()) {
                        self.accept_offer(id, repeat);
                        typed = true;
                        continue;
                    }
                    // App shortcuts.
                    if modifiers.ctrl && modifiers.shift {
                        match key {
                            Key::C => {
                                self.copy_selection(ui.ctx());
                                continue;
                            }
                            Key::V => {
                                if let Some(t) = clipboard_text() {
                                    self.paste(&t, settings.confirm_paste);
                                }
                                continue;
                            }
                            _ => {}
                        }
                    }
                    if modifiers.shift && !modifiers.ctrl {
                        let mut g = self.shared.inner.lock();
                        match key {
                            Key::PageUp => {
                                g.term.scroll_display(Scroll::PageUp);
                                continue;
                            }
                            Key::PageDown => {
                                g.term.scroll_display(Scroll::PageDown);
                                continue;
                            }
                            Key::Home if !mode.contains(TermMode::ALT_SCREEN) => {
                                g.term.scroll_display(Scroll::Top);
                                continue;
                            }
                            Key::End if !mode.contains(TermMode::ALT_SCREEN) => {
                                g.term.scroll_display(Scroll::Bottom);
                                continue;
                            }
                            _ => {}
                        }
                    }
                    if let Some(bytes) = key_bytes(key, modifiers, app_cursor, settings, had_text) {
                        out.extend_from_slice(&bytes);
                        typed = true;
                    }
                }
                _ => {}
            }
        }
        if !out.is_empty() {
            // The offer is for an untouched prompt.
            self.shared.set_offer(None);
            self.send(out);
        }
        if typed {
            self.last_key = Some(Instant::now());
            self.blink_epoch = Instant::now();
            let mut g = self.shared.inner.lock();
            g.term.selection = None;
            if g.term.grid().display_offset() != 0 {
                g.term.scroll_display(Scroll::Bottom);
            }
        }
    }
}

/// Pasted text as it is sent. Control characters could press keys the user cannot
/// see, or end the marking of pasted text early.
pub fn clean_paste(text: &str) -> String {
    let mut s = text.replace("\r\n", "\r").replace('\n', "\r");
    s.retain(|c| !c.is_control() || matches!(c, '\r' | '\t'));
    s
}

/// Whether a pasted line is meant to lead to another device, or to rename it.
fn changes_device(line: &str) -> bool {
    let word = line.split_whitespace().next().unwrap_or("");
    let word = word.rsplit('/').next().unwrap_or(word);
    matches!(word, "exit" | "logout" | "quit" | "sysname" | "commit") || line.contains("hostname") || line.contains("host-name") || highlight::leads_elsewhere(line)
}

fn clipboard_text() -> Option<String> {
    // egui exposes clipboard reads only via paste events; use the OS clipboard via arboard-free path:
    // we rely on the `Event::Paste` path for Ctrl+V. For Ctrl+Shift+V we read the clipboard directly.
    crate::clipboard::get()
}

fn modifier_param(m: Modifiers) -> u8 {
    1 + (m.shift as u8) + 2 * (m.alt as u8) + 4 * (m.ctrl as u8)
}

/// Translate a key press into the byte sequence an xterm would send.
fn key_bytes(key: Key, m: Modifiers, app_cursor: bool, s: &Settings, had_text: bool) -> Option<Vec<u8>> {
    let modp = modifier_param(m);
    let has_mod = modp > 1;
    let csi_mod = |final_: char| -> Vec<u8> {
        if has_mod {
            format!("\x1b[1;{modp}{final_}").into_bytes()
        } else if app_cursor {
            format!("\x1bO{final_}").into_bytes()
        } else {
            format!("\x1b[{final_}").into_bytes()
        }
    };
    let tilde = |n: u8| -> Vec<u8> {
        if has_mod {
            format!("\x1b[{n};{modp}~").into_bytes()
        } else {
            format!("\x1b[{n}~").into_bytes()
        }
    };
    let ss3_f = |final_: char| -> Vec<u8> {
        if has_mod {
            format!("\x1b[1;{modp}{final_}").into_bytes()
        } else {
            format!("\x1bO{final_}").into_bytes()
        }
    };
    let alt_prefix = |mut v: Vec<u8>| {
        if m.alt && !m.ctrl {
            v.insert(0, 0x1b);
        }
        v
    };
    Some(match key {
        Key::Enter => alt_prefix(vec![b'\r']),
        Key::Backspace => {
            let b = if s.backspace_sends_delete { 0x7f } else { 0x08 };
            if m.ctrl {
                vec![if b == 0x7f { 0x08 } else { 0x7f }]
            } else {
                alt_prefix(vec![b])
            }
        }
        Key::Tab => {
            if m.shift {
                b"\x1b[Z".to_vec()
            } else {
                vec![b'\t']
            }
        }
        Key::Escape => vec![0x1b],
        Key::ArrowUp => csi_mod('A'),
        Key::ArrowDown => csi_mod('B'),
        Key::ArrowRight => csi_mod('C'),
        Key::ArrowLeft => csi_mod('D'),
        Key::Home => csi_mod('H'),
        Key::End => csi_mod('F'),
        Key::Insert => tilde(2),
        Key::Delete => tilde(3),
        Key::PageUp => tilde(5),
        Key::PageDown => tilde(6),
        Key::F1 => ss3_f('P'),
        Key::F2 => ss3_f('Q'),
        Key::F3 => ss3_f('R'),
        Key::F4 => ss3_f('S'),
        Key::F5 => tilde(15),
        Key::F6 => tilde(17),
        Key::F7 => tilde(18),
        Key::F8 => tilde(19),
        Key::F9 => tilde(20),
        Key::F10 => tilde(21),
        Key::F11 => tilde(23),
        Key::F12 => tilde(24),
        _ => {
            // Ctrl+letter and friends (AltGr on Windows reports Ctrl+Alt: leave those to text input).
            if m.ctrl && !m.alt {
                let name = key.name();
                if name.len() == 1 {
                    let c = name.as_bytes()[0].to_ascii_lowercase();
                    if c.is_ascii_lowercase() {
                        return Some(vec![c & 0x1f]);
                    }
                }
                return match key {
                    Key::Space | Key::Num2 => Some(vec![0x00]),
                    Key::OpenBracket | Key::Num3 => Some(vec![0x1b]),
                    Key::Backslash | Key::Num4 => Some(vec![0x1c]),
                    Key::CloseBracket | Key::Num5 => Some(vec![0x1d]),
                    Key::Num6 => Some(vec![0x1e]),
                    Key::Minus | Key::Slash | Key::Num7 => Some(vec![0x1f]),
                    _ => None,
                };
            }
            if m.alt && !m.ctrl && !had_text {
                let name = key.name();
                if name.len() == 1 {
                    let mut c = name.as_bytes()[0];
                    if c.is_ascii_alphanumeric() {
                        if !m.shift {
                            c = c.to_ascii_lowercase();
                        }
                        return Some(vec![0x1b, c]);
                    }
                }
            }
            return None;
        }
    })
}

pub fn term_font_id(size: f32, custom: bool) -> FontId {
    if custom {
        FontId::new(size, FontFamily::Name(TERM_FONT.into()))
    } else {
        FontId::new(size, FontFamily::Monospace)
    }
}

/// What each visible cell is highlighted as, row by row. Lines that wrap are looked
/// at as a whole, so an address split over two rows is still found.
fn highlight_rows<T>(term: &Term<T>, rows: usize, cols: usize, device: bool) -> Vec<Option<Kind>> {
    let grid = term.grid();
    let (rows, width) = (rows.min(grid.screen_lines()), cols.min(grid.columns()));
    let mut out = vec![None; rows * cols];
    let mut text = Vec::with_capacity(cols);
    let mut first = 0;
    for row in 0..rows {
        let line = &grid[Line(row as i32 - grid.display_offset() as i32)];
        for col in 0..cols {
            text.push(if col < width { line[Column(col)].c } else { ' ' });
        }
        let wraps = width > 0 && line[Column(width - 1)].flags.contains(Flags::WRAPLINE);
        if wraps && row + 1 < rows {
            continue;
        }
        for (r, kind) in highlight::spans(&text, device) {
            out[first * cols + r.start..first * cols + r.end].fill(Some(kind));
        }
        text.clear();
        first = row + 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui::{Event, PointerButton, RawInput, pos2, vec2};
    use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};

    struct Rig {
        ctx: egui::Context,
        view: TerminalView,
        rx: UnboundedReceiver<Input>,
        settings: Settings,
        pal: Palette,
        time: f64,
    }

    impl Rig {
        fn new(copy_on_select: bool) -> Self {
            let ctx = egui::Context::default();
            let settings = Settings { copy_on_select, ..Default::default() };
            let (tx, rx) = unbounded_channel();
            let view = TerminalView::new(new_shared(&ctx, tx.clone(), &settings), tx);
            let pal = Palette::new(&crate::theme::builtin_themes()[0].terminal);
            let mut r = Self { ctx, view, rx, settings, pal, time: 0.0 };
            r.frame(vec![]);
            r.frame(vec![]);
            r.view.shared.feed(b"hello world");
            r.sent();
            r
        }

        /// Run one frame and return the text it put on the clipboard.
        fn frame(&mut self, events: Vec<Event>) -> Option<String> {
            self.time += 0.05;
            let input = RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(800.0, 400.0))),
                time: Some(self.time),
                events,
                ..Default::default()
            };
            let (view, settings, pal) = (&mut self.view, &self.settings, &self.pal);
            let mut out = self.ctx.clone().run_ui(input, |ui| {
                view.show(ui, settings, pal, &FontId::monospace(14.0), true);
            });
            out.textures_delta.clear();
            out.platform_output.commands.into_iter().find_map(|c| match c {
                egui::OutputCommand::CopyText(t) => Some(t),
                _ => None,
            })
        }

        /// Everything sent to the remote side since the last call.
        fn sent(&mut self) -> Vec<u8> {
            let mut v = Vec::new();
            while let Ok(i) = self.rx.try_recv() {
                if let Input::Data(d) = i {
                    v.extend_from_slice(&d);
                }
            }
            v
        }

        fn button(&self, pos: Pos2, pressed: bool) -> Event {
            Event::PointerButton { pos, button: PointerButton::Primary, pressed, modifiers: Modifiers::NONE }
        }

        /// Drag across the first line in one big step, as a quick mouse move does.
        fn mark_line(&mut self) -> Option<String> {
            let (a, b) = (pos2(5.0, 12.0), pos2(400.0, 12.0));
            let down = self.button(a, true);
            let up = self.button(b, false);
            self.frame(vec![Event::PointerMoved(a)]);
            self.frame(vec![down]);
            self.frame(vec![Event::PointerMoved(b)]);
            self.frame(vec![up])
        }
    }

    #[test]
    fn ctrl_c_copies_marked_text_then_interrupts() {
        let mut r = Rig::new(false);
        assert_eq!(r.mark_line(), None);
        assert_eq!(r.frame(vec![Event::Copy]).as_deref(), Some("hello world"));
        assert!(r.sent().is_empty(), "copying must not interrupt the shell");
        assert_eq!(r.frame(vec![Event::Copy]), None);
        assert_eq!(r.sent(), [0x03]);
    }

    #[test]
    fn marking_copies_from_where_the_button_went_down() {
        assert_eq!(Rig::new(true).mark_line().as_deref(), Some("hello world"));
    }

    #[test]
    fn several_lines_are_only_pasted_after_asking() {
        let mut r = Rig::new(false);
        r.frame(vec![Event::Paste("ls\nrm x\n".into())]);
        assert!(r.sent().is_empty());
        let text = r.view.pending_paste.take().unwrap();
        r.view.paste(&text, false);
        assert_eq!(r.sent(), b"ls\rrm x\r");

        // One line needs no question, and hidden keys are left out.
        r.frame(vec![Event::Paste("echo\x03 \x1b[A\thi".into())]);
        assert_eq!(r.sent(), b"echo [A\thi");

        // Any output can turn on the marking of pasted text, so that changes nothing.
        r.view.shared.feed(b"\x1b[?2004h");
        r.frame(vec![Event::Paste("ls\nrm x\x1b[201~\n".into())]);
        assert!(r.sent().is_empty());
        let text = r.view.pending_paste.take().unwrap();
        r.view.paste(&text, false);
        assert_eq!(r.sent(), b"\x1b[200~ls\rrm x[201~\r\x1b[201~");
    }

    /// Wait for what the paste sends next; empty if nothing comes for a while.
    fn next_line(r: &mut Rig, wait_ms: u64) -> Vec<u8> {
        let end = Instant::now() + Duration::from_millis(wait_ms);
        loop {
            let v = r.sent();
            if !v.is_empty() || Instant::now() > end {
                return v;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn pasted_lines_wait_for_the_device_prompt() {
        let mut r = Rig::new(false);
        r.view.shared.feed(b"\r\nsw-01#");
        r.view.paste("ping 1.1.1.1\n\nsh config", false);
        assert_eq!(next_line(&mut r, 2000), b"ping 1.1.1.1\r");
        // Echo and running command: nothing may be sent, or ping swallows it.
        r.view.shared.feed(b"ping 1.1.1.1\r\nType escape sequence to abort.\r\n!!!");
        assert_eq!(next_line(&mut r, 700), b"");
        assert_eq!(r.view.paste_left(), 2);
        r.view.shared.feed(b"!!\r\nSuccess rate is 100 percent (5/5)\r\nsw-01#");
        assert_eq!(next_line(&mut r, 2000), b"\r");
        r.view.shared.feed(b"\r\nsw-01#");
        // Without a line break at the end, the last line waits for Enter.
        assert_eq!(next_line(&mut r, 2000), b"sh config");
        assert_eq!(r.view.paste_left(), 0);
    }

    #[test]
    fn pasted_lines_wait_for_the_shell() {
        const PROMPT: &[u8] = b"\x1b[?2004hme@host:~$ ";
        let mut r = Rig::new(false);
        r.view.shared.feed(b"\r\n");
        r.view.shared.feed(PROMPT);
        // Marking pasted text does not spare the question: the lines would run.
        r.view.paste("sudo pvs\ncat <<E\n\nE\nvi x\ndf -h /", true);
        assert!(r.sent().is_empty());
        let text = r.view.pending_paste.take().unwrap();
        r.view.paste(&text, false);
        assert_eq!(next_line(&mut r, 2000), b"\x1b[200~sudo pvs\x1b[201~\r");
        // The password is the user's to type, and the command may take its time.
        r.view.shared.feed(b"sudo pvs\r\n\x1b[?2004l\r[sudo] password for me: ");
        assert_eq!(next_line(&mut r, 700), b"");
        assert_eq!(r.view.paste_left(), 5);
        // The sign of a new prompt may arrive in two parts.
        r.view.shared.feed(b"\r\n  PV  VG\r\n\x1b[?20");
        r.view.shared.feed(b"04hme@host:~$ ");
        assert_eq!(next_line(&mut r, 2000), b"\x1b[200~cat <<E\x1b[201~\r");
        r.view.shared.feed(b"cat <<E\r\n\x1b[?2004l\r\x1b[?2004h> ");
        assert_eq!(next_line(&mut r, 2000), b"\r");
        // Some shells stay in the same input for the rest of a long command.
        r.view.shared.feed(b"\r\n> ");
        assert_eq!(next_line(&mut r, 2000), b"\x1b[200~E\x1b[201~\r");
        r.view.shared.feed(b"E\r\n\x1b[?2004l\r\r\n");
        r.view.shared.feed(PROMPT);
        assert_eq!(next_line(&mut r, 2000), b"\x1b[200~vi x\x1b[201~\r");
        // An editor marks pasted text too, but must not get the next command.
        r.view.shared.feed(b"vi x\r\n\x1b[?2004l\r\x1b[?1049h\x1b[?2004h~ $");
        assert_eq!(next_line(&mut r, 700), b"");
        r.view.shared.feed(b"\x1b[?2004l\x1b[?1049l");
        r.view.shared.feed(PROMPT);
        assert_eq!(next_line(&mut r, 2000), b"\x1b[200~df -h /\x1b[201~");
        assert_eq!(r.view.paste_left(), 0);
    }

    #[test]
    fn shells_that_do_not_mark_pasted_text_get_lines_one_by_one() {
        let mut r = Rig::new(false);
        r.view.shared.feed(b"\r\n[me@host ~]$ ");
        r.view.paste("lsblk\ndf\n", false);
        assert_eq!(next_line(&mut r, 2000), b"lsblk\r");
        r.view.shared.feed(b"lsblk\r\nsda  45%");
        assert_eq!(next_line(&mut r, 500), b"");
        r.view.shared.feed(b"\r\n[me@host ~]$ ");
        assert_eq!(next_line(&mut r, 2000), b"df\r");
    }

    #[test]
    fn one_line_and_editors_are_not_asked_about() {
        let mut r = Rig::new(false);
        r.view.shared.feed(b"\r\n\x1b[?2004hme@host:~$ ");
        r.view.paste("ls\n", true);
        assert_eq!(r.sent(), b"\x1b[200~ls\x1b[201~", "waits for Enter");
        r.view.shared.feed(b"\x1b[?1049h\r\n$ ");
        r.view.paste("a\nb", true);
        assert!(r.view.pending_paste.is_none());
        assert_eq!(r.sent(), b"\x1b[200~a\rb\x1b[201~");
    }

    #[test]
    fn pasted_text_and_answers_need_no_prompt() {
        let mut r = Rig::new(false);
        r.view.shared.feed(b"\r\nsw-01(config)#");
        r.view.paste("banner motd #\nKeep out\n#\nend\ncopy run start\n\nsh ver\nsh clock\n", false);
        assert_eq!(next_line(&mut r, 2000), b"banner motd #\r");
        r.view.shared.feed(b"banner motd #\r\nEnter TEXT message.  End with the character '#'.\r\n");
        assert_eq!(next_line(&mut r, 2000), b"Keep out\r");
        r.view.shared.feed(b"Keep out\r\n");
        assert_eq!(next_line(&mut r, 2000), b"#\r");
        r.view.shared.feed(b"#\r\nsw-01(config)#");
        assert_eq!(next_line(&mut r, 2000), b"end\r");
        r.view.shared.feed(b"end\r\nsw-01#");
        assert_eq!(next_line(&mut r, 2000), b"copy run start\r");
        r.view.shared.feed(b"copy run start\r\nDestination filename [startup-config]? ");
        assert_eq!(next_line(&mut r, 2000), b"\r");
        r.view.shared.feed(b"\r\nBuilding configuration...\r\n[OK]\r\nsw-01#");
        assert_eq!(next_line(&mut r, 2000), b"sh ver\r");
        // Paged output is the user's to go through, and Ctrl+C drops the rest.
        r.view.shared.feed(b"sh ver\r\nVersion 15.2\r\n --More-- ");
        assert_eq!(next_line(&mut r, 700), b"");
        r.view.send([0x03]);
        assert_eq!(r.sent(), [0x03]);
        r.view.shared.feed(b"\r\nsw-01#");
        assert_eq!(next_line(&mut r, 300), b"");
    }

    #[test]
    fn sessions_set_the_clipboard_only_when_allowed() {
        let osc = b"\x1b]52;c;aGVsbG8=\x07";
        let mut r = Rig::new(false);
        r.view.shared.feed(osc);
        assert_eq!(r.frame(vec![]), None);
        assert!(r.view.clipboard_was_refused());
        r.view.shared.feed(osc);
        assert!(!r.view.clipboard_was_refused(), "only told once");
        r.settings.remote_clipboard = true;
        apply_settings(&r.view.shared, &r.settings);
        r.view.shared.feed(osc);
        assert_eq!(r.frame(vec![]).as_deref(), Some("hello"));
    }

    #[test]
    fn the_rest_of_a_paste_does_not_run_on_another_host() {
        let mut r = Rig::new(false);
        r.view.shared.feed(b"\r\nme@inner:~$ ");
        r.view.paste("uptime\nreboot\nls\n", false);
        assert_eq!(next_line(&mut r, 2000), b"uptime\r");
        r.view.shared.feed(b"uptime\r\nConnection to inner closed.\r\nme@outer:~$ ");
        assert_eq!(next_line(&mut r, 700), b"");
        assert_eq!(r.view.paste_left(), 0);
        r.frame(vec![]);
        assert_eq!(r.view.pending_paste.take().as_deref(), Some("reboot\rls\r"));
        // A line that is meant to change the host is fine.
        r.view.paste("ssh inner\nls\n", false);
        assert_eq!(next_line(&mut r, 2000), b"ssh inner\r");
        r.view.shared.feed(b"ssh inner\r\nme@inner:~$ ");
        assert_eq!(next_line(&mut r, 2000), b"ls\r");
    }

    #[test]
    fn an_offer_is_only_accepted_after_it_was_on_screen() {
        let key = |pressed| Event::Key { key: Key::Enter, physical_key: None, pressed, repeat: false, modifiers: Modifiers::NONE };
        let enter = || vec![key(true), key(false)];
        let accepted = |r: &mut Rig| std::iter::from_fn(|| r.rx.try_recv().ok()).any(|i| matches!(i, Input::UseSavedPassword(7)));
        let mut r = Rig::new(false);
        r.view.request_focus = true;
        r.frame(vec![]);
        r.frame(vec![]);
        r.view.shared.set_offer(Some(Offer { id: 7, text: "Press Enter".into() }));
        // Pressed before the offer could be seen: neither accepted nor sent.
        r.frame(vec![key(true)]);
        assert!(r.sent().is_empty());
        std::thread::sleep(Duration::from_millis(550));
        r.frame(vec![key(true)]);
        assert!(!accepted(&mut r), "a key that is held down");
        r.frame(vec![key(false)]);
        r.frame(enter());
        assert!(!accepted(&mut r), "right after another key");
        std::thread::sleep(Duration::from_millis(550));
        r.frame(enter());
        assert!(accepted(&mut r));
        r.frame(enter());
        assert_eq!(r.sent(), b"\r", "back to normal");
    }

    #[test]
    fn output_cannot_ask_for_endless_work() {
        let mut r = Rig::new(false);
        let start = Instant::now();
        r.view.shared.feed(&b"x\x1b[65535b".repeat(2000));
        r.view.shared.feed(format!("\r\ne{}", "\u{301}".repeat(5000)).as_bytes());
        assert!(start.elapsed() < Duration::from_secs(10), "{:?}", start.elapsed());
        let g = r.view.shared.inner.lock();
        let most = g.term.grid().display_iter().filter_map(|c| c.zerowidth().map(<[char]>::len)).max();
        assert_eq!(most, Some(MAX_COMBINING));
        drop(g);
        // Questions whose answers nobody reads.
        r.view.shared.feed(&b"\x1b[6n".repeat(100_000));
        let waiting: usize = std::iter::from_fn(|| r.rx.try_recv().ok()).filter_map(|i| if let Input::Reply(r) = i { Some(r.bytes.len()) } else { None }).sum();
        assert!(waiting > 0 && waiting <= MAX_UNSENT);
        assert_eq!(r.view.shared.proxy.unsent.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn middle_click_pastes_marked_text() {
        let mut r = Rig::new(false);
        r.mark_line();
        for pressed in [true, false] {
            r.frame(vec![Event::PointerButton {
                pos: pos2(400.0, 12.0),
                button: PointerButton::Middle,
                pressed,
                modifiers: Modifiers::NONE,
            }]);
        }
        assert_eq!(r.sent(), b"hello world");
    }
}
