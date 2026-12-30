//! Small component kit drawn with egui primitives in the style of classic
//! Windows dialog controls: square push buttons, white fields, plain
//! checkboxes, flat toolbar buttons, tree lines and the window controls.

use crate::theme::{Rgb, Theme};
use egui::{Align, Align2, Color32, CornerRadius, FontFamily, FontId, Layout, Rect, Response, RichText, Sense, Stroke, Ui, Vec2};
use egui_material_icons::MaterialIcon;

pub const SEMIBOLD: &str = "ui-semibold";
/// Corner radius for buttons, fields, tabs and list rows (square, like Win32 controls).
pub const RADIUS: u8 = 0;

/// Colors for classic desktop controls, derived from a theme's palette so
/// every theme (light or dark) gets matching buttons, fields and scroll bars.
pub struct Classic {
    pub button: Color32,
    pub button_border: Color32,
    pub hover: Color32,
    pub pressed: Color32,
    pub selected: Color32,
    pub row_hover: Color32,
    pub field: Color32,
    pub field_border: Color32,
    pub frame: Color32,
    pub track: Color32,
    pub thumb: Color32,
    pub thumb_hover: Color32,
    pub thumb_active: Color32,
}

impl Classic {
    pub fn new(t: &Theme) -> Self {
        let u = &t.ui;
        let d = t.dark;
        Classic {
            button: u.surface_variant.c32(),
            button_border: u.outline.mix(u.text, if d { 0.12 } else { 0.15 }).c32(),
            // Hover and press only lighten / darken the control's own colour;
            // no accent tint, so buttons keep their look.
            hover: u.surface_variant.mix(crate::theme::Rgb(255, 255, 255), if d { 0.10 } else { 0.45 }).c32(),
            pressed: u.surface_variant.mix(crate::theme::Rgb(0, 0, 0), if d { 0.18 } else { 0.08 }).c32(),
            selected: u.background.mix(u.primary, if d { 0.40 } else { 0.20 }).c32(),
            row_hover: u.background.mix(u.primary, if d { 0.18 } else { 0.09 }).c32(),
            // Dark themes sink fields below the panel colour so they stand out.
            field: if d { u.background.mix(crate::theme::Rgb(0, 0, 0), 0.3).c32() } else { u.background.c32() },
            field_border: u.outline.mix(u.text, if d { 0.25 } else { 0.35 }).c32(),
            frame: u.outline.mix(u.text, 0.20).c32(),
            track: if d { u.background.c32() } else { u.surface.c32() },
            thumb: u.surface_variant.mix(u.text, if d { 0.16 } else { 0.09 }).c32(),
            thumb_hover: u.surface_variant.mix(u.text, if d { 0.30 } else { 0.28 }).c32(),
            thumb_active: u.surface_variant.mix(u.text, if d { 0.42 } else { 0.42 }).c32(),
        }
    }
}
/// Classic yellow folder icon color.
pub const FOLDER_COLOR: Color32 = Color32::from_rgb(0xd9, 0xa5, 0x3c);

pub fn semibold(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name(SEMIBOLD.into()))
}

/// Container color for selected / tonal elements (Material "secondary container").
pub fn container(t: &Theme) -> Color32 {
    t.ui.surface.mix(t.ui.primary, if t.dark { 0.22 } else { 0.16 }).c32()
}

/// A translucent "state layer" used for hover / press feedback.
pub fn state_layer(t: &Theme, resp: &Response) -> Color32 {
    let a = if resp.is_pointer_button_down_on() {
        0.14
    } else if resp.hovered() {
        0.08
    } else {
        0.0
    };
    t.ui.text.c32().gamma_multiply(a)
}

#[derive(Clone, Copy, PartialEq)]
pub enum Kind {
    Filled,
    Tonal,
    Text,
    Danger,
}

/// The middle of `rect` as it appears on the screen. Its edges are rounded to whole pixels when it is
/// drawn; text centered on the exact middle would be rounded on its own and end up a pixel off.
pub fn middle(p: &egui::Painter, rect: Rect) -> f32 {
    use egui::emath::GuiRounding as _;
    rect.round_to_pixels(p.pixels_per_point()).center().y
}

/// Top edge for a one-line galley so its capital letters are centered on
/// `center_y`, on whole pixels. Centering the whole line box puts Segoe UI text too low, because
/// the box has more room below the baseline than above the cap height.
/// For text in a box, `center_y` is its [`middle`].
pub fn text_top(galley: &egui::Galley, center_y: f32, size: f32) -> f32 {
    let baseline = baseline(galley).unwrap_or(galley.size().y * 0.78);
    let px = galley.pixels_per_point;
    // The rows of pixels a capital takes. If they cannot be in the middle exactly, rather a bit
    // higher: the top row is often only partly covered.
    let mono = galley.job.sections.first().is_some_and(|s| s.format.font_id.family == FontFamily::Monospace);
    let rows = (size * if mono { 0.73 } else { 0.70 } * px - 0.1).ceil();
    (center_y * px + rows / 2.0 - 0.51).ceil() / px - (baseline * px).round() / px
}

/// The baseline of the first line of `g`, from its top. An empty text has none.
fn baseline(g: &egui::Galley) -> Option<f32> {
    let row = g.rows.first()?;
    Some(row.pos.y + row.row.glyphs.first()?.pos.y)
}

/// Center the text of a widget of the library, which draws box and text itself: `add` adds it and
/// returns its place. Its text, and the cursor in it, are moved after they were painted, to where
/// [`text_top`] puts text in the box around it. Only for widgets with one line of text.
fn level<R>(ui: &mut Ui, around: Option<Rect>, add: impl FnOnce(&mut Ui) -> (Rect, R)) -> R {
    use egui::Shape;
    let (ctx, layer) = (ui.ctx().clone(), ui.layer_id());
    let start = ctx.graphics_mut(|g| g.entry(layer).next_idx().0);
    let (place, result) = add(ui);
    let mut boxes = vec![];
    let mut texts = vec![];
    ctx.graphics_mut(|g| {
        for (i, s) in g.entry(layer).all_entries().enumerate().skip(start) {
            match &s.shape {
                Shape::Rect(r) => boxes.push(r.rect),
                Shape::Text(t) if t.galley.rows.len() == 1 => {
                    let at = t.galley.rect.translate(t.pos.to_vec2());
                    let inside = boxes.iter().rev().find(|b| b.y_range().contains(at.center().y) && b.x_range().intersects(at.x_range()));
                    texts.push((i, t.clone(), around.or(inside.copied()).unwrap_or(place)));
                }
                _ => {}
            }
        }
    });
    let p = ui.painter();
    let px = p.pixels_per_point();
    for (i, t, inside) in texts {
        let Some(font) = t.galley.job.sections.first().map(|s| s.format.font_id.clone()) else { continue };
        let size = font.size;
        let sample = p.layout_no_wrap("N".into(), font, Color32::PLACEHOLDER);
        let Some(sample_line) = baseline(&sample) else { continue };
        let top = text_top(&sample, middle(p, inside), size) + sample_line - baseline(&t.galley).unwrap_or(sample_line);
        let moved = top - (t.pos.y * px).round() / px;
        ctx.graphics_mut(|g| {
            let list = g.entry(layer);
            list.mutate_shape(egui::layers::ShapeIdx(i), |s| if let Shape::Text(t) = &mut s.shape { t.pos.y = top });
            for j in i + 1..list.next_idx().0 {
                list.mutate_shape(egui::layers::ShapeIdx(j), |s| {
                    if let Shape::LineSegment { points, .. } = &mut s.shape && points.iter().all(|p| inside.expand(2.0).contains(*p)) {
                        points.iter_mut().for_each(|p| p.y += moved);
                    }
                });
            }
        });
    }
    result
}

/// A widget of the library with one line of text, like a number field, with its text centered.
pub struct Level<W>(pub W);

impl<W: egui::Widget> egui::Widget for Level<W> {
    fn ui(self, ui: &mut Ui) -> Response {
        level(ui, None, |ui| {
            let r = ui.add(self.0);
            (r.rect, r)
        })
    }
}

/// A title in the menu bar that opens a menu.
pub fn menu_title(ui: &mut Ui, text: &str, add: impl FnOnce(&mut Ui)) {
    level(ui, None, |ui| (ui.menu_button(text, add).response.rect, ()));
}

/// A keyboard shortcut in a box, and next to it what it does.
pub fn shortcut(ui: &mut Ui, t: &Theme, keys: &str, what: &str) {
    let mut cell = |text: &str, font: FontId, color, pad: f32| {
        let w = ui.painter().layout_no_wrap(text.to_string(), font.clone(), color).size().x;
        let (rect, r) = ui.allocate_exact_size(Vec2::new((w + 2.0 * pad).ceil(), 23.0), Sense::hover());
        r.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Label, true, text));
        let p = ui.painter();
        if pad > 0.0 {
            p.rect(rect, CornerRadius::same(RADIUS), t.ui.surface_variant.c32(), Stroke::new(1.0, t.ui.outline.c32()), egui::StrokeKind::Inside);
        }
        paint_text(p, egui::pos2(rect.left() + pad, middle(p, rect)), Align2::LEFT_CENTER, text, font, color);
    };
    cell(keys, FontId::monospace(11.5), t.ui.text.c32(), 7.0);
    cell(what, FontId::proportional(12.5), t.ui.text_muted.c32(), 0.0);
}

/// Paint an icon around `center`. Centering its line of text puts it too low.
/// For an icon in a box, `center.y` is its [`middle`].
pub fn paint_icon(p: &egui::Painter, center: egui::Pos2, icon: MaterialIcon, size: f32, color: Color32) {
    let g = p.layout_no_wrap(icon.codepoint.to_string(), FontId::new(size, icon.font_family()), color);
    p.galley(egui::pos2(center.x - g.size().x / 2.0, icon_top(&g, center.y)), g, color);
}

/// Top edge for an icon so that what can be seen of it is centered on `center_y`.
fn icon_top(icon: &egui::Galley, center_y: f32) -> f32 {
    let seen = if icon.mesh_bounds.is_positive() { icon.mesh_bounds } else { icon.rect };
    let px = icon.pixels_per_point;
    ((center_y - seen.height() / 2.0) * px).round() / px - seen.top()
}

/// Paint one line of text like `Painter::text`, but vertically centered on the
/// cap height when `align` is centered vertically (see [`text_top`]).
pub fn paint_text(p: &egui::Painter, pos: egui::Pos2, align: Align2, text: impl ToString, font: FontId, color: Color32) -> egui::Rect {
    let size = font.size;
    let galley = p.layout_no_wrap(text.to_string(), font, color);
    let w = galley.size().x;
    let x = match align.x() {
        egui::Align::Min => pos.x,
        egui::Align::Center => pos.x - w / 2.0,
        egui::Align::Max => pos.x - w,
    };
    let y = match align.y() {
        egui::Align::Min => pos.y,
        egui::Align::Center => text_top(&galley, pos.y, size),
        egui::Align::Max => pos.y - galley.size().y,
    };
    let rect = egui::Rect::from_min_size(egui::pos2(x, y), galley.size());
    p.galley(rect.min, galley, color);
    rect
}

/// Shorten `text` with a trailing ellipsis so it fits in `max_w` points.
pub fn elide(p: &egui::Painter, text: &str, font: &FontId, max_w: f32) -> String {
    let width = |s: &str| p.layout_no_wrap(s.to_string(), font.clone(), Color32::WHITE).size().x;
    if width(text) <= max_w {
        return text.to_string();
    }
    let chars: Vec<char> = text.chars().collect();
    let (mut lo, mut hi) = (0usize, chars.len());
    while lo < hi {
        let mid = (lo + hi + 1) / 2;
        let candidate: String = chars[..mid].iter().collect::<String>() + "\u{2026}";
        if width(&candidate) <= max_w { lo = mid } else { hi = mid - 1 }
    }
    if lo == 0 { String::new() } else { chars[..lo].iter().collect::<String>().trim_end().to_string() + "\u{2026}" }
}

/// Segmented control: a row of joined, bordered options; one is selected.
/// Returns true when the selection changed.
pub fn segmented<T: PartialEq + Clone>(ui: &mut Ui, value: &mut T, options: &[(T, &str)]) -> bool {
    let font = FontId::proportional(13.0);
    let h = ui.spacing().interact_size.y;
    let widths: Vec<f32> = options
        .iter()
        .map(|(_, l)| (ui.painter().layout_no_wrap(l.to_string(), font.clone(), Color32::WHITE).size().x + 24.0).max(44.0))
        .collect();
    let (rect, _) = ui.allocate_exact_size(Vec2::new(widths.iter().sum(), h), Sense::hover());
    let v = ui.visuals().clone();
    let border = v.widgets.inactive.bg_stroke.color;
    let n = options.len();
    let mut changed = false;
    let mut x = rect.left();
    for (i, ((opt, label), w)) in options.iter().zip(&widths).enumerate() {
        let r = egui::Rect::from_min_size(egui::pos2(x, rect.top()), Vec2::new(*w, h));
        x += w;
        let resp = ui.interact(r, ui.scope_id().with(("segmented", i, *label)), Sense::click());
        let sel = *value == *opt;
        let first = if i == 0 { RADIUS } else { 0 };
        let last = if i + 1 == n { RADIUS } else { 0 };
        let radius = CornerRadius { nw: first, sw: first, ne: last, se: last };
        let fill = if sel {
            v.selection.bg_fill
        } else if resp.hovered() {
            v.widgets.hovered.weak_bg_fill
        } else {
            v.widgets.inactive.weak_bg_fill
        };
        let p = ui.painter();
        p.rect_filled(r, radius, fill);
        if i > 0 {
            p.vline(r.left(), r.y_range(), Stroke::new(1.0, border));
        }
        let color = if sel { v.strong_text_color() } else { v.text_color() };
        paint_text(p, egui::pos2(r.center().x, middle(p, rect)), Align2::CENTER_CENTER, *label, font.clone(), color);
        if resp.clicked() && !sel {
            *value = opt.clone();
            changed = true;
        }
    }
    ui.painter().rect_stroke(rect, CornerRadius::same(RADIUS), Stroke::new(1.0, border), egui::StrokeKind::Inside);
    changed
}

/// Grid label that lines up with the text inside a single-line field next to it.
pub fn field_label(ui: &mut Ui, text: &str) {
    ui.with_layout(egui::Layout::top_down(egui::Align::Min), |ui| {
        let row = ui.text_style_height(&egui::TextStyle::Body);
        let field = ui.spacing().interact_size.y;
        // Centre on the field, then nudge up so the cap height (not the line box) is centred.
        ui.add_space(((field - row) / 2.0 - row * 0.05).max(0.0));
        ui.label(text);
    });
}

/// A value that differs on every launch. Mixed into the ids of floating windows,
/// so egui's persisted memory does not reopen them at last run's position.
pub fn run_nonce() -> u64 {
    static NONCE: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *NONCE.get_or_init(|| std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos() as u64).unwrap_or(0))
}

/// Paint an icon and a text in the middle of a button. An icon rarely fills its square, a plus sign
/// only about half of it, so what can be seen is centered and not the squares.
fn paint_icon_and_text(p: &egui::Painter, rect: Rect, icon: MaterialIcon, icon_size: f32, text: std::sync::Arc<egui::Galley>, text_size: f32, color: Color32) {
    const GAP: f32 = 7.0;
    let icon = p.layout_no_wrap(icon.codepoint.to_string(), FontId::new(icon_size, icon.font_family()), color);
    let seen = |g: &egui::Galley| if g.mesh_bounds.is_positive() { g.mesh_bounds.x_range() } else { g.rect.x_range() };
    let (i, t) = (seen(&icon), seen(&text));
    let left = rect.center().x - (i.span() + GAP + t.span()) / 2.0;
    let y = middle(p, rect);
    let top = text_top(&text, y, text_size);
    p.galley(egui::pos2(left - i.min, icon_top(&icon, y)), icon, color);
    p.galley(egui::pos2(left + i.span() + GAP - t.min, top), text, color);
}

/// Classic push button: 23 px high, as wide as its text needs, square, 1 px
/// border. All kinds look the same, except that `Danger` has red text.
pub fn button(ui: &mut Ui, t: &Theme, kind: Kind, icon: Option<MaterialIcon>, text: &str) -> Response {
    let font = FontId::proportional(12.0);
    let u = &t.ui;
    let c = Classic::new(t);
    let fg = if kind == Kind::Danger { u.error.c32() } else { u.text.c32() };
    let galley = ui.painter().layout_no_wrap(text.to_string(), font, fg);
    let icon_w = if icon.is_some() { 20.0 } else { 0.0 };
    let w = (galley.size().x + icon_w + 24.0).ceil();
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(w, 23.0), Sense::click());
    if ui.is_rect_visible(rect) {
        let p = ui.painter();
        let down = resp.is_pointer_button_down_on();
        let fill = if down { c.pressed } else if resp.hovered() { c.hover } else { c.button };
        p.rect_filled(rect, 0.0, fill);
        // Keyboard focus shows as a brighter border.
        let border = if resp.has_focus() { u.text_muted.c32() } else { c.button_border };
        p.rect_stroke(rect, 0.0, Stroke::new(1.0, border), egui::StrokeKind::Inside);
        if let Some(i) = icon {
            paint_icon_and_text(p, rect, i, 14.0, galley, 12.0, fg);
        } else {
            let x = rect.center().x - galley.size().x / 2.0;
            p.galley(egui::pos2(x, text_top(&galley, middle(p, rect), 12.0)), galley, fg);
        }
    }
    resp
}

/// Full-width message bar with buttons on the right and an optional second line.
#[allow(clippy::too_many_arguments)]
pub fn banner(ui: &mut Ui, t: &Theme, id: impl std::hash::Hash + std::fmt::Debug, color: Color32, icon: MaterialIcon, text: &str, hint: &str, add: &mut dyn FnMut(&mut Ui)) {
    let u = &t.ui;
    egui::Panel::top(egui::Id::unique(id))
        .exact_size(if hint.is_empty() { 36.0 } else { 50.0 })
        .show_separator_line(false)
        .frame(egui::Frame::new().fill(u.surface.mix(Rgb(color.r(), color.g(), color.b()), 0.14).c32()).inner_margin(egui::Margin::symmetric(10, 0)))
        .show(ui, |ui| {
            ui.horizontal_centered(|ui| {
                ui.label(icon.rich_text().size(17.0).color(color));
                // Button first, so long text is cut off instead of pushing it out.
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    add(ui);
                    ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                        ui.vertical(|ui| {
                            ui.spacing_mut().item_spacing.y = 1.0;
                            let lines = if hint.is_empty() { 1.0 } else { 2.0 };
                            let h = ui.text_style_height(&egui::TextStyle::Body) * lines + (lines - 1.0);
                            ui.add_space(((ui.available_height() - h) / 2.0).max(0.0));
                            ui.add(egui::Label::new(RichText::new(text).color(u.text.c32())).truncate());
                            if !hint.is_empty() {
                                ui.add(egui::Label::new(RichText::new(hint).color(u.text_muted.c32())).truncate());
                            }
                        });
                    });
                });
            });
        });
}

/// Push button with an icon before its text, for use with `ui.add`; [`push`] makes one without
/// icon. Looks like a normal button, but centers icon and text separately and on whole pixels.
pub struct IconButton {
    icon: Option<MaterialIcon>,
    text: String,
    color: Option<Color32>,
    selected: Option<(Color32, Stroke)>,
    small: bool,
    /// An item in a menu or list: as wide as the menu, with its text on the left.
    item: bool,
    /// Keep the room of an icon also without one, to line up with the items that have one.
    indent: bool,
    keys: String,
    min_width: f32,
}

/// A push button with only text, for use with `ui.add`.
pub fn push(text: impl Into<String>) -> IconButton {
    IconButton { icon: None, text: text.into(), color: None, selected: None, small: false, item: false, indent: false, keys: String::new(), min_width: 0.0 }
}

/// An item with only text in a menu or list, for use with `ui.add`.
pub fn text_item(text: impl Into<String>) -> IconButton {
    IconButton { item: true, ..push(text) }
}

/// An item with an icon in a menu, for use with `ui.add`.
pub fn menu_item(icon: MaterialIcon, text: impl Into<String>) -> IconButton {
    IconButton { icon: Some(icon), ..text_item(text) }
}

/// A menu item that opens another menu.
pub fn submenu(ui: &mut Ui, icon: MaterialIcon, text: &str, add: impl FnOnce(&mut Ui)) {
    use egui::containers::menu::{MenuState, SubMenu, SubMenuButton};
    let id = SubMenu::id_from_widget_id(ui.next_auto_id());
    let mut item = menu_item(icon, text);
    // Room for the arrow.
    item.min_width = ui.painter().layout_no_wrap(text.to_string(), egui::TextStyle::Button.resolve(ui.style()), Color32::PLACEHOLDER).size().x + 70.0;
    if MenuState::from_ui(ui, |state, _| state.open_item == Some(id)) {
        let open = ui.visuals().widgets.open;
        item = item.selected(open.weak_bg_fill, open.bg_stroke);
    }
    let r = ui.add(item);
    let y = middle(ui.painter(), r.rect);
    let arrow = Rect::from_center_size(egui::pos2(r.rect.right() - 12.0, y), Vec2::splat(ui.spacing().icon_width));
    ui.painter().add(SubMenuButton::arrow_shape(arrow, ui.style().interact(&r).text_color()));
    SubMenu::new().show(ui, &r, add);
}

/// Like `selectable_value`: an item that sets `value` when clicked.
pub fn choice<T: PartialEq>(ui: &mut Ui, value: &mut T, this: T, text: impl Into<String>) {
    let mut item = text_item(text);
    if *value == this {
        let s = ui.visuals().selection;
        item = item.selected(s.bg_fill, Stroke::NONE).color(s.stroke.color);
    }
    if ui.add(item).clicked() {
        *value = this;
    }
}

/// A drop-down list that shows `text` while it is closed.
pub fn combo(ui: &mut Ui, id: &str, text: &str, width: Option<f32>, add: impl FnOnce(&mut Ui)) {
    let mut c = egui::ComboBox::from_id_salt(id).selected_text(text);
    if let Some(w) = width {
        c = c.width(w);
    }
    level(ui, None, |ui| {
        let r = c.show_ui(ui, |ui| {
            mark_hovered(ui.style_mut());
            add(ui);
        });
        (r.response.rect, ())
    });
}

impl IconButton {
    pub fn new(icon: MaterialIcon, text: impl Into<String>) -> Self {
        Self { icon: Some(icon), ..push(text) }
    }

    /// Show it as the chosen one of several, with this fill and border.
    pub fn selected(mut self, fill: Color32, border: Stroke) -> Self {
        self.selected = Some((fill, border));
        self
    }

    /// Keep the room of an icon, to line up with items that have one.
    pub fn indent(mut self) -> Self {
        self.indent = true;
        self
    }

    /// The keyboard shortcut of a menu item, shown on the right.
    pub fn keys(mut self, keys: &str) -> Self {
        self.keys = keys.into();
        self
    }

    pub fn min_width(mut self, width: f32) -> Self {
        self.min_width = width;
        self
    }

    /// As high as a line of text.
    pub fn small(mut self) -> Self {
        self.small = true;
        self
    }

    pub fn color(mut self, color: Color32) -> Self {
        self.color = Some(color);
        self
    }
}

impl egui::Widget for IconButton {
    fn ui(self, ui: &mut Ui) -> Response {
        let font = egui::TextStyle::Button.resolve(ui.style());
        let (size, pad) = (font.size, ui.spacing().button_padding);
        let keys = (!self.keys.is_empty()).then(|| ui.painter().layout_no_wrap(self.keys.clone(), font.clone(), ui.visuals().weak_text_color()));
        let keys_w = keys.as_ref().map_or(0.0, |k| k.size().x + 24.0);
        let galley = ui.painter().layout_no_wrap(self.text.clone(), font, Color32::PLACEHOLDER);
        let icon_size = (size * 1.15).round();
        let icon_w = if self.icon.is_some() || self.indent { icon_size + 6.0 } else { 0.0 };
        let h = if self.small { galley.size().y } else { (galley.size().y + pad.y * 2.0).max(ui.spacing().interact_size.y) };
        let want = Vec2::new((icon_w + galley.size().x + keys_w + pad.x * 2.0).ceil().max(self.min_width), h);
        let (rect, resp) = if self.item { ui.allocate_at_least(want, Sense::click()) } else { ui.allocate_exact_size(want, Sense::click()) };
        resp.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, ui.is_enabled(), &self.text));
        if ui.is_rect_visible(rect) {
            let v = *ui.style().interact(&resp);
            let fg = self.color.unwrap_or(v.text_color());
            let p = ui.painter();
            let look = (v.weak_bg_fill, v.bg_stroke);
            let (fill, border) = match self.selected {
                Some(s) => s,
                None if self.item && !resp.hovered() && !resp.has_focus() => (Color32::TRANSPARENT, Stroke::NONE),
                None => look,
            };
            p.rect(rect, v.corner_radius, fill, border, egui::StrokeKind::Inside);
            if self.item {
                let (y, left) = (middle(p, rect), rect.left() + pad.x);
                if let Some(icon) = self.icon {
                    paint_icon(p, egui::pos2(left + icon_size / 2.0, y), icon, icon_size, fg);
                }
                let top = text_top(&galley, y, size);
                p.galley(egui::pos2(left + icon_w, top), galley, fg);
                if let Some(keys) = keys {
                    let weak = ui.visuals().weak_text_color();
                    p.galley(egui::pos2(rect.right() - pad.x - keys.size().x, text_top(&keys, y, size)), keys, weak);
                }
            } else if let Some(icon) = self.icon {
                paint_icon_and_text(p, rect, icon, icon_size, galley, size, fg);
            } else {
                let x = rect.center().x - galley.size().x / 2.0;
                p.galley(egui::pos2(x, text_top(&galley, middle(p, rect), size)), galley, fg);
            }
        }
        resp
    }
}

/// Classic checkbox: a 13 px white box with a dark border and a check mark.
pub fn checkbox(ui: &mut Ui, checked: &mut bool, text: impl ToString) -> Response {
    let mut r = check_like(ui, text.to_string(), *checked, false);
    if r.clicked() {
        *checked = !*checked;
        r.mark_changed();
    }
    r
}

/// Classic radio button; selects `value` when clicked.
pub fn radio_value<T: PartialEq>(ui: &mut Ui, current: &mut T, value: T, text: impl ToString) -> Response {
    let on = *current == value;
    let mut r = check_like(ui, text.to_string(), on, true);
    if r.clicked() && !on {
        *current = value;
        r.mark_changed();
    }
    r
}

fn check_like(ui: &mut Ui, text: String, on: bool, round: bool) -> Response {
    let font = FontId::proportional(12.0);
    let v = ui.visuals().clone();
    let galley = (!text.is_empty()).then(|| ui.painter().layout_no_wrap(text, font, v.text_color()));
    let box_size = 13.0;
    let text_w = galley.as_ref().map_or(0.0, |g| g.size().x + 6.0);
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(box_size + text_w, ui.spacing().interact_size.y), Sense::click());
    if ui.is_rect_visible(rect) {
        let p = ui.painter();
        let b = Rect::from_min_size(egui::pos2(rect.left(), (rect.center().y - box_size / 2.0).round()), Vec2::splat(box_size));
        let field = v.text_edit_bg_color();
        let fill = if resp.is_pointer_button_down_on() { v.widgets.active.weak_bg_fill } else if resp.hovered() { field.lerp_to_gamma(v.widgets.hovered.weak_bg_fill, 0.5) } else { field };
        let rest = v.widgets.inactive.bg_stroke.color.lerp_to_gamma(v.text_color(), 0.45);
        let border = if resp.has_focus() { v.selection.stroke.color } else if resp.hovered() { rest.lerp_to_gamma(v.text_color(), 0.4) } else { rest };
        let mark = v.text_color();
        if round {
            p.circle(b.center(), box_size / 2.0 - 0.5, fill, Stroke::new(1.0, border));
            if on {
                p.circle_filled(b.center(), 3.0, mark);
            }
        } else {
            p.rect(b, 0.0, fill, Stroke::new(1.0, border), egui::StrokeKind::Inside);
            if on {
                let i = b.shrink(3.0);
                p.add(egui::Shape::line(
                    vec![egui::pos2(i.left(), i.center().y), egui::pos2(i.left() + i.width() * 0.38, i.bottom() - 0.5), egui::pos2(i.right(), i.top() + 0.5)],
                    Stroke::new(1.6, mark),
                ));
            }
        }
        if let Some(g) = galley {
            p.galley(egui::pos2(b.right() + 6.0, text_top(&g, middle(p, b), 12.0)), g, v.text_color());
        }
    }
    resp
}

pub fn filled(ui: &mut Ui, t: &Theme, icon: Option<MaterialIcon>, text: &str) -> Response {
    button(ui, t, Kind::Filled, icon, text)
}

pub fn tonal(ui: &mut Ui, t: &Theme, icon: Option<MaterialIcon>, text: &str) -> Response {
    button(ui, t, Kind::Tonal, icon, text)
}

pub fn text_button(ui: &mut Ui, t: &Theme, icon: Option<MaterialIcon>, text: &str) -> Response {
    button(ui, t, Kind::Text, icon, text)
}

pub fn icon_button_sized(ui: &mut Ui, t: &Theme, icon: MaterialIcon, tip: &str, size: f32, selected: bool) -> Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(size), Sense::click());
    if ui.is_rect_visible(rect) {
        icon_highlight(ui.painter(), t, rect, &resp);
        let color = if selected { t.ui.primary.c32() } else { t.ui.text.c32() };
        paint_icon(ui.painter(), egui::pos2(rect.center().x, middle(ui.painter(), rect)), icon, size * 0.55, color);
    }
    if tip.is_empty() { resp } else { resp.on_hover_text(tip) }
}

/// Hover / press background of a flat icon button: the same neutral highlight
/// push buttons get. Call before drawing the icon. On light themes that shade
/// would vanish against the panel, so they use the button face instead.
pub fn icon_highlight(p: &egui::Painter, t: &Theme, rect: Rect, resp: &Response) {
    let c = Classic::new(t);
    let (hover, pressed) = if t.dark { (c.hover, c.button) } else { (c.button, c.pressed) };
    if resp.is_pointer_button_down_on() {
        p.rect_filled(rect, 0.0, pressed);
    } else if resp.hovered() {
        p.rect_filled(rect, 0.0, hover);
    }
}

/// Single-line text field with its text vertically centred in the box
/// (egui puts it at the top by default, which looks too high).
pub fn line_edit(text: &mut dyn egui::TextBuffer) -> LineEdit<'_> {
    LineEdit(egui::TextEdit::singleline(text).align(Align2::LEFT_CENTER).margin(egui::Margin::symmetric(6, 2)))
}

/// A text field with one line, for use with `ui.add`; see [`line_edit`].
pub struct LineEdit<'a>(egui::TextEdit<'a>);

impl LineEdit<'_> {
    pub fn hint_text(self, hint: impl egui::IntoAtoms<'static>) -> Self {
        Self(self.0.hint_text(hint))
    }

    pub fn desired_width(self, width: f32) -> Self {
        Self(self.0.desired_width(width))
    }

    pub fn password(self, hide: bool) -> Self {
        Self(self.0.password(hide))
    }

    pub fn font(self, font: impl Into<egui::FontSelection>) -> Self {
        Self(self.0.font(font))
    }

    pub fn char_limit(self, limit: usize) -> Self {
        Self(self.0.char_limit(limit))
    }

    pub fn id(self, id: egui::Id) -> Self {
        Self(self.0.id(id))
    }

    pub fn id_salt(self, salt: impl std::hash::Hash + std::fmt::Debug) -> Self {
        Self(self.0.id_salt(salt))
    }
}

impl egui::Widget for LineEdit<'_> {
    fn ui(self, ui: &mut Ui) -> Response {
        self.show(ui).response.response
    }
}

/// A text field of one or more lines.
pub trait Edit {
    fn show(self, ui: &mut Ui) -> egui::text_edit::TextEditOutput;
}

impl Edit for LineEdit<'_> {
    fn show(self, ui: &mut Ui) -> egui::text_edit::TextEditOutput {
        level(ui, None, |ui| {
            let out = self.0.show(ui);
            (out.response.response.rect, out)
        })
    }
}

impl Edit for egui::TextEdit<'_> {
    fn show(self, ui: &mut Ui) -> egui::text_edit::TextEditOutput {
        egui::TextEdit::show(self, ui)
    }
}

/// A text field for secrets, for use with `ui.add`. Fields normally remember what
/// was typed for Ctrl+Z, even after the text was cleared, so a password could be
/// brought back later. This one forgets right away.
pub struct Secret<E>(pub E);

impl<E: Edit> egui::Widget for Secret<E> {
    fn ui(self, ui: &mut Ui) -> Response {
        let mut out = self.0.show(ui);
        let response = out.response.response;
        out.state.clear_undoer();
        out.state.store(ui.ctx(), response.id);
        response
    }
}

/// Classic white input field with a 1 px border and a small leading icon.
/// Returns the TextEdit response.
pub fn search_field(ui: &mut Ui, t: &Theme, text: &mut String, hint: &str, icon: MaterialIcon, width: f32) -> Response {
    let height = 22.0;
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, height), Sense::hover());
    let id = ui.make_persistent_id(("search_field", hint));
    let focused = ui.memory(|m| m.has_focus(id));
    let p = ui.painter();
    p.rect_filled(rect, CornerRadius::same(RADIUS), Classic::new(t).field);
    let border = if focused { t.ui.primary.c32() } else { Classic::new(t).field_border };
    p.rect_stroke(rect, CornerRadius::same(RADIUS), Stroke::new(1.0, border), egui::StrokeKind::Inside);
    paint_icon(p, egui::pos2(rect.right() - 11.0, middle(p, rect)), icon, 14.0, t.ui.text_muted.c32());
    let inner = Rect::from_min_max(egui::pos2(rect.left() + 5.0, rect.top()), egui::pos2(rect.right() - 22.0, rect.bottom()));
    let mut child = ui.new_child(egui::UiBuilder::new().max_rect(inner).layout(egui::Layout::left_to_right(egui::Align::Center)));
    let edit = egui::TextEdit::singleline(text)
        .id(id)
        .frame(egui::Frame::NONE)
        .hint_text(egui::RichText::new(hint).color(t.ui.text_muted.c32()))
        .desired_width(inner.width())
        .align(egui::Align2::LEFT_CENTER)
        .margin(egui::Margin::ZERO);
    level(&mut child, Some(rect), |ui| (rect, ui.add(edit)))
}

#[derive(Clone, Copy, PartialEq)]
pub enum WindowButton {
    Minimize,
    Maximize,
    Restore,
    Close,
}

/// Caption buttons for the custom title bar (46 x height, flat).
pub fn window_button(ui: &mut Ui, t: &Theme, which: WindowButton, height: f32) -> Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(46.0, height), Sense::click());
    let p = ui.painter();
    let hovered = resp.hovered();
    let close = which == WindowButton::Close;
    if hovered {
        let fill = if close { t.ui.error.c32() } else { t.ui.text.c32().gamma_multiply(if resp.is_pointer_button_down_on() { 0.14 } else { 0.08 }) };
        p.rect_filled(rect, 0.0, fill);
    }
    let color = if hovered && close { t.ui.on_primary.c32() } else { t.ui.text.c32() };
    let s = Stroke::new(1.0, color);
    let c = rect.center();
    let h = 5.0;
    match which {
        WindowButton::Minimize => {
            p.line_segment([egui::pos2(c.x - h, c.y), egui::pos2(c.x + h, c.y)], s);
        }
        WindowButton::Maximize => {
            p.rect_stroke(Rect::from_center_size(c, Vec2::splat(h * 2.0)), 1.5, s, egui::StrokeKind::Middle);
        }
        WindowButton::Restore => {
            let r = Rect::from_center_size(c + Vec2::new(-1.5, 1.5), Vec2::splat(h * 1.7));
            p.rect_stroke(r, 1.5, s, egui::StrokeKind::Middle);
            p.line_segment([egui::pos2(r.left() + 3.0, r.top() - 3.0), egui::pos2(r.right() + 3.0, r.top() - 3.0)], s);
            p.line_segment([egui::pos2(r.right() + 3.0, r.top() - 3.0), egui::pos2(r.right() + 3.0, r.bottom() - 3.0)], s);
        }
        WindowButton::Close => {
            p.line_segment([c + Vec2::new(-h, -h), c + Vec2::new(h, h)], s);
            p.line_segment([c + Vec2::new(-h, h), c + Vec2::new(h, -h)], s);
        }
    }
    resp
}

/// Load the platform's UI font (Segoe UI on Windows, Roboto/Inter/Noto/Cantarell elsewhere)
/// into `fd` as the primary proportional font plus a semibold family.
pub fn install_ui_fonts(fd: &mut egui::FontDefinitions) {
    let candidates: &[(&str, &str)] = if cfg!(windows) {
        &[("C:\\Windows\\Fonts\\segoeui.ttf", "C:\\Windows\\Fonts\\seguisb.ttf")]
    } else if cfg!(target_os = "macos") {
        &[("/System/Library/Fonts/SFNS.ttf", "/System/Library/Fonts/SFNS.ttf")]
    } else {
        &[
            ("/usr/share/fonts/truetype/roboto/unhinted/RobotoTTF/Roboto-Regular.ttf", "/usr/share/fonts/truetype/roboto/unhinted/RobotoTTF/Roboto-Medium.ttf"),
            ("/usr/share/fonts/TTF/Roboto-Regular.ttf", "/usr/share/fonts/TTF/Roboto-Medium.ttf"),
            ("/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf", "/usr/share/fonts/truetype/noto/NotoSans-SemiBold.ttf"),
            ("/usr/share/fonts/noto/NotoSans-Regular.ttf", "/usr/share/fonts/noto/NotoSans-SemiBold.ttf"),
        ]
    };
    let mut semibold_set = false;
    for (regular, bold) in candidates {
        if let Ok(bytes) = std::fs::read(regular) {
            fd.font_data.insert("ui-regular".into(), std::sync::Arc::new(egui::FontData::from_owned(bytes)));
            fd.families.entry(FontFamily::Proportional).or_default().insert(0, "ui-regular".into());
            if let Ok(b) = std::fs::read(bold) {
                fd.font_data.insert("ui-semibold".into(), std::sync::Arc::new(egui::FontData::from_owned(b)));
                let mut fam = vec!["ui-semibold".to_string()];
                fam.extend(fd.families.get(&FontFamily::Proportional).cloned().unwrap_or_default());
                fd.families.insert(FontFamily::Name(SEMIBOLD.into()), fam);
                semibold_set = true;
            }
            break;
        }
    }
    if !semibold_set {
        let prop = fd.families.get(&FontFamily::Proportional).cloned().unwrap_or_default();
        fd.families.insert(FontFamily::Name(SEMIBOLD.into()), prop);
    }
}

/// Frame for modal dialogs: window fill, radius, shadow and a 24 px margin.
pub fn dialog_frame(ctx: &egui::Context) -> egui::Frame {
    egui::Frame::window(&ctx.global_style())
}

/// Header row for tool windows: left-aligned title and a close button.
/// Returns true when the close button was clicked.
pub fn window_header(ui: &mut Ui, title: &str) -> bool {
    let mut close = false;
    ui.horizontal(|ui| {
        ui.label(egui::RichText::new(title).font(semibold(14.0)));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let (rect, resp) = ui.allocate_exact_size(Vec2::splat(24.0), Sense::click());
            let v = ui.visuals();
            let fg = v.text_color();
            // Same shades as `icon_highlight`, taken from the applied style.
            let w = &v.widgets;
            let (hover, pressed) = if v.dark_mode { (&w.hovered, &w.inactive) } else { (&w.inactive, &w.active) };
            if resp.is_pointer_button_down_on() {
                ui.painter().rect_filled(rect, 0.0, pressed.weak_bg_fill);
            } else if resp.hovered() {
                ui.painter().rect_filled(rect, 0.0, hover.weak_bg_fill);
            }
            let i = egui_material_icons::icons::ICON_CLOSE;
            paint_icon(ui.painter(), egui::pos2(rect.center().x, middle(ui.painter(), rect)), i, 16.0, fg);
            close = resp.on_hover_cursor(egui::CursorIcon::PointingHand).clicked();
        });
    });
    ui.add_space(8.0);
    close
}

/// Flat toolbar button: a 17 px icon in a 24 px square that gets a lighter
/// background on hover. Disabled buttons are greyed out and ignore clicks.
pub fn tool_button(ui: &mut Ui, t: &Theme, icon: MaterialIcon, icon_color: Color32, enabled: bool, tip: &str) -> Response {
    let sense = if enabled { Sense::click() } else { Sense::hover() };
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(24.0), sense);
    if ui.is_rect_visible(rect) {
        if enabled {
            icon_highlight(ui.painter(), t, rect, &resp);
        }
        let color = if enabled { icon_color } else { t.ui.text_muted.c32().gamma_multiply(0.45) };
        paint_icon(ui.painter(), egui::pos2(rect.center().x, middle(ui.painter(), rect)), icon, 17.0, color);
    }
    if tip.is_empty() { resp } else { resp.on_hover_text(tip) }
}

/// Vertical 1 px separator for toolbars and status bars.
pub fn vsep(ui: &mut Ui, t: &Theme, height: f32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(7.0, height), Sense::hover());
    ui.painter().vline(rect.center().x, rect.y_range(), Stroke::new(1.0, t.ui.outline.c32()));
}


/// Width of one tree indent level; also the chevron column.
pub const TREE_INDENT: f32 = 16.0;

/// Classic tree-view guide lines for a row at `depth` (0 = top level, no lines).
/// `more[j - 1]` says whether the ancestor at depth `j` (1..depth) has a later
/// sibling, `last` whether this row is the last child of its parent. Lines run
/// from the parent's chevron column; the elbow ends at `stub_to`.
#[allow(clippy::too_many_arguments)]
pub fn tree_guides(p: &egui::Painter, rect: Rect, left: f32, depth: usize, more: &[bool], last: bool, stub_to: f32, color: Color32) {
    if depth == 0 {
        return;
    }
    let ppp = p.ctx().pixels_per_point();
    // Snap to the pixel grid so 1 px lines stay crisp.
    let snap = |v: f32| (v * ppp).floor() / ppp + 0.5 / ppp;
    let col = |level: usize| snap(left + level as f32 * TREE_INDENT + TREE_INDENT / 2.0);
    let px = 1.0 / ppp;
    for j in 1..depth {
        if more.get(j - 1).copied().unwrap_or(false) {
            dotted_v(p, col(j - 1), rect.top(), rect.bottom(), px, color);
        }
    }
    let x = col(depth - 1);
    let cy = snap(rect.center().y);
    dotted_v(p, x, rect.top(), if last { cy } else { rect.bottom() }, px, color);
    dotted_h(p, x, stub_to, cy, px, color);
}

/// Classic dotted tree line: one pixel on, one off, on a fixed grid so the
/// dots of neighbouring rows line up. Drawn as a plain mesh, because the
/// tessellator would soften (anti-alias) such tiny rectangles away.
fn dotted_v(p: &egui::Painter, x: f32, y0: f32, y1: f32, px: f32, color: Color32) {
    let step = 2.0 * px;
    let mut mesh = egui::Mesh::default();
    let mut y = (y0 / step).ceil() * step;
    while y < y1 {
        mesh.add_colored_rect(Rect::from_min_size(egui::pos2(x - px / 2.0, y), Vec2::splat(px)), color);
        y += step;
    }
    p.add(egui::Shape::mesh(mesh));
}

fn dotted_h(p: &egui::Painter, x0: f32, x1: f32, y: f32, px: f32, color: Color32) {
    let step = 2.0 * px;
    let mut mesh = egui::Mesh::default();
    let mut x = (x0 / step).ceil() * step;
    while x < x1 {
        mesh.add_colored_rect(Rect::from_min_size(egui::pos2(x, y - px / 2.0), Vec2::splat(px)), color);
        x += step;
    }
    p.add(egui::Shape::mesh(mesh));
}

/// Classic tree expander: a 9 px box with a plus (closed) or minus (open).
/// `line_to` continues the dotted line from the box down to the children.
pub fn tree_expander(p: &egui::Painter, center: egui::Pos2, open: bool, line_to: Option<f32>, t: &Theme) {
    let ppp = p.ctx().pixels_per_point();
    let snap = |v: f32| (v * ppp).floor() / ppp + 0.5 / ppp;
    let c = egui::pos2(snap(center.x), snap(center.y));
    if let Some(y1) = line_to {
        dotted_v(p, c.x, c.y + 5.0, y1, 1.0 / ppp, t.ui.outline.mix(t.ui.text, 0.25).c32());
    }
    let r = Rect::from_center_size(c, Vec2::splat(9.0));
    p.rect(r, 0.0, t.ui.background.c32(), Stroke::new(1.0, Classic::new(t).field_border), egui::StrokeKind::Inside);
    let s = Stroke::new(1.0, t.ui.text.c32());
    p.hline(egui::Rangef::new(c.x - 2.5, c.x + 2.5), c.y, s);
    if !open {
        p.vline(c.x, egui::Rangef::new(c.y - 2.5, c.y + 2.5), s);
    }
}

/// For rows listed in tree order with their depth, work out the `more` and
/// `last` arguments of `tree_guides` for each row.
pub fn tree_guide_flags(depths: &[usize]) -> Vec<(Vec<bool>, bool)> {
    let max = depths.iter().copied().max().unwrap_or(0);
    let mut has_next = vec![false; max + 2];
    let mut out = vec![(Vec::new(), true); depths.len()];
    for i in (0..depths.len()).rev() {
        let k = depths[i];
        out[i] = ((1..k).map(|j| has_next[j]).collect(), !has_next[k]);
        has_next[k] = true;
        for h in has_next.iter_mut().skip(k + 1) {
            *h = false;
        }
    }
    out
}

/// Explorer style row highlight: light accent fill with a thin border when
/// selected, a lighter fill on hover.
pub fn row_highlight(p: &egui::Painter, t: &Theme, rect: Rect, selected: bool, hovered: bool) {
    let c = Classic::new(t);
    if selected {
        p.rect_filled(rect, 0.0, c.selected);
        p.rect_stroke(rect, 0.0, Stroke::new(1.0, t.ui.primary.c32().gamma_multiply(0.45)), egui::StrokeKind::Inside);
    } else if hovered {
        p.rect_filled(rect, 0.0, c.row_hover);
    }
}

/// Color of the dotted tree lines.
pub fn tree_line_color(t: &Theme) -> Color32 {
    t.ui.outline.mix(t.ui.text, 0.25).c32()
}

/// `preferred` if it reads well on `bg`, otherwise black or white.
pub fn readable_on(bg: Color32, preferred: Color32) -> Color32 {
    let lum = |c: Color32| 0.299 * c.r() as f32 + 0.587 * c.g() as f32 + 0.114 * c.b() as f32;
    if (lum(bg) - lum(preferred)).abs() >= 90.0 {
        preferred
    } else if lum(bg) > 128.0 {
        Color32::from_rgb(0x1b, 0x1b, 0x1b)
    } else {
        Color32::from_rgb(0xe6, 0xe6, 0xe6)
    }
}

/// Make the item under the mouse stand out in a menu or drop-down list. The shade that
/// buttons get there is almost the colour of the menu itself.
pub fn mark_hovered(s: &mut egui::Style) {
    let v = &mut s.visuals;
    let fill = v.window_fill.lerp_to_gamma(v.text_color(), 0.14);
    for w in [&mut v.widgets.hovered, &mut v.widgets.active, &mut v.widgets.open] {
        w.weak_bg_fill = fill;
    }
}

/// Context menu items as one flush list (no gaps between rows), like the
/// menu bar's drop-down menus. Call first inside a `context_menu` closure.
pub fn menu_list(ui: &mut Ui) {
    mark_hovered(ui.style_mut());
    ui.spacing_mut().item_spacing.y = 0.0;
    ui.spacing_mut().button_padding = egui::vec2(10.0, 3.0);
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use egui::{pos2, vec2, Event, PointerButton, RawInput};

    #[test]
    fn the_menu_item_under_the_mouse_stands_out() {
        for theme in crate::theme::builtin_themes() {
            let ctx = egui::Context::default();
            theme.apply(&ctx, 1.0);
            let mut s = (*ctx.global_style()).clone();
            mark_hovered(&mut s);
            let gray = |c: Color32| (c.r() as i32 + c.g() as i32 + c.b() as i32) / 3;
            let (menu, item) = (gray(s.visuals.window_fill), gray(s.visuals.widgets.hovered.weak_bg_fill));
            assert!((menu - item).abs() >= 18, "{}: {menu} and {item}", theme.name);
        }
    }

    /// With the fonts and the theme of the program.
    fn context() -> egui::Context {
        let ctx = egui::Context::default();
        let mut fd = egui::FontDefinitions::default();
        let fi = egui_material_icons::font_insert();
        fd.font_data.insert(fi.name.clone(), std::sync::Arc::new(fi.data));
        for f in fi.families {
            fd.families.entry(f.family).or_default().push(fi.name.clone());
        }
        install_ui_fonts(&mut fd);
        ctx.set_fonts(fd);
        crate::theme::builtin_themes()[0].apply(&ctx, 1.0);
        ctx
    }

    /// How far the capitals and an icon are below the middle of the box around them, in pixels, for
    /// every place on the screen that rounds differently: lowest and highest.
    fn off_center(scale: f32, add: &dyn Fn(&mut Ui)) -> ((f32, f32), (f32, f32)) {
        let ctx = context();
        let (mut text, mut icon) = ((f32::MAX, f32::MIN), (f32::MAX, f32::MIN));
        // The first frames only load the fonts.
        for step in 0..42 {
            let mut input = RawInput { screen_rect: Some(Rect::from_min_size(egui::Pos2::ZERO, vec2(800.0, 600.0))), ..Default::default() };
            input.viewports.get_mut(&egui::ViewportId::ROOT).unwrap().native_pixels_per_point = Some(scale);
            let mut out = ctx.run_ui(input, |ui| {
                ui.add_space(20.0 + (step % 32) as f32 / 8.0);
                add(ui);
            });
            out.textures_delta.clear();
            if step < 10 {
                continue;
            }
            let mut boxed = None;
            for s in &out.shapes {
                let mut shapes = vec![&s.shape];
                while let Some(s) = shapes.pop() {
                    match s {
                        egui::Shape::Vec(v) => shapes.extend(v.iter().rev()),
                        egui::Shape::Rect(r) if r.rect.height() < 40.0 && r.rect.height() > 10.0 => {
                            // Not an invisible frame inside of the box.
                            if boxed.is_none() || r.fill != Color32::TRANSPARENT {
                                boxed = Some(((r.rect.top() * scale).round() + (r.rect.bottom() * scale).round()) / 2.0);
                            }
                        }
                        egui::Shape::Text(t) => {
                            let Some(middle) = boxed else { continue };
                            for row in &t.galley.rows {
                                for g in &row.glyphs {
                                    let y = (t.pos.y * scale).round() + (row.pos.y * scale).round();
                                    let ink = ((g.pos.y + g.uv_rect.offset.y) * scale).round();
                                    let c = y + ink + g.uv_rect.size.y * scale / 2.0 - middle;
                                    let to = if g.chr == 'N' { &mut text } else if g.chr as u32 > 0xE000 { &mut icon } else { continue };
                                    *to = (to.0.min(c), to.1.max(c));
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
        (text, icon)
    }

    /// Box and text are rounded to whole pixels on their own, so without care the text moves up and
    /// down in its box, depending on where the box is.
    #[test]
    fn text_is_in_the_middle_of_its_box_everywhere() {
        use egui_material_icons::icons::ICON_ADD;
        let theme = crate::theme::builtin_themes()[0].clone();
        let menu = |ui: &mut Ui, item: IconButton| {
            menu_list(ui);
            ui.add(item);
        };
        let number = || egui::DragValue::from_get_set(|_| 1.0).suffix("N");
        let slider = || egui::Slider::from_get_set(0.0..=2.0, |_| 1.0).suffix("N");
        let field = |ui: &mut Ui, text: &str, hint: &str| {
            ui.add(line_edit(&mut text.to_string()).hint_text(hint.to_string()));
        };
        let kinds: [(&str, &dyn Fn(&mut Ui)); 18] = [
            ("keyboard shortcut", &|ui| _ = ui.horizontal(|ui| shortcut(ui, &theme, "Ctrl+N", "New"))),
            ("field", &|ui| field(ui, "New", "")),
            ("path field", &|ui| _ = ui.add(line_edit(&mut "New".to_string()).font(egui::TextStyle::Monospace))),
            ("empty field", &|ui| field(ui, "", "New")),
            ("search field", &|ui| _ = search_field(ui, &theme, &mut "New".to_string(), "", ICON_ADD, 100.0)),
            ("empty search field", &|ui| _ = search_field(ui, &theme, &mut String::new(), "New", ICON_ADD, 100.0)),
            ("number", &|ui| _ = ui.add(Level(number()))),
            ("slider", &|ui| _ = ui.add(Level(slider()))),
            ("menu title", &|ui| menu_title(ui, "New", |_| {})),
            ("button", &|ui| _ = button(ui, &theme, Kind::Filled, None, "New")),
            ("button with icon", &|ui| _ = button(ui, &theme, Kind::Filled, Some(ICON_ADD), "New")),
            ("push button", &|ui| _ = ui.add(push("New"))),
            ("push button with icon", &|ui| _ = ui.add(IconButton::new(ICON_ADD, "New"))),
            ("small button", &|ui| _ = ui.add(push("New").small())),
            ("menu item", &|ui| menu(ui, text_item("New").keys("N"))),
            ("menu item with icon", &|ui| menu(ui, menu_item(ICON_ADD, "New"))),
            ("submenu", &|ui| submenu(ui, ICON_ADD, "New", |_| {})),
            ("drop-down list", &|ui| combo(ui, "c", "New", None, |_| {})),
        ];
        // Half a pixel is left when only one of box and letters has an even number of rows.
        // Other systems may have a font with capitals of another height.
        let limit = if cfg!(windows) { 0.51 } else { 1.01 };
        let mut wrong = vec![];
        for scale in [1.0, 1.25, 1.5, 1.75, 2.0] {
            for (name, add) in &kinds {
                let (text, icon) = off_center(scale, add);
                // An almost empty row of pixels belongs to the letters of its font.
                let limit = if *name == "path field" { 1.01 } else { limit };
                assert!(text.0 <= text.1, "{name}: no text found");
                assert_eq!(name.contains("icon") || name.contains("search") || *name == "submenu", icon.0 <= icon.1, "{name}");
                for (what, (low, high)) in [("text", text), ("icon", icon)] {
                    if low <= high && (low < -limit || high > limit) {
                        wrong.push(format!("{name} at {scale}: {what} is {low} to {high} pixels too low"));
                    }
                }
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// The same space left and right of what can be seen, also with a narrow icon like the plus sign.
    #[test]
    fn icon_and_text_are_in_the_middle_of_a_button() {
        use egui_material_icons::icons::*;
        let theme = crate::theme::builtin_themes()[0].clone();
        for icon in [ICON_ADD, ICON_ADD_BOX, ICON_COMPUTER, ICON_KEY, ICON_DELETE] {
            for classic in [true, false] {
                let ctx = egui::Context::default();
                egui_material_icons::initialize(&ctx);
                let mut rect = Rect::NOTHING;
                let mut shapes = vec![];
                for _ in 0..2 {
                    let mut out = ctx.run_ui(RawInput::default(), |ui| {
                        rect = if classic { button(ui, &theme, Kind::Tonal, Some(icon), "New session") } else { ui.add(IconButton::new(icon, "New session")) }.rect;
                    });
                    out.textures_delta.clear();
                    shapes = out.shapes;
                }
                let seen: Vec<Rect> = shapes
                    .iter()
                    .filter_map(|s| if let egui::Shape::Text(t) = &s.shape { Some(t.galley.mesh_bounds.translate(t.pos.to_vec2())) } else { None })
                    .collect();
                assert_eq!(seen.len(), 2);
                let (left, right) = (seen[0].left() - rect.left(), rect.right() - seen[1].right());
                assert!((left - right).abs() < 1.0 && left > 4.0, "{}: {left} left, {right} right", icon.codepoint.escape_unicode());
            }
        }
    }

    /// Type into the widget that `add` adds. Its cursor has to be where its text is.
    fn type_into(text: &str, add: &mut dyn FnMut(&mut Ui) -> Response) {
        let ctx = context();
        let mut time = 0.0;
        for step in 0..text.len() + 6 {
            time += 0.02;
            let events = match step.checked_sub(4).and_then(|i| text.get(i..i + 1)) {
                Some(c) => vec![Event::Text(c.into())],
                None => vec![],
            };
            let input = RawInput { time: Some(time), events, ..Default::default() };
            let mut out = ctx.run_ui(input, |ui| {
                ui.add_space(0.4);
                let r = add(ui);
                if step == 1 {
                    r.request_focus();
                }
            });
            out.textures_delta.clear();
            if step < 5 {
                continue;
            }
            let find = |f: &dyn Fn(&egui::Shape) -> Option<egui::Rangef>| out.shapes.iter().find_map(|s| f(&s.shape));
            let line = find(&|s| if let egui::Shape::Text(t) = s { Some(t.galley.rect.translate(t.pos.to_vec2()).y_range()) } else { None }).expect("text");
            let cursor = find(&|s| if let egui::Shape::LineSegment { points, .. } = s { Some(egui::Rangef::new(points[0].y, points[1].y)) } else { None }).expect("a cursor");
            assert!((line.center() - cursor.center()).abs() <= 0.51, "text at {line:?}, cursor at {cursor:?}");
        }
    }

    #[test]
    fn typing_works_in_centered_fields() {
        let (mut name, mut secret, mut port) = (String::new(), String::new(), 22);
        type_into("New", &mut |ui| ui.add(line_edit(&mut name)));
        type_into("abc", &mut |ui| ui.add(Secret(line_edit(&mut secret).password(true))));
        type_into("8", &mut |ui| ui.add(Level(egui::DragValue::new(&mut port).range(1..=65535))));
        // The same as without centering.
        let mut plain = 22;
        type_into("8", &mut |ui| ui.add(egui::DragValue::new(&mut plain).range(1..=65535)));
        assert_ne!(port, 22);
        assert_eq!((name.as_str(), secret.as_str(), port), ("New", "abc", plain));
    }

    /// Click on the texts one after another; `add` draws the window.
    pub(crate) fn click_on(texts: &[&str], add: &mut dyn FnMut(&mut Ui)) {
        let ctx = context();
        let mut time = 0.0;
        let mut frame = |events: Vec<Event>| {
            time += 0.2;
            let input = RawInput { screen_rect: Some(Rect::from_min_size(egui::Pos2::ZERO, vec2(800.0, 600.0))), time: Some(time), events, ..Default::default() };
            let mut out = ctx.run_ui(input, |ui| add(ui));
            out.textures_delta.clear();
            out.shapes
        };
        for text in texts {
            for _ in 0..3 {
                frame(vec![]);
            }
            let pos = frame(vec![])
                .iter()
                .rev()
                .find_map(|s| if let egui::Shape::Text(t) = &s.shape { (t.galley.text() == *text).then(|| t.pos + t.galley.size() / 2.0) } else { None })
                .unwrap_or_else(|| panic!("{text} is not there"));
            let press = |pressed| Event::PointerButton { pos, button: PointerButton::Primary, pressed, modifiers: Default::default() };
            frame(vec![Event::PointerMoved(pos)]);
            frame(vec![press(true)]);
            frame(vec![press(false)]);
        }
    }

    #[test]
    fn lists_and_submenus_open_and_react() {
        use egui_material_icons::icons::ICON_ADD;
        let mut value = 1;
        click_on(&["one", "two"], &mut |ui| {
            let text = if value == 1 { "one" } else { "changed" };
            combo(ui, "c", text, Some(120.0), |ui| {
                choice(ui, &mut value, 1, "first");
                choice(ui, &mut value, 2, "two");
            });
        });
        assert_eq!(value, 2);

        let mut clicked = false;
        click_on(&["Menu", "Move to", "Lab"], &mut |ui| {
            ui.menu_button("Menu", |ui| {
                menu_list(ui);
                submenu(ui, ICON_ADD, "Move to", |ui| clicked |= ui.add(text_item("Lab")).clicked());
            });
        });
        assert!(clicked);
    }

    /// The buttons in a banner must react wherever the terminal is drawn below.
    #[test]
    fn banner_buttons_are_clickable() {
        let theme = crate::theme::builtin_themes()[0].clone();
        for hint in ["", "What to check."] {
            let ctx = egui::Context::default();
            let mut time = 0.0;
            let mut rect = Rect::NOTHING;
            let mut clicked = false;
            let mut frame = |events: Vec<Event>, rect: &mut Rect, clicked: &mut bool| {
                time += 0.05;
                let input = RawInput { screen_rect: Some(Rect::from_min_size(egui::Pos2::ZERO, vec2(800.0, 400.0))), time: Some(time), events, ..Default::default() };
                let mut out = ctx.clone().run_ui(input, |ui| {
                    banner(ui, &theme, ("b", hint), Color32::RED, egui_material_icons::icons::ICON_ERROR, "It failed.", hint, &mut |ui| {
                        let r = filled(ui, &theme, None, "Try again");
                        *rect = r.rect;
                        *clicked |= r.clicked();
                    });
                    egui::CentralPanel::default().show(ui, |ui| {
                        ui.allocate_exact_size(ui.available_size(), Sense::click_and_drag());
                    });
                });
                out.textures_delta.clear();
            };
            frame(vec![], &mut rect, &mut clicked);
            frame(vec![], &mut rect, &mut clicked);
            let pos = rect.center();
            let press = |pressed| Event::PointerButton { pos: pos2(pos.x, pos.y), button: PointerButton::Primary, pressed, modifiers: Default::default() };
            frame(vec![Event::PointerMoved(pos)], &mut rect, &mut clicked);
            frame(vec![press(true)], &mut rect, &mut clicked);
            frame(vec![press(false)], &mut rect, &mut clicked);
            assert!(clicked, "button at {rect:?} did not react (hint: {hint:?})");
        }
    }
}

#[cfg(test)]
mod secret_tests {
    use super::*;
    use egui::{Event, Key, Modifiers};

    /// Type a password, wait, submit, and press Ctrl+Z in the next, empty field.
    fn after_undo(secret: bool) -> String {
        let ctx = egui::Context::default();
        let mut time = 0.0;
        let mut frame = |events: Vec<Event>, text: &mut String| {
            time += 0.1;
            let input = egui::RawInput { time: Some(time), events, ..Default::default() };
            let mut out = ctx.run_ui(input, |ui| {
                let edit = line_edit(text).password(true);
                let r = if secret { ui.add(Secret(edit)) } else { ui.add(edit) };
                r.request_focus();
            });
            out.textures_delta.clear();
        };
        let mut text = String::new();
        frame(vec![], &mut text);
        frame(vec![], &mut text);
        for c in "hunter2".chars() {
            frame(vec![Event::Text(c.into())], &mut text);
        }
        for _ in 0..30 {
            frame(vec![], &mut text);
        }
        assert_eq!(text, "hunter2");
        text.clear();
        frame(vec![], &mut text);
        let undo = Event::Key { key: Key::Z, physical_key: None, pressed: true, repeat: false, modifiers: Modifiers::COMMAND };
        frame(vec![undo], &mut text);
        text
    }

    #[test]
    fn undo_does_not_bring_back_a_password() {
        assert_eq!(after_undo(false), "hunter2", "the test shows the problem in a normal field");
        assert_eq!(after_undo(true), "");
    }
}
