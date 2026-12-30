//! Themes: UI palette + terminal palette. Stored as JSON with hex colors so
//! users can edit them by hand or through the built-in theme editor.

use egui::Color32;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// An RGB color that serializes as "#rrggbb".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rgb(pub u8, pub u8, pub u8);

impl Rgb {
    pub const fn hex(v: u32) -> Self {
        Rgb((v >> 16) as u8, (v >> 8) as u8, v as u8)
    }
    pub fn c32(self) -> Color32 {
        Color32::from_rgb(self.0, self.1, self.2)
    }
    pub fn to_hex(self) -> String {
        format!("#{:02x}{:02x}{:02x}", self.0, self.1, self.2)
    }
    pub fn parse(s: &str) -> Option<Self> {
        let s = s.trim().trim_start_matches('#');
        if s.len() != 6 {
            return None;
        }
        let v = u32::from_str_radix(s, 16).ok()?;
        Some(Rgb::hex(v))
    }
    /// Linear blend towards `other` by `t` (0..1).
    pub fn mix(self, other: Rgb, t: f32) -> Rgb {
        let f = |a: u8, b: u8| (a as f32 + (b as f32 - a as f32) * t).round() as u8;
        Rgb(f(self.0, other.0), f(self.1, other.1), f(self.2, other.2))
    }
}

impl Serialize for Rgb {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for Rgb {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Rgb::parse(&s).ok_or_else(|| serde::de::Error::custom(format!("invalid color '{s}'")))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct UiColors {
    /// Window / panel background.
    pub background: Rgb,
    /// Cards, sidebars, dialogs.
    pub surface: Rgb,
    /// Hovered / raised surfaces, inputs.
    pub surface_variant: Rgb,
    /// Accent used for selection and primary actions.
    pub primary: Rgb,
    /// Text drawn on top of `primary`.
    pub on_primary: Rgb,
    pub text: Rgb,
    pub text_muted: Rgb,
    /// Dividers and outlines.
    pub outline: Rgb,
    pub success: Rgb,
    pub warning: Rgb,
    pub error: Rgb,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct TermColors {
    pub foreground: Rgb,
    pub background: Rgb,
    pub cursor: Rgb,
    pub selection: Rgb,
    /// Normal 0-7 then bright 8-15.
    pub ansi: [Rgb; 16],
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Theme {
    pub name: String,
    pub dark: bool,
    #[serde(default)]
    pub builtin: bool,
    pub ui: UiColors,
    pub terminal: TermColors,
}

impl Theme {
    /// Apply this theme to an egui context with a classic desktop look:
    /// square corners, 1 px borders, light push buttons, white fields,
    /// solid scroll bars and small, tight popups.
    pub fn apply(&self, ctx: &egui::Context, ui_scale: f32) {
        let u = &self.ui;
        let mut v = if self.dark { egui::Visuals::dark() } else { egui::Visuals::light() };
        let r = egui::CornerRadius::same(crate::ui_kit::RADIUS);
        let c = crate::ui_kit::Classic::new(self);

        v.override_text_color = Some(u.text.c32());
        v.panel_fill = u.surface.c32();
        v.window_fill = u.surface.c32();
        v.faint_bg_color = u.surface_variant.c32();
        // Scroll bar track; text fields use `text_edit_bg_color`.
        v.extreme_bg_color = c.track;
        v.text_edit_bg_color = Some(c.field);
        v.window_stroke = egui::Stroke::new(1.0, c.frame);
        v.window_corner_radius = r;
        v.menu_corner_radius = r;
        v.window_shadow = egui::Shadow {
            offset: [2, 3],
            blur: 10,
            spread: 0,
            color: Color32::from_black_alpha(if self.dark { 110 } else { 40 }),
        };
        v.popup_shadow = egui::Shadow {
            offset: [2, 2],
            blur: 4,
            spread: 0,
            color: Color32::from_black_alpha(if self.dark { 100 } else { 40 }),
        };
        v.hyperlink_color = u.primary.c32();
        v.warn_fg_color = u.warning.c32();
        v.error_fg_color = u.error.c32();
        v.selection.bg_fill = c.selected;
        v.selection.stroke = egui::Stroke::new(1.0, u.primary.c32());
        v.indent_has_left_vline = false;
        v.button_frame = true;
        v.collapsing_header_frame = false;
        v.handle_shape = egui::style::HandleShape::Rect { aspect_ratio: 0.5 };

        // `bg_fill` paints checkbox / radio boxes and the scroll bar thumb,
        // `weak_bg_fill` paints buttons, combo boxes and menu items.
        let w = &mut v.widgets;
        let text = egui::Stroke::new(1.0, u.text.c32());
        let set = |wv: &mut egui::style::WidgetVisuals, box_fill: Color32, fill: Color32, border: Color32| {
            wv.bg_fill = box_fill;
            wv.weak_bg_fill = fill;
            wv.bg_stroke = egui::Stroke::new(1.0, border);
            wv.fg_stroke = text;
            wv.corner_radius = r;
            wv.expansion = 0.0;
        };
        set(&mut w.noninteractive, u.surface.c32(), u.surface.c32(), u.outline.c32());
        set(&mut w.inactive, c.thumb, c.button, c.button_border);
        // Hover lightens, press darkens; borders stay neutral (no accent outline).
        set(&mut w.hovered, c.thumb_hover, c.hover, c.button_border);
        set(&mut w.active, c.thumb_active, c.pressed, c.button_border);
        set(&mut w.open, c.thumb_hover, c.hover, c.button_border);

        ctx.set_visuals(v.clone());
        ctx.all_styles_mut(|s| {
            s.visuals = v.clone();
            s.spacing.item_spacing = egui::vec2(6.0, 6.0);
            s.spacing.button_padding = egui::vec2(12.0, 3.0);
            s.spacing.interact_size.y = 23.0;
            s.spacing.window_margin = egui::Margin::same(12);
            s.spacing.menu_margin = egui::Margin::same(2);
            s.spacing.menu_spacing = 0.0;
            s.spacing.combo_height = 320.0;
            s.spacing.icon_width = 13.0;
            s.spacing.icon_width_inner = 7.0;
            s.spacing.icon_spacing = 6.0;
            s.spacing.scroll = egui::style::ScrollStyle {
                floating: false,
                bar_width: 12.0,
                handle_min_length: 18.0,
                bar_inner_margin: 0.0,
                bar_outer_margin: 0.0,
                foreground_color: false,
                ..egui::style::ScrollStyle::solid()
            };
            use egui::{FontFamily, FontId, TextStyle};
            s.text_styles = [
                (TextStyle::Heading, FontId::new(14.0, FontFamily::Name(crate::ui_kit::SEMIBOLD.into()))),
                (TextStyle::Body, FontId::new(12.0, FontFamily::Proportional)),
                (TextStyle::Button, FontId::new(12.0, FontFamily::Proportional)),
                (TextStyle::Small, FontId::new(11.0, FontFamily::Proportional)),
                (TextStyle::Monospace, FontId::new(12.0, FontFamily::Monospace)),
            ]
            .into();
        });
        ctx.set_zoom_factor(ui_scale.clamp(0.5, 3.0));
    }
}

fn ansi(v: [u32; 16]) -> [Rgb; 16] {
    v.map(Rgb::hex)
}

pub fn builtin_themes() -> Vec<Theme> {
    vec![
        Theme {
            name: "Classic".into(),
            dark: false,
            builtin: true,
            ui: UiColors {
                background: Rgb::hex(0xffffff),
                surface: Rgb::hex(0xf0f0f0),
                surface_variant: Rgb::hex(0xe1e1e1),
                primary: Rgb::hex(0x0067c0),
                on_primary: Rgb::hex(0xffffff),
                text: Rgb::hex(0x1b1b1b),
                text_muted: Rgb::hex(0x5c5c5c),
                outline: Rgb::hex(0xb9b9b9),
                success: Rgb::hex(0x2e8b3a),
                warning: Rgb::hex(0xb7791f),
                error: Rgb::hex(0xc42b1c),
            },
            terminal: TermColors {
                foreground: Rgb::hex(0x000000),
                background: Rgb::hex(0xffffff),
                cursor: Rgb::hex(0x000000),
                selection: Rgb::hex(0xadd6ff),
                ansi: ansi([
                    0x000000, 0xc50f1f, 0x13a10e, 0x9a7a00, 0x0037da, 0x881798, 0x2e86b3, 0xbfbfbf,
                    0x6e6e6e, 0xe74856, 0x16a30e, 0xb08f00, 0x3b78ff, 0xb4009e, 0x2aa1b3, 0x3c3c3c,
                ]),
            },
        },
        Theme {
            name: "Classic Dark".into(),
            dark: true,
            builtin: true,
            ui: UiColors {
                background: Rgb::hex(0x1f1f1f),
                surface: Rgb::hex(0x2b2b2b),
                surface_variant: Rgb::hex(0x3a3a3a),
                primary: Rgb::hex(0x4c9be8),
                on_primary: Rgb::hex(0xffffff),
                text: Rgb::hex(0xe6e6e6),
                text_muted: Rgb::hex(0xa3a3a3),
                outline: Rgb::hex(0x4d4d4d),
                success: Rgb::hex(0x5cbf6a),
                warning: Rgb::hex(0xd9a441),
                error: Rgb::hex(0xe8695e),
            },
            terminal: TermColors {
                foreground: Rgb::hex(0xcccccc),
                background: Rgb::hex(0x0c0c0c),
                cursor: Rgb::hex(0xcccccc),
                selection: Rgb::hex(0x264f78),
                ansi: ansi([
                    0x0c0c0c, 0xc50f1f, 0x13a10e, 0xc19c00, 0x0037da, 0x881798, 0x3a96dd, 0xcccccc,
                    0x767676, 0xe74856, 0x16c60c, 0xf9f1a5, 0x3b78ff, 0xb4009e, 0x61d6d6, 0xf2f2f2,
                ]),
            },
        },
        Theme {
            name: "Material Dark".into(),
            dark: true,
            builtin: true,
            ui: UiColors {
                background: Rgb::hex(0x141518),
                surface: Rgb::hex(0x1c1d21),
                surface_variant: Rgb::hex(0x26282d),
                primary: Rgb::hex(0x8ab4f8),
                on_primary: Rgb::hex(0x0b1d3a),
                text: Rgb::hex(0xe3e3e6),
                text_muted: Rgb::hex(0x9a9ca3),
                outline: Rgb::hex(0x2f3137),
                success: Rgb::hex(0x7fc99a),
                warning: Rgb::hex(0xe6c07b),
                error: Rgb::hex(0xf28b82),
            },
            terminal: TermColors {
                foreground: Rgb::hex(0xd8dae0),
                background: Rgb::hex(0x111214),
                cursor: Rgb::hex(0x8ab4f8),
                selection: Rgb::hex(0x34465f),
                ansi: ansi([
                    0x1f2125, 0xe06c75, 0x8cc58c, 0xdcc07a, 0x6fa3e8, 0xb48ead, 0x5fb3b3, 0xc5c8ce,
                    0x5b5f67, 0xf28b82, 0xa8dba8, 0xf0d58c, 0x8ab4f8, 0xc8a2d0, 0x7ccfcf, 0xf2f3f5,
                ]),
            },
        },
        Theme {
            name: "Material Light".into(),
            dark: false,
            builtin: true,
            ui: UiColors {
                background: Rgb::hex(0xf3f4f6),
                surface: Rgb::hex(0xffffff),
                surface_variant: Rgb::hex(0xe8eaee),
                primary: Rgb::hex(0x1a73e8),
                on_primary: Rgb::hex(0xffffff),
                text: Rgb::hex(0x1f1f23),
                text_muted: Rgb::hex(0x5f6368),
                outline: Rgb::hex(0xdadce0),
                success: Rgb::hex(0x188038),
                warning: Rgb::hex(0xb06000),
                error: Rgb::hex(0xd93025),
            },
            terminal: TermColors {
                foreground: Rgb::hex(0x2b2d31),
                background: Rgb::hex(0xfbfbfc),
                cursor: Rgb::hex(0x1a73e8),
                selection: Rgb::hex(0xc8dcf8),
                ansi: ansi([
                    0x2b2d31, 0xc5221f, 0x188038, 0x9a6700, 0x1a5fb4, 0x8e44ad, 0x00796b, 0xb0b3b8,
                    0x6b6f76, 0xd93025, 0x1e8e3e, 0xb06000, 0x1a73e8, 0xa142f4, 0x00897b, 0x3c4043,
                ]),
            },
        },
        Theme {
            name: "Graphite".into(),
            dark: true,
            builtin: true,
            ui: UiColors {
                background: Rgb::hex(0x181818),
                surface: Rgb::hex(0x202020),
                surface_variant: Rgb::hex(0x2b2b2b),
                primary: Rgb::hex(0x80cbc4),
                on_primary: Rgb::hex(0x00201d),
                text: Rgb::hex(0xe0e0e0),
                text_muted: Rgb::hex(0x9e9e9e),
                outline: Rgb::hex(0x333333),
                success: Rgb::hex(0x81c784),
                warning: Rgb::hex(0xffcc80),
                error: Rgb::hex(0xef9a9a),
            },
            terminal: TermColors {
                foreground: Rgb::hex(0xd4d4d4),
                background: Rgb::hex(0x151515),
                cursor: Rgb::hex(0x80cbc4),
                selection: Rgb::hex(0x2f4a47),
                ansi: ansi([
                    0x212121, 0xe57373, 0x81c784, 0xffd54f, 0x64b5f6, 0xba68c8, 0x4db6ac, 0xbdbdbd,
                    0x616161, 0xef9a9a, 0xa5d6a7, 0xffe082, 0x90caf9, 0xce93d8, 0x80cbc4, 0xf5f5f5,
                ]),
            },
        },
        Theme {
            name: "Midnight Blue".into(),
            dark: true,
            builtin: true,
            ui: UiColors {
                background: Rgb::hex(0x0f1420),
                surface: Rgb::hex(0x151b2a),
                surface_variant: Rgb::hex(0x1e2638),
                primary: Rgb::hex(0x9fa8da),
                on_primary: Rgb::hex(0x10143a),
                text: Rgb::hex(0xdfe3ee),
                text_muted: Rgb::hex(0x8a93a8),
                outline: Rgb::hex(0x252e42),
                success: Rgb::hex(0x8bd5a8),
                warning: Rgb::hex(0xe9c98a),
                error: Rgb::hex(0xf0959b),
            },
            terminal: TermColors {
                foreground: Rgb::hex(0xd0d6e4),
                background: Rgb::hex(0x0c111b),
                cursor: Rgb::hex(0x9fa8da),
                selection: Rgb::hex(0x2a3555),
                ansi: ansi([
                    0x1a2132, 0xe07a86, 0x8bc79b, 0xe0c07e, 0x7aa2e3, 0xa99be0, 0x6cbcc6, 0xc3c9d6,
                    0x4c5670, 0xf0959b, 0xa6dcb3, 0xefd59c, 0x9bbaf0, 0xc2b6f0, 0x8fd3dc, 0xeef1f7,
                ]),
            },
        },
        Theme {
            name: "Paper".into(),
            dark: false,
            builtin: true,
            ui: UiColors {
                background: Rgb::hex(0xf4f1ea),
                surface: Rgb::hex(0xfbf9f4),
                surface_variant: Rgb::hex(0xebe6db),
                primary: Rgb::hex(0x5b6b8c),
                on_primary: Rgb::hex(0xffffff),
                text: Rgb::hex(0x2e2a24),
                text_muted: Rgb::hex(0x6e675c),
                outline: Rgb::hex(0xddd6c8),
                success: Rgb::hex(0x3d7a4a),
                warning: Rgb::hex(0x9a6a1c),
                error: Rgb::hex(0xb23a3a),
            },
            terminal: TermColors {
                foreground: Rgb::hex(0x34302a),
                background: Rgb::hex(0xfbf9f4),
                cursor: Rgb::hex(0x5b6b8c),
                selection: Rgb::hex(0xdcd6e6),
                ansi: ansi([
                    0x34302a, 0xb23a3a, 0x3d7a4a, 0x8a6414, 0x3e5c8c, 0x7d4f8a, 0x2f7272, 0xa8a093,
                    0x7a7266, 0xc94f4f, 0x4e905c, 0xa67a22, 0x5276ad, 0x9566a3, 0x3d8a8a, 0x4a453d,
                ]),
            },
        },
    ]
}
