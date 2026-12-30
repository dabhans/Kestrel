#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod backend;
mod browser;
mod clipboard;
mod config;
mod fido;
mod fs;
mod highlight;
mod keyboard;
mod monitor;
mod session;
mod session_editor;
mod settings_ui;
mod term_filter;
mod terminal;
mod theme;
mod transfer;
mod transfer_ui;
mod ui_kit;
mod update;
mod update_file;
mod vault;
mod vault_ui;

/// For the taskbar. The program file has the same one, see `build.rs`.
fn icon() -> egui::IconData {
    eframe::icon_data::from_png_bytes(include_bytes!("../assets/icon.png")).expect("a valid icon")
}

#[test]
fn the_icon_can_be_read() {
    assert_eq!((icon().width, icon().height), (256, 256));
}

fn main() -> eframe::Result<()> {
    update::announce();
    let updater = update::Updater::new();
    let up = updater.clone();
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Kestrel")
            .with_icon(icon())
            .with_inner_size([1280.0, 800.0])
            .with_min_inner_size([720.0, 420.0])
            .with_drag_and_drop(true)
            .with_decorations(false),
        persist_window: true,
        ..Default::default()
    };
    eframe::run_native("Kestrel", options, Box::new(|cc| Ok(Box::new(app::App::new(cc, up)))))?;
    updater.start_install();
    Ok(())
}
