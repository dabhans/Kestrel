//! Direct OS clipboard access (egui only exposes reads through paste events).

pub fn get() -> Option<String> {
    arboard::Clipboard::new().ok()?.get_text().ok()
}
