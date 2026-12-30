//! Keyboard-layout helpers.
//!
//! On Windows, AltGr is reported as Ctrl+Alt, and egui discards text typed
//! while Ctrl is held. That would make characters like `@ { [ ] } $ | \ €`
//! impossible to type on many European layouts, so for Ctrl+Alt key presses
//! we ask the active keyboard layout which character the key produces.

/// Character(s) the active layout produces for `physical` with AltGr held.
#[cfg(windows)]
pub fn altgr_text(physical: egui::Key, shift: bool) -> Option<String> {
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
        GetKeyboardLayout, MapVirtualKeyExW, ToUnicodeEx, MAPVK_VSC_TO_VK_EX, VK_CONTROL, VK_LCONTROL, VK_MENU, VK_RMENU,
        VK_SHIFT,
    };
    let sc = scancode(physical)?;
    // SAFETY: plain Win32 calls with valid, stack-owned buffers.
    unsafe {
        let layout = GetKeyboardLayout(0);
        let vk = MapVirtualKeyExW(sc, MAPVK_VSC_TO_VK_EX, layout);
        if vk == 0 {
            return None;
        }
        let mut state = [0u8; 256];
        for k in [VK_CONTROL, VK_LCONTROL, VK_MENU, VK_RMENU] {
            state[k as usize] = 0x80;
        }
        if shift {
            state[VK_SHIFT as usize] = 0x80;
        }
        let mut buf = [0u16; 8];
        // Flag 0x4: do not change the keyboard state (keeps dead keys intact).
        let n = ToUnicodeEx(vk, sc, state.as_ptr(), buf.as_mut_ptr(), buf.len() as i32, 0x4, layout);
        if n <= 0 {
            return None;
        }
        let s = String::from_utf16(&buf[..n as usize]).ok()?;
        // Ignore control characters (Ctrl+Alt+letter without an AltGr mapping).
        if s.chars().all(|c| !c.is_control()) { Some(s) } else { None }
    }
}

#[cfg(not(windows))]
pub fn altgr_text(_physical: egui::Key, _shift: bool) -> Option<String> {
    None
}

/// PC/AT set-1 scancode for a physical key position.
#[cfg(windows)]
fn scancode(k: egui::Key) -> Option<u32> {
    use egui::Key::*;
    Some(match k {
        Num1 => 0x02,
        Num2 => 0x03,
        Num3 => 0x04,
        Num4 => 0x05,
        Num5 => 0x06,
        Num6 => 0x07,
        Num7 => 0x08,
        Num8 => 0x09,
        Num9 => 0x0A,
        Num0 => 0x0B,
        Minus => 0x0C,
        Equals => 0x0D,
        Q => 0x10,
        W => 0x11,
        E => 0x12,
        R => 0x13,
        T => 0x14,
        Y => 0x15,
        U => 0x16,
        I => 0x17,
        O => 0x18,
        P => 0x19,
        OpenBracket => 0x1A,
        CloseBracket => 0x1B,
        A => 0x1E,
        S => 0x1F,
        D => 0x20,
        F => 0x21,
        G => 0x22,
        H => 0x23,
        J => 0x24,
        K => 0x25,
        L => 0x26,
        Semicolon => 0x27,
        Quote => 0x28,
        Backtick => 0x29,
        Backslash => 0x2B,
        Z => 0x2C,
        X => 0x2D,
        C => 0x2E,
        V => 0x2F,
        B => 0x30,
        N => 0x31,
        M => 0x32,
        Comma => 0x33,
        Period => 0x34,
        Slash => 0x35,
        IntlBackslash => 0x56,
        _ => return None,
    })
}
