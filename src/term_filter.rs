//! Takes out of the output of a session what could freeze Kestrel or fill its
//! memory, before the terminal sees it: a few bytes can ask for a lot of work.

/// Longest control sequence that is still passed on.
const MAX_CSI: usize = 256;
/// Longest operating system command, except for setting the clipboard.
const MAX_OSC: usize = 4 * 1024;
const MAX_CLIPBOARD: usize = 4 * 1024 * 1024;
/// Combining characters kept for one cell. Real text needs far fewer.
pub const MAX_COMBINING: usize = 8;

/// The commands the terminal does something with: colors, cursor shape and clipboard.
/// Not the window title, which Kestrel does not show, and not links.
const OSC: &[&[u8]] = &[b"4", b"10", b"11", b"12", b"50", b"52", b"104", b"110", b"111", b"112"];

const ESC: u8 = 0x1b;
/// CAN and SUB end any sequence without running it.
const CANCEL: [u8; 2] = [0x18, 0x1a];

#[derive(Default, Clone, Copy, PartialEq)]
enum State {
    #[default]
    Text,
    Escape,
    Csi,
    Osc,
}

/// One part of the output, ready for the terminal.
pub enum Part<'a> {
    Bytes(&'a [u8]),
    /// A character that adds to the cell before it.
    Combining(&'a [u8]),
}

#[derive(Default)]
pub struct Filter {
    state: State,
    /// The sequence so far, or the start of a character that is not complete yet.
    held: Vec<u8>,
    /// The sequence is too long, so it is dropped once it ends.
    too_long: bool,
}

impl Filter {
    /// Pass `bytes` on to `emit`, for a terminal with `cols` columns.
    pub fn feed(&mut self, bytes: &[u8], cols: usize, mut emit: impl FnMut(Part<'_>)) {
        let joined;
        let mut rest = bytes;
        if self.state == State::Text && !self.held.is_empty() {
            joined = [std::mem::take(&mut self.held).as_slice(), bytes].concat();
            rest = &joined;
        }
        while let Some(&b) = rest.first() {
            if self.state == State::Text {
                rest = self.text(rest, &mut emit);
                continue;
            }
            rest = &rest[1..];
            match self.state {
                State::Escape => {
                    self.state = match b {
                        b'[' => State::Csi,
                        b']' => State::Osc,
                        _ => State::Text,
                    };
                    if b == ESC {
                        emit(Part::Bytes(&[ESC]));
                        self.state = State::Escape;
                    } else {
                        self.held = vec![ESC, b];
                        if self.state == State::Text {
                            emit(Part::Bytes(&std::mem::take(&mut self.held)));
                        }
                    }
                }
                _ if b == ESC || CANCEL.contains(&b) => {
                    // An unfinished control sequence is dropped; a command also ends here.
                    if self.state == State::Osc && b == ESC {
                        // The ESC that ends it comes with the next sequence.
                        self.finish_osc(b"", &mut emit);
                    }
                    self.reset();
                    if b == ESC {
                        self.state = State::Escape;
                    }
                }
                // Runs right away, in the middle of the sequence.
                State::Csi if b < 0x20 => emit(Part::Bytes(&[b])),
                State::Csi if (0x40..=0x7e).contains(&b) => {
                    if !self.too_long
                        && let Some(seq) = csi(&self.held[2..], b, cols)
                    {
                        emit(Part::Bytes(&seq));
                    }
                    self.reset();
                }
                State::Osc if b == 0x07 => {
                    self.finish_osc(b"\x07", &mut emit);
                    self.reset();
                }
                _ => self.hold(b),
            }
        }
    }

    /// Pass on text up to the next sequence and return what follows.
    fn text<'a>(&mut self, bytes: &'a [u8], emit: &mut impl FnMut(Part<'_>)) -> &'a [u8] {
        let mut i = 0;
        while i < bytes.len() {
            match bytes[i] {
                ESC => {
                    emit(Part::Bytes(&bytes[..i]));
                    self.state = State::Escape;
                    return &bytes[i + 1..];
                }
                b if b < 0x80 => i += 1,
                b => {
                    let len = match b {
                        0xf0.. => 4,
                        0xe0.. => 3,
                        _ => 2,
                    };
                    let end = (i + len).min(bytes.len());
                    match std::str::from_utf8(&bytes[i..end]) {
                        Ok(s) => {
                            use unicode_width::UnicodeWidthChar;
                            if s.chars().next().and_then(|c| c.width()) == Some(0) {
                                emit(Part::Bytes(&bytes[..i]));
                                emit(Part::Combining(&bytes[i..end]));
                                return &bytes[end..];
                            }
                            i = end;
                        }
                        // The rest of the character comes with the next output.
                        Err(e) if e.error_len().is_none() && end == bytes.len() => {
                            emit(Part::Bytes(&bytes[..i]));
                            self.held = bytes[i..].to_vec();
                            return &[];
                        }
                        Err(_) => i += 1,
                    }
                }
            }
        }
        emit(Part::Bytes(bytes));
        &[]
    }

    fn hold(&mut self, b: u8) {
        let limit = match self.state {
            State::Osc if self.held.starts_with(b"\x1b]52;") => MAX_CLIPBOARD,
            State::Osc => MAX_OSC,
            _ => MAX_CSI,
        };
        if self.held.len() < limit {
            self.held.push(b);
        } else {
            self.too_long = true;
            self.held.truncate(2);
            self.held.shrink_to_fit();
        }
    }

    fn finish_osc(&mut self, end: &[u8], emit: &mut impl FnMut(Part<'_>)) {
        let number = self.held[2..].split(|b| *b == b';').next().unwrap_or_default();
        if !self.too_long && OSC.contains(&number) {
            self.held.extend_from_slice(end);
            emit(Part::Bytes(&self.held));
        }
    }

    fn reset(&mut self) {
        *self = Self::default();
    }
}

/// The control sequence with these parameters and final byte, if it is passed on.
fn csi(params: &[u8], end: u8, cols: usize) -> Option<Vec<u8>> {
    match end {
        // Repeat the last character. One line of it is plenty.
        b'b' => {
            let n = std::str::from_utf8(params).ok()?;
            let n = if n.is_empty() { 1 } else { n.split([';', ':']).next()?.parse::<usize>().unwrap_or(cols) };
            Some(format!("\x1b[{}b", n.min(cols)).into_bytes())
        }
        // Save and restore the window title.
        b't' if params.starts_with(b"22") || params.starts_with(b"23") => None,
        _ => Some([b"\x1b[", params, &[end]].concat()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(pieces: &[&[u8]]) -> Vec<u8> {
        let mut f = Filter::default();
        let mut out = Vec::new();
        for p in pieces {
            f.feed(p, 80, |p| match p {
                Part::Bytes(b) | Part::Combining(b) => out.extend_from_slice(b),
            });
        }
        out
    }

    /// The result, which must not depend on how the output is cut into pieces.
    fn filtered(bytes: &[u8]) -> Vec<u8> {
        let whole = run(&[bytes]);
        let single: Vec<&[u8]> = bytes.chunks(1).collect();
        assert_eq!(run(&single), whole, "{:?}", String::from_utf8_lossy(bytes));
        whole
    }

    #[test]
    fn ordinary_output_is_not_changed() {
        for s in [
            "plain text\r\n",
            "\x1b[1;32mok\x1b[0m \x1b[?2004h\x1b[2K\x1b(B\x1b=\x1b7\x1b8\x1bM",
            "bl\u{e5}b\u{e6}r \u{4f60}\u{597d} \u{1f600} e\u{301}",
            "\x1b[38;2;1;2;3mx\x1b[5b",
            "\x1b]52;c;aGVsbG8=\x07\x1b]11;?\x1b\\",
            "\x1bP+q544e\x1b\\after",
            "\x1b[1\r\nm",
        ] {
            let expected = s.replace("\x1b[1\r\nm", "\r\n\x1b[1m");
            assert_eq!(String::from_utf8(filtered(s.as_bytes())).unwrap(), expected);
        }
        assert_eq!(filtered(b"\xff\xfea\xe4b"), b"\xff\xfea\xe4b", "not UTF-8");
    }

    #[test]
    fn repeats_are_limited_to_one_line() {
        assert_eq!(filtered(b"a\x1b[65535b"), b"a\x1b[80b");
        assert_eq!(filtered(b"a\x1b[99999999999999999999999b"), b"a\x1b[80b");
        assert_eq!(filtered(b"a\x1b[b"), b"a\x1b[1b");
    }

    #[test]
    fn titles_and_endless_sequences_are_dropped() {
        assert_eq!(filtered(b"a\x1b]0;title\x07b\x1b]2;title\x1b\\c\x1b[22;0td\x1b[23te"), b"ab\x1b\\cde");
        let long = [b"a\x1b]11;".as_slice(), &[b'x'; 10_000], b"\x07b"].concat();
        assert_eq!(filtered(&long), b"ab");
        let long = [b"a\x1b[".as_slice(), &[b'1'; 10_000], b"mb"].concat();
        assert_eq!(filtered(&long), b"ab");
        let mut f = Filter::default();
        f.feed(b"\x1b]52;c;", 80, |_| {});
        for _ in 0..200 {
            f.feed(&[b'A'; 100_000], 80, |_| panic!("nothing to pass on yet"));
        }
        assert!(f.held.capacity() <= 2 * MAX_CLIPBOARD);
    }

    #[test]
    fn cancelled_sequences_do_not_swallow_text() {
        assert_eq!(filtered(b"\x1b[12\x18a\x1b]0;x\x1ab\x1b\x1b[1mc"), b"ab\x1b\x1b[1mc");
    }
}
