//! Reads and writes known_hosts files the way OpenSSH does: names in any case,
//! wildcards, hashed names, several names on a line and revoked keys.

use crate::config;
use hkdf::hmac::{Hmac, KeyInit, Mac};
use russh::keys::{parse_public_key_base64, PublicKey};
use std::path::Path;

/// One line that is about the host in question.
pub struct Entry {
    /// Counted from 1.
    pub line: usize,
    pub revoked: bool,
    /// None if the key cannot be read. The host is known all the same.
    pub key: Option<PublicKey>,
}

/// The name a host has in the file.
fn file_name(host: &str, port: u16) -> String {
    let host = host.trim().to_lowercase();
    if port == 22 { host } else { format!("[{host}]:{port}") }
}

/// A line split into its marker (or ""), names and the rest.
fn parts(line: &str) -> Option<(&str, &str, &str)> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let (first, rest) = line.split_once(char::is_whitespace)?;
    if !first.starts_with('@') {
        return Some(("", first, rest.trim()));
    }
    let (names, rest) = rest.trim().split_once(char::is_whitespace)?;
    Some((first, names, rest.trim()))
}

/// `*` stands for any text and `?` for any one character.
fn wildcard(pattern: &[u8], name: &[u8]) -> bool {
    let (mut p, mut n) = (0, 0);
    // Where to go on when a later part does not fit: after the last `*`.
    let mut retry = None;
    while n < name.len() {
        match pattern.get(p) {
            Some(b'*') => {
                retry = Some((p + 1, n));
                p += 1;
            }
            Some(c) if *c == b'?' || c.eq_ignore_ascii_case(&name[n]) => {
                p += 1;
                n += 1;
            }
            _ => match &mut retry {
                Some((after, from)) => {
                    *from += 1;
                    (p, n) = (*after, *from);
                }
                None => return false,
            },
        }
    }
    pattern[p..].iter().all(|c| *c == b'*')
}

/// `|1|salt|hash`: the name is only stored as an HMAC-SHA1.
fn hashed(pattern: &str, name: &str) -> bool {
    let decode = |s: &str| data_encoding::BASE64.decode(s.as_bytes()).ok();
    let Some((salt, hash)) = pattern.strip_prefix("|1|").and_then(|p| p.split_once('|')) else { return false };
    let (Some(salt), Some(hash)) = (decode(salt), decode(hash)) else { return false };
    let Ok(mut mac) = Hmac::<sha1::Sha1>::new_from_slice(&salt) else { return false };
    mac.update(name.as_bytes());
    mac.verify_slice(&hash).is_ok()
}

fn matches(names: &str, name: &str) -> bool {
    let mut found = false;
    for p in names.split(',') {
        if let Some(p) = p.strip_prefix('!') {
            if wildcard(p.as_bytes(), name.as_bytes()) {
                return false;
            }
        } else {
            found |= if p.starts_with('|') { hashed(p, name) } else { wildcard(p.as_bytes(), name.as_bytes()) };
        }
    }
    found
}

/// Everything the file says about this host. A missing file says nothing.
pub fn entries(host: &str, port: u16, path: &Path) -> std::io::Result<Vec<Entry>> {
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let name = file_name(host, port);
    let text = String::from_utf8_lossy(&bytes);
    let mut out = Vec::new();
    for (i, l) in text.lines().enumerate() {
        let Some((marker, names, rest)) = parts(l) else { continue };
        // Certificate authorities are not supported, so such a line says nothing.
        if !matches!(marker, "" | "@revoked") || !matches(names, &name) {
            continue;
        }
        let key = rest.split_whitespace().nth(1).and_then(|k| parse_public_key_base64(k).ok());
        out.push(Entry { line: i + 1, revoked: marker == "@revoked", key });
    }
    Ok(out)
}

/// Make `key` the only one that the file has for this host.
pub fn replace(host: &str, port: u16, key: &PublicKey, path: &Path) -> std::io::Result<()> {
    let name = file_name(host, port);
    // Anything else could match other hosts or start another line.
    if host.trim().is_empty() || host.trim().contains(|c: char| c.is_whitespace() || c.is_control() || ",*?!|#@".contains(c)) {
        return Err(std::io::Error::other("the host name has characters that cannot be saved"));
    }
    let _only = config::lock_file(path);
    let text = match std::fs::read(path) {
        Ok(b) => String::from_utf8_lossy(&b).into_owned(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(e),
    };
    let mut out = String::new();
    for l in text.lines() {
        match parts(l) {
            Some(("", names, rest)) if matches(names, &name) => {
                // Other hosts on the line keep their key.
                let mut others: Vec<String> =
                    names.split(',').filter(|p| !p.eq_ignore_ascii_case(&name) && !(p.starts_with('|') && hashed(p, &name))).map(String::from).collect();
                if others.iter().any(|p| !p.starts_with('!')) {
                    if matches(&others.join(","), &name) {
                        others.push(format!("!{name}"));
                    }
                    out += &format!("{} {rest}\n", others.join(","));
                }
            }
            _ => out += &format!("{l}\n"),
        }
    }
    let key = PublicKey::new(key.key_data().clone(), "").to_openssh().map_err(std::io::Error::other)?;
    out += &format!("{name} {}\n", key.trim());
    config::write_private(path, out.as_bytes())
}

/// Add the lines of another file, and return how many. Hosts that this file already
/// has a key for are left alone: only the user can decide to trust another one.
pub fn add(text: &str, path: &Path) -> std::io::Result<usize> {
    let _only = config::lock_file(path);
    let mut out = match std::fs::read(path) {
        Ok(b) => String::from_utf8_lossy(&b).into_owned(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(e),
    };
    let here: Vec<String> = out.lines().map(String::from).collect();
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    let mut added = 0;
    for l in text.lines().filter(|l| !l.contains(|c: char| c.is_control() && c != '\t')) {
        let Some((marker, names, rest)) = parts(l) else { continue };
        if PublicKey::from_openssh(rest).is_err() || here.iter().any(|h| h.trim() == l.trim()) {
            continue;
        }
        let new: Vec<String> = match marker {
            "@revoked" => vec![l.trim().to_string()],
            // Patterns and hashed names cannot be compared with what is here.
            "" => names
                .to_lowercase()
                .split(',')
                .filter(|n| !n.is_empty() && !n.contains(['*', '?', '!', '|']))
                .filter(|n| !here.iter().any(|h| parts(h).is_some_and(|(m, names, _)| m.is_empty() && matches(names, n))))
                .map(|n| format!("{n} {rest}"))
                .collect(),
            _ => continue,
        };
        added += new.len();
        out.extend(new.iter().map(|l| format!("{l}\n")));
    }
    if added > 0 {
        config::write_private(path, out.as_bytes())?;
    }
    Ok(added)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_match_like_in_openssh() {
        assert!(matches("a.example,b.example", "b.example"));
        assert!(matches("B.Example", "b.example") && matches("*.example", "x.y.example") && matches("10.0.0.?", "10.0.0.7"));
        assert!(!matches("*.example", "example") && !matches("a", "ab") && !matches("ab", "a"));
        assert!(!matches("*.example,!db.example", "db.example"), "excluded");
        assert!(matches("[srv]:2222", "[srv]:2222") && !matches("srv", "[srv]:2222"));
        assert!(wildcard(b"a*b*c", b"a-b-b-c") && !wildcard(b"a*b*c", b"a-c-b"));
        // From the OpenSSH manual pages' format: HMAC-SHA1 of "srv" with a salt of zeros.
        let mut mac = Hmac::<sha1::Sha1>::new_from_slice(&[0; 20]).unwrap();
        mac.update(b"srv");
        let e = |b: &[u8]| data_encoding::BASE64.encode(b);
        let line = format!("|1|{}|{}", e(&[0; 20]), e(&mac.finalize().into_bytes()));
        assert!(matches(&line, "srv") && !matches(&line, "srv2"));
        assert!(!matches("|1|x", "srv") && !matches("|1|!!|??", "srv"));
    }

    #[test]
    fn lines_are_split_at_any_space() {
        assert_eq!(parts("  srv\tssh-rsa  AAAA note"), Some(("", "srv", "ssh-rsa  AAAA note")));
        assert_eq!(parts("@revoked\t* ssh-rsa AAAA"), Some(("@revoked", "*", "ssh-rsa AAAA")));
        assert_eq!(parts(" # srv ssh-rsa AAAA"), None);
        assert_eq!(parts("srv"), None);
    }
}
