//! The file next to each release that tells Kestrel what the update is. The first line
//! is a signature of the rest, so that access to the downloads is not enough to send out
//! a harmful update. Also used by `examples/sign-update.rs`, which writes it.

use data_encoding::{BASE64, HEXLOWER_PERMISSIVE};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};

/// In front of what is signed, so that a signature is good for nothing else.
pub const PURPOSE: &[u8] = b"Kestrel update 1\n";
/// No real one comes near this.
pub const MAX_SETUP: u64 = 300 << 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version([u32; 3]);

impl Version {
    /// Only plain versions such as 1.2.3: the text becomes part of addresses and file names.
    pub fn parse(s: &str) -> Option<Self> {
        let mut parts = s.split('.').map(|p| p.bytes().all(|b| b.is_ascii_digit()).then(|| p.parse().ok()).flatten());
        let v = Self([parts.next()??, parts.next()??, parts.next()??]);
        parts.next().is_none().then_some(v)
    }
}

impl std::fmt::Display for Version {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        let [a, b, c] = self.0;
        write!(f, "{a}.{b}.{c}")
    }
}

#[derive(Serialize, Deserialize)]
pub struct Contents {
    pub version: String,
    pub size: u64,
    pub sha256: String,
}

/// An update whose signature was checked.
#[derive(Clone, Debug, PartialEq)]
pub struct Update {
    pub version: Version,
    pub size: u64,
    pub sha256: [u8; 32],
}

pub fn setup_name(v: Version) -> String {
    format!("kestrel-{v}-setup.exe")
}

pub fn read(text: &str, key: &str) -> Option<Update> {
    let (signature, contents) = text.split_once('\n')?;
    let key: [u8; 32] = HEXLOWER_PERMISSIVE.decode(key.as_bytes()).ok()?.try_into().ok()?;
    let signature = Signature::from_slice(&BASE64.decode(signature.trim_end().as_bytes()).ok()?).ok()?;
    VerifyingKey::from_bytes(&key).ok()?.verify_strict(&[PURPOSE, contents.as_bytes()].concat(), &signature).ok()?;
    let c: Contents = serde_json::from_str(contents).ok()?;
    let sha256 = HEXLOWER_PERMISSIVE.decode(c.sha256.as_bytes()).ok()?.try_into().ok()?;
    let version = Version::parse(&c.version)?;
    (c.size <= MAX_SETUP).then_some(Update { version, size: c.size, sha256 })
}
