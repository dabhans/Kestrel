//! Encrypted credential vault.
//!
//! All credentials live in one file (`vault.json`). Its contents are encrypted
//! with XChaCha20-Poly1305 under a random 256-bit data key. The data key is
//! never written in the clear; it is protected by:
//!   * a master password (Argon2id key derivation, key wrapped with XChaCha20-Poly1305),
//!   * optionally the OS keychain (Windows Credential Manager / macOS Keychain /
//!     Secret Service), which lets the vault unlock automatically for the user,
//!   * optionally FIDO2 security keys (YubiKey and others) through the hmac-secret
//!     extension, see `crate::fido`.
//!
//! Security keys share one random 256-bit "hardware share" `H`. Every key stores
//! `H` encrypted under its own hmac-secret output, and `H` is also stored
//! encrypted under the data key `K` so it can be re-wrapped while unlocked.
//!   * Quick unlock (default): `K` is additionally stored encrypted under `H`, so any
//!     registered key alone unlocks the vault; the master password still works.
//!   * Required: the master password wraps `K xor H` instead of `K`, so both the
//!     password and a key are needed. OS keychain unlock is not allowed then.
//!
//! Changing the master password, removing a security key, turning "required" on or
//! off and turning automatic unlock off all replace `K` and `H` (see `rekey`).
//! Otherwise an old copy of the file, together with the old password or the removed
//! key, would still reveal the keys of the current one. To seal the new `H` for keys
//! that are not plugged in, an X25519 key pair is derived from each key's hmac-secret
//! output, and its public half is kept in the file.
//!
//! Older versions kept the hmac-secret output itself, sealed under `K`. Whoever has a
//! copy from then and what opened it knows that output, so such a key has to be
//! registered again before old copies are useless (`SecurityKeyEntry::renew`).
//!
//! The settings are also stored inside the encrypted contents, and those count: a
//! program that can write the file but not open it must not turn protection off.
//!
//! Several Kestrel windows may use the file at once. Every change starts from what
//! is on disk (`refresh`), and `save` never replaces a file it has not seen.

use crate::config::{self, config_dir};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::time::{Duration, Instant};
use uuid::Uuid;
use curve25519_dalek::MontgomeryPoint;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const AAD_DATA: &[u8] = b"kestrel-vault-v1/data";
const AAD_KEY: &[u8] = b"kestrel-vault-v1/key";
const AAD_KEY_SPLIT: &[u8] = b"kestrel-vault-v1/key-xor-hardware";
const AAD_HW_SHARE: &[u8] = b"kestrel-vault-v1/hardware-share";
const AAD_HW_UNLOCK: &[u8] = b"kestrel-vault-v1/hardware-unlock";
const AAD_HW_KEY: &[u8] = b"kestrel-vault-v1/security-key";
const AAD_HW_SEALED: &[u8] = b"kestrel-vault-v1/security-key-x25519";
const INFO_PRIVATE: &[u8] = b"kestrel-vault-v1/x25519-private-key";
const INFO_SHARED: &[u8] = b"kestrel-vault-v1/x25519-shared-key";
/// Message returned by `unlock` when a security key is also required.
pub const NEEDS_SECURITY_KEY: &str = "This vault also requires a security key";
const AAD_HW_SECRET: &[u8] = b"kestrel-vault-v1/security-key-secret";
/// Message when another window changed the vault in a way this one cannot follow.
const CHANGED: &str = "The vault was changed in another Kestrel window, so it was locked here. Unlock it and try again.";
/// Work for each guess of a password: memory in KB, rounds, threads.
pub const KDF: (u32, u32, u32) = (64 * 1024, 3, 1);
const KEYCHAIN_USER: &str = "vault-key";

#[derive(Clone, Default, PartialEq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct Credential {
    #[zeroize(skip)]
    #[serde(default)]
    pub id: Uuid,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    /// Private key in OpenSSH/PEM text form.
    #[serde(default)]
    pub private_key: String,
    #[serde(default)]
    pub key_passphrase: String,
    #[serde(default)]
    pub notes: String,
}

impl Credential {
    pub fn new() -> Self {
        let mut c = Self::default();
        c.id = Uuid::new_v4();
        c
    }
    pub fn kind(&self) -> &'static str {
        match (!self.password.is_empty(), !self.private_key.trim().is_empty()) {
            (true, true) => "Password + key",
            (false, true) => "Private key",
            (true, false) => "Password",
            (false, false) => "Username only",
        }
    }
}

/// Secrets resolved for one connection.
#[derive(Clone, Default, Zeroize, ZeroizeOnDrop)]
pub struct Secrets {
    pub username: String,
    pub password: String,
    pub private_key: String,
    pub key_passphrase: String,
}

impl From<&Credential> for Secrets {
    fn from(c: &Credential) -> Self {
        Secrets {
            username: c.username.clone(),
            password: c.password.clone(),
            private_key: c.private_key.clone(),
            key_passphrase: c.key_passphrase.clone(),
        }
    }
}

#[derive(Default, Serialize, Deserialize, Zeroize)]
struct Contents {
    credentials: Vec<Credential>,
    /// Missing in files from older versions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[zeroize(skip)]
    settings: Option<Settings>,
}

/// The settings of the file, as this vault last saved them.
#[derive(Clone, Serialize, Deserialize)]
struct Settings {
    os_keychain: bool,
    hw_salt: String,
    security_keys: Vec<SecurityKeyEntry>,
    require_security_key: bool,
    unlock_at_start: bool,
    auto_lock_minutes: u32,
}

impl Settings {
    fn of(f: &VaultFile) -> Self {
        Self {
            os_keychain: f.os_keychain,
            hw_salt: f.hw_salt.clone(),
            security_keys: f.security_keys.clone(),
            require_security_key: f.require_security_key,
            unlock_at_start: f.unlock_at_start,
            auto_lock_minutes: f.auto_lock_minutes,
        }
    }
    fn apply(self, f: &mut VaultFile) {
        f.os_keychain = self.os_keychain;
        f.hw_salt = self.hw_salt;
        f.security_keys = self.security_keys;
        f.require_security_key = self.require_security_key;
        f.unlock_at_start = self.unlock_at_start;
        f.auto_lock_minutes = self.auto_lock_minutes;
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct PasswordWrap {
    salt: String,
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
    nonce: String,
    wrapped_key: String,
}

#[derive(Clone, Default, Serialize, Deserialize)]
struct Sealed {
    nonce: String,
    data: String,
}

/// One registered FIDO2 security key.
#[derive(Clone, Serialize, Deserialize)]
struct SecurityKeyEntry {
    id: Uuid,
    name: String,
    /// FIDO2 credential id (hex).
    credential_id: String,
    /// The hardware share, sealed for this key's public key. Older versions sealed it
    /// with the hmac-secret output itself.
    share: Sealed,
    /// The public key derived from the hmac-secret output (hex). Missing for keys
    /// registered by older versions until they are next used to unlock.
    #[serde(default)]
    public: Option<String>,
    /// An older version stored this key's hmac-secret output, so copies of the file
    /// from then can reveal what is sealed for it. Registering it again gives it a
    /// new one.
    #[serde(default)]
    renew: bool,
    /// Where older versions stored it, sealed with the data key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    secret: Option<Sealed>,
}

impl SecurityKeyEntry {
    fn public_key(&self) -> Option<[u8; 32]> {
        unhex(self.public.as_ref()?).ok()?.try_into().ok()
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct VaultFile {
    version: u32,
    password: Option<PasswordWrap>,
    os_keychain: bool,
    nonce: String,
    data: String,
    /// hmac-secret salt sent to every security key (hex, 32 bytes).
    #[serde(default)]
    hw_salt: String,
    #[serde(default)]
    security_keys: Vec<SecurityKeyEntry>,
    /// Hardware share sealed with the data key.
    #[serde(default)]
    hw_share: Option<Sealed>,
    /// Data key sealed with the hardware share (quick unlock mode only).
    #[serde(default)]
    hw_unlock: Option<Sealed>,
    /// The master password wraps `K xor H`: both password and key are needed.
    #[serde(default)]
    require_security_key: bool,
    /// Kestrel stays locked at startup until the vault is unlocked.
    #[serde(default)]
    unlock_at_start: bool,
    /// Lock the vault after this many minutes without input; 0 = never.
    #[serde(default = "default_auto_lock")]
    auto_lock_minutes: u32,
    /// Name of this vault's entry in the OS keychain. Empty for the name that older
    /// versions used for every vault.
    #[serde(default)]
    keychain_id: String,
}

fn default_auto_lock() -> u32 {
    15
}

/// JSON in a buffer that has the right size from the start. A growing one would leave
/// parts of the secrets behind in memory.
pub(crate) fn to_json<T: Serialize>(contents: &T) -> Result<Zeroizing<Vec<u8>>, String> {
    struct Count(usize);
    impl std::io::Write for Count {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0 += b.len();
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut size = Count(0);
    serde_json::to_writer(&mut size, contents).map_err(|e| e.to_string())?;
    let mut out = Zeroizing::new(Vec::with_capacity(size.0));
    serde_json::to_writer(&mut *out, contents).map_err(|e| e.to_string())?;
    Ok(out)
}

fn parse(bytes: &[u8]) -> Option<VaultFile> {
    serde_json::from_slice(bytes).ok()
}

/// What to send to the security keys for an unlock.
#[derive(Clone)]
pub struct KeyChallenge {
    pub salt: [u8; 32],
    pub credential_ids: Vec<Vec<u8>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// No vault has been created yet.
    Missing,
    Locked,
    Unlocked,
}

pub struct Vault {
    path: PathBuf,
    file: Option<VaultFile>,
    /// What is on disk, as far as this window knows.
    seen: Option<Vec<u8>>,
    key: Option<Zeroizing<[u8; 32]>>,
    /// Hardware share, known while unlocked once a security key is registered.
    hw: Option<Zeroizing<[u8; 32]>>,
    contents: Contents,
    /// When the file was last looked at, and its time and size then.
    looked: Option<(Instant, Option<(std::time::SystemTime, u64)>)>,
    /// Last error from automatic unlock (e.g. keychain entry missing).
    pub auto_unlock_error: Option<String>,
    /// Why the vault was locked without the user asking for it.
    pub notice: Option<String>,
    /// Credentials that were changed or deleted. Open sessions still have the old ones.
    pub changed: Vec<Uuid>,
}

impl Drop for Vault {
    fn drop(&mut self) {
        self.contents.zeroize();
    }
}

pub(crate) fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub(crate) fn unhex(s: &str) -> Result<Vec<u8>, String> {
    data_encoding::HEXLOWER_PERMISSIVE.decode(s.as_bytes()).map_err(|_| "corrupt vault (hex)".to_string())
}

pub(crate) fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).expect("OS random number generator unavailable");
    b
}

pub(crate) fn seal(key: &[u8; 32], aad: &[u8], plain: &[u8]) -> Result<(String, String), String> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let nonce = random::<24>();
    let ct = cipher
        .encrypt(&XNonce::from(nonce), Payload { msg: plain, aad })
        .map_err(|_| "encryption failed".to_string())?;
    Ok((hex(&nonce), hex(&ct)))
}

pub(crate) fn open(key: &[u8; 32], aad: &[u8], nonce: &str, ct: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let n = unhex(nonce)?;
    let nonce = XNonce::try_from(&n[..]).map_err(|_| "corrupt vault (nonce)".to_string())?;
    let ct = unhex(ct)?;
    cipher
        .decrypt(&nonce, Payload { msg: &ct, aad })
        .map(Zeroizing::new)
        .map_err(|_| "decryption failed".to_string())
}

fn seal_to(key: &[u8; 32], aad: &[u8], plain: &[u8]) -> Result<Sealed, String> {
    let (nonce, data) = seal(key, aad, plain)?;
    Ok(Sealed { nonce, data })
}

fn open32(key: &[u8; 32], aad: &[u8], s: &Sealed) -> Result<Zeroizing<[u8; 32]>, String> {
    let raw = open(key, aad, &s.nonce, &s.data)?;
    let out: [u8; 32] = raw.as_slice().try_into().map_err(|_| "corrupt vault (key length)".to_string())?;
    Ok(Zeroizing::new(out))
}

fn derive(input: &[u8; 32], info: &[&[u8]]) -> Zeroizing<[u8; 32]> {
    let mut out = Zeroizing::new([0u8; 32]);
    hkdf::Hkdf::<sha2::Sha256>::new(None, input).expand_multi_info(info, &mut out[..]).expect("32 bytes is a valid length");
    out
}

/// The public key for a security key's hmac-secret output.
fn public_key(secret: &[u8; 32]) -> [u8; 32] {
    MontgomeryPoint::mul_base_clamped(*derive(secret, &[INFO_PRIVATE])).to_bytes()
}

fn shared_key(private: &[u8; 32], public: &[u8; 32], sender: &[u8; 32], receiver: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, String> {
    let shared = Zeroizing::new(MontgomeryPoint(*public).mul_clamped(*private).to_bytes());
    if *shared == [0u8; 32] {
        return Err("corrupt vault (public key)".into());
    }
    Ok(derive(&shared, &[INFO_SHARED, sender, receiver]))
}

/// Seal the hardware share so that only the security key with this public key opens it.
/// The sender's public key goes in front of the data.
fn seal_share(receiver: &[u8; 32], share: &[u8; 32]) -> Result<Sealed, String> {
    let private = Zeroizing::new(random::<32>());
    let sender = MontgomeryPoint::mul_base_clamped(*private).to_bytes();
    let mut s = seal_to(&*shared_key(&private, receiver, &sender, receiver)?, AAD_HW_SEALED, share)?;
    s.data.insert_str(0, &hex(&sender));
    Ok(s)
}

/// Open the hardware share with a security key's hmac-secret output.
fn open_share(secret: &[u8; 32], s: &Sealed) -> Result<Zeroizing<[u8; 32]>, String> {
    // 32 bytes and their tag, as older versions stored it.
    if s.data.len() == 2 * (32 + 16) {
        return open32(secret, AAD_HW_KEY, s);
    }
    let (sender, data) = s.data.split_at_checked(64).ok_or("corrupt vault (share)")?;
    let sender: [u8; 32] = unhex(sender)?.try_into().map_err(|_| "corrupt vault (share)")?;
    let private = derive(secret, &[INFO_PRIVATE]);
    let key = shared_key(&private, &sender, &sender, &public_key(secret))?;
    open32(&key, AAD_HW_SEALED, &Sealed { nonce: s.nonce.clone(), data: data.to_string() })
}

fn xor32(a: &[u8; 32], b: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut out = Zeroizing::new([0u8; 32]);
    for i in 0..32 {
        out[i] = a[i] ^ b[i];
    }
    out
}

pub(crate) fn derive_kek(password: &str, salt: &[u8], m: u32, t: u32, p: u32) -> Result<Zeroizing<[u8; 32]>, String> {
    let params = Params::new(m, t, p, Some(32)).map_err(|e| e.to_string())?;
    let mut out = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password.as_bytes(), salt, &mut out[..])
        .map_err(|e| e.to_string())?;
    Ok(out)
}

/// The keychain entry of the vault with this `keychain_id`.
fn keychain(id: &str) -> Result<keyring::Entry, String> {
    // A custom config folder is a separate profile with its own key.
    let user = match crate::config::custom_config_dir() {
        Some(d) => format!("{KEYCHAIN_USER}:{}", d.display()),
        None => KEYCHAIN_USER.to_string(),
    };
    let user = if id.is_empty() { user } else { format!("{KEYCHAIN_USER}:{id}") };
    keyring::Entry::new("kestrel", &user).map_err(|e| format!("OS keychain unavailable: {e}"))
}

impl Vault {
    pub fn path_default() -> PathBuf {
        config_dir().join("vault.json")
    }

    /// Load the vault file and unlock it via the OS keychain if enabled.
    pub fn load() -> Self {
        Self::load_from(Self::path_default(), true)
    }

    pub fn load_from(path: PathBuf, auto_unlock: bool) -> Self {
        let seen = std::fs::read(&path).ok();
        let file = seen.as_deref().and_then(parse);
        let mut v = Vault { path, file, seen, key: None, hw: None, contents: Contents::default(), looked: None, auto_unlock_error: None, notice: None, changed: Vec::new() };
        if auto_unlock && v.file.as_ref().is_some_and(|f| f.os_keychain && !f.require_security_key && !f.unlock_at_start) {
            if let Err(e) = v.unlock_with_keychain() {
                v.auto_unlock_error = Some(e);
            }
        }
        v
    }

    pub fn state(&self) -> State {
        match (&self.file, &self.key) {
            (None, _) => State::Missing,
            (Some(_), None) => State::Locked,
            (Some(_), Some(_)) => State::Unlocked,
        }
    }

    /// There is a vault file, but it cannot be read.
    pub fn is_damaged(&self) -> bool {
        self.file.is_none() && self.path.exists()
    }

    /// Pick up changes another Kestrel window made to the file.
    fn refresh(&mut self) -> Result<(), String> {
        let now = std::fs::read(&self.path).ok();
        if now == self.seen || now.is_none() {
            return Ok(());
        }
        let file = now.as_deref().and_then(parse).ok_or("The vault file on disk is damaged. Nothing was changed.")?;
        self.file = Some(file);
        self.seen = now;
        if let Some(key) = self.key.clone() {
            if self.decrypt_with(key).is_err() {
                return Err(self.lock_changed());
            }
        }
        Ok(())
    }

    /// Notice what another Kestrel window did to the file. Call it now and then.
    /// Returns whether something changed.
    pub fn follow_file(&mut self) -> bool {
        const EVERY: Duration = Duration::from_secs(2);
        if self.looked.is_some_and(|(at, _)| at.elapsed() < EVERY) {
            return false;
        }
        let stamp = std::fs::metadata(&self.path).ok().and_then(|m| Some((m.modified().ok()?, m.len())));
        let before = self.looked.replace((Instant::now(), stamp));
        if before.is_some_and(|(_, s)| s == stamp) {
            return false;
        }
        let seen = self.seen.clone();
        // A damaged file is reported when it is needed.
        let _ = self.refresh();
        self.seen != seen
    }

    /// Check the master password before a change to who can open the vault. An
    /// unlocked window that was left alone must not be enough for that.
    pub fn check_master(&self, master: &str) -> Result<(), String> {
        if self.key.is_none() {
            return Err("Vault is locked".into());
        }
        if self.has_master_password() {
            self.open_password_wrap(master)?;
        }
        Ok(())
    }

    fn lock_changed(&mut self) -> String {
        self.lock();
        self.notice = Some(CHANGED.into());
        CHANGED.into()
    }

    pub fn has_master_password(&self) -> bool {
        self.file.as_ref().is_some_and(|f| f.password.is_some())
    }

    pub fn uses_keychain(&self) -> bool {
        self.file.as_ref().is_some_and(|f| f.os_keychain)
    }

    /// Registered security keys as (id, name).
    pub fn security_keys(&self) -> Vec<(Uuid, String)> {
        self.file.as_ref().map(|f| f.security_keys.iter().map(|k| (k.id, k.name.clone())).collect()).unwrap_or_default()
    }

    /// Both the master password and a security key are needed to unlock.
    pub fn requires_security_key(&self) -> bool {
        self.file.as_ref().is_some_and(|f| f.require_security_key)
    }

    /// The user has to unlock the vault before Kestrel can be used.
    pub fn unlocks_at_start(&self) -> bool {
        self.file.as_ref().is_some_and(|f| f.unlock_at_start)
    }

    /// Minutes without input after which the vault locks itself; 0 = never. Not used
    /// with OS keychain unlock, where anyone at this computer can unlock it again.
    pub fn auto_lock_minutes(&self) -> u32 {
        self.file.as_ref().map_or(0, |f| if f.os_keychain { 0 } else { f.auto_lock_minutes })
    }

    pub fn set_auto_lock_minutes(&mut self, minutes: u32) -> Result<(), String> {
        self.refresh()?;
        self.file.as_mut().ok_or("No vault")?.auto_lock_minutes = minutes;
        self.save()
    }

    /// The challenge for an unlock with any registered key, if there are keys.
    pub fn key_challenge(&self) -> Option<KeyChallenge> {
        let f = self.file.as_ref()?;
        if f.security_keys.is_empty() {
            return None;
        }
        let salt: [u8; 32] = unhex(&f.hw_salt).ok()?.try_into().ok()?;
        let credential_ids = f.security_keys.iter().filter_map(|k| unhex(&k.credential_id).ok()).collect();
        Some(KeyChallenge { salt, credential_ids })
    }

    /// The salt to evaluate a newly registered key with; created on first use.
    pub fn registration_salt(&mut self) -> Result<[u8; 32], String> {
        self.refresh()?;
        let f = self.file.as_mut().ok_or("No vault")?;
        if let Ok(Ok(s)) = unhex(&f.hw_salt).map(<[u8; 32]>::try_from) {
            return Ok(s);
        }
        let s = random::<32>();
        f.hw_salt = hex(&s);
        // Stored right away, so another window cannot come up with a different one.
        self.save()?;
        Ok(s)
    }

    /// Create a new, empty vault protected by `master`. OS keychain unlock is an
    /// optional convenience on top of the master password.
    pub fn create(&mut self, master: &str, os_keychain: bool) -> Result<(), String> {
        if master.is_empty() {
            return Err("A master password is required".into());
        }
        if let Ok(bytes) = std::fs::read(&self.path) {
            if let Some(f) = parse(&bytes) {
                self.file = Some(f);
                self.seen = Some(bytes);
                return Err("Another Kestrel window has already created a vault. Unlock it instead.".into());
            }
        }
        if self.path.exists() {
            // Never overwrite a file that may still be repaired.
            let secs = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
            std::fs::rename(&self.path, self.path.with_file_name(format!("vault-damaged-{secs}.json")))
                .map_err(|e| format!("Could not set the damaged vault file aside: {e}"))?;
        }
        self.seen = None;
        self.key = Some(Zeroizing::new(random::<32>()));
        self.contents = Contents::default();
        self.hw = None;
        let file = VaultFile {
            version: 1,
            password: None,
            os_keychain: false,
            nonce: String::new(),
            data: String::new(),
            hw_salt: String::new(),
            security_keys: Vec::new(),
            hw_share: None,
            hw_unlock: None,
            require_security_key: false,
            unlock_at_start: false,
            auto_lock_minutes: default_auto_lock(),
            keychain_id: String::new(),
        };
        if let Err(e) = self.rekey(file, master) {
            self.lock();
            self.file = None;
            return Err(e);
        }
        if os_keychain {
            self.store_in_keychain()?;
        }
        Ok(())
    }

    fn decrypt_with(&mut self, key: Zeroizing<[u8; 32]>) -> Result<(), String> {
        let f = self.file.as_mut().ok_or("No vault")?;
        let plain = open(&key, AAD_DATA, &f.nonce, &f.data)?;
        let mut contents: Contents = serde_json::from_slice(&plain).map_err(|e| format!("corrupt vault: {e}"))?;
        let hw = match &f.hw_share {
            Some(s) => Some(open32(&key, AAD_HW_SHARE, s)?),
            None => None,
        };
        if let Some(s) = contents.settings.take() {
            s.apply(f);
        }
        for k in &mut f.security_keys {
            if let Some(s) = k.secret.take() {
                k.renew = true;
                k.public = open32(&key, AAD_HW_SECRET, &s).ok().map(|s| hex(&public_key(&s)));
            }
        }
        for old in &self.contents.credentials {
            if !contents.credentials.iter().any(|c| c.id == old.id && c.password == old.password && c.username == old.username) {
                self.changed.push(old.id);
            }
        }
        self.contents.zeroize();
        self.contents = contents;
        self.hw = hw;
        self.key = Some(key);
        self.notice = None;
        Ok(())
    }

    /// Keep the public key of a key registered by an older version, for `rekey`.
    fn remember_public(&mut self, credential_id: &[u8], secret: &[u8; 32]) {
        let Some(f) = self.file.as_mut() else { return };
        let id = hex(credential_id);
        let Some(entry) = f.security_keys.iter_mut().find(|k| k.credential_id == id && k.public.is_none()) else { return };
        entry.public = Some(hex(&public_key(secret)));
        // Unlocking worked; if this cannot be stored now, it will be next time.
        let _ = self.save();
    }

    /// Unwrap whatever the master password protects: `K`, or `K xor H` when a
    /// security key is required.
    fn open_password_wrap(&self, master: &str) -> Result<Zeroizing<[u8; 32]>, String> {
        let f = self.file.as_ref().ok_or("No vault")?;
        let w = f.password.clone().ok_or("This vault has no master password")?;
        let salt = unhex(&w.salt)?;
        let kek = derive_kek(master, &salt, w.m_cost, w.t_cost, w.p_cost)?;
        let aad = if f.require_security_key { AAD_KEY_SPLIT } else { AAD_KEY };
        let raw = open(&kek, aad, &w.nonce, &w.wrapped_key).map_err(|_| "Wrong master password".to_string())?;
        let key: [u8; 32] = raw.as_slice().try_into().map_err(|_| "corrupt vault (key)")?;
        Ok(Zeroizing::new(key))
    }

    /// The hardware share from a security key's hmac-secret output.
    fn open_hardware_share(&self, credential_id: &[u8], secret: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, String> {
        let f = self.file.as_ref().ok_or("No vault")?;
        let id = hex(credential_id);
        let entry = f.security_keys.iter().find(|k| k.credential_id == id).ok_or("This security key is not registered with the vault")?;
        open_share(secret, &entry.share).map_err(|_| "The security key's response did not match".to_string())
    }

    pub fn unlock(&mut self, master: &str) -> Result<(), String> {
        self.refresh()?;
        if self.requires_security_key() {
            // Check the password first so a typo is reported before asking for the key.
            self.open_password_wrap(master)?;
            return Err(NEEDS_SECURITY_KEY.into());
        }
        let key = self.open_password_wrap(master)?;
        self.decrypt_with(key)
    }

    /// Unlock with a security key alone (quick unlock mode).
    pub fn unlock_with_security_key(&mut self, credential_id: &[u8], secret: &[u8; 32]) -> Result<(), String> {
        self.refresh()?;
        if self.requires_security_key() {
            return Err("This vault needs the master password as well".into());
        }
        let h = self.open_hardware_share(credential_id, secret)?;
        let f = self.file.as_ref().ok_or("No vault")?;
        let sealed = f.hw_unlock.clone().ok_or("Security key unlock is not set up")?;
        let key = open32(&h, AAD_HW_UNLOCK, &sealed)?;
        self.decrypt_with(key)?;
        self.remember_public(credential_id, secret);
        Ok(())
    }

    /// Unlock with the master password and a security key (required mode).
    pub fn unlock_with_password_and_key(&mut self, master: &str, credential_id: &[u8], secret: &[u8; 32]) -> Result<(), String> {
        self.refresh()?;
        let split = self.open_password_wrap(master)?;
        if !self.requires_security_key() {
            return self.decrypt_with(split);
        }
        let h = self.open_hardware_share(credential_id, secret)?;
        self.decrypt_with(xor32(&split, &h))?;
        self.remember_public(credential_id, secret);
        Ok(())
    }

    pub fn unlock_with_keychain(&mut self) -> Result<(), String> {
        self.refresh()?;
        let entry = keychain(&self.file.as_ref().ok_or("No vault")?.keychain_id)?;
        let stored = Zeroizing::new(entry.get_password().map_err(|e| format!("Keychain: {e}"))?);
        let raw = Zeroizing::new(unhex(&stored)?);
        let key: [u8; 32] = raw.as_slice().try_into().map_err(|_| "Keychain entry is invalid")?;
        self.decrypt_with(Zeroizing::new(key))
    }

    pub fn lock(&mut self) {
        self.key = None;
        self.hw = None;
        self.contents.zeroize();
    }

    /// Register a security key, given its credential id and its hmac-secret output
    /// for `registration_salt()`. Requires unlocked, and the master password.
    pub fn add_security_key(&mut self, name: &str, credential_id: &[u8], secret: &[u8; 32], master: &str) -> Result<(), String> {
        self.refresh()?;
        self.check_master(master)?;
        let key = self.key.clone().ok_or("Vault is locked")?;
        let mut f = self.file.clone().ok_or("No vault")?;
        let id_hex = hex(credential_id);
        if f.security_keys.iter().any(|k| k.credential_id == id_hex) {
            return Err("This security key is already registered".into());
        }
        if !unhex(&f.hw_salt).is_ok_and(|s| s.len() == 32) {
            return Err("Security key salt is missing".into());
        }
        let h = match &self.hw {
            Some(h) => h.clone(),
            None => Zeroizing::new(random::<32>()),
        };
        let public = public_key(secret);
        let share = seal_share(&public, &h)?;
        if f.hw_share.is_none() {
            f.hw_share = Some(seal_to(&key, AAD_HW_SHARE, &h[..])?);
        }
        if !f.require_security_key {
            f.hw_unlock = Some(seal_to(&h, AAD_HW_UNLOCK, &key[..])?);
        }
        let name = if name.trim().is_empty() { format!("Security key {}", f.security_keys.len() + 1) } else { name.trim().to_string() };
        f.security_keys.push(SecurityKeyEntry { id: Uuid::new_v4(), name, credential_id: id_hex, share, public: Some(hex(&public)), renew: false, secret: None });
        self.replace(f, key, Some(h))
    }

    /// Remove a registered key. The last key cannot be removed while one is required.
    /// Needs the master password to replace the vault's keys. See `rekey` for the names
    /// it returns.
    pub fn remove_security_key(&mut self, id: Uuid, master: &str) -> Result<Vec<String>, String> {
        self.refresh()?;
        self.check_master(master)?;
        let mut f = self.file.clone().ok_or("No vault")?;
        if f.require_security_key && f.security_keys.len() <= 1 {
            return Err("Turn off \"Require a security key\" before removing the last key".into());
        }
        f.security_keys.retain(|k| k.id != id);
        self.rekey(f, master)
    }

    /// Turn "require a security key" on or off. Needs the master password to re-wrap
    /// the key. Turning it on also turns off OS keychain unlock.
    pub fn set_require_security_key(&mut self, enabled: bool, master: &str) -> Result<Vec<String>, String> {
        self.refresh()?;
        self.check_master(master)?;
        let mut f = self.file.clone().ok_or("No vault")?;
        if enabled == f.require_security_key {
            return Ok(Vec::new());
        }
        if enabled && (self.hw.is_none() || f.security_keys.is_empty()) {
            return Err("Add a security key first".into());
        }
        f.require_security_key = enabled;
        f.os_keychain &= !enabled;
        self.rekey(f, master)
    }

    /// Set or change the master password (it cannot be removed). Requires unlocked, and
    /// the current master password if there is one.
    pub fn set_master_password(&mut self, current: &str, master: &str) -> Result<Vec<String>, String> {
        if master.is_empty() {
            return Err("Master password cannot be empty".into());
        }
        self.refresh()?;
        self.check_master(current)?;
        self.rekey(self.file.clone().ok_or("No vault")?, master)
    }

    /// Save `f` with a new data key and a new hardware share, protected by `master` and
    /// the security keys in `f`. On failure nothing changes, unless the vault had to be
    /// locked because another window changed it. Returns the names of security keys
    /// that keep old copies of the file useful until they are registered again.
    fn rekey(&mut self, mut f: VaultFile, master: &str) -> Result<Vec<String>, String> {
        if self.key.is_none() {
            return Err("Vault is locked".into());
        }
        let weak = f.security_keys.iter().filter(|k| k.renew || k.public_key().is_none()).map(|k| k.name.clone()).collect();
        let key = Zeroizing::new(random::<32>());
        let hw = if f.security_keys.is_empty() {
            None
        } else if f.security_keys.iter().all(|k| k.public_key().is_some()) {
            Some(Zeroizing::new(random::<32>()))
        } else {
            // A key we cannot seal a new share for would stop working.
            Some(self.hw.clone().ok_or("Security key share is not available")?)
        };
        match &hw {
            Some(h) => {
                for k in &mut f.security_keys {
                    if let Some(public) = k.public_key() {
                        k.share = seal_share(&public, h)?;
                    }
                }
                f.hw_share = Some(seal_to(&key, AAD_HW_SHARE, &h[..])?);
                f.hw_unlock = if f.require_security_key { None } else { Some(seal_to(h, AAD_HW_UNLOCK, &key[..])?) };
            }
            None => {
                f.hw_share = None;
                f.hw_unlock = None;
                f.hw_salt.clear();
            }
        }
        let (m, t, p) = KDF;
        let salt = random::<16>();
        let kek = derive_kek(master, &salt, m, t, p)?;
        let (nonce, wrapped) = if f.require_security_key {
            let h = hw.as_ref().ok_or("Security key share is not available")?;
            seal(&kek, AAD_KEY_SPLIT, &xor32(&key, h)[..])?
        } else {
            seal(&kek, AAD_KEY, &key[..])?
        };
        f.password = Some(PasswordWrap { salt: hex(&salt), m_cost: m, t_cost: t, p_cost: p, nonce, wrapped_key: wrapped });
        let had_keychain = self.uses_keychain();
        self.replace(f, key, hw)?;
        if self.uses_keychain() {
            if self.store_in_keychain().is_err() {
                // The keychain still has the old key, which opens nothing.
                if let Some(f) = self.file.as_mut() {
                    f.os_keychain = false;
                }
                let _ = self.save();
            }
        } else if had_keychain
            && let Some(f) = &self.file
        {
            // It holds an old key now, so a failure here is harmless.
            let _ = keychain(&f.keychain_id).map(|e| e.delete_credential());
        }
        Ok(weak)
    }

    /// Save with another file header and other keys, or keep everything as it was.
    fn replace(&mut self, f: VaultFile, key: Zeroizing<[u8; 32]>, hw: Option<Zeroizing<[u8; 32]>>) -> Result<(), String> {
        let old = (self.file.replace(f), self.key.replace(key), std::mem::replace(&mut self.hw, hw));
        self.save().inspect_err(|_| {
            // Not if saving locked the vault.
            if self.key.is_some() {
                (self.file, self.key, self.hw) = old;
            }
        })
    }

    /// Put the data key in the OS keychain and turn automatic unlock on.
    fn store_in_keychain(&mut self) -> Result<(), String> {
        let key = self.key.clone().ok_or("Vault is locked")?;
        let mut f = self.file.clone().ok_or("No vault")?;
        if f.keychain_id.is_empty() {
            // The old name is shared by every vault that was ever in this place.
            let _ = keychain("").map(|e| e.delete_credential());
            f.keychain_id = Uuid::new_v4().to_string();
        }
        let hexkey = Zeroizing::new(hex(&key[..]));
        keychain(&f.keychain_id)?.set_password(&hexkey).map_err(|e| format!("Keychain: {e}"))?;
        f.os_keychain = true;
        let hw = self.hw.clone();
        self.replace(f, key, hw)
    }

    /// Enable/disable automatic unlock through the OS keychain. Requires unlocked, and
    /// the master password. Turning it off replaces the vault's keys, so that a copy of
    /// the keychain opens nothing.
    pub fn set_keychain(&mut self, enabled: bool, master: &str) -> Result<Vec<String>, String> {
        self.refresh()?;
        self.check_master(master)?;
        let mut f = self.file.clone().ok_or("No vault")?;
        if f.password.is_none() {
            return Err("Set a master password first".into());
        }
        if !enabled {
            f.os_keychain = false;
            return self.rekey(f, master);
        }
        if f.require_security_key {
            return Err("Automatic unlock is not available while a security key is required".into());
        }
        if f.unlock_at_start {
            return Err("Automatic unlock is not available while Kestrel asks you to unlock when it opens".into());
        }
        self.store_in_keychain().map(|_| Vec::new())
    }

    /// Turn "unlock when Kestrel opens" on or off. Turning it on also turns off OS
    /// keychain unlock, which would answer for the user. Requires unlocked, and the
    /// master password.
    pub fn set_unlock_at_start(&mut self, enabled: bool, master: &str) -> Result<Vec<String>, String> {
        self.refresh()?;
        self.check_master(master)?;
        let mut f = self.file.clone().ok_or("No vault")?;
        if enabled && f.password.is_none() {
            return Err("Set a master password first".into());
        }
        f.unlock_at_start = enabled;
        if enabled && f.os_keychain {
            f.os_keychain = false;
            return self.rekey(f, master);
        }
        self.file = Some(f);
        self.save().map(|_| Vec::new())
    }

    pub fn save(&mut self) -> Result<(), String> {
        let key = self.key.clone().ok_or("Vault is locked")?;
        let f = self.file.as_mut().ok_or("No vault")?;
        self.contents.settings = Some(Settings::of(f));
        let plain = to_json(&self.contents)?;
        let (nonce, data) = seal(&key, AAD_DATA, &plain)?;
        f.nonce = nonce;
        f.data = data;
        let bytes = serde_json::to_vec_pretty(f).map_err(|e| e.to_string())?;
        // No other window can save between the check and the replacement.
        let _only = config::lock_file(&self.path);
        if std::fs::read(&self.path).is_ok_and(|now| self.seen.as_ref() != Some(&now)) {
            // Another window saved since `refresh`. Its version stays.
            let changed = self.lock_changed();
            let _ = self.refresh();
            return Err(changed);
        }
        config::write_private(&self.path, &bytes).map_err(|e| e.to_string())?;
        self.seen = Some(bytes);
        Ok(())
    }

    pub fn credentials(&self) -> &[Credential] {
        &self.contents.credentials
    }

    pub fn get(&self, id: Uuid) -> Option<&Credential> {
        self.contents.credentials.iter().find(|c| c.id == id)
    }

    pub fn upsert(&mut self, c: Credential) -> Result<(), String> {
        self.refresh()?;
        if self.key.is_none() {
            return Err("Vault is locked".into());
        }
        match self.contents.credentials.iter_mut().find(|x| x.id == c.id) {
            Some(existing) => {
                if existing.password != c.password || existing.username != c.username {
                    self.changed.push(c.id);
                }
                *existing = c;
            }
            None => self.contents.credentials.push(c),
        }
        self.contents.credentials.sort_by_key(|c| c.name.to_lowercase());
        self.save()
    }

    /// Add credentials from an export. Returns how many were added or replaced, and how
    /// many are different here and were kept.
    pub fn add_all(&mut self, new: &[Credential], replace: bool) -> Result<(usize, usize), String> {
        self.refresh()?;
        if self.key.is_none() {
            return Err("Unlock the vault first.".into());
        }
        let before = self.contents.credentials.clone();
        let (mut added, mut kept, mut changed) = (0, 0, Vec::new());
        for c in new {
            match self.contents.credentials.iter_mut().find(|x| x.id == c.id) {
                Some(x) if x == c => {}
                Some(_) if !replace => kept += 1,
                Some(x) => {
                    *x = c.clone();
                    changed.push(c.id);
                    added += 1;
                }
                None => {
                    self.contents.credentials.push(c.clone());
                    added += 1;
                }
            }
        }
        if added > 0 {
            self.contents.credentials.sort_by_key(|c| c.name.to_lowercase());
            if let Err(e) = self.save() {
                if self.key.is_some() {
                    self.contents.credentials = before;
                }
                return Err(e);
            }
            self.changed.extend(changed);
        }
        Ok((added, kept))
    }

    pub fn remove(&mut self, id: Uuid) -> Result<(), String> {
        self.refresh()?;
        if self.key.is_none() {
            return Err("Vault is locked".into());
        }
        self.contents.credentials.retain(|c| c.id != id);
        self.changed.push(id);
        self.save()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_path(name: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("kestrel-test-{name}-{}.json", Uuid::new_v4()));
        let _ = std::fs::remove_file(&p);
        p
    }

    fn clean_up(path: &std::path::Path) {
        let _ = std::fs::remove_file(path);
        let _ = std::fs::remove_file(path.with_extension("lock"));
    }

    #[test]
    fn master_password_roundtrip() {
        let path = temp_path("pw");
        let mut v = Vault::load_from(path.clone(), false);
        assert_eq!(v.state(), State::Missing);
        v.create("correct horse", false).unwrap();
        let mut c = Credential::new();
        c.name = "prod".into();
        c.username = "root".into();
        c.password = "s3cret!".into();
        let id = c.id;
        v.upsert(c).unwrap();

        // The file must not contain the secret in clear text.
        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(!raw.contains("s3cret!") && !raw.contains("root"));

        let mut v2 = Vault::load_from(path.clone(), false);
        assert_eq!(v2.state(), State::Locked);
        assert_eq!(v2.unlock("wrong").unwrap_err(), "Wrong master password");
        v2.unlock("correct horse").unwrap();
        assert_eq!(v2.state(), State::Unlocked);
        assert_eq!(v2.get(id).unwrap().password, "s3cret!");

        // Change password, old one stops working.
        assert_eq!(v2.set_master_password("wrong", "new pass").unwrap_err(), "Wrong master password");
        v2.set_master_password("correct horse", "new pass").unwrap();
        let mut v3 = Vault::load_from(path.clone(), false);
        assert!(v3.unlock("correct horse").is_err());
        v3.unlock("new pass").unwrap();
        assert_eq!(v3.credentials().len(), 1);

        // Tampering is detected.
        let mut f: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        let mut data = f["data"].as_str().unwrap().to_string();
        let last = data.pop().unwrap();
        data.push(if last == '0' { '1' } else { '0' });
        f["data"] = serde_json::Value::String(data);
        std::fs::write(&path, serde_json::to_vec(&f).unwrap()).unwrap();
        let mut v4 = Vault::load_from(path.clone(), false);
        assert!(v4.unlock("new pass").is_err());

        clean_up(&path);
    }

    #[test]
    fn security_key_quick_unlock_and_required_mode() {
        let path = temp_path("fido");
        let mut v = Vault::load_from(path.clone(), false);
        v.create("master pw", false).unwrap();
        let mut c = Credential::new();
        c.password = "hunter2".into();
        let id = c.id;
        v.upsert(c).unwrap();

        // Register two keys; each "key" is a credential id and its hmac-secret output.
        let _salt = v.registration_salt().unwrap();
        let (cred_a, out_a) = (vec![1u8; 16], [7u8; 32]);
        let (cred_b, out_b) = (vec![2u8; 16], [9u8; 32]);
        assert!(v.add_security_key("A", &cred_a, &out_a, "wrong").is_err());
        v.add_security_key("A", &cred_a, &out_a, "master pw").unwrap();
        v.add_security_key("B", &cred_b, &out_b, "master pw").unwrap();
        assert!(v.add_security_key("A again", &cred_a, &out_a, "master pw").is_err());
        assert_eq!(v.key_challenge().unwrap().credential_ids.len(), 2);

        // Quick unlock: either key alone, or the password alone.
        let mut v2 = Vault::load_from(path.clone(), false);
        assert!(v2.unlock_with_security_key(&cred_a, &[0u8; 32]).is_err());
        v2.unlock_with_security_key(&cred_b, &out_b).unwrap();
        assert_eq!(v2.get(id).unwrap().password, "hunter2");
        let mut v3 = Vault::load_from(path.clone(), false);
        v3.unlock("master pw").unwrap();

        // Required mode: password alone and key alone both fail; both together work.
        assert!(v3.set_require_security_key(true, "wrong").is_err());
        v3.set_require_security_key(true, "master pw").unwrap();
        let mut v4 = Vault::load_from(path.clone(), false);
        assert_eq!(v4.unlock("master pw").unwrap_err(), NEEDS_SECURITY_KEY);
        assert!(v4.unlock_with_security_key(&cred_a, &out_a).is_err());
        assert!(v4.unlock_with_password_and_key("master pw", &cred_a, &[1u8; 32]).is_err());
        v4.unlock_with_password_and_key("master pw", &cred_a, &out_a).unwrap();
        assert_eq!(v4.get(id).unwrap().password, "hunter2");

        // Changing the password keeps required mode working.
        v4.set_master_password("master pw", "new pw").unwrap();
        let mut v5 = Vault::load_from(path.clone(), false);
        v5.unlock_with_password_and_key("new pw", &cred_b, &out_b).unwrap();
        assert!(v5.remove_security_key(v5.security_keys()[0].0, "new pw").is_ok());
        assert!(v5.remove_security_key(v5.security_keys()[0].0, "new pw").is_err(), "last key is protected while required");

        // Back to password only.
        v5.set_require_security_key(false, "new pw").unwrap();
        let mut v6 = Vault::load_from(path.clone(), false);
        v6.unlock("new pw").unwrap();
        v6.remove_security_key(v6.security_keys()[0].0, "new pw").unwrap();
        assert!(v6.key_challenge().is_none());
        let mut v7 = Vault::load_from(path.clone(), false);
        v7.unlock("new pw").unwrap();
        clean_up(&path);
    }

    #[test]
    fn unlock_at_start_is_remembered_and_blocks_automatic_unlock() {
        let path = temp_path("start");
        let mut v = Vault::load_from(path.clone(), false);
        assert!(!v.unlocks_at_start() && v.set_unlock_at_start(true, "master pw").is_err(), "there is no vault yet");
        v.create("master pw", false).unwrap();
        assert!(!v.unlocks_at_start(), "off by default");
        assert!(v.set_unlock_at_start(true, "wrong").is_err());
        v.set_unlock_at_start(true, "master pw").unwrap();
        assert!(v.set_keychain(true, "master pw").is_err());

        // Readable while locked, but only changeable once unlocked.
        let mut v2 = Vault::load_from(path.clone(), true);
        assert_eq!(v2.state(), State::Locked);
        assert!(v2.unlocks_at_start());
        assert!(v2.set_unlock_at_start(false, "master pw").is_err());
        v2.unlock("master pw").unwrap();
        v2.set_unlock_at_start(false, "master pw").unwrap();
        assert!(!Vault::load_from(path.clone(), false).unlocks_at_start());
        clean_up(&path);
    }

    /// Whether someone who knows the data key and hardware share in `old`, an earlier
    /// copy of the vault file, and perhaps a removed key's output, can open `path`
    /// without the master password.
    fn old_copy_opens(old: &Vault, removed: Option<&[u8; 32]>, path: &PathBuf) -> bool {
        let now = Vault::load_from(path.clone(), false).file.clone().unwrap();
        let (k, old_file) = (old.key.clone().unwrap(), old.file.clone().unwrap());
        let mut shares: Vec<_> = old.hw.iter().cloned().collect();
        // Older versions kept the outputs of all keys in the file.
        let mut outputs: Vec<_> = old_file.security_keys.iter().filter_map(|e| open32(&k, AAD_HW_SECRET, e.secret.as_ref()?).ok()).collect();
        outputs.extend(removed.map(|o| Zeroizing::new(*o)));
        for o in &outputs {
            shares.extend(now.security_keys.iter().filter_map(|e| open_share(o, &e.share).ok()));
        }
        let mut keys = vec![k];
        keys.extend(shares.iter().filter_map(|h| open32(h, AAD_HW_UNLOCK, now.hw_unlock.as_ref()?).ok()));
        // With the password but without a security key.
        let mut v = Vault::load_from(path.clone(), false);
        for pw in ["master pw", "second pw"] {
            if let Ok(split) = v.open_password_wrap(pw) {
                keys.extend(shares.iter().map(|h| xor32(&split, h)));
            }
        }
        keys.into_iter().any(|k| v.decrypt_with(k).is_ok())
    }

    /// The vault at `path` as someone with an old copy of it knows it.
    fn copy_of(path: &std::path::Path, pw: &str) -> Vault {
        let copy = temp_path("copy");
        std::fs::copy(path, &copy).unwrap();
        let mut v = Vault::load_from(copy.clone(), false);
        // The file as it is on disk, before anything in it is brought up to date.
        let raw = v.file.clone();
        v.unlock(pw).unwrap();
        v.file = raw;
        clean_up(&copy);
        v
    }

    #[test]
    fn removed_keys_and_old_passwords_are_useless_with_old_copies() {
        let path = temp_path("rekey");
        let mut v = Vault::load_from(path.clone(), false);
        v.create("master pw", false).unwrap();
        let mut c = Credential::new();
        c.password = "hunter2".into();
        let id = c.id;
        v.upsert(c).unwrap();
        v.registration_salt().unwrap();
        let (a, out_a) = ([1u8; 16], [7u8; 32]);
        let (b, out_b) = ([2u8; 16], [9u8; 32]);
        v.add_security_key("A", &a, &out_a, "master pw").unwrap();
        v.add_security_key("B", &b, &out_b, "master pw").unwrap();
        let old = copy_of(&path, "master pw");
        assert!(old_copy_opens(&old, Some(&out_a), &path), "the check itself works");

        let key_a = v.security_keys()[0].0;
        assert_eq!(v.remove_security_key(key_a, "wrong").unwrap_err(), "Wrong master password");
        assert_eq!(v.security_keys().len(), 2);
        assert!(v.remove_security_key(key_a, "master pw").unwrap().is_empty());
        assert!(!old_copy_opens(&old, Some(&out_a), &path));
        // The other key and the password still work.
        let mut v2 = Vault::load_from(path.clone(), false);
        assert!(v2.unlock_with_security_key(&a, &out_a).is_err());
        v2.unlock_with_security_key(&b, &out_b).unwrap();
        assert_eq!(v2.get(id).unwrap().password, "hunter2");

        // The data key also changes with the password.
        let before = v2.key.clone().unwrap();
        v2.set_master_password("master pw", "second pw").unwrap();
        let mut v3 = Vault::load_from(path.clone(), false);
        assert!(v3.decrypt_with(before).is_err());
        assert!(v3.unlock("master pw").is_err());
        v3.unlock_with_security_key(&b, &out_b).unwrap();
        v3.lock();
        v3.unlock("second pw").unwrap();
        // Nor does the password alone help where a key is required, with a copy from before.
        let old = copy_of(&path, "second pw");
        assert!(v3.set_require_security_key(true, "second pw").unwrap().is_empty());
        assert!(!old_copy_opens(&old, Some(&out_a), &path));
        clean_up(&path);
    }

    #[test]
    fn keys_from_older_versions_keep_working() {
        let path = temp_path("oldkeys");
        let mut v = Vault::load_from(path.clone(), false);
        v.create("master pw", false).unwrap();
        v.registration_salt().unwrap();
        let (a, out_a) = ([1u8; 16], [7u8; 32]);
        let (b, out_b) = ([2u8; 16], [9u8; 32]);
        v.add_security_key("A", &a, &out_a, "master pw").unwrap();
        v.add_security_key("B", &b, &out_b, "master pw").unwrap();
        // As written by the first version, which did not have these fields, and by a
        // later one, which kept the output of key A.
        let (k, h) = (v.key.clone().unwrap(), v.hw.clone().unwrap());
        let mut f = v.file.clone().unwrap();
        for (e, out) in f.security_keys.iter_mut().zip([&out_a, &out_b]) {
            e.share = seal_to(out, AAD_HW_KEY, &h[..]).unwrap();
            e.public = None;
        }
        f.security_keys[0].secret = Some(seal_to(&k, AAD_HW_SECRET, &out_a).unwrap());
        (f.nonce, f.data) = seal(&k, AAD_DATA, br#"{"credentials":[]}"#).unwrap();
        let mut j = serde_json::to_value(&f).unwrap();
        j.as_object_mut().unwrap().remove("auto_lock_minutes");
        j.as_object_mut().unwrap().remove("keychain_id");
        std::fs::write(&path, serde_json::to_vec(&j).unwrap()).unwrap();

        let mut v = Vault::load_from(path.clone(), false);
        assert_eq!(v.auto_lock_minutes(), 15);
        v.unlock("master pw").unwrap();
        let old = copy_of(&path, "master pw");
        // Neither key can be made safe without the user, and the user is told.
        assert_eq!(v.set_master_password("master pw", "second pw").unwrap(), ["A", "B"]);
        assert!(old_copy_opens(&old, None, &path));
        assert!(!std::fs::read_to_string(&path).unwrap().contains("\"secret\""), "not stored any more");
        v.lock();
        v.unlock_with_security_key(&a, &out_a).unwrap();
        v.lock();
        v.unlock_with_security_key(&b, &out_b).unwrap();
        // B was used since, and its output was never stored. A has to be registered again.
        assert_eq!(v.set_master_password("second pw", "third pw").unwrap(), ["A"]);
        assert!(old_copy_opens(&old, None, &path));
        assert!(v.remove_security_key(v.security_keys()[0].0, "third pw").unwrap().is_empty());
        assert!(!old_copy_opens(&old, Some(&out_a), &path));
        v.add_security_key("A", &[3u8; 16], &[8u8; 32], "third pw").unwrap();
        assert!(v.set_master_password("third pw", "second pw").unwrap().is_empty());
        assert!(!old_copy_opens(&old, Some(&out_a), &path));
        v.lock();
        v.unlock_with_security_key(&b, &out_b).unwrap();
        v.lock();
        v.unlock_with_security_key(&[3u8; 16], &[8u8; 32]).unwrap();
        clean_up(&path);
    }

    #[test]
    fn settings_changed_outside_kestrel_do_not_count() {
        let path = temp_path("settings");
        let mut v = Vault::load_from(path.clone(), false);
        v.create("master pw", false).unwrap();
        v.registration_salt().unwrap();
        let (a, out_a) = ([1u8; 16], [7u8; 32]);
        v.add_security_key("A", &a, &out_a, "master pw").unwrap();
        v.set_require_security_key(true, "master pw").unwrap();
        // Someone who can write the file but not open it.
        let mut j: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        j["require_security_key"] = false.into();
        j["auto_lock_minutes"] = 0.into();
        j["security_keys"][0]["public"] = hex(&public_key(&[5u8; 32])).into();
        std::fs::write(&path, serde_json::to_vec(&j).unwrap()).unwrap();
        v.upsert(Credential::new()).unwrap();
        assert!(v.requires_security_key());
        assert_eq!(v.auto_lock_minutes(), 15);
        v.set_master_password("master pw", "second pw").unwrap();
        let f = v.file.clone().unwrap();
        assert!(f.hw_unlock.is_none());
        assert!(open_share(&[5u8; 32], &f.security_keys[0].share).is_err());
        v.lock();
        v.unlock_with_password_and_key("second pw", &a, &out_a).unwrap();
        clean_up(&path);
    }

    #[test]
    fn a_change_in_another_window_is_noticed() {
        let path = temp_path("follow");
        let mut a = Vault::load_from(path.clone(), false);
        let mut b = Vault::load_from(path.clone(), false);
        assert!(!b.follow_file());
        a.create("first pw", false).unwrap();
        b.looked = None;
        assert!(b.follow_file() && b.state() == State::Locked);
        b.unlock("first pw").unwrap();
        a.set_master_password("first pw", "second pw").unwrap();
        b.looked = None;
        assert!(b.follow_file() && b.state() == State::Locked);
        b.looked = None;
        assert!(!b.follow_file());
        clean_up(&path);
    }

    #[test]
    fn two_windows_do_not_undo_each_other() {
        let path = temp_path("two");
        let named = |n: &str| {
            let mut c = Credential::new();
            c.name = n.into();
            c
        };
        let mut a = Vault::load_from(path.clone(), false);
        a.create("first pw", false).unwrap();
        let mut b = Vault::load_from(path.clone(), false);
        b.unlock("first pw").unwrap();

        // Both add something: both are kept.
        a.upsert(named("from a")).unwrap();
        b.upsert(named("from b")).unwrap();
        assert_eq!(b.credentials().len(), 2);

        // One changes the password: the other cannot bring the old one back.
        a.set_master_password("first pw", "second pw").unwrap();
        assert_eq!(b.upsert(named("late")).unwrap_err(), CHANGED);
        assert_eq!(b.state(), State::Locked);
        assert!(b.credentials().is_empty() && b.notice.is_some());
        assert!(b.unlock("first pw").is_err());
        b.unlock("second pw").unwrap();
        assert_eq!(b.credentials().len(), 2);
        assert!(b.notice.is_none());

        // A locked window does not accept the old password either.
        b.lock();
        a.set_master_password("second pw", "third pw").unwrap();
        assert!(b.unlock("second pw").is_err());

        // A change between checking and saving is caught as well.
        b.unlock("third pw").unwrap();
        a.upsert(named("again")).unwrap();
        assert_eq!(b.save().unwrap_err(), CHANGED);
        a.lock();
        a.unlock("third pw").unwrap();
        assert_eq!(a.credentials().len(), 3);
        clean_up(&path);
    }

    #[test]
    fn a_damaged_file_is_kept() {
        let dir = std::env::temp_dir().join(format!("kestrel-test-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("vault.json");
        std::fs::write(&path, "{ half a fi").unwrap();
        let mut v = Vault::load_from(path.clone(), false);
        assert!(v.is_damaged() && v.state() == State::Missing);
        v.create("master pw", false).unwrap();
        assert!(!v.is_damaged());
        let kept: Vec<_> = std::fs::read_dir(&dir).unwrap().flatten().filter(|e| e.file_name().to_string_lossy().starts_with("vault-damaged-")).collect();
        assert_eq!(std::fs::read_to_string(kept[0].path()).unwrap(), "{ half a fi");

        // A second window that still thinks there is no vault does not replace it.
        let mut late = Vault::load_from(dir.join("none.json"), false);
        late.path = path.clone();
        assert!(late.create("other pw", false).is_err());
        late.unlock("master pw").unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn requires_master_password() {
        let mut v = Vault::load_from(temp_path("none"), false);
        assert!(v.create("", true).is_err());
    }
}
