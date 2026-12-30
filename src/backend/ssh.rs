//! SSH backend built on `russh` (+ `russh-sftp` for the file browser).

use super::known_hosts;
use super::problem::{cancelled, explain, kind_name, login_refused, no_answer, Problem};
use crate::config::{known_hosts_path, Protocol, SessionConfig};
use crate::fs::{self as rfs, FsCmd, FsEntry, FsEvent, FsLink, Stamp};
use crate::monitor::{self, MonitorData};
use crate::session::{Input, Link, PromptSpec, Status};
use crate::terminal::Offer;
use crate::vault::Secrets;
use anyhow::{bail, Result};
use parking_lot::Mutex;
use russh::client::{self, Handle, KeyboardInteractiveAuthResponse};
use russh::keys::{self, HashAlg, PrivateKeyWithHashAlg, PublicKey};
use russh::keys::PublicKeyOrCertificate;
use russh::{ChannelMsg, Disconnect};
use russh_sftp::client::SftpSession;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::mpsc::UnboundedReceiver;
use zeroize::{Zeroize, Zeroizing};

pub struct Client {
    host: String,
    port: u16,
    link: Link,
}

impl client::Handler for Client {
    type Error = anyhow::Error;

    async fn check_server_key(&mut self, key: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        let pk: PublicKey = match key {
            PublicKeyOrCertificate::PublicKey { key, .. } => key.clone(),
            PublicKeyOrCertificate::Certificate(c) => PublicKey::new(c.public_key().clone(), ""),
        };
        verify_host_key(&self.host, self.port, &pk, &self.link).await
    }
}

/// What the known_hosts files say about a server's key.
#[derive(Debug, PartialEq)]
enum HostKey {
    Trusted,
    /// Nothing is recorded for this host.
    New,
    /// The host is known, but not with this key. That includes a key of another
    /// type: someone in between could offer one to look like a new host.
    Changed,
    /// The user's OpenSSH file has another key of the same type, on this line.
    ChangedOpenSsh(usize),
    /// A file says never to accept this key.
    Revoked,
}

/// `ours` and `openssh` are our own known_hosts file and the user's OpenSSH one.
fn check_host_key(host: &str, port: u16, pk: &PublicKey, ours: &Path, openssh: Option<&Path>) -> HostKey {
    let mine = known_hosts::entries(host, port, ours);
    let system = openssh.map_or(Ok(vec![]), |p| known_hosts::entries(host, port, p));
    let mut all = mine.iter().chain(&system).flatten();
    let same = |e: &known_hosts::Entry| e.key.as_ref().is_some_and(|k| k.key_data() == pk.key_data());
    if all.clone().any(|e| e.revoked && same(e)) {
        return HostKey::Revoked;
    }
    // Each file has to agree. Otherwise a key that was replaced in one of them would
    // stay trusted because of the other.
    let has = |f: &std::io::Result<Vec<known_hosts::Entry>>| f.iter().flatten().any(|e| !e.revoked && same(e));
    let other = |e: &&known_hosts::Entry| !e.revoked && e.key.as_ref().is_some_and(|k| k.algorithm() == pk.algorithm());
    if !has(&system) && let Some(e) = system.iter().flatten().find(other) {
        return HostKey::ChangedOpenSsh(e.line);
    }
    if has(&mine) || has(&system) && !mine.iter().flatten().any(|e| other(&e)) {
        return HostKey::Trusted;
    }
    // A key or file that cannot be read also means that the host may be known.
    if mine.is_err() || system.is_err() || all.any(|e| !e.revoked) { HostKey::Changed } else { HostKey::New }
}

fn openssh_known_hosts() -> Option<PathBuf> {
    Some(dirs::home_dir()?.join(".ssh").join("known_hosts"))
}

async fn verify_host_key(host: &str, port: u16, pk: &PublicKey, link: &Link) -> Result<bool> {
    let ours = known_hosts_path();
    let state = check_host_key(host, port, pk, &ours, openssh_known_hosts().as_deref());
    let detail = format!("{}\n{}", pk.algorithm().as_str(), pk.fingerprint(HashAlg::Sha256));
    let refused = |state: &HostKey| {
        let line = match state {
            HostKey::Revoked => {
                return Some(Problem::new(
                    format!("The host key of {host} is marked as revoked in a known_hosts file."),
                    "Someone else may have a copy of this key. Do not connect until the server has a new one.",
                ));
            }
            HostKey::ChangedOpenSsh(line) => line,
            _ => return None,
        };
        Some(Problem::new(
            format!("The host key of {host} does not match the one saved in your OpenSSH known_hosts file (line {line})."),
            "The server may have been reinstalled, or someone may be intercepting the connection. If you know why it changed, remove that line and reconnect.",
        ))
    };
    if let Some(p) = refused(&state) {
        link.info("Host key verification failed.");
        bail!(p);
    }
    let (title, message, accept) = match state {
        HostKey::Changed => (
            "Host key changed",
            format!(
                "You have connected to {host}:{port} before, but it now shows a different key.\n\
                 Someone may be intercepting the connection, or the server was reinstalled.\n\
                 Only continue if you know why the key changed."
            ),
            "Replace key and connect",
        ),
        HostKey::New => (
            "Unknown host",
            format!("The authenticity of {host}:{port} can't be established.\nVerify the fingerprint before trusting this host."),
            "Trust and connect",
        ),
        _ => return Ok(true),
    };
    let spec = PromptSpec { title, message: &message, detail: &detail, fields: vec![], accept, danger: state == HostKey::Changed, remember: None };
    if link.ask(spec).await.is_none() {
        bail!(Problem::new("Not connected: the host key was not trusted.", ""));
    }
    // Another window may have learned about this host while the question was open.
    let now = check_host_key(host, port, pk, &ours, openssh_known_hosts().as_deref());
    if now != state && now != HostKey::Trusted {
        bail!(refused(&now).unwrap_or_else(|| Problem::new(format!("What is known about {host} changed while Kestrel was asking."), "Connect again to check its host key.")));
    }
    if let Err(e) = known_hosts::replace(host, port, pk, &ours) {
        link.info(&format!("Warning: could not save host key: {e}"));
    }
    Ok(true)
}

/// Ask for the kinds of host key we already know first. Otherwise a server that
/// gained a newer key would look as if its key had changed.
fn prefer_known_keys(p: &mut russh::Preferred, host: &str, port: u16) {
    let files = [Some(known_hosts_path()), openssh_known_hosts()];
    let known: Vec<_> =
        files.iter().flatten().filter_map(|f| known_hosts::entries(host, port, f).ok()).flatten().filter(|e| !e.revoked).filter_map(|e| Some(e.key?.algorithm())).collect();
    sort_known_first(p, &known);
}

fn sort_known_first(p: &mut russh::Preferred, known: &[keys::Algorithm]) {
    use keys::Algorithm::Rsa;
    let is_known = |a: &keys::Algorithm| known.iter().any(|k| a == k || matches!((a, k), (Rsa { .. }, Rsa { .. })));
    p.key.to_mut().sort_by_key(|a| !is_known(a));
}

fn default_keys() -> Vec<PathBuf> {
    let Some(home) = dirs::home_dir() else { return vec![] };
    ["id_ed25519", "id_ecdsa", "id_rsa"]
        .iter()
        .map(|n| home.join(".ssh").join(n))
        .filter(|p| p.exists())
        .collect()
}

fn expand_tilde(p: &str) -> PathBuf {
    if let Some(rest) = p.strip_prefix("~/").or_else(|| p.strip_prefix("~\\")) {
        if let Some(h) = dirs::home_dir() {
            return h.join(rest);
        }
    }
    PathBuf::from(p)
}

async fn try_key(handle: &mut Handle<Client>, user: &str, key: keys::PrivateKey, legacy: bool, link: &Link) -> Result<bool> {
    let mut hash = handle.best_supported_rsa_hash().await?.flatten();
    // The server did not say that it knows a newer signature than SHA-1.
    let old = hash.is_none() && !legacy && key.algorithm().is_rsa();
    if old {
        hash = Some(HashAlg::Sha256);
    }
    let res = handle
        .authenticate_publickey(user, PrivateKeyWithHashAlg::new(Arc::new(key), hash))
        .await?;
    if old && !res.success() {
        link.info("The server may only accept older RSA signatures. If so, turn on \"Allow older algorithms\" in the session.");
    }
    Ok(res.success())
}

/// Whether a question from the server is the ordinary one for the login password,
/// which may be answered with the saved one ("Password:", "operator@host's password:").
fn asks_login_password(prompt: &str) -> bool {
    let p = prompt.to_lowercase();
    // Names of accounts and hosts can contain anything.
    let mut words = p.split_whitespace().filter(|w| !w.contains('@')).flat_map(|w| w.split(|c: char| !c.is_alphanumeric()));
    let other = ["one", "once", "otp", "new", "retype", "repeat", "token", "code", "temporary", "expired", "master", "vault", "key", "pin"];
    let words: Vec<&str> = words.by_ref().filter(|w| !w.is_empty()).collect();
    words.contains(&"password") && !words.iter().any(|w| other.contains(w))
}

/// Text from a server, made safe to show in a dialog: no control or
/// direction-changing characters, and not endless.
fn server_text(s: &str, max: usize) -> String {
    let hidden = |c: char| (c.is_control() && c != '\n') || matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}');
    let clean: String = s.trim().chars().filter(|c| !hidden(*c)).collect();
    match clean.char_indices().nth(max) {
        Some((i, _)) => format!("{}\u{2026}", &clean[..i]),
        None => clean,
    }
}

/// Most questions a server may ask at once.
const MAX_QUESTIONS: usize = 8;

async fn keyboard_interactive(handle: &mut Handle<Client>, host: &str, user: &str, password: Option<&str>, link: &Link) -> Result<bool> {
    let mut resp = handle.authenticate_keyboard_interactive_start(user, None).await?;
    let mut used_password = false;
    for _ in 0..10 {
        match resp {
            KeyboardInteractiveAuthResponse::Success => return Ok(true),
            KeyboardInteractiveAuthResponse::Failure { .. } => return Ok(false),
            KeyboardInteractiveAuthResponse::InfoRequest { name, instructions, prompts } => {
                if prompts.len() > MAX_QUESTIONS {
                    bail!(Problem::new("The server asked too many questions to log in.", ""));
                }
                let answers = match password {
                    _ if prompts.is_empty() => vec![],
                    Some(pw) if prompts.len() == 1 && !prompts[0].echo && asks_login_password(&prompts[0].prompt) && !used_password => {
                        used_password = true;
                        vec![pw.to_string()]
                    }
                    _ => {
                        // Everything the server wrote goes in the detail box, so it
                        // cannot pass for a message from Kestrel.
                        let labels: Vec<(String, bool)> =
                            prompts.iter().map(|p| (server_text(&p.prompt, 80).trim_end_matches(':').to_string(), !p.echo)).collect();
                        let text = server_text(&format!("{}\n{}", name.trim(), instructions.trim()), 600);
                        let title = format!("{} asks for more to log in", server_text(host, 40));
                        let mut r = link
                            .ask(PromptSpec {
                                title: &title,
                                message: "The questions come from the server, not from Kestrel. Only answer with your login for this server.",
                                detail: &text,
                                fields: labels.iter().map(|(l, s)| (l.as_str(), *s)).collect(),
                                accept: "Continue",
                                danger: false,
                                remember: None,
                            })
                            .await
                            .ok_or_else(|| Problem::new("Login cancelled.", ""))?;
                        std::mem::take(&mut r.values)
                    }
                };
                resp = handle.authenticate_keyboard_interactive_respond(answers).await?;
            }
        }
    }
    Ok(false)
}

/// What we offer servers. `legacy` adds older algorithms behind the modern
/// ones, so they are only used by servers that support nothing better.
fn preferred(legacy: bool) -> russh::Preferred {
    use russh::{cipher, kex, mac, Preferred};
    let base = Preferred::DEFAULT;
    let mut p = Preferred {
        kex: [&base.kex[..], &[kex::ECDH_SHA2_NISTP256, kex::ECDH_SHA2_NISTP384, kex::ECDH_SHA2_NISTP521]].concat().into(),
        cipher: [&base.cipher[..], &[cipher::AES_128_GCM]].concat().into(),
        ..base
    };
    let sha1 = keys::Algorithm::Rsa { hash: None };
    p.key.to_mut().retain(|a| *a != sha1);
    if legacy {
        p.key.to_mut().push(sha1);
        p.kex.to_mut().extend([kex::DH_G14_SHA1, kex::DH_GEX_SHA1, kex::DH_G1_SHA1]);
        p.key.to_mut().push(keys::Algorithm::Dsa);
        p.cipher.to_mut().extend([cipher::AES_256_CBC, cipher::AES_192_CBC, cipher::AES_128_CBC, cipher::TRIPLE_DES_CBC]);
        p.mac.to_mut().extend([mac::HMAC_SHA1_ETM, mac::HMAC_SHA1]);
    }
    p
}

/// If `e` says the server shares no algorithm with us but does support some of
/// the older ones: what kind of algorithm, and which.
fn legacy_only(e: &anyhow::Error) -> Option<(&'static str, Vec<String>)> {
    use russh::AlgorithmKind as A;
    let Some(russh::Error::NoCommonAlgo { kind, theirs, .. }) = e.downcast_ref::<russh::Error>() else { return None };
    let p = preferred(true);
    let ours: Vec<String> = match kind {
        A::Kex => p.kex.iter().map(|n| n.as_ref().to_string()).collect(),
        A::Key => p.key.iter().map(|n| n.as_str().to_string()).collect(),
        A::Cipher => p.cipher.iter().map(|n| n.as_ref().to_string()).collect(),
        A::Mac => p.mac.iter().map(|n| n.as_ref().to_string()).collect(),
        A::Compression => return None,
    };
    let usable: Vec<String> = theirs.iter().filter(|t| ours.contains(t)).cloned().collect();
    (!usable.is_empty()).then(|| (kind_name(kind), usable))
}

/// Open the encrypted connection (no login yet).
async fn open_transport(cfg: &SessionConfig, link: &Link, legacy: bool) -> Result<Handle<Client>> {
    let mut config = client::Config {
        inactivity_timeout: None,
        keepalive_interval: if cfg.keepalive_secs > 0 { Some(Duration::from_secs(cfg.keepalive_secs as u64)) } else { None },
        keepalive_max: 4,
        nodelay: true,
        preferred: preferred(legacy),
        ..Default::default()
    };
    prefer_known_keys(&mut config.preferred, &cfg.host, cfg.port);
    if legacy {
        // Older servers often have no groups above 2048 or 4096 bits.
        config.gex = client::GexParams::new(2048, 4096, 8192)?;
    }
    let handler = Client { host: cfg.host.clone(), port: cfg.port, link: link.clone() };
    // The time limit covers reaching the server only: during the key exchange the
    // user may be asked about the host key and can take their time.
    let stream = tokio::time::timeout(Duration::from_secs(20), tokio::net::TcpStream::connect((cfg.host.as_str(), cfg.port)))
        .await
        .map_err(|_| no_answer(&cfg.host, cfg.port))??;
    stream.set_nodelay(true).ok();
    client::connect_stream(Arc::new(config), stream, handler).await
}

/// Connect and authenticate, prompting the user as needed.
/// Returns the handle and, if the user asked to save a typed password, (user, password).
pub async fn connect(cfg: &SessionConfig, link: &Link, secrets: &Secrets) -> Result<(Handle<Client>, Option<(String, Zeroizing<String>)>)> {
    link.info(&format!("Connecting to {}:{} ...", cfg.host, cfg.port));
    let mut handle = match open_transport(cfg, link, cfg.legacy_algorithms).await {
        Ok(h) => h,
        Err(e) => {
            let Some((what, names)) = legacy_only(&e).filter(|_| !cfg.legacy_algorithms) else { return Err(e) };
            bail!(Problem::new(
                format!("{} only supports an older {what}: {}.", cfg.host, names.join(", ")),
                "It is weaker, so it is off by default. To use it, edit the session and turn on \"Allow older algorithms\".",
            ));
        }
    };

    let mut user = if cfg.username.is_empty() { secrets.username.clone() } else { cfg.username.clone() };
    if user.is_empty() {
        let mut r = link
            .ask(PromptSpec {
                title: "Login",
                message: &format!("Username for {}", cfg.host),
                detail: "",
                fields: vec![("Username", false)],
                accept: "Continue",
                danger: false,
                remember: None,
            })
            .await
            .ok_or_else(|| Problem::new("Login cancelled.", ""))?;
        user = r.first().to_string();
    }

    // 1. Public key: from the vault, an explicit key file, or default keys without a passphrase.
    if !secrets.private_key.trim().is_empty() {
        let pass = (!secrets.key_passphrase.is_empty()).then_some(secrets.key_passphrase.as_str());
        match keys::decode_secret_key(secrets.private_key.trim(), pass) {
            Ok(k) => {
                if try_key(&mut handle, &user, k, cfg.legacy_algorithms, link).await? {
                    return Ok((handle, None));
                }
                link.info("The vault key was rejected by the server.");
            }
            Err(e) => link.info(&format!("Could not read the private key from the vault: {e}")),
        }
    }
    if !cfg.key_path.trim().is_empty() {
        let path = expand_tilde(cfg.key_path.trim());
        let key = match keys::load_secret_key(&path, None) {
            Ok(k) => Some(k),
            Err(keys::Error::KeyIsEncrypted) => {
                let mut loaded = None;
                for attempt in 0..3 {
                    let msg = if attempt == 0 {
                        format!("Passphrase for {}", path.display())
                    } else {
                        "Wrong passphrase, try again".into()
                    };
                    let r = link
                        .ask(PromptSpec {
                            title: "Private key",
                            message: &msg,
                            detail: "",
                            fields: vec![("Passphrase", true)],
                            accept: "Unlock",
                            danger: false,
                            remember: None,
                        })
                        .await;
                    let Some(r) = r else { break };
                    if let Ok(k) = keys::load_secret_key(&path, r.values.first().map(|s| s.as_str())) {
                        loaded = Some(k);
                        break;
                    }
                }
                loaded
            }
            Err(e) => {
                link.info(&format!("Could not load key {}: {e}", path.display()));
                None
            }
        };
        if let Some(k) = key {
            if try_key(&mut handle, &user, k, cfg.legacy_algorithms, link).await? {
                return Ok((handle, None));
            }
            link.info("Public key was rejected by the server.");
        }
    } else if secrets.private_key.trim().is_empty() {
        for p in default_keys() {
            if let Ok(k) = keys::load_secret_key(&p, None) {
                if try_key(&mut handle, &user, k, cfg.legacy_algorithms, link).await.unwrap_or(false) {
                    return Ok((handle, None));
                }
            }
        }
    }

    // 2. Password / keyboard-interactive. The vault password is tried first.
    let mut password = (!secrets.password.is_empty()).then(|| Zeroizing::new(secrets.password.clone()));
    let mut remember = false;
    for attempt in 0..3 {
        if password.is_none() {
            let msg = if attempt == 0 {
                format!("Password for {user}@{}", cfg.host)
            } else {
                "Access denied. Try again.".into()
            };
            let mut r = link
                .ask_secret("Login", &msg, Some("Save to vault"))
                .await
                .ok_or_else(|| Problem::new("Login cancelled.", ""))?;
            remember = r.remember;
            password = Some(r.first());
        }
        let pw = password.clone().unwrap();
        let ok = handle.authenticate_password(&user, pw.as_str()).await.map(|r| r.success()).unwrap_or(false)
            || match keyboard_interactive(&mut handle, &cfg.host, &user, Some(&pw), link).await {
                // The user cancelled.
                Err(e) if e.is::<Problem>() => return Err(e),
                r => r.unwrap_or(false),
            };
        if ok {
            let save = remember.then(|| (user.clone(), pw));
            return Ok((handle, save));
        }
        if handle.is_closed() {
            break;
        }
        password = None;
        remember = false;
    }
    bail!(login_refused(&user))
}

pub struct SshParts {
    pub input: Option<UnboundedReceiver<Input>>,
    pub fs: Option<(tokio::sync::mpsc::UnboundedReceiver<FsCmd>, FsLink)>,
    pub monitor: Option<(Arc<Mutex<MonitorData>>, u32)>,
}

pub async fn run(cfg: SessionConfig, link: Link, mut parts: SshParts, mut secrets: Secrets) {
    link.set_status(Status::Connecting);
    let login = tokio::select! {
        r = connect(&cfg, &link, &secrets) => r,
        _ = link.cancel.cancelled() => Err(cancelled().into()),
    };
    let handle = match login {
        Ok((h, save)) => {
            if let Some((u, p)) = save {
                link.save_credential(&u, &p);
                secrets.username = u;
                secrets.password = p.to_string();
            }
            Arc::new(h)
        }
        Err(e) => {
            let p = explain(&e, &cfg.host, cfg.port);
            if let Some((_, fl)) = &parts.fs {
                fl.send(FsEvent::Unavailable(p.text()));
            }
            return link.fail(p);
        }
    };
    // Open the shell before the file browser and monitoring: many switches and
    // routers allow a single channel per connection, and the shell must get it.
    let ch = if cfg.protocol == Protocol::Ssh {
        match open_shell(&handle, &cfg, &link).await {
            Ok(ch) => Some(ch),
            Err(e) => {
                let p = Problem::new(
                    format!("{} accepted the login but did not open a terminal.", cfg.host),
                    format!("The account may only be allowed to transfer files ({e:#})."),
                );
                if let Some((_, fl)) = &parts.fs {
                    fl.send(FsEvent::Unavailable(p.text()));
                }
                return link.fail(p);
            }
        }
    } else {
        None
    };
    link.set_status(Status::Connected);

    let mut tasks = Vec::new();
    if let Some((rx, fl)) = parts.fs.take() {
        let h = handle.clone();
        tasks.push(tokio::spawn(async move { sftp_worker(h, rx, fl).await }));
    }
    if let Some((data, interval)) = parts.monitor.take() {
        let h = handle.clone();
        tasks.push(tokio::spawn(async move { monitor_worker(h, data, interval).await }));
    }

    let mut clean_exit = false;
    let reason = if let Some(ch) = ch {
        match shell(ch, &cfg, &link, parts.input.take(), secrets).await {
            Ok(exited) => {
                clean_exit = exited;
                "Session closed".to_string()
            }
            Err(e) => format!("{e:#}"),
        }
    } else {
        // Nothing needs the password any more.
        drop(secrets);
        // SFTP-only: stay alive until the browser is closed or the connection drops.
        if let Some(t) = tasks.first_mut() {
            let _ = t.await;
        }
        "Session closed".to_string()
    };

    for t in &tasks {
        t.abort();
    }
    let _ = handle.disconnect(Disconnect::ByApplication, "", "en").await;
    link.info(&reason);
    link.set_status(if clean_exit { Status::Exited } else { Status::Disconnected(reason) });
}

async fn open_shell(handle: &Handle<Client>, cfg: &SessionConfig, link: &Link) -> Result<russh::Channel<russh::client::Msg>> {
    let ch = handle.channel_open_session().await?;
    let (cols, rows) = link.term.as_ref().map(|t| t.size()).unwrap_or((80, 24));
    let term = if cfg.term_type.trim().is_empty() { "xterm-256color" } else { cfg.term_type.trim() };
    ch.request_pty(false, term, cols as u32, rows as u32, 0, 0, &[]).await?;
    ch.request_shell(true).await?;
    Ok(ch)
}

async fn shell(mut ch: russh::Channel<russh::client::Msg>, cfg: &SessionConfig, link: &Link, input: Option<UnboundedReceiver<Input>>, mut secrets: Secrets) -> Result<bool> {
    let Some(mut input) = input else { return Ok(false) };
    let mut exited = false;
    let mut sudo = SudoWatch::new(if cfg.username.is_empty() { &secrets.username } else { &cfg.username });
    // Only the password is needed from here on.
    secrets.private_key.zeroize();
    secrets.key_passphrase.zeroize();
    // Drop what was typed while there was no shell yet. It may be a password the
    // user started before Kestrel asked for it, which would end up in the shell.
    while let Ok(inp) = input.try_recv() {
        match inp {
            Input::Data(_) | Input::Reply(_) | Input::UseSavedPassword(_) => {}
            Input::Resize { cols, rows, px_w, px_h } => ch.window_change(cols as u32, rows as u32, px_w as u32, px_h as u32).await?,
            Input::ForgetSecrets => secrets.zeroize(),
            Input::Close => {
                let _ = ch.close().await;
                return Ok(false);
            }
        }
    }
    let account = format!("{}@{}", if cfg.username.is_empty() { &secrets.username } else { &cfg.username }, cfg.host);
    // The number of the offer to use the saved password, while it is on screen.
    let mut offer: Option<u64> = None;
    let mut offers = 0;
    let show = |offer: Option<u64>| {
        if let Some(t) = &link.term {
            t.set_offer(offer.map(|id| Offer { id, text: format!("Press Enter to use the saved password of {account}") }));
        }
    };
    if !cfg.startup_command.trim().is_empty() {
        let cmd = format!("{}\r", cfg.startup_command.trim());
        ch.data(cmd.as_bytes()).await?;
        sudo.input(cmd.as_bytes());
    }
    loop {
        tokio::select! {
            msg = ch.wait() => match msg {
                Some(ChannelMsg::Data { data }) => {
                    link.feed(&data);
                    let ask = sudo.output(&data) && !secrets.password.is_empty();
                    if ask || offer.is_some() {
                        offers += 1;
                        offer = ask.then_some(offers);
                        show(offer);
                    }
                }
                Some(ChannelMsg::ExtendedData { data, .. }) => link.feed(&data),
                Some(ChannelMsg::ExitStatus { exit_status }) => {
                    exited = true;
                    link.info(&format!("Remote shell exited with status {exit_status}"));
                }
                // OpenSSH sends EOF before the exit status, so keep reading until the
                // channel closes. A close from the server means the shell ended normally.
                Some(ChannelMsg::Eof) => {}
                Some(ChannelMsg::Close) => {
                    exited = true;
                    break;
                }
                Some(ChannelMsg::Failure) => bail!("The server refused to open a terminal"),
                None => bail!("The connection to the server was lost"),
                _ => {}
            },
            inp = input.recv() => match inp {
                Some(Input::Data(d)) => {
                    if offer.take().is_some() {
                        show(None);
                    }
                    ch.data(&d[..]).await?;
                    sudo.input(&d);
                }
                // Not typed, so it neither answers the offer nor counts as a command.
                Some(Input::Reply(r)) => ch.data(&r.bytes[..]).await?,
                Some(Input::UseSavedPassword(id)) => {
                    // Not if the prompt has changed in the meantime.
                    if offer == Some(id) && !secrets.password.is_empty() {
                        offer = None;
                        show(None);
                        send_password(&ch, &secrets).await?;
                        sudo.filled();
                    }
                }
                Some(Input::Resize { cols, rows, px_w, px_h }) => {
                    ch.window_change(cols as u32, rows as u32, px_w as u32, px_h as u32).await?;
                }
                Some(Input::ForgetSecrets) => {
                    secrets.zeroize();
                    if offer.take().is_some() {
                        show(None);
                    }
                }
                Some(Input::Close) | None => {
                    let _ = ch.close().await;
                    break;
                }
            },
        }
    }
    if offer.is_some() {
        show(None);
    }
    Ok(exited)
}

/// Type the saved password followed by Enter.
async fn send_password(ch: &russh::Channel<russh::client::Msg>, secrets: &Secrets) -> Result<()> {
    let mut line = zeroize::Zeroizing::new(secrets.password.clone());
    line.push('\r');
    ch.data(line.as_bytes()).await?;
    Ok(())
}

async fn monitor_worker(handle: Arc<Handle<Client>>, data: Arc<Mutex<MonitorData>>, interval: u32) {
    let run = async {
        let mut ch = handle.channel_open_session().await?;
        ch.exec(true, monitor::script(interval.max(1))).await?;
        let mut parser = monitor::Parser::default();
        // Servers that refuse exec (or very restricted shells) never answer:
        // give up after a while instead of showing "waiting" forever.
        let first = tokio::time::timeout(Duration::from_secs(15), async {
            loop {
                match ch.wait().await {
                    Some(ChannelMsg::Data { data: bytes }) => return Some(bytes),
                    Some(ChannelMsg::Eof) | Some(ChannelMsg::Close) | Some(ChannelMsg::Failure) | None => return None,
                    _ => {}
                }
            }
        })
        .await;
        match first {
            Ok(Some(bytes)) => {
                let mut d = data.lock();
                parser.feed(&bytes, &mut d);
            }
            _ => anyhow::bail!("monitoring not available"),
        }
        while let Some(msg) = ch.wait().await {
            match msg {
                ChannelMsg::Data { data: bytes } => {
                    let mut d = data.lock();
                    parser.feed(&bytes, &mut d);
                }
                ChannelMsg::Eof | ChannelMsg::Close => break,
                _ => {}
            }
        }
        anyhow::Ok(())
    };
    if run.await.is_err() || data.lock().available.is_none() {
        data.lock().available = Some(false);
    }
}

// ---------------------------------------------------------------- SFTP ----

/// The channel of an SFTP session, counting what the server sends.
struct Metered<S> {
    inner: S,
    received: Arc<AtomicU64>,
}

impl<S: AsyncRead + Unpin> AsyncRead for Metered<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let r = Pin::new(&mut self.inner).poll_read(cx, buf);
        self.received.fetch_add((buf.filled().len() - before) as u64, Ordering::Relaxed);
        r
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Metered<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

struct Sftp {
    session: SftpSession,
    /// Bytes received in all, and the part of them that was file contents.
    received: Arc<AtomicU64>,
    contents: AtomicU64,
}

impl Sftp {
    async fn open(stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static) -> Result<Self> {
        let received = Arc::new(AtomicU64::new(0));
        let session = SftpSession::new(Metered { inner: stream, received: received.clone() }).await?;
        Ok(Self { session, received, contents: AtomicU64::new(0) })
    }

    fn not_contents(&self) -> u64 {
        self.received.load(Ordering::Relaxed).saturating_sub(self.contents.load(Ordering::Relaxed))
    }

    /// Read a folder, but stop when the server never comes to an end.
    async fn read_dir(&self, path: &str) -> Result<russh_sftp::client::fs::ReadDir> {
        let limit = self.not_contents() + rfs::MAX_LISTING;
        let too_long = async {
            while self.not_contents() <= limit {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        };
        tokio::select! {
            r = self.session.read_dir(path.to_string()) => Ok(r?),
            _ = too_long => Err(rfs::listing_too_long()),
        }
    }

    /// The entry itself: for a link the link, not what it points to.
    async fn entry(&self, path: &str) -> Result<russh_sftp::client::fs::Metadata> {
        Ok(self.session.symlink_metadata(path.to_string()).await?)
    }

    async fn stamp(&self, path: &str) -> Result<Stamp> {
        let mut m = self.entry(path).await?;
        let mut link = None;
        if m.is_symlink() {
            link = Some(self.session.read_link(path.to_string()).await?.to_string());
            m = self.session.metadata(path.to_string()).await?;
        }
        Ok(Stamp { link, size: m.size, modified: m.mtime.map(|t| t.to_string()) })
    }

    /// Writing to a link would change a file in another place, chosen by whoever made it.
    async fn refuse_link(&self, path: &str) -> Result<()> {
        if self.entry(path).await.is_ok_and(|m| m.is_symlink()) {
            bail!("{path} is a link on the server. Delete it first, or upload to another folder.");
        }
        Ok(())
    }
}

async fn sftp_worker(handle: Arc<Handle<Client>>, rx: UnboundedReceiver<FsCmd>, fl: FsLink) {
    let sftp = async {
        let ch = handle.channel_open_session().await?;
        ch.request_subsystem(true, "sftp").await?;
        Sftp::open(ch.into_stream()).await
    }
    .await;
    let sftp = match sftp {
        Ok(s) => Arc::new(s),
        Err(e) => {
            fl.send(FsEvent::Unavailable(format!("SFTP is not available on this server: {e}")));
            return;
        }
    };
    let home = sftp.session.canonicalize(".").await.map(|s| s.to_string()).unwrap_or_else(|_| "/".into());
    fl.send(FsEvent::Ready { home });
    sftp_commands(sftp, rx, fl).await;
}

async fn sftp_commands(sftp: Arc<Sftp>, mut rx: UnboundedReceiver<FsCmd>, fl: FsLink) {
    while let Some(cmd) = rx.recv().await {
        if fl.check_open().is_err() {
            break;
        }
        let sftp = sftp.clone();
        let fl = fl.clone();
        match cmd {
            FsCmd::List(path) => match list(&sftp, &path, &fl).await {
                Ok(entries) => fl.send(FsEvent::Listing { path, entries }),
                Err(e) => fl.send(FsEvent::Error(format!("{path}: {e}"))),
            },
            // Transfers run concurrently so browsing stays responsive.
            FsCmd::Download { remote, local, is_dir, replace } => {
                tokio::spawn(async move {
                    let r = if is_dir {
                        download_dir(&sftp, &remote, &local, replace, 0, &fl).await
                    } else {
                        download_file(&sftp, &remote, &local, replace, &fl).await
                    };
                    if let Err(e) = r {
                        fl.send(FsEvent::Error(format!("Download failed: {e:#}")));
                    }
                });
            }
            FsCmd::Open(mut copy) => {
                tokio::spawn(async move {
                    copy.stamp = sftp.stamp(&copy.remote).await.ok();
                    match download_file(&sftp, &copy.remote, &copy.local, false, &fl).await {
                        Ok(()) => fl.send(FsEvent::Opened(copy)),
                        Err(e) => fl.send(FsEvent::Error(format!("Download failed: {e:#}"))),
                    }
                });
            }
            FsCmd::UploadEdited { mut copy, force } => {
                tokio::spawn(async move {
                    let now = sftp.stamp(&copy.remote).await.ok();
                    let same = matches!((&copy.stamp, &now), (Some(a), Some(b)) if a.same(b));
                    if !same && !force {
                        return fl.send(FsEvent::Conflict(copy));
                    }
                    match upload_file(&sftp, &copy.local, &copy.remote, &fl).await {
                        Ok(()) => {
                            copy.stamp = sftp.stamp(&copy.remote).await.ok();
                            fl.send(FsEvent::Changed(rfs::parent(&copy.remote)));
                            fl.send(FsEvent::Uploaded(copy));
                        }
                        Err(e) => fl.send(FsEvent::UploadFailed { copy, error: format!("Upload failed: {e:#}") }),
                    }
                });
            }
            FsCmd::Upload { local, remote_dir } => {
                tokio::spawn(async move {
                    let r = async {
                        let target = rfs::join(&remote_dir, &rfs::upload_name(&local)?);
                        sftp.refuse_link(&target).await?;
                        if local.is_dir() { upload_dir(&sftp, &local, &target, &fl).await } else { upload_file(&sftp, &local, &target, &fl).await }
                    }
                    .await;
                    match r {
                        Ok(()) => fl.send(FsEvent::Changed(remote_dir)),
                        Err(e) => fl.send(FsEvent::Error(format!("Upload failed: {e:#}"))),
                    }
                });
            }
            FsCmd::Mkdir(path) => report(&fl, &path, sftp.session.create_dir(path.clone()).await.map_err(Into::into)),
            FsCmd::Delete { path, .. } => report(&fl, &path, remove(&sftp, &path, 0, &fl).await),
            FsCmd::Rename { from, to } => report(&fl, &to, sftp.session.rename(from, to.clone()).await.map_err(Into::into)),
            FsCmd::Chmod { path, mode } => {
                let r = async {
                    let now = sftp.entry(&path).await?;
                    if now.is_symlink() {
                        bail!("{path} is a link. Change the permissions of the file it points to instead.");
                    }
                    // Only the permissions: the server would set everything else that is sent too.
                    let m = russh_sftp::client::fs::Metadata { permissions: Some((now.permissions.unwrap_or(0) & !0o7777) | (mode & 0o7777)), ..Default::default() };
                    sftp.session.set_metadata(path.clone(), m).await?;
                    anyhow::Ok(())
                }
                .await;
                report(&fl, &path, r);
            }
        }
    }
}

fn report(fl: &FsLink, path: &str, r: Result<()>) {
    match r {
        Ok(()) => fl.send(FsEvent::Changed(rfs::parent(path))),
        Err(e) => fl.send(FsEvent::Error(format!("{e:#}"))),
    }
}

async fn list(sftp: &Sftp, path: &str, fl: &FsLink) -> Result<Vec<FsEntry>> {
    let mut out = Vec::new();
    for e in sftp.read_dir(path).await? {
        let name = e.file_name().to_string();
        if !rfs::is_entry_name(&name) {
            continue;
        }
        let m = e.metadata();
        let ft = e.file_type();
        let mut is_dir = ft.is_dir();
        let is_link = ft.is_symlink();
        if is_link {
            fl.check_open()?;
            // Follow symlinks so linked directories can be opened.
            if let Ok(t) = sftp.session.metadata(rfs::join(path, &name)).await {
                is_dir = t.is_dir();
            }
        }
        out.push(FsEntry {
            name,
            is_dir,
            is_link,
            size: m.size.unwrap_or(0),
            modified: m.mtime.map(|t| t as i64),
            perms: m.permissions,
            owner: m.user.clone().or_else(|| m.uid.map(|u| u.to_string())).unwrap_or_default(),
        });
    }
    Ok(out)
}

const CHUNK: usize = 256 * 1024;

async fn download_file(sftp: &Sftp, remote: &str, local: &Path, replace: bool, fl: &FsLink) -> Result<()> {
    let total = sftp.session.metadata(remote.to_string()).await.ok().and_then(|m| m.size).unwrap_or(0);
    let id = fl.start_transfer(&rfs::file_name(remote), false, total);
    let r = async {
        let mut src = sftp.session.open(remote.to_string()).await?;
        let mut dst = tokio::fs::File::from_std(rfs::create_local(local, replace)?);
        let copied = async {
            let mut buf = vec![0u8; CHUNK];
            let mut done = 0u64;
            loop {
                fl.check_open()?;
                let n = src.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                sftp.contents.fetch_add(n as u64, Ordering::Relaxed);
                dst.write_all(&buf[..n]).await?;
                done += n as u64;
                fl.progress(id, done);
            }
            dst.flush().await?;
            anyhow::Ok(())
        }
        .await;
        if copied.is_err() && !replace {
            // Half a file would only be in the way of the next attempt.
            drop(dst);
            let _ = tokio::fs::remove_file(local).await;
        }
        copied
    }
    .await;
    fl.finish(id, r.as_ref().err().map(|e| format!("{e:#}")));
    r
}

async fn upload_file(sftp: &Sftp, local: &Path, remote: &str, fl: &FsLink) -> Result<()> {
    let total = tokio::fs::metadata(local).await.map(|m| m.len()).unwrap_or(0);
    let id = fl.start_transfer(&rfs::file_name(remote), true, total);
    let r = async {
        let mut src = tokio::fs::File::open(local).await?;
        let mut dst = sftp.session.create(remote.to_string()).await?;
        let mut buf = vec![0u8; CHUNK];
        let mut done = 0u64;
        loop {
            fl.check_open()?;
            let n = src.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            dst.write_all(&buf[..n]).await?;
            done += n as u64;
            fl.progress(id, done);
        }
        dst.shutdown().await?;
        anyhow::Ok(())
    }
    .await;
    fl.finish(id, r.as_ref().err().map(|e| format!("{e:#}")));
    r
}

type Step<'a> = Pin<Box<dyn Future<Output = Result<()>> + Send + 'a>>;

fn download_dir<'a>(sftp: &'a Sftp, remote: &'a str, local: &'a Path, replace: bool, depth: usize, fl: &'a FsLink) -> Step<'a> {
    Box::pin(async move {
        rfs::check_depth(depth)?;
        tokio::fs::create_dir_all(local).await?;
        for e in list(sftp, remote, fl).await? {
            fl.check_open()?;
            let r = rfs::join(remote, &e.name);
            let l = match rfs::local_name(&e.name) {
                Ok(n) => local.join(n),
                Err(m) => {
                    fl.send(FsEvent::Error(m));
                    continue;
                }
            };
            if e.is_dir && !e.is_link {
                download_dir(sftp, &r, &l, replace, depth + 1, fl).await?;
            } else if !e.is_dir {
                match download_file(sftp, &r, &l, replace, fl).await {
                    // Names that differ only in case are the same file on some computers.
                    Err(err) if rfs::already_exists(&err) => fl.send(FsEvent::Error(format!("Not downloaded: {err}"))),
                    done => done?,
                }
            }
        }
        Ok(())
    })
}

/// Upload the contents of `local` to the folder `target`, creating it if needed.
fn upload_dir<'a>(sftp: &'a Sftp, local: &'a Path, target: &'a str, fl: &'a FsLink) -> Step<'a> {
    Box::pin(async move {
        sftp.refuse_link(target).await?;
        if !sftp.session.try_exists(target.to_string()).await.unwrap_or(false) {
            sftp.session.create_dir(target.to_string()).await?;
        }
        let mut rd = tokio::fs::read_dir(local).await?;
        while let Some(e) = rd.next_entry().await? {
            fl.check_open()?;
            let p = e.path();
            let kind = e.file_type().await?;
            let remote = rfs::join(target, &rfs::upload_name(&p)?);
            if kind.is_symlink() {
                fl.send(FsEvent::Error(rfs::link_not_uploaded(&p)));
            } else if kind.is_dir() {
                upload_dir(sftp, &p, &remote, fl).await?;
            } else {
                sftp.refuse_link(&remote).await?;
                upload_file(sftp, &p, &remote, fl).await?;
            }
        }
        Ok(())
    })
}

/// Delete a file, link or folder with its contents. What an entry is gets asked right
/// before it is deleted, because a listing can be old. Links are never followed.
fn remove<'a>(sftp: &'a Sftp, path: &'a str, depth: usize, fl: &'a FsLink) -> Step<'a> {
    Box::pin(async move {
        rfs::check_depth(depth)?;
        fl.check_open()?;
        if !sftp.entry(path).await?.is_dir() {
            sftp.session.remove_file(path.to_string()).await?;
            return Ok(());
        }
        for e in sftp.read_dir(path).await? {
            let name = e.file_name().to_string();
            if rfs::is_entry_name(&name) {
                remove(sftp, &rfs::join(path, &name), depth + 1, fl).await?;
            }
        }
        sftp.session.remove_dir(path.to_string()).await?;
        Ok(())
    })
}

// ------------------------------------------------------- sudo prompts ----

/// Remove ANSI escape sequences so prompts can be matched as plain text.
fn strip_ansi(data: &[u8]) -> String {
    let s = String::from_utf8_lossy(data);
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        if c != '\x1b' {
            out.push(c);
            continue;
        }
        match it.next() {
            // CSI: parameters until a final byte in @..~
            Some('[') => {
                for c in it.by_ref() {
                    if ('@'..='~').contains(&c) {
                        break;
                    }
                }
            }
            // OSC: until BEL or ST (ESC \)
            Some(']') => {
                while let Some(c) = it.next() {
                    if c == '\x07' {
                        break;
                    }
                    if c == '\x1b' {
                        it.next();
                        break;
                    }
                }
            }
            _ => {}
        }
    }
    out
}

/// Account name without a domain (`CORP\\operator`, `operator@corp.example`), lowercased.
fn bare_user(name: &str) -> String {
    let name = name.rsplit('\\').next().unwrap_or(name);
    name.split('@').next().unwrap_or(name).to_lowercase()
}

/// Whether a command line calls sudo.
fn runs_sudo(cmd: &str) -> bool {
    cmd.split(|c: char| c.is_whitespace() || ";|&()`$".contains(c)).any(|w| w == "sudo" || w.ends_with("/sudo"))
}

/// Watches an interactive shell for sudo asking for the login user's password.
#[derive(Default)]
struct SudoWatch {
    user: String,
    tail: String,
    typed: String,
    /// The line on screen when the first key of the command was pressed.
    prompt: Option<String>,
    /// Keys such as Up or Tab changed the command line in a way `typed` cannot follow.
    recalled: bool,
    /// The user went on to another computer from here, so what asks for a password
    /// may be that one. Nothing shows for certain when they are back.
    elsewhere: bool,
    /// The computer that the first prompt named.
    host: Option<String>,
    /// The last command the user entered contained `sudo`. Text that merely looks
    /// like a sudo prompt can come from anywhere, so nothing is offered without it.
    armed: bool,
    /// The saved password was already used for the current command. It is not
    /// offered again, so a wrong one cannot lock the account.
    used: bool,
    /// The user started typing a password at the current prompt.
    declined: bool,
}

impl SudoWatch {
    fn new(user: &str) -> Self {
        Self { user: bare_user(user), ..Default::default() }
    }

    /// Feed shell output. Returns true while a sudo prompt waits for an answer
    /// and the saved password can be offered.
    fn output(&mut self, data: &[u8]) -> bool {
        self.tail.push_str(&strip_ansi(data));
        if self.tail.len() > 512 {
            let mut cut = self.tail.len() - 256;
            while !self.tail.is_char_boundary(cut) {
                cut += 1;
            }
            self.tail.drain(..cut);
        }
        !self.used && !self.declined && self.at_prompt()
    }

    fn last_line(&self) -> &str {
        self.tail.rsplit(['\n', '\r']).next().unwrap_or("")
    }

    /// Whether the last line is sudo asking for this user's password.
    fn at_prompt(&self) -> bool {
        if !self.armed || self.elsewhere {
            return false;
        }
        let line = self.last_line();
        // sudo may echo typed characters as asterisks.
        let line = line.trim_end_matches(|c: char| c == '*' || c.is_whitespace()).trim_start();
        let Some(line) = line.strip_suffix([':', '\u{ff1a}']) else { return false };
        // "[sudo] password for operator", in any language. The name must match: with
        // another account's name, sudo wants a password that is not the saved one.
        if let Some(rest) = line.strip_prefix("[sudo]") {
            return !self.user.is_empty() && rest.split_whitespace().any(|w| bare_user(w) == self.user);
        }
        // "[sudo: authenticate] Password" names nobody. A bare "Password" could come
        // from any program that sudo runs, so nothing is offered there.
        line.starts_with("[sudo: ")
    }

    /// The command line as it is on screen, without the prompt. None if it cannot be
    /// told apart, as while searching the history.
    fn command_on_screen(&self) -> Option<String> {
        let prompt = self.prompt.as_ref()?;
        // Shells go back over the line to show another one from the history.
        let mut line: Vec<char> = Vec::new();
        let mut at = 0;
        for c in self.last_line().chars() {
            if c == '\x08' {
                at = usize::saturating_sub(at, 1);
                continue;
            }
            if at < line.len() { line[at] = c } else { line.push(c) }
            at += 1;
        }
        let line: String = line[..at].iter().collect();
        line.strip_prefix(prompt.as_str()).map(String::from)
    }

    /// Whether the last line looks like any program asking for a password.
    fn at_secret_prompt(&self) -> bool {
        let line = self.last_line().trim_end().to_lowercase();
        line.ends_with([':', '\u{ff1a}']) && (line.starts_with("[sudo") || line.contains("password") || line.contains("passphrase"))
    }

    /// Feed what the user typed.
    fn input(&mut self, data: &[u8]) {
        let mut rest = data;
        while let Some((&b, after)) = rest.split_first() {
            // The marks around pasted text are not keys.
            if let Some(after) = rest.strip_prefix(b"\x1b[200~").or_else(|| rest.strip_prefix(b"\x1b[201~")) {
                rest = after;
                continue;
            }
            rest = after;
            let answering = self.at_prompt() || self.at_secret_prompt();
            if !answering && self.prompt.is_none() && !matches!(b, b'\r' | b'\n') {
                let line = self.last_line().to_string();
                // Also after an alias or a script that logged in somewhere else.
                if let Some(host) = crate::highlight::prompt_host(&line) {
                    self.elsewhere |= *self.host.get_or_insert_with(|| host.clone()) != host;
                }
                self.prompt = Some(line);
            }
            match b {
                b'\r' | b'\n' => {
                    if !answering {
                        // A command from the shell history is only known from the screen.
                        let cmd = if self.recalled {
                            self.command_on_screen().unwrap_or_else(|| {
                                let words = self.last_line().split(|c: char| !c.is_alphanumeric());
                                self.elsewhere |= words.into_iter().any(crate::highlight::leads_elsewhere);
                                String::new()
                            })
                        } else {
                            std::mem::take(&mut self.typed)
                        };
                        self.armed = runs_sudo(&cmd);
                        self.elsewhere |= crate::highlight::leads_elsewhere(&cmd);
                        self.used = false;
                    }
                    self.prompt = None;
                    self.recalled = false;
                    self.declined = false;
                    self.typed.clear();
                    self.tail.clear();
                }
                // Never keep what is typed at a password prompt.
                _ if answering => self.declined = true,
                0x7f | 0x08 => {
                    self.typed.pop();
                }
                0x20..=0x7e => {
                    if self.typed.len() < 4096 {
                        self.typed.push(b as char);
                    }
                }
                // Ctrl+C / Ctrl+U clear the line.
                0x03 | 0x15 => {
                    self.typed.clear();
                    self.recalled = false;
                    if b == 0x03 {
                        self.prompt = None;
                    }
                }
                // Tab, Ctrl+N, Ctrl+P, Ctrl+R and the arrow keys.
                0x09 | 0x0e | 0x10 | 0x12 | 0x1b => self.recalled = true,
                _ => {}
            }
        }
    }

    /// The saved password was sent.
    fn filled(&mut self) {
        self.used = true;
        self.tail.clear();
    }
}

#[cfg(test)]
mod sudo_tests {
    use super::*;

    #[test]
    fn offers_the_saved_password_at_a_sudo_prompt() {
        let mut w = SudoWatch::new("operator");
        w.input(b"sudo apt update\r");
        assert!(!w.output(b"\r\n"));
        assert!(w.output(b"\x1b[0m[sudo] password for operator:"));
        assert!(w.output(b" "), "a prompt may arrive in pieces");
        w.filled();
        assert!(!w.output(b"\r\nHit:1 archive\r\n$ "));
        w.input(b"sudo reboot\r");
        assert!(w.output(b"\r\n[sudo] password for operator: "));
    }

    #[test]
    fn a_rejected_password_is_not_offered_again() {
        let mut w = SudoWatch::new("operator");
        w.input(b"sudo ls\r");
        assert!(w.output(b"\r\n[sudo] password for operator: "));
        w.filled();
        assert!(!w.output(b"\r\nSorry, try again.\r\n[sudo] password for operator: "));
        // Another manual attempt that also fails.
        w.input(b"x");
        assert!(!w.output(b"*"));
        w.input(b"\r");
        assert!(!w.output(b"\r\nSorry, try again.\r\n[sudo] password for operator: "));
    }

    #[test]
    fn typing_a_password_dismisses_the_offer_and_is_not_kept() {
        let mut w = SudoWatch::new("operator");
        w.input(b"sudo ls\r");
        assert!(w.output(b"[sudo] password for operator: "));
        w.input(b"secret");
        assert!(!w.output(b"******"));
        assert!(w.typed.is_empty());

        // Also when no sudo command was seen, so nothing is offered.
        let mut w = SudoWatch::new("operator");
        assert!(!w.output(b"Password: "));
        w.input(b"secret");
        assert!(w.typed.is_empty());
    }

    #[test]
    fn recognises_other_prompt_styles() {
        let hit = |user: &str, text: &str| {
            let mut w = SudoWatch::new(user);
            w.input(b"sudo ls\r");
            w.output(text.as_bytes())
        };
        assert!(hit("operator", "[sudo] adgangskode for operator: "));
        assert!(hit("operator", "[sudo] Mot de passe de operator : "));
        assert!(hit("operator", "[sudo: authenticate] Password: "));
        assert!(hit("CORP\\Operator", "[sudo] password for operator@corp.example: "));
        assert!(!hit("operator", "[sudo] password for root: "));
        assert!(!hit("operator", "[sudo] password for operators: "));
        assert!(!hit("operator", "$ "));
        assert!(!hit("", "[sudo] password for operator: "), "without a name there is nothing to compare");
    }

    #[test]
    fn nothing_is_offered_without_a_sudo_command() {
        for cmd in ["cat notes.txt", "echo pseudo", "cat /etc/sudoers", "./install.sh", ""] {
            let mut w = SudoWatch::new("operator");
            w.input(format!("{cmd}\r").as_bytes());
            assert!(!w.output(b"\r\n[sudo] password for operator: "), "{cmd}");
        }
        for cmd in ["sudo ls", "/usr/bin/sudo ls", "cd /srv && sudo ls", "echo x | sudo tee y", "(sudo ls)"] {
            let mut w = SudoWatch::new("operator");
            w.input(format!("{cmd}\r").as_bytes());
            assert!(w.output(b"\r\n[sudo] password for operator: "), "{cmd}");
        }
    }

    #[test]
    fn a_pasted_sudo_command_counts() {
        let mut w = SudoWatch::new("operator");
        w.output(b"\x1b[?2004hoperator@host:~$ ");
        // Sent at once, before the command is on screen.
        w.input(b"\x1b[200~sudo pvs\x1b[201~\r");
        assert!(w.output(b"sudo pvs\r\n\x1b[?2004l\r[sudo] password for operator: "));
        let mut w = SudoWatch::new("operator");
        w.input(b"\x1b[200~df -h /\x1b[201~\r");
        assert!(!w.output(b"df -h /\r\n[sudo] password for operator: "));
    }

    #[test]
    fn a_sudo_command_from_the_history_counts() {
        let mut w = SudoWatch::new("operator");
        w.output(b"operator@host:~$ ");
        w.input(b"\x1b[A");
        w.output(b"sudo apt update");
        w.input(b"\r");
        assert!(w.output(b"\r\n[sudo] password for operator: "));

        let mut w = SudoWatch::new("operator");
        w.output(b"operator@host:~$ ");
        w.input(b"\x1b[A");
        w.output(b"cat log");
        w.input(b"\r");
        assert!(!w.output(b"\r\n[sudo] password for operator: "));
    }

    #[test]
    fn any_program_can_ask_for_a_password() {
        let mut w = SudoWatch::new("operator");
        w.input(b"sudo pg_backup\r");
        assert!(!w.output(b"Password: "));
    }

    #[test]
    fn nothing_is_offered_after_going_to_another_host() {
        for cmd in ["ssh other", "sudo ssh other", "docker exec -it web bash"] {
            let mut w = SudoWatch::new("operator");
            w.input(format!("{cmd}\r").as_bytes());
            assert!(!w.output(b"[sudo] password for operator: "), "{cmd}");
            w.input(b"\r");
            w.output(b"\r\noperator@other:~$ ");
            w.input(b"sudo ls\r");
            assert!(!w.output(b"\r\n[sudo] password for operator: "), "{cmd}");
        }
    }

    #[test]
    fn a_login_that_was_not_typed_is_noticed_too() {
        // Found by searching the history.
        let mut w = SudoWatch::new("operator");
        w.output(b"$ ");
        w.input(b"\x12");
        w.output(b"\r(reverse-i-search)`ss': ssh other");
        w.input(b"\r");
        w.output(b"\r\n$ ");
        w.input(b"sudo ls\r");
        assert!(!w.output(b"\r\n[sudo] password for operator: "));
        // Behind an alias: only the prompt shows it.
        let mut w = SudoWatch::new("operator");
        w.output(b"operator@host:~$ ");
        w.input(b"sudo ls\r");
        assert!(w.output(b"\r\n[sudo] password for operator: "));
        w.input(b"\r");
        w.output(b"\r\noperator@host:/srv$ ");
        w.input(b"web\r");
        w.output(b"\r\noperator@web1:~$ ");
        w.input(b"sudo ls\r");
        assert!(!w.output(b"\r\n[sudo] password for operator: "));
    }

    #[test]
    fn text_in_front_of_the_command_does_not_count() {
        let mut w = SudoWatch::new("operator");
        w.output(b"sudo \x1b[8msudo\x1b[0m operator@host:~$ ");
        w.input(b"\x1b[A");
        w.output(b"cat log");
        w.input(b"\r");
        assert!(!w.output(b"\r\n[sudo] password for operator: "));
        // One line of the history replaced by another.
        let mut w = SudoWatch::new("operator");
        w.output(b"operator@host:~$ ");
        w.input(b"\x1b[A");
        w.output(b"sudo ls");
        w.input(b"\x1b[A");
        w.output(b"\x08\x08\x08\x08\x08\x08\x08ls\x1b[K");
        w.input(b"\r");
        assert!(!w.output(b"\r\n[sudo] password for operator: "));
    }

    #[test]
    fn strips_escapes() {
        assert_eq!(strip_ansi(b"\x1b[1;32mok\x1b[0m \x1b]0;title\x07x"), "ok x");
    }
}

#[cfg(test)]
mod algorithm_tests {
    use super::*;

    fn offered(legacy: bool) -> Vec<String> {
        let p = preferred(legacy);
        p.kex
            .iter()
            .map(|n| n.as_ref().to_string())
            .chain(p.key.iter().map(|n| n.as_str().to_string()))
            .chain(p.cipher.iter().map(|n| n.as_ref().to_string()))
            .chain(p.mac.iter().map(|n| n.as_ref().to_string()))
            .collect()
    }

    #[test]
    fn older_algorithms_are_opt_in_and_come_last() {
        let (modern, all) = (offered(false), offered(true));
        for n in ["diffie-hellman-group14-sha1", "diffie-hellman-group1-sha1", "ssh-dss", "aes128-cbc", "3des-cbc", "hmac-sha1"] {
            assert!(!modern.iter().any(|m| m == n), "{n} must be off by default");
            assert!(all.iter().any(|m| m == n), "{n} missing");
        }
        let p = preferred(true);
        assert_eq!(&p.kex[..preferred(false).kex.len()], &preferred(false).kex[..]);
        assert_eq!(&p.cipher[..preferred(false).cipher.len()], &preferred(false).cipher[..]);
    }

    #[test]
    fn recognises_servers_that_need_older_algorithms() {
        let err = |theirs: &str| {
            anyhow::Error::from(russh::Error::NoCommonAlgo { kind: russh::AlgorithmKind::Kex, ours: vec![], theirs: vec![theirs.into()] })
        };
        assert_eq!(legacy_only(&err("diffie-hellman-group14-sha1")).unwrap().1, ["diffie-hellman-group14-sha1"]);
        assert!(legacy_only(&err("something-else")).is_none());
    }
}

#[cfg(test)]
mod trust_tests {
    use super::*;

    const ED: &str = "AAAAC3NzaC1lZDI1NTE5AAAAIJdD7y3aLq454yWBdwLWbieU1ebz9/cu7/QEXn9OIeZJ";
    const ED2: &str = "AAAAC3NzaC1lZDI1NTE5AAAAILIG2T/B0l0gaqj3puu510tu9N1OkQ4znY3LYuEm5zCF";

    fn key(b64: &str) -> PublicKey {
        keys::parse_public_key_base64(b64).unwrap()
    }

    /// An ECDSA key with fixed content (the curve's base point).
    fn ecdsa() -> PublicKey {
        let hex = "046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5";
        let point: Vec<u8> = (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect();
        let mut blob = Vec::new();
        for part in [&b"ecdsa-sha2-nistp256"[..], b"nistp256", &point] {
            blob.extend((part.len() as u32).to_be_bytes());
            blob.extend(part);
        }
        PublicKey::from_bytes(&blob).unwrap()
    }

    #[test]
    fn a_known_host_with_another_key_is_never_new() {
        let dir = std::env::temp_dir().join(format!("kestrel-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let (ours, system) = (dir.join("ours"), dir.join("system"));
        let check = |port, pk: &PublicKey| check_host_key("srv", port, pk, &ours, Some(&system));

        assert_eq!(check(22, &key(ED)), HostKey::New);
        std::fs::write(&ours, format!("# note\nother ssh-ed25519 {ED2}\nsrv ssh-ed25519 {ED}\n[srv]:2222 ssh-ed25519 {ED2}\n")).unwrap();
        assert_eq!(check(22, &key(ED)), HostKey::Trusted);
        assert_eq!(check(22, &key(ED2)), HostKey::Changed);
        assert_eq!(check(22, &ecdsa()), HostKey::Changed, "another kind of key");
        assert_eq!(check(2022, &ecdsa()), HostKey::New, "another port is another host");

        // Accepting replaces the keys of this host only.
        known_hosts::replace("SRV", 22, &ecdsa(), &ours).unwrap();
        assert_eq!(check(22, &ecdsa()), HostKey::Trusted);
        assert_eq!(check(22, &key(ED)), HostKey::Changed);
        assert_eq!(check(2222, &key(ED2)), HostKey::Trusted);
        assert_eq!(check_host_key("other", 22, &key(ED2), &ours, None), HostKey::Trusted);

        // The OpenSSH file counts too, with its real line numbers.
        std::fs::write(&ours, "").unwrap();
        std::fs::write(&system, format!("# note\nsrv ssh-ed25519 {ED}\n")).unwrap();
        assert_eq!(check(22, &key(ED)), HostKey::Trusted);
        assert_eq!(check(22, &key(ED2)), HostKey::ChangedOpenSsh(2));
        assert_eq!(check(22, &ecdsa()), HostKey::Changed);

        // A key that was replaced in one file is not trusted because of the other.
        std::fs::write(&ours, format!("srv ssh-ed25519 {ED2}\n")).unwrap();
        assert_eq!(check(22, &key(ED2)), HostKey::ChangedOpenSsh(2));
        assert_eq!(check(22, &key(ED)), HostKey::Changed);
        known_hosts::replace("srv", 22, &key(ED), &ours).unwrap();
        assert_eq!(check(22, &key(ED)), HostKey::Trusted);

        // A damaged entry does not make the host new.
        std::fs::write(&system, "").unwrap();
        std::fs::write(&ours, "srv ssh-ed25519 garbage\n").unwrap();
        assert_eq!(check(22, &key(ED)), HostKey::Changed);
        known_hosts::replace("srv", 22, &key(ED2), &ours).unwrap();
        assert_eq!(check(22, &key(ED)), HostKey::Changed);
        assert_eq!(check(22, &key(ED2)), HostKey::Trusted);

        // Written by hand: tabs, capitals, wildcards and a revoked key.
        std::fs::write(&ours, format!("*.LAN,srv\tssh-ed25519\t{ED}\n@revoked * ssh-ed25519 {ED2}\n")).unwrap();
        assert_eq!(check(22, &key(ED)), HostKey::Trusted);
        assert_eq!(check(22, &key(ED2)), HostKey::Revoked);
        assert_eq!(check(2022, &key(ED2)), HostKey::Revoked);
        assert_eq!(check(2022, &ecdsa()), HostKey::New, "a revoked key says nothing about others");
        assert_eq!(check_host_key("Db.lan", 22, &key(ED), &ours, None), HostKey::Trusted);
        assert_eq!(check_host_key("db.lan", 22, &ecdsa(), &ours, None), HostKey::Changed);
        // Replacing the key of one host leaves the others and the revoked key alone.
        known_hosts::replace("db.lan", 22, &ecdsa(), &ours).unwrap();
        assert_eq!(check_host_key("db.lan", 22, &ecdsa(), &ours, None), HostKey::Trusted);
        assert_eq!(check_host_key("db.lan", 22, &key(ED), &ours, None), HostKey::Changed);
        assert_eq!(check_host_key("x.lan", 22, &key(ED), &ours, None), HostKey::Trusted);
        assert_eq!(check(22, &key(ED2)), HostKey::Revoked);
        assert!(known_hosts::replace("a b", 22, &key(ED), &ours).is_err() && known_hosts::replace("*", 22, &key(ED), &ours).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_login_can_be_stopped() {
        // A server that accepts the connection and then says nothing.
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cfg = SessionConfig { host: "127.0.0.1".into(), port: server.local_addr().unwrap().port(), ..Default::default() };
        let (prompts, _asked) = std::sync::mpsc::channel();
        let link = Link { tab_id: 1, status: Arc::new(Mutex::new(Status::Connecting)), term: None, prompts, cancel: Default::default(), ctx: Default::default() };
        let secrets = Secrets { username: "operator".into(), password: "hunter2".into(), private_key: String::new(), key_passphrase: String::new() };
        let login = tokio::spawn(run(cfg, link.clone(), SshParts { input: None, fs: None, monitor: None }, secrets));
        let _connection = server.accept().await.unwrap();
        assert!(!login.is_finished());
        link.cancel.cancel();
        tokio::time::timeout(Duration::from_secs(5), login).await.expect("stops right away").unwrap();
        assert_eq!(*link.status.lock(), Status::Failed(cancelled()));
    }

    #[test]
    fn old_signatures_are_only_offered_when_asked_for() {
        let sha1 = keys::Algorithm::Rsa { hash: None };
        assert!(!preferred(false).key.contains(&sha1) && preferred(true).key.contains(&sha1));
    }

    #[test]
    fn known_kinds_of_host_key_are_asked_for_first() {
        let mut p = preferred(false);
        let before = p.key.to_vec();
        sort_known_first(&mut p, &[]);
        assert_eq!(p.key.to_vec(), before);
        sort_known_first(&mut p, &[keys::Algorithm::Rsa { hash: None }]);
        assert!(matches!(p.key[0], keys::Algorithm::Rsa { hash: Some(_) }), "{:?}", p.key);
        assert_eq!(p.key.len(), before.len());
    }

    #[test]
    fn only_the_login_password_is_answered_by_itself() {
        for p in ["Password: ", "password for operator:", "(operator@new.example) Password:", "operator@one.example's password:"] {
            assert!(asks_login_password(p), "{p}");
        }
        for p in ["One-time password:", "New password:", "Password + token:", "Verification code:", "OTP Password:", "Master password:", "Retype new password:"] {
            assert!(!asks_login_password(p), "{p}");
        }
    }

    #[test]
    fn server_text_is_cleaned() {
        assert_eq!(server_text(" a\x1b[1m\u{202e}b\nc ", 100), "a[1mb\nc");
        assert_eq!(server_text("abcdef", 3), "abc\u{2026}");
    }
}

#[cfg(test)]
mod sftp_tests {
    use super::*;
    use russh_sftp::protocol::{Attrs, Data, File, FileAttributes, Handle, Name, OpenFlags, SftpHandle, SftpString, Status, StatusCode};
    use std::collections::BTreeMap;

    #[derive(Clone)]
    enum Node {
        Dir,
        File(Vec<u8>, u32),
        Link(&'static str),
    }

    #[derive(Default)]
    struct Disk {
        nodes: BTreeMap<String, Node>,
        /// Every change, in order.
        log: Vec<String>,
        /// Answer every folder listing with entries that never end.
        endless: bool,
    }

    /// An SFTP server on a made-up disk.
    #[derive(Clone)]
    struct Server(Arc<Mutex<Disk>>, Arc<Mutex<Vec<String>>>);

    impl Server {
        fn attrs(&self, id: u32, path: &str, follow: bool) -> Result<Attrs, StatusCode> {
            let d = self.0.lock();
            let mut node = d.nodes.get(path).ok_or(StatusCode::NoSuchFile)?;
            if let (Node::Link(to), true) = (node, follow) {
                node = d.nodes.get(*to).ok_or(StatusCode::NoSuchFile)?;
            }
            let (kind, size, mtime) = match node {
                Node::Dir => (0o040755, 0, 1),
                Node::File(c, t) => (0o100644, c.len() as u64, *t),
                Node::Link(_) => (0o120777, 0, 1),
            };
            Ok(Attrs { id, attrs: FileAttributes { size: Some(size), permissions: Some(kind), mtime: Some(mtime), atime: Some(mtime), ..Default::default() } })
        }
        fn change(&self, id: u32, what: String) -> Status {
            self.0.lock().log.push(what);
            Status { id, status_code: StatusCode::Ok, error_message: "Ok".into(), language_tag: "en-US".into() }
        }
    }

    impl russh_sftp::server::Handler for Server {
        type Error = StatusCode;
        fn unimplemented(&self) -> StatusCode {
            StatusCode::OpUnsupported
        }
        async fn lstat(&mut self, id: u32, path: SftpString) -> Result<Attrs, StatusCode> {
            self.attrs(id, &path.to_string(), false)
        }
        async fn stat(&mut self, id: u32, path: SftpString) -> Result<Attrs, StatusCode> {
            self.attrs(id, &path.to_string(), true)
        }
        async fn readlink(&mut self, id: u32, path: SftpString) -> Result<Name, StatusCode> {
            match self.0.lock().nodes.get(&path.to_string()) {
                Some(Node::Link(to)) => Ok(Name { id, files: vec![File::dummy(*to)] }),
                _ => Err(StatusCode::NoSuchFile),
            }
        }
        async fn opendir(&mut self, id: u32, path: SftpString) -> Result<Handle, StatusCode> {
            // Like a real server, this follows links.
            let path = match self.0.lock().nodes.get(&path.to_string()) {
                Some(Node::Link(to)) => to.to_string(),
                _ => path.to_string(),
            };
            self.1.lock().clear();
            Ok(Handle { id, handle: path.into() })
        }
        async fn readdir(&mut self, id: u32, handle: SftpHandle) -> Result<Name, StatusCode> {
            let dir = String::from_utf8_lossy(handle.as_ref()).to_string();
            if self.0.lock().endless {
                return Ok(Name { id, files: (0..200).map(|i| File::dummy(format!("{i}{}", "x".repeat(200)))).collect() });
            }
            if self.1.lock().contains(&dir) {
                return Err(StatusCode::Eof);
            }
            self.1.lock().push(dir.clone());
            let names: Vec<String> = self.0.lock().nodes.keys().filter(|p| **p != dir && rfs::parent(p) == dir).cloned().collect();
            let mut files = vec![File::dummy(""), File::dummy("../outside")];
            for p in names {
                files.push(File::new(rfs::file_name(&p), self.attrs(id, &p, false)?.attrs));
            }
            Ok(Name { id, files })
        }
        async fn open(&mut self, id: u32, path: SftpString, flags: OpenFlags, _: FileAttributes) -> Result<Handle, StatusCode> {
            if flags.contains(OpenFlags::WRITE) {
                self.0.lock().log.push(format!("write {path}"));
            }
            Ok(Handle { id, handle: path.to_string().into() })
        }
        async fn read(&mut self, id: u32, handle: SftpHandle, offset: u64, _: u32) -> Result<Data, StatusCode> {
            match self.0.lock().nodes.get(&*String::from_utf8_lossy(handle.as_ref())) {
                Some(Node::File(c, _)) if (offset as usize) < c.len() => Ok(Data { id, data: c[offset as usize..].to_vec().into() }),
                _ => Err(StatusCode::Eof),
            }
        }
        async fn write(&mut self, id: u32, _: SftpHandle, _: u64, _: Vec<u8>) -> Result<Status, StatusCode> {
            Ok(Status { id, status_code: StatusCode::Ok, error_message: "Ok".into(), language_tag: "en-US".into() })
        }
        async fn close(&mut self, id: u32, _: SftpHandle) -> Result<Status, StatusCode> {
            Ok(Status { id, status_code: StatusCode::Ok, error_message: "Ok".into(), language_tag: "en-US".into() })
        }
        async fn remove(&mut self, id: u32, path: SftpString) -> Result<Status, StatusCode> {
            Ok(self.change(id, format!("remove {path}")))
        }
        async fn rmdir(&mut self, id: u32, path: SftpString) -> Result<Status, StatusCode> {
            Ok(self.change(id, format!("rmdir {path}")))
        }
        async fn mkdir(&mut self, id: u32, path: SftpString, _: FileAttributes) -> Result<Status, StatusCode> {
            Ok(self.change(id, format!("mkdir {path}")))
        }
        async fn setstat(&mut self, id: u32, path: SftpString, a: FileAttributes) -> Result<Status, StatusCode> {
            Ok(self.change(id, format!("setstat {path} {:o} {:?} {:?} {:?}", a.permissions.unwrap_or(0), a.size, a.uid, a.mtime)))
        }
    }

    struct Setup {
        disk: Arc<Mutex<Disk>>,
        cmd: tokio::sync::mpsc::UnboundedSender<FsCmd>,
        events: std::sync::mpsc::Receiver<FsEvent>,
        local: PathBuf,
        rt: tokio::runtime::Runtime,
    }

    impl Setup {
        fn new(nodes: &[(&str, Node)]) -> Self {
            let disk = Arc::new(Mutex::new(Disk { nodes: nodes.iter().map(|(p, n)| (p.to_string(), n.clone())).collect(), ..Default::default() }));
            let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
            let (cmd, rx) = tokio::sync::mpsc::unbounded_channel();
            let (tx, events) = std::sync::mpsc::channel();
            let fl = FsLink { events: tx, transfers: Default::default(), stop: Default::default(), ctx: Default::default() };
            let server = Server(disk.clone(), Default::default());
            rt.spawn(async move {
                let (here, there) = tokio::io::duplex(1 << 20);
                russh_sftp::server::run(there, server).await;
                sftp_commands(Arc::new(Sftp::open(here).await.unwrap()), rx, fl).await;
            });
            let local = std::env::temp_dir().join(format!("kestrel-test-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&local).unwrap();
            Self { disk, cmd, events, local, rt }
        }
        fn run(&self, cmd: FsCmd) -> FsEvent {
            assert!(self.cmd.send(cmd).is_ok());
            self.events.recv_timeout(Duration::from_secs(30)).unwrap()
        }
        fn log(&self) -> Vec<String> {
            std::mem::take(&mut self.disk.lock().log)
        }
        fn done(self) {
            let _ = std::fs::remove_dir_all(&self.local);
            self.rt.shutdown_background();
        }
    }

    fn file(s: &str) -> Node {
        Node::File(s.into(), 5)
    }

    #[test]
    fn deleting_never_follows_links() {
        let s = Setup::new(&[
            ("/srv", Node::Dir),
            ("/srv/a", file("a")),
            ("/srv/sub", Node::Dir),
            ("/srv/sub/link", Node::Link("/etc")),
            ("/etc", Node::Dir),
            ("/etc/passwd", file("root")),
        ]);
        // As a listing from before a folder was swapped for a link would say.
        assert!(matches!(s.run(FsCmd::Delete { path: "/srv/sub/link".into(), is_dir: true }), FsEvent::Changed(_)));
        assert_eq!(s.log(), ["remove /srv/sub/link"]);
        assert!(matches!(s.run(FsCmd::Delete { path: "/srv".into(), is_dir: true }), FsEvent::Changed(_)));
        assert_eq!(s.log(), ["remove /srv/a", "remove /srv/sub/link", "rmdir /srv/sub", "rmdir /srv"]);
        s.done();
    }

    #[test]
    fn permissions_change_nothing_else_and_no_links() {
        let s = Setup::new(&[("/link", Node::Link("/secret")), ("/secret", file("x")), ("/f", file("abc"))]);
        assert!(matches!(s.run(FsCmd::Chmod { path: "/link".into(), mode: 0o666 }), FsEvent::Error(_)));
        assert!(s.log().is_empty());
        assert!(matches!(s.run(FsCmd::Chmod { path: "/f".into(), mode: 0o600 }), FsEvent::Changed(_)));
        assert_eq!(s.log(), ["setstat /f 100600 None None None"]);
        s.done();
    }

    #[test]
    fn listings_have_an_end_and_no_unusable_names() {
        let s = Setup::new(&[("/srv", Node::Dir), ("/srv/a", file("a"))]);
        let FsEvent::Listing { entries, .. } = s.run(FsCmd::List("/srv".into())) else { panic!() };
        assert_eq!(entries.iter().map(|e| e.name.as_str()).collect::<Vec<_>>(), ["a"]);
        s.disk.lock().endless = true;
        let FsEvent::Error(e) = s.run(FsCmd::List("/srv".into())) else { panic!() };
        assert!(e.contains("too long"), "{e}");
        s.done();
    }

    #[test]
    fn edited_files_only_replace_the_one_that_was_opened() {
        let s = Setup::new(&[("/f", file("abc")), ("/etc", file("secret"))]);
        let copy = rfs::EditCopy { local: s.local.join("f"), remote: "/f".into(), stamp: None };
        let FsEvent::Opened(copy) = s.run(FsCmd::Open(copy)) else { panic!() };
        assert_eq!(std::fs::read_to_string(&copy.local).unwrap(), "abc");
        // Swapped for a link.
        s.disk.lock().nodes.insert("/f".into(), Node::Link("/etc"));
        let upload = |force| s.run(FsCmd::UploadEdited { copy: copy.clone(), force });
        assert!(matches!(upload(false), FsEvent::Conflict(_)));
        // Changed by someone else.
        s.disk.lock().nodes.insert("/f".into(), Node::File("abd".into(), 6));
        assert!(matches!(upload(false), FsEvent::Conflict(_)));
        assert!(s.log().is_empty());
        // Unchanged, or replaced after asking.
        s.disk.lock().nodes.insert("/f".into(), file("abc"));
        for force in [false, true] {
            assert!(matches!(upload(force), FsEvent::Changed(_)));
            assert!(matches!(s.events.recv_timeout(Duration::from_secs(30)).unwrap(), FsEvent::Uploaded(_)));
            assert_eq!(s.log(), ["write /f"]);
        }
        s.done();
    }

    #[test]
    fn uploads_do_not_go_through_links() {
        let s = Setup::new(&[("/srv", Node::Dir), ("/srv/up", Node::Link("/etc")), ("/etc", Node::Dir)]);
        let dir = s.local.join("up");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("a.txt"), "a").unwrap();
        let up = || FsCmd::Upload { local: dir.clone(), remote_dir: "/srv".into() };
        assert!(matches!(s.run(up()), FsEvent::Error(_)));
        assert!(s.log().is_empty());
        s.disk.lock().nodes.remove("/srv/up");
        assert!(matches!(s.run(up()), FsEvent::Changed(_)));
        assert_eq!(s.log(), ["mkdir /srv/up", "write /srv/up/a.txt"]);
        s.done();
    }

    #[test]
    fn downloads_replace_files_only_when_allowed() {
        let s = Setup::new(&[("/f", file("new"))]);
        let local = s.local.join("f");
        std::fs::write(&local, "mine").unwrap();
        let get = |replace| FsCmd::Download { remote: "/f".into(), local: local.clone(), is_dir: false, replace };
        assert!(matches!(s.run(get(false)), FsEvent::Error(_)));
        assert_eq!(std::fs::read_to_string(&local).unwrap(), "mine");
        assert!(s.cmd.send(get(true)).is_ok());
        for _ in 0..200 {
            if std::fs::read_to_string(&local).is_ok_and(|t| t == "new") {
                return s.done();
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        panic!("not downloaded");
    }
}
