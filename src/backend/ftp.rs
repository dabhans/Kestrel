//! FTP / FTPS backend using `suppaftp` (rustls with the ring provider and
//! Mozilla root certificates for FTPS).

use super::problem::{cancelled, explain, login_refused, Problem};
use crate::config::{FtpSecurity, SessionConfig};
use crate::fs::{self as rfs, FsCmd, FsEntry, FsEvent, FsLink, Stamp};
use crate::session::{Link, PromptSpec, Status};
use crate::vault::Secrets;
use anyhow::{anyhow, bail, Result};
use std::collections::HashSet;
use std::io::{ErrorKind, Read, Write};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant, UNIX_EPOCH};
use suppaftp::list::{File as FtpFile, ListParser};
use suppaftp::types::FileType;
use suppaftp::{FtpStream, ImplFtpStream, Mode, RustlsConnector, RustlsFtpStream, Status as Reply, TlsStream};
use tokio::sync::mpsc::UnboundedReceiver;
use zeroize::Zeroizing;

#[allow(deprecated)] // ring provider: no post-quantum KEX needed for FTPS
fn tls_connector() -> Result<RustlsConnector> {
    use suppaftp::rustls;
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(RustlsConnector::from(Arc::new(config)))
}

pub fn run(cfg: SessionConfig, link: Link, rx: UnboundedReceiver<FsCmd>, fl: FsLink, secrets: Secrets) {
    link.set_status(Status::Connecting);
    let (user, pass, remember) = match credentials(&cfg, &link, secrets) {
        Some(c) => c,
        None => {
            let p = Problem::new("Login cancelled.", "");
            fl.send(FsEvent::Unavailable(p.text()));
            link.fail(p);
            return;
        }
    };
    let addr = (cfg.host.as_str(), cfg.port);
    let result = match cfg.ftp_security {
        FtpSecurity::None => FtpStream::connect(addr).map_err(anyhow::Error::from).and_then(|s| worker(s, &cfg, &user, pass, remember, &link, rx, &fl)),
        FtpSecurity::Explicit => tls_connector().and_then(|c| {
            let s = RustlsFtpStream::connect(addr)?.into_secure(c, &cfg.host)?;
            worker(s, &cfg, &user, pass, remember, &link, rx, &fl)
        }),
        FtpSecurity::Implicit => tls_connector().and_then(|c| {
            let s = RustlsFtpStream::connect_secure_implicit(addr, c, &cfg.host)?;
            worker(s, &cfg, &user, pass, remember, &link, rx, &fl)
        }),
    };
    let reason = match result {
        Ok(()) => "Session closed".to_string(),
        Err(e) if *link.status.lock() == Status::Connecting => {
            let p = explain(&e, &cfg.host, cfg.port);
            fl.send(FsEvent::Unavailable(p.text()));
            return link.fail(p);
        }
        Err(e) => {
            let m = format!("{e:#}");
            fl.send(FsEvent::Unavailable(m.clone()));
            m
        }
    };
    link.set_status(Status::Disconnected(reason));
}

fn credentials(cfg: &SessionConfig, link: &Link, secrets: Secrets) -> Option<(String, Zeroizing<String>, bool)> {
    let user = if cfg.username.trim().is_empty() { secrets.username.clone() } else { cfg.username.clone() };
    if user.trim().is_empty() || user == "anonymous" {
        return Some(("anonymous".into(), Zeroizing::new("anonymous@".into()), false));
    }
    if !secrets.password.is_empty() {
        return Some((user, Zeroizing::new(secrets.password.clone()), false));
    }
    let mut message = format!("Password for {user}@{}", cfg.host);
    if cfg.ftp_security == FtpSecurity::None {
        message += "\nThis connection is not encrypted. Others on the network can read the password.";
    }
    let mut r = link.ask_blocking(PromptSpec {
        title: "Login",
        message: &message,
        detail: "",
        fields: vec![("Password", true)],
        accept: "Continue",
        danger: false,
        remember: Some("Save to vault"),
    })?;
    let pw = r.first();
    Some((user, pw, r.remember))
}

fn worker<T: TlsStream>(
    mut ftp: ImplFtpStream<T>,
    cfg: &SessionConfig,
    user: &str,
    pass: Zeroizing<String>,
    remember: bool,
    link: &Link,
    mut rx: UnboundedReceiver<FsCmd>,
    fl: &FsLink,
) -> Result<()> {
    if link.cancel.is_cancelled() {
        bail!(cancelled());
    }
    ftp.login(user, pass.as_str()).map_err(|e| match e {
        suppaftp::FtpError::UnexpectedResponse(_) => anyhow::Error::from(login_refused(user)),
        e => e.into(),
    })?;
    if remember {
        link.save_credential(user, &pass);
    }
    drop(pass);
    if cfg.ftp_passive {
        ftp.set_mode(Mode::Passive);
        // Only connect to the server itself, whatever other address it names.
        ftp.set_passive_nat_workaround(true);
    } else {
        ftp = ftp.active_mode(Duration::from_secs(30));
    }
    ftp.transfer_type(FileType::Binary)?;
    link.set_status(Status::Connected);
    let home = ftp.pwd().unwrap_or_else(|_| "/".into());
    fl.send(FsEvent::Ready { home });

    while let Some(cmd) = rx.blocking_recv() {
        // Whatever is still waiting was asked for before the tab was closed.
        if fl.check_open().is_err() {
            break;
        }
        let r: Result<Option<String>> = match cmd {
            FsCmd::List(path) => match list(&mut ftp, &path, fl) {
                Ok(entries) => {
                    fl.send(FsEvent::Listing { path, entries });
                    Ok(None)
                }
                Err(e) => Err(anyhow!("{path}: {e}")),
            },
            FsCmd::Download { remote, local, is_dir, replace } => {
                if is_dir { download_dir(&mut ftp, &remote, &local, replace, 0, fl) } else { download(&mut ftp, &remote, &local, replace, fl, None) }.map(|_| None)
            }
            FsCmd::Open(mut copy) => {
                copy.stamp = stamp(&mut ftp, &copy.remote);
                download(&mut ftp, &copy.remote, &copy.local, false, fl, None).map(|_| {
                    fl.send(FsEvent::Opened(copy));
                    None
                })
            }
            FsCmd::UploadEdited { mut copy, force } => {
                let now = stamp(&mut ftp, &copy.remote);
                let same = matches!((&copy.stamp, &now), (Some(a), Some(b)) if a.same(b));
                if !same && !force {
                    fl.send(FsEvent::Conflict(copy));
                    Ok(None)
                } else {
                    match upload(&mut ftp, &copy.local, &copy.remote, fl) {
                        Ok(()) => {
                            copy.stamp = stamp(&mut ftp, &copy.remote);
                            let dir = rfs::parent(&copy.remote);
                            fl.send(FsEvent::Uploaded(copy));
                            Ok(Some(dir))
                        }
                        Err(e) => {
                            fl.send(FsEvent::UploadFailed { copy, error: format!("Upload failed: {e:#}") });
                            Err(e)
                        }
                    }
                }
            }
            FsCmd::Upload { local, remote_dir } => rfs::upload_name(&local)
                .and_then(|name| {
                    let target = rfs::join(&remote_dir, &name);
                    if local.is_dir() { upload_dir(&mut ftp, &local, &target, fl) } else { upload(&mut ftp, &local, &target, fl) }
                })
                .map(|_| Some(remote_dir)),
            FsCmd::Mkdir(p) => ftp.mkdir(&p).map(|_| Some(rfs::parent(&p))).map_err(Into::into),
            FsCmd::Delete { path, is_dir } => remove(&mut ftp, &path, is_dir, None, 0, fl).map(|_| Some(rfs::parent(&path))),
            FsCmd::Rename { from, to } => ftp.rename(&from, &to).map(|_| Some(rfs::parent(&to))).map_err(Into::into),
            FsCmd::Chmod { path, mode } => ftp
                .site(format!("CHMOD {:o} {}", mode & 0o7777, path))
                .map(|_| Some(rfs::parent(&path)))
                .map_err(Into::into),
        };
        match r {
            Ok(Some(dir)) => fl.send(FsEvent::Changed(dir)),
            Ok(None) => {}
            Err(e) => {
                let msg = format!("{e:#}");
                fl.send(FsEvent::Error(msg.clone()));
                // A dead control connection can't be recovered here; report it.
                if ftp.noop().is_err() {
                    fl.send(FsEvent::Unavailable(format!("Connection lost: {msg}")));
                    return Err(anyhow!("Connection lost"));
                }
            }
        }
    }
    let _ = ftp.quit();
    Ok(())
}

fn to_entry(f: &FtpFile) -> FsEntry {
    FsEntry {
        name: f.name().to_string(),
        is_dir: f.is_directory(),
        is_link: f.is_symlink(),
        size: f.size() as u64,
        modified: f.modified().duration_since(UNIX_EPOCH).ok().map(|d| d.as_secs() as i64),
        perms: None,
        owner: f.uid().map(|u| u.to_string()).unwrap_or_default(),
    }
}

/// Read a listing line by line, but not without an end.
fn read_lines<T: TlsStream>(ftp: &mut ImplFtpStream<T>, command: &str, path: &str, fl: &FsLink) -> Result<Vec<String>> {
    let (_, mut stream) = ftp.custom_data_command(format!("{command} {path}"), &[Reply::AboutToSend, Reply::AlreadyOpen])?;
    stream.get_ref().get_ref().set_read_timeout(Some(POLL))?;
    let mut all = Vec::new();
    let mut buf = vec![0u8; 32 * 1024];
    loop {
        let n = read_some(&mut stream, &mut buf, fl)?;
        if n == 0 {
            break;
        }
        all.extend_from_slice(&buf[..n]);
        if all.len() as u64 > rfs::MAX_LISTING {
            return Err(rfs::listing_too_long());
        }
    }
    stream.finish()?;
    Ok(String::from_utf8_lossy(&all).lines().filter(|l| !l.is_empty()).map(str::to_string).collect())
}

/// How often a transfer looks whether the tab was closed, and how long the server may be silent.
const POLL: Duration = Duration::from_millis(500);
const SILENCE: Duration = Duration::from_secs(90);

/// Read the next part of a transfer. The stream needs a read timeout of `POLL`.
fn read_some(stream: &mut impl Read, buf: &mut [u8], fl: &FsLink) -> Result<usize> {
    let since = Instant::now();
    loop {
        fl.check_open()?;
        match stream.read(buf) {
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted) => {
                if since.elapsed() > SILENCE {
                    bail!("The server stopped sending");
                }
            }
            r => return Ok(r?),
        }
    }
}

fn parse_unix(line: &str) -> Option<FtpFile> {
    ListParser::parse_posix(line).ok().or_else(|| ListParser::parse_dos(line).ok())
}

fn list<T: TlsStream>(ftp: &mut ImplFtpStream<T>, path: &str, fl: &FsLink) -> Result<Vec<FsEntry>> {
    let entries = |files: Vec<FtpFile>| files.iter().map(to_entry).filter(|e| rfs::is_entry_name(&e.name)).collect();
    match read_lines(ftp, "MLSD", path, fl) {
        Ok(lines) => Ok(entries(lines.iter().filter_map(|l| ListParser::parse_mlsd(l).ok()).collect())),
        // Only servers that don't know MLSD are asked again.
        Err(e) if e.downcast_ref::<suppaftp::FtpError>().is_none() => Err(e),
        Err(_) => Ok(entries(read_lines(ftp, "LIST", path, fl)?.iter().filter_map(|l| parse_unix(l)).collect())),
    }
}

/// The names in a folder that are links. MLSD shows a link to a folder as a folder.
fn links<T: TlsStream>(ftp: &mut ImplFtpStream<T>, path: &str, fl: &FsLink) -> Result<HashSet<String>> {
    Ok(read_lines(ftp, "LIST", path, fl)?.iter().filter_map(|l| parse_unix(l)).filter(|f| f.is_symlink()).map(|f| f.name().to_string()).collect())
}

/// What the server says about a file. The answer to MLST often has an ID of the file too.
fn stamp<T: TlsStream>(ftp: &mut ImplFtpStream<T>, path: &str) -> Option<Stamp> {
    let size = ftp.size(path).ok().map(|s| s as u64);
    let modified = ftp.mlst(Some(path)).ok().or_else(|| ftp.mdtm(path).ok().map(|t| t.to_string()));
    Some(Stamp { link: None, size, modified })
}

fn download<T: TlsStream>(ftp: &mut ImplFtpStream<T>, remote: &str, local: &Path, replace: bool, fl: &FsLink, size: Option<u64>) -> Result<()> {
    let total = size.or_else(|| ftp.size(remote).ok().map(|s| s as u64)).unwrap_or(0);
    let id = fl.start_transfer(&rfs::file_name(remote), false, total);
    let r = (|| -> Result<()> {
        let mut out = rfs::create_local(local, replace)?;
        let copied = (|| -> Result<()> {
            let mut stream = ftp.retr_as_stream(remote)?;
            stream.get_ref().get_ref().set_read_timeout(Some(POLL))?;
            let mut buf = vec![0u8; 128 * 1024];
            let mut done = 0u64;
            loop {
                let n = read_some(&mut stream, &mut buf, fl)?;
                if n == 0 {
                    break;
                }
                out.write_all(&buf[..n])?;
                done += n as u64;
                fl.progress(id, done);
            }
            stream.finish()?;
            Ok(())
        })();
        if copied.is_err() && !replace {
            // Half a file would only be in the way of the next attempt.
            drop(out);
            let _ = std::fs::remove_file(local);
        }
        copied
    })();
    fl.finish(id, r.as_ref().err().map(|e| format!("{e:#}")));
    r
}

fn upload<T: TlsStream>(ftp: &mut ImplFtpStream<T>, local: &Path, remote: &str, fl: &FsLink) -> Result<()> {
    let total = std::fs::metadata(local).map(|m| m.len()).unwrap_or(0);
    let id = fl.start_transfer(&rfs::file_name(remote), true, total);
    let r = (|| -> Result<()> {
        let mut src = std::fs::File::open(local)?;
        let mut stream = ftp.put_with_stream(remote)?;
        let mut buf = vec![0u8; 128 * 1024];
        let mut done = 0u64;
        loop {
            fl.check_open()?;
            let n = src.read(&mut buf)?;
            if n == 0 {
                break;
            }
            stream.write_all(&buf[..n])?;
            done += n as u64;
            fl.progress(id, done);
        }
        stream.finish()?;
        Ok(())
    })();
    fl.finish(id, r.as_ref().err().map(|e| format!("{e:#}")));
    r
}

fn download_dir<T: TlsStream>(ftp: &mut ImplFtpStream<T>, remote: &str, local: &Path, replace: bool, depth: usize, fl: &FsLink) -> Result<()> {
    rfs::check_depth(depth)?;
    std::fs::create_dir_all(local)?;
    for e in list(ftp, remote, fl)? {
        fl.check_open()?;
        let r = rfs::join(remote, &e.name);
        let l = match rfs::local_name(&e.name) {
            Ok(n) => local.join(n),
            Err(m) => {
                fl.send(FsEvent::Error(m));
                continue;
            }
        };
        if e.is_dir {
            download_dir(ftp, &r, &l, replace, depth + 1, fl)?;
        } else {
            match download(ftp, &r, &l, replace, fl, Some(e.size)) {
                // Names that differ only in case are the same file on some computers.
                Err(err) if rfs::already_exists(&err) => fl.send(FsEvent::Error(format!("Not downloaded: {err}"))),
                done => done?,
            }
        }
    }
    Ok(())
}

/// Upload the contents of `local` to the folder `target`, creating it if needed.
fn upload_dir<T: TlsStream>(ftp: &mut ImplFtpStream<T>, local: &Path, target: &str, fl: &FsLink) -> Result<()> {
    if ftp.mkdir(target).is_err() && links(ftp, &rfs::parent(target), fl)?.contains(&rfs::file_name(target)) {
        bail!("{target} is a link on the server. Delete it first, or upload to another folder.");
    }
    for e in std::fs::read_dir(local)?.flatten() {
        fl.check_open()?;
        let p = e.path();
        let kind = e.file_type()?;
        let remote = rfs::join(target, &rfs::upload_name(&p)?);
        if kind.is_symlink() {
            fl.send(FsEvent::Error(rfs::link_not_uploaded(&p)));
        } else if kind.is_dir() {
            upload_dir(ftp, &p, &remote, fl)?;
        } else {
            upload(ftp, &p, &remote, fl)?;
        }
    }
    Ok(())
}

/// Delete a file, link or folder with its contents. Links are never followed: they can
/// be deleted like a file, which is tried first whatever the listing said.
/// `link` tells whether it is one, if that is known already.
fn remove<T: TlsStream>(ftp: &mut ImplFtpStream<T>, path: &str, is_dir: bool, link: Option<bool>, depth: usize, fl: &FsLink) -> Result<()> {
    rfs::check_depth(depth)?;
    fl.check_open()?;
    let refused = match ftp.rm(path) {
        Ok(()) => return Ok(()),
        Err(e) => e,
    };
    if !is_dir || !matches!(refused, suppaftp::FtpError::UnexpectedResponse(_)) {
        return Err(refused.into());
    }
    let link = match link {
        Some(l) => l,
        None => links(ftp, &rfs::parent(path), fl)?.contains(&rfs::file_name(path)),
    };
    if link {
        return Err(refused.into());
    }
    let entries = list(ftp, path, fl)?;
    let inside = if entries.iter().any(|e| e.is_dir) { links(ftp, path, fl)? } else { HashSet::new() };
    for e in entries {
        let is_link = e.is_link || inside.contains(&e.name);
        remove(ftp, &rfs::join(path, &e.name), e.is_dir, Some(is_link), depth + 1, fl)?;
    }
    ftp.rmdir(path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use parking_lot::Mutex;
    use std::io::{BufRead, BufReader};
    use std::net::{TcpListener, TcpStream};

    /// A server on this computer that answers each command with `reply`, and logs
    /// them. A reply starting with "data:" goes over a data connection.
    fn server(reply: impl Fn(&str) -> String + Send + 'static) -> (FtpStream, Arc<Mutex<Vec<String>>>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let log = Arc::new(Mutex::new(Vec::new()));
        let seen = log.clone();
        std::thread::spawn(move || {
            let (mut c, _) = l.accept().unwrap();
            let mut data = TcpListener::bind("127.0.0.1:0").unwrap();
            let _ = c.write_all(b"220 hi\r\n");
            for line in BufReader::new(c.try_clone().unwrap()).lines().map_while(Result::ok) {
                let answer = if line == "PASV" {
                    data = TcpListener::bind("127.0.0.1:0").unwrap();
                    let port = data.local_addr().unwrap().port();
                    // Names another computer, which must be ignored.
                    format!("227 ok (192,0,2,1,{},{})", port >> 8, port & 255)
                } else {
                    seen.lock().push(line.clone());
                    reply(&line)
                };
                if let Some(content) = answer.strip_prefix("data:") {
                    let _ = c.write_all(b"150 go\r\n");
                    let mut d: TcpStream = data.accept().unwrap().0;
                    let sent = d.write_all(content.as_bytes());
                    drop(d);
                    let _ = c.write_all(if sent.is_ok() { b"226 done\r\n" } else { b"426 no\r\n" });
                } else {
                    let _ = c.write_all(format!("{answer}\r\n").as_bytes());
                }
            }
        });
        let mut ftp = FtpStream::connect(addr).unwrap();
        ftp.set_passive_nat_workaround(true);
        (ftp, log)
    }

    fn link() -> FsLink {
        FsLink { events: std::sync::mpsc::channel().0, transfers: Default::default(), stop: Default::default(), ctx: Default::default() }
    }

    #[test]
    fn deleting_never_follows_links() {
        let (mut ftp, log) = server(|c| match c {
            "MLSD /srv" => "data:type=dir; sub\r\ntype=dir; link\r\ntype=dir; \r\n".into(),
            "MLSD /srv/sub" => "data:type=file;size=1; f\r\n".into(),
            "LIST /" => "data:drwxr-xr-x 2 0 0 0 Nov 5 2018 srv\r\n".into(),
            "LIST /srv" => "data:drwxr-xr-x 2 0 0 0 Nov 5 2018 sub\r\nlrwxrwxrwx 1 0 0 4 Nov 5 2018 link -> /etc\r\n".into(),
            "DELE /srv/sub/f" | "RMD /srv/sub" | "RMD /srv" => "250 ok".into(),
            _ => "550 no".into(),
        });
        // The server refuses to delete the link, so its folder has to stay as well.
        assert!(remove(&mut ftp, "/srv", true, None, 0, &link()).is_err());
        let log = log.lock();
        assert!(log.contains(&"RMD /srv/sub".to_string()) && log.contains(&"DELE /srv/link".to_string()), "{log:?}");
        assert!(!log.iter().any(|c| c.contains("/srv/link/") || c == "MLSD /srv/link" || c == "RMD /srv"), "{log:?}");
    }

    #[test]
    fn a_link_shown_as_a_folder_is_deleted_like_a_file() {
        let (mut ftp, log) = server(|_| "250 ok".into());
        remove(&mut ftp, "/srv/link", true, None, 0, &link()).unwrap();
        assert_eq!(*log.lock(), ["DELE /srv/link"]);
    }

    #[test]
    fn older_servers_are_listed_and_closing_stops_transfers() {
        let (mut ftp, _) = server(|c| match c {
            "LIST /srv" => "data:-rw-r--r-- 1 0 0 3 Nov 5 2018 a b\r\n".into(),
            "RETR /srv/a b" => "data:abc".into(),
            _ => "500 what".into(),
        });
        let fl = link();
        let names: Vec<String> = list(&mut ftp, "/srv", &fl).unwrap().into_iter().map(|e| e.name).collect();
        assert_eq!(names, ["a b"]);
        let local = std::env::temp_dir().join(format!("kestrel-test-{}", uuid::Uuid::new_v4()));
        download(&mut ftp, "/srv/a b", &local, false, &fl, None).unwrap();
        assert_eq!(std::fs::read_to_string(&local).unwrap(), "abc");
        assert!(rfs::already_exists(&download(&mut ftp, "/srv/a b", &local, false, &fl, None).unwrap_err()));
        fl.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        assert!(download(&mut ftp, "/srv/a b", &local, true, &fl, None).is_err());
        let _ = std::fs::remove_file(&local);
    }

    #[test]
    fn listings_have_an_end() {
        let (mut ftp, _) = server(|_| format!("data:{}", "x".repeat(rfs::MAX_LISTING as usize + 1_000_000)));
        assert!(list(&mut ftp, "/", &link()).unwrap_err().to_string().contains("too long"));
    }
}
