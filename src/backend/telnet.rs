//! Telnet backend: tokio TCP + `libtelnet-rs` for protocol parsing and
//! option negotiation (ECHO, SGA, NAWS, TTYPE).

use super::problem::{explain, no_answer};
use crate::config::SessionConfig;
use crate::session::{Input, Link, Status};
use anyhow::Result;
use libtelnet_rs::bytes::Bytes;
use libtelnet_rs::compatibility::CompatibilityTable;
use libtelnet_rs::events::TelnetEvents;
use libtelnet_rs::telnet::{op_command as cmd, op_option as opt};
use libtelnet_rs::Parser;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc::UnboundedReceiver;

pub async fn run(cfg: SessionConfig, link: Link, input: UnboundedReceiver<Input>) {
    link.set_status(Status::Connecting);
    link.info(&format!("Connecting to {}:{} ...", cfg.host, cfg.port));
    link.info("Telnet is not encrypted. Others on the network can read what you type, including passwords.");
    let reason = match session(&cfg, &link, input).await {
        Ok(()) => "Connection closed".to_string(),
        Err(e) if *link.status.lock() == Status::Connecting => return link.fail(explain(&e, &cfg.host, cfg.port)),
        Err(e) => format!("{e:#}"),
    };
    link.info(&reason);
    link.set_status(Status::Disconnected(reason));
}

/// Watches how long the options are that the server sends. The parser keeps them until
/// they end, and looks through all of them again each time something arrives.
#[derive(Default)]
struct OptionLimit {
    /// Bytes of the unfinished option, if there is one.
    inside: Option<usize>,
    iac: bool,
}

impl OptionLimit {
    const MAX: usize = 16 * 1024;

    /// Returns false when an option is too long.
    fn feed(&mut self, bytes: &[u8]) -> bool {
        for &b in bytes {
            let after_iac = std::mem::replace(&mut self.iac, false);
            match (after_iac, b) {
                (false, cmd::IAC) => self.iac = true,
                (true, cmd::SB) if self.inside.is_none() => self.inside = Some(0),
                (true, cmd::SE) => self.inside = None,
                _ => {}
            }
            if let Some(n) = &mut self.inside {
                *n += 1;
                if *n > Self::MAX {
                    return false;
                }
            }
        }
        true
    }
}

fn naws(cols: u16, rows: u16) -> Vec<u8> {
    vec![(cols >> 8) as u8, cols as u8, (rows >> 8) as u8, rows as u8]
}

async fn session(cfg: &SessionConfig, link: &Link, mut input: UnboundedReceiver<Input>) -> Result<()> {
    let mut stream = tokio::time::timeout(Duration::from_secs(20), TcpStream::connect((cfg.host.as_str(), cfg.port)))
        .await
        .map_err(|_| no_answer(&cfg.host, cfg.port))??;
    stream.set_nodelay(true).ok();
    link.set_status(Status::Connected);

    let mut table = CompatibilityTable::new();
    table.support_remote(opt::ECHO);
    table.support(opt::SGA);
    table.support_local(opt::NAWS);
    table.support_local(opt::TTYPE);
    table.support(opt::BINARY);
    let mut parser = Parser::with_support(table);
    let term_type = if cfg.term_type.trim().is_empty() { "xterm-256color".to_string() } else { cfg.term_type.trim().to_string() };
    let mut size = link.term.as_ref().map(|t| t.size()).unwrap_or((80, 24));
    let mut naws_on = false;
    let mut options = OptionLimit::default();

    let (mut rd, mut wr) = stream.split();
    let mut buf = vec![0u8; 32 * 1024];
    loop {
        tokio::select! {
            n = rd.read(&mut buf) => {
                let n = n?;
                if n == 0 { break; }
                let mut out: Vec<u8> = Vec::new();
                if !options.feed(&buf[..n]) {
                    anyhow::bail!("The server sent more connection options than Kestrel accepts");
                }
                for ev in parser.receive(&buf[..n]) {
                    match ev {
                        TelnetEvents::DataReceive(d) => link.feed(&d),
                        TelnetEvents::DataSend(d) => out.extend_from_slice(&d),
                        TelnetEvents::Negotiation(neg) => {
                            if neg.option == opt::NAWS && neg.command == cmd::DO {
                                naws_on = true;
                                if let Some(TelnetEvents::DataSend(d)) = parser.subnegotiation(opt::NAWS, Bytes::from(naws(size.0, size.1))) {
                                    out.extend_from_slice(&d);
                                }
                            }
                        }
                        TelnetEvents::Subnegotiation(sub) => {
                            if sub.option == opt::TTYPE && sub.buffer.first() == Some(&cmd::SEND) {
                                let mut v = vec![cmd::IS];
                                v.extend_from_slice(term_type.to_uppercase().as_bytes());
                                if let Some(TelnetEvents::DataSend(d)) = parser.subnegotiation(opt::TTYPE, Bytes::from(v)) {
                                    out.extend_from_slice(&d);
                                }
                            }
                        }
                        _ => {}
                    }
                }
                if !out.is_empty() { wr.write_all(&out).await?; }
            }
            inp = input.recv() => match inp {
                Some(Input::Data(d)) => {
                    if cfg.local_echo { link.feed(&d); }
                    let escaped = Parser::escape_iac(d);
                    wr.write_all(&escaped).await?;
                }
                Some(Input::Resize { cols, rows, .. }) => {
                    size = (cols, rows);
                    if naws_on {
                        if let Some(TelnetEvents::DataSend(d)) = parser.subnegotiation(opt::NAWS, Bytes::from(naws(cols, rows))) {
                            wr.write_all(&d).await?;
                        }
                    }
                }
                Some(Input::Reply(r)) => {
                    let escaped = Parser::escape_iac(r.bytes.clone());
                    wr.write_all(&escaped).await?;
                }
                Some(Input::ForgetSecrets | Input::UseSavedPassword(_)) => {}
                Some(Input::Close) | None => break,
            },
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn options_that_never_end_are_noticed() {
        let mut l = OptionLimit::default();
        assert!(l.feed(&[b'x'; 100_000]));
        for _ in 0..100 {
            assert!(l.feed(&[cmd::IAC, cmd::SB, opt::TTYPE, cmd::SEND, cmd::IAC]) && l.feed(&[cmd::SE]));
        }
        assert!(l.feed(&[cmd::IAC, cmd::SB, opt::TTYPE]));
        assert!(!l.feed(&[b'x'; 20_000]));
    }
}
