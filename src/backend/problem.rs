//! Turns connection errors into a short explanation the user can act on.

use std::fmt;

/// Why a connection failed: what happened, and what to try.
#[derive(Clone, Debug, PartialEq)]
pub struct Problem {
    pub summary: String,
    /// May be empty.
    pub hint: String,
}

impl Problem {
    pub fn new(summary: impl Into<String>, hint: impl Into<String>) -> Self {
        Self { summary: summary.into(), hint: hint.into() }
    }

    /// Summary and hint as separate lines.
    pub fn text(&self) -> String {
        if self.hint.is_empty() { self.summary.clone() } else { format!("{}\n{}", self.summary, self.hint) }
    }
}

impl fmt::Display for Problem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.summary)
    }
}

impl std::error::Error for Problem {}

/// Explain an error that ended a connection attempt to `host:port`.
pub fn explain(e: &anyhow::Error, host: &str, port: u16) -> Problem {
    if let Some(p) = e.downcast_ref::<Problem>() {
        return p.clone();
    }
    for cause in e.chain() {
        if let Some(x) = cause.downcast_ref::<russh::Error>() {
            if let Some(p) = explain_ssh(x, host, port) {
                return p;
            }
        }
        if let Some(suppaftp::FtpError::ConnectionError(x)) = cause.downcast_ref::<suppaftp::FtpError>() {
            if let Some(p) = explain_io(x, host, port) {
                return p;
            }
        }
        if let Some(p) = cause.downcast_ref::<std::io::Error>().and_then(|x| explain_io(x, host, port)) {
            return p;
        }
    }
    Problem::new(format!("The connection to {host} failed: {e:#}"), "")
}

/// The attempt ran into our own time limit.
pub fn no_answer(host: &str, port: u16) -> Problem {
    Problem::new(
        format!("{host} did not answer on port {port}."),
        "Check the address and that the device is turned on. A firewall or a missing VPN connection can also cause this.",
    )
}

/// The user disconnected or locked the vault during the login.
pub fn cancelled() -> Problem {
    Problem::new("The login was stopped.", "The session was disconnected or the vault was locked before the login finished.")
}

pub fn login_refused(user: &str) -> Problem {
    Problem::new(
        format!("The server did not accept the login for \"{user}\"."),
        "Check the username and password, or the key in the session or vault. The account may also be locked.",
    )
}

fn closed_early(host: &str) -> Problem {
    Problem::new(
        format!("{host} closed the connection before the login finished."),
        "The server may limit who can connect, have too many open connections, or block this computer after failed logins.",
    )
}

fn explain_ssh(e: &russh::Error, host: &str, port: u16) -> Option<Problem> {
    use russh::Error as E;
    Some(match e {
        E::IO(io) => return explain_io(io, host, port),
        E::NoCommonAlgo { kind, theirs, .. } => Problem::new(
            format!("Kestrel and {host} have no {} in common.", kind_name(kind)),
            format!("The server only offers: {}.", crate::fs::shown_name(&theirs.join(", "))),
        ),
        E::Version => Problem::new(
            format!("{host} did not answer as an SSH server on port {port}."),
            "Another service may be using this port. Check the port number and the session type.",
        ),
        E::ConnectionTimeout | E::KeepaliveTimeout | E::InactivityTimeout | E::Elapsed(_) => no_answer(host, port),
        E::HUP | E::Disconnect | E::SendError | E::RecvError => closed_early(host),
        // The library reports RSA keys below its 1024-bit minimum as a bad signature.
        E::WrongServerSig => Problem::new(
            format!("The host key of {host} could not be verified."),
            "On older devices this is usually an RSA key shorter than 1024 bits, which is not secure enough to accept. Create a new key of at least 2048 bits on the device.",
        ),
        E::Kex | E::KexInit | E::PacketAuth | E::DecryptionError | E::Signature(_) | E::SshKey(_) => Problem::new(
            format!("The secure connection to {host} could not be set up."),
            format!("The server's encryption or host key was not accepted ({e})."),
        ),
        _ => return None,
    })
}

fn explain_io(e: &std::io::Error, host: &str, port: u16) -> Option<Problem> {
    use std::io::ErrorKind as K;
    // Winsock: host not found, try again, no recovery, no data.
    let not_found = matches!(e.raw_os_error(), Some(11001..=11004)) || e.to_string().contains("failed to lookup address");
    if not_found {
        return Some(Problem::new(
            format!("The name \"{host}\" could not be found."),
            "Check the spelling. If it is an internal name, check your DNS or VPN connection.",
        ));
    }
    Some(match e.kind() {
        K::ConnectionRefused => Problem::new(
            format!("{host} refused the connection on port {port}."),
            "The device is reachable, but nothing accepts connections there. Check the port number and that the service is running.",
        ),
        K::TimedOut => no_answer(host, port),
        K::HostUnreachable | K::NetworkUnreachable => Problem::new(
            format!("{host} cannot be reached from this network."),
            "Check your network or VPN connection, and the address.",
        ),
        K::ConnectionReset | K::ConnectionAborted | K::UnexpectedEof | K::BrokenPipe => closed_early(host),
        _ => return None,
    })
}

pub fn kind_name(kind: &russh::AlgorithmKind) -> &'static str {
    use russh::AlgorithmKind as A;
    match kind {
        A::Kex => "key exchange method",
        A::Key => "host key type",
        A::Cipher => "cipher",
        A::Compression => "compression method",
        A::Mac => "integrity check (MAC)",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;

    #[test]
    fn explains_common_failures() {
        let p = |e: anyhow::Error| explain(&e, "sw1", 22).summary;
        assert_eq!(p(io::Error::from(io::ErrorKind::ConnectionRefused).into()), "sw1 refused the connection on port 22.");
        assert_eq!(p(russh::Error::IO(io::ErrorKind::TimedOut.into()).into()), "sw1 did not answer on port 22.");
        assert_eq!(p(io::Error::from_raw_os_error(11001).into()), "The name \"sw1\" could not be found.");
        assert_eq!(p(russh::Error::HUP.into()), "sw1 closed the connection before the login finished.");
        assert_eq!(p(Problem::new("Login cancelled.", "").into()), "Login cancelled.");
        let e = russh::Error::NoCommonAlgo { kind: russh::AlgorithmKind::Kex, ours: vec!["a".into()], theirs: vec!["b".into(), "c".into()] };
        assert_eq!(explain(&e.into(), "sw1", 22).hint, "The server only offers: b, c.");
        assert!(explain(&russh::Error::WrongServerSig.into(), "sw1", 22).hint.contains("at least 2048 bits"));
        assert!(p(anyhow::anyhow!("odd")).contains("odd"));
    }
}
