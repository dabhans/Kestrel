//! Connection backends. Each one runs on its own task/thread and talks to the
//! UI only through channels and the shared terminal state.

pub mod ftp;
pub mod known_hosts;
pub mod local;
pub mod problem;
pub mod serial;
pub mod ssh;
pub mod telnet;

use crate::config::{Protocol, SessionConfig};
use crate::fs::{FsCmd, FsLink};
use crate::monitor::MonitorData;
use crate::session::{Input, Link};
use crate::vault::Secrets;
use parking_lot::Mutex;
use std::sync::Arc;
use tokio::sync::mpsc::UnboundedReceiver;

pub struct Start {
    pub cfg: SessionConfig,
    pub link: Link,
    pub input: Option<UnboundedReceiver<Input>>,
    pub fs: Option<(UnboundedReceiver<FsCmd>, FsLink)>,
    pub monitor: Option<(Arc<Mutex<MonitorData>>, u32)>,
    pub default_shell: String,
    pub secrets: Secrets,
}

pub fn spawn(rt: &tokio::runtime::Handle, s: Start) {
    let Start { cfg, link, input, fs, monitor, default_shell, secrets } = s;
    match cfg.protocol {
        Protocol::Ssh | Protocol::Sftp => {
            rt.spawn(ssh::run(cfg, link, ssh::SshParts { input, fs, monitor }, secrets));
        }
        Protocol::Telnet => {
            if let Some(input) = input {
                rt.spawn(telnet::run(cfg, link, input));
            }
        }
        Protocol::Serial => {
            if let Some(input) = input {
                std::thread::spawn(move || serial::run(cfg, link, input));
            }
        }
        Protocol::Local => {
            if let Some(input) = input {
                std::thread::spawn(move || local::run(cfg, link, input, default_shell));
            }
        }
        Protocol::Ftp => {
            if let Some((rx, fl)) = fs {
                std::thread::spawn(move || ftp::run(cfg, link, rx, fl, secrets));
            }
        }
    }
}
