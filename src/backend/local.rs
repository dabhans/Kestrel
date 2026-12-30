//! Local shell backend using `portable-pty` (ConPTY on Windows, openpty on Unix).

use super::problem::Problem;
use crate::config::SessionConfig;
use crate::session::{Input, Link, Status};
use portable_pty::{native_pty_system, CommandBuilder, PtySize};
use std::io::{Read, Write};
use tokio::sync::mpsc::UnboundedReceiver;

pub fn default_shell() -> String {
    if cfg!(windows) {
        // Prefer PowerShell 7 if installed, else Windows PowerShell.
        if which("pwsh.exe") {
            "pwsh.exe".into()
        } else {
            "powershell.exe".into()
        }
    } else {
        std::env::var("SHELL").unwrap_or_else(|_| "/bin/sh".into())
    }
}

fn which(exe: &str) -> bool {
    std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).any(|d| d.join(exe).is_file()))
        .unwrap_or(false)
}

pub fn run(cfg: SessionConfig, link: Link, mut input: UnboundedReceiver<Input>, fallback_shell: String) {
    link.set_status(Status::Connecting);
    let shell = if !cfg.shell.trim().is_empty() {
        cfg.shell.trim().to_string()
    } else if !fallback_shell.trim().is_empty() {
        fallback_shell
    } else {
        default_shell()
    };
    let (cols, rows) = link.term.as_ref().map(|t| t.size()).unwrap_or((80, 24));
    // Windows would load it instead of its own, and Kestrel does not come with one.
    let planted = std::env::current_exe().ok().and_then(|p| Some(p.parent()?.join("conpty.dll"))).filter(|p| cfg!(windows) && p.exists());
    if let Some(p) = planted {
        link.fail(Problem::new(format!("There is a file that does not belong to Kestrel: {}.", p.display()), "It would run as part of Kestrel. Delete it, or move Kestrel to a folder of its own."));
        return;
    }
    let pty = native_pty_system();
    let pair = match pty.openpty(PtySize { rows, cols, pixel_width: 0, pixel_height: 0 }) {
        Ok(p) => p,
        Err(e) => {
            link.fail(Problem::new(format!("Could not create a terminal: {e}"), ""));
            return;
        }
    };
    let mut parts = shell.split_whitespace();
    let mut cmd = CommandBuilder::new(parts.next().unwrap_or("sh"));
    for a in parts {
        cmd.arg(a);
    }
    cmd.env("TERM", "xterm-256color");
    cmd.env("COLORTERM", "truecolor");
    if let Some(h) = dirs::home_dir() {
        cmd.cwd(h);
    }
    let mut child = match pair.slave.spawn_command(cmd) {
        Ok(c) => c,
        Err(e) => {
            link.fail(Problem::new(
                format!("Could not start '{shell}': {e}"),
                "Check the shell in the session, or the default local shell in Settings > General.",
            ));
            return;
        }
    };
    drop(pair.slave);
    let mut reader = match pair.master.try_clone_reader() {
        Ok(r) => r,
        Err(e) => {
            link.set_status(Status::Disconnected(e.to_string()));
            return;
        }
    };
    let mut writer = match pair.master.take_writer() {
        Ok(w) => w,
        Err(e) => {
            link.set_status(Status::Disconnected(e.to_string()));
            return;
        }
    };
    link.set_status(Status::Connected);

    let link_r = link.clone();
    std::thread::spawn(move || {
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            match reader.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => link_r.feed(&buf[..n]),
            }
        }
        // On Windows the ConPTY keeps the pipe open after the child exits; the
        // waiter thread below reports the exit instead.
    });

    // Report a normal exit as soon as the shell process ends (e.g. `exit`).
    let mut killer = child.clone_killer();
    let link_w = link.clone();
    std::thread::spawn(move || {
        let code = child.wait().map(|s| s.exit_code()).unwrap_or(1);
        link_w.info(&format!("Process exited with code {code}"));
        link_w.set_status(Status::Exited);
    });

    if !cfg.startup_command.trim().is_empty() {
        let _ = writer.write_all(format!("{}\r", cfg.startup_command.trim()).as_bytes());
    }

    while let Some(inp) = input.blocking_recv() {
        match inp {
            Input::Data(_) | Input::Reply(_) => {
                let d = match &inp {
                    Input::Reply(r) => &r.bytes,
                    Input::Data(d) => d,
                    _ => continue,
                };
                if writer.write_all(d).is_err() {
                    break;
                }
                let _ = writer.flush();
            }
            Input::Resize { cols, rows, px_w, px_h } => {
                let _ = pair.master.resize(PtySize { rows, cols, pixel_width: px_w, pixel_height: px_h });
            }
            Input::ForgetSecrets | Input::UseSavedPassword(_) => {}
            Input::Close => break,
        }
    }
    let _ = killer.kill();
}
