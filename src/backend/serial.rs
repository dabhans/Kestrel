//! Serial backend using the `serialport` crate.

use super::problem::Problem;
use crate::config::{FlowControl, Parity, SessionConfig};
use crate::session::{Input, Link, Status};
use std::io::{Read, Write};
use std::time::Duration;
use tokio::sync::mpsc::UnboundedReceiver;

pub fn list_ports() -> Vec<String> {
    serialport::available_ports()
        .map(|v| v.into_iter().map(|p| p.port_name).collect())
        .unwrap_or_default()
}

pub fn run(cfg: SessionConfig, link: Link, mut input: UnboundedReceiver<Input>) {
    link.set_status(Status::Connecting);
    link.info(&format!("Opening {} at {} baud ...", cfg.serial_port, cfg.baud_rate));
    let builder = serialport::new(&cfg.serial_port, cfg.baud_rate)
        .data_bits(match cfg.data_bits {
            5 => serialport::DataBits::Five,
            6 => serialport::DataBits::Six,
            7 => serialport::DataBits::Seven,
            _ => serialport::DataBits::Eight,
        })
        .parity(match cfg.parity {
            Parity::None => serialport::Parity::None,
            Parity::Odd => serialport::Parity::Odd,
            Parity::Even => serialport::Parity::Even,
        })
        .stop_bits(if cfg.stop_bits == 2 { serialport::StopBits::Two } else { serialport::StopBits::One })
        .flow_control(match cfg.flow_control {
            FlowControl::None => serialport::FlowControl::None,
            FlowControl::Software => serialport::FlowControl::Software,
            FlowControl::Hardware => serialport::FlowControl::Hardware,
        })
        .timeout(Duration::from_millis(50));
    let mut port = match builder.open() {
        Ok(p) => p,
        Err(e) => {
            link.fail(Problem::new(
                format!("Could not open {}: {e}", cfg.serial_port),
                "Check that the device is plugged in and that no other program is using the port.",
            ));
            return;
        }
    };
    let mut writer = match port.try_clone() {
        Ok(w) => w,
        Err(e) => {
            link.fail(Problem::new(format!("Serial port error: {e}"), ""));
            return;
        }
    };
    link.set_status(Status::Connected);
    link.info("Connected.");

    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_r = stop.clone();
    let link_r = link.clone();
    let reader = std::thread::spawn(move || {
        let mut buf = vec![0u8; 8192];
        while !stop_r.load(std::sync::atomic::Ordering::Relaxed) {
            match port.read(&mut buf) {
                Ok(0) => {}
                Ok(n) => link_r.feed(&buf[..n]),
                Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {}
                Err(e) => {
                    // Report immediately (e.g. USB adapter unplugged) instead of
                    // waiting for the next keystroke.
                    let msg = format!("Read error: {e}");
                    link_r.info(&msg);
                    link_r.set_status(Status::Disconnected(msg.clone()));
                    return Some(msg);
                }
            }
        }
        None
    });

    let mut reason = "Port closed".to_string();
    while let Some(inp) = input.blocking_recv() {
        match inp {
            Input::Data(d) => {
                if cfg.local_echo {
                    link.feed(&d);
                }
                if let Err(e) = writer.write_all(&d) {
                    reason = format!("Write error: {e}");
                    break;
                }
            }
            Input::Reply(r) => {
                if let Err(e) = writer.write_all(&r.bytes) {
                    reason = format!("Write error: {e}");
                    break;
                }
            }
            Input::Resize { .. } | Input::ForgetSecrets | Input::UseSavedPassword(_) => {}
            Input::Close => break,
        }
        if reader.is_finished() {
            break;
        }
    }
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    if let Ok(Some(r)) = reader.join() {
        reason = r;
    }
    link.info(&reason);
    link.set_status(Status::Disconnected(reason));
}
