//! Remote monitoring for Linux hosts: a single long-lived exec channel runs a
//! small POSIX sh loop that prints /proc counters; we parse them here.

use std::time::Instant;

/// Counts login sessions, printing the number. `who` reads utmp, which newer
/// distributions no longer write, so it may list nobody. In that case count the
/// user sessions systemd-logind knows about, leaving out ones that are closing.
/// (Entries that are not regular files are skipped: reading a FIFO would block.)
/// Without logind the answer is at least 1: this very login.
const COUNT_USERS: &str = r#"n=$(who 2>/dev/null | wc -l)
if [ "$n" -eq 0 ]; then
for f in /run/systemd/sessions/*; do
[ -f "$f" ] || continue
c=0
while read -r l; do case "$l" in STATE=closing) c=0; break;; CLASS=user*) c=1;; esac; done <"$f"
n=$((n + c))
done
[ "$n" -gt 0 ] || n=1
fi
echo "$n""#;

/// The script runs under `sh -c`, so it must not contain single quotes.
pub fn script(interval: u32) -> String {
    let body = format!(
        r#"export LC_ALL=C
[ "$(uname -s)" = Linux ] || {{ echo @@NOTLINUX; exit 0; }}
while :; do
echo @@H; (hostname || cat /proc/sys/kernel/hostname) 2>/dev/null
echo @@O; (. /etc/os-release && echo "$PRETTY_NAME") 2>/dev/null
echo @@S; head -n1 /proc/stat
echo @@C; grep -c ^processor /proc/cpuinfo
echo @@M; grep -E "^(MemTotal|MemAvailable|SwapTotal|SwapFree):" /proc/meminfo
echo @@N; tail -n +3 /proc/net/dev
echo @@D; df -kP / 2>/dev/null | tail -n 1
echo @@U; cat /proc/uptime
echo @@L; cat /proc/loadavg
echo @@W; {COUNT_USERS}
echo @@I; id -un
echo @@END
sleep {interval}
done"#
    );
    format!("sh -c '{body}'")
}

#[derive(Clone, Default, Debug)]
pub struct MonitorData {
    /// None = still probing, Some(false) = unsupported host.
    pub available: Option<bool>,
    pub hostname: String,
    pub os: String,
    pub user: String,
    pub cpu_pct: f32,
    pub cpus: u32,
    pub mem_total: u64,
    pub mem_used: u64,
    pub swap_total: u64,
    pub swap_used: u64,
    pub disk_total: u64,
    pub disk_used: u64,
    pub net_rx_rate: f64,
    pub net_tx_rate: f64,
    pub uptime_secs: u64,
    pub load: [f32; 3],
    pub users: u32,
    pub samples: u64,
}

#[derive(Default)]
pub struct Parser {
    buf: String,
    prev_cpu: Option<(u64, u64)>,
    prev_net: Option<(u64, u64, Instant)>,
}

/// Text from the server for the bar, which has room for one short line.
fn short(s: &str) -> String {
    s.chars().filter(|c| !crate::fs::is_hidden(*c)).take(100).collect()
}

impl Parser {
    /// Feed raw output; returns true when `data` was updated.
    pub fn feed(&mut self, bytes: &[u8], data: &mut MonitorData) -> bool {
        self.buf.push_str(&String::from_utf8_lossy(bytes));
        if self.buf.contains("@@NOTLINUX") {
            data.available = Some(false);
            self.buf.clear();
            return true;
        }
        let mut updated = false;
        while let Some(end) = self.buf.find("@@END") {
            let block: String = self.buf[..end].to_string();
            self.buf.drain(..end + 5);
            self.parse_block(&block, data);
            updated = true;
        }
        if self.buf.len() > 1 << 20 {
            self.buf.clear();
        }
        updated
    }

    fn parse_block(&mut self, block: &str, d: &mut MonitorData) {
        let mut section = "";
        let (mut rx, mut tx) = (0u64, 0u64);
        for line in block.lines() {
            let line = line.trim();
            if let Some(s) = line.strip_prefix("@@") {
                section = match s {
                    "H" | "O" | "S" | "C" | "M" | "N" | "D" | "U" | "L" | "W" | "I" => s,
                    _ => "",
                };
                continue;
            }
            if line.is_empty() {
                continue;
            }
            let f: Vec<&str> = line.split_whitespace().collect();
            match section {
                "H" => d.hostname = short(line),
                "O" => d.os = short(line),
                "I" => d.user = short(line),
                "C" => d.cpus = line.parse().unwrap_or(0),
                "S" if f.first() == Some(&"cpu") => {
                    let v: Vec<u64> = f[1..].iter().filter_map(|x| x.parse().ok()).collect();
                    if v.len() >= 4 {
                        let idle = v[3] + v.get(4).copied().unwrap_or(0);
                        let total: u64 = v.iter().take(8).sum();
                        if let Some((pt, pi)) = self.prev_cpu {
                            let dt = total.saturating_sub(pt);
                            let di = idle.saturating_sub(pi);
                            if dt > 0 {
                                d.cpu_pct = (1.0 - di as f32 / dt as f32).clamp(0.0, 1.0) * 100.0;
                            }
                        }
                        self.prev_cpu = Some((total, idle));
                    }
                }
                "M" if f.len() >= 2 => {
                    let kb: u64 = f[1].parse().unwrap_or(0) * 1024;
                    match f[0] {
                        "MemTotal:" => d.mem_total = kb,
                        "MemAvailable:" => d.mem_used = d.mem_total.saturating_sub(kb),
                        "SwapTotal:" => d.swap_total = kb,
                        "SwapFree:" => d.swap_used = d.swap_total.saturating_sub(kb),
                        _ => {}
                    }
                }
                "N" => {
                    if let Some((iface, rest)) = line.split_once(':') {
                        if iface.trim() == "lo" {
                            continue;
                        }
                        let n: Vec<u64> = rest.split_whitespace().filter_map(|x| x.parse().ok()).collect();
                        if n.len() >= 9 {
                            rx += n[0];
                            tx += n[8];
                        }
                    }
                }
                "D" if f.len() >= 4 => {
                    d.disk_total = f[1].parse::<u64>().unwrap_or(0) * 1024;
                    d.disk_used = f[2].parse::<u64>().unwrap_or(0) * 1024;
                }
                "U" => {
                    d.uptime_secs = f.first().and_then(|x| x.parse::<f64>().ok()).unwrap_or(0.0) as u64;
                }
                "L" if f.len() >= 3 => {
                    for i in 0..3 {
                        d.load[i] = f[i].parse().unwrap_or(0.0);
                    }
                }
                "W" => d.users = line.parse().unwrap_or(0),
                _ => {}
            }
        }
        let now = Instant::now();
        if let Some((prx, ptx, t)) = self.prev_net {
            let dt = now.duration_since(t).as_secs_f64();
            if dt > 0.05 {
                d.net_rx_rate = rx.saturating_sub(prx) as f64 / dt;
                d.net_tx_rate = tx.saturating_sub(ptx) as f64 / dt;
            }
        }
        self.prev_net = Some((rx, tx, now));
        d.available = Some(true);
        d.samples += 1;
    }
}

pub fn fmt_uptime(s: u64) -> String {
    let d = s / 86400;
    let h = (s % 86400) / 3600;
    let m = (s % 3600) / 60;
    if d > 0 {
        format!("{d}d {h}h")
    } else if h > 0 {
        format!("{h}h {m}m")
    } else {
        format!("{m}m")
    }
}

pub fn fmt_rate(bps: f64) -> String {
    format!("{}/s", crate::fs::human_size(bps as u64))
}

/// Draw the monitoring bar (a single row of compact metric chips).
pub fn draw_bar(ui: &mut egui::Ui, d: &MonitorData, theme: &crate::theme::Theme) {
    use egui_material_icons::icons::*;
    let u = &theme.ui;
    let muted = u.text_muted.c32();
    let primary = u.primary.c32();
    let warn = u.warning.c32();
    let err = u.error.c32();
    let track = u.surface_variant.c32();

    let meter = |ui: &mut egui::Ui, frac: f32| {
        let (r, _) = ui.allocate_exact_size(egui::vec2(46.0, 6.0), egui::Sense::hover());
        ui.painter().rect_filled(r, 3.0, track);
        let f = frac.clamp(0.0, 1.0);
        let c = if f > 0.9 { err } else if f > 0.75 { warn } else { primary };
        let mut fr = r;
        fr.set_width(r.width() * f);
        ui.painter().rect_filled(fr, 3.0, c);
    };
    let label = |ui: &mut egui::Ui, icon: egui_material_icons::MaterialIcon, text: String, tip: &str| {
        ui.label(icon.rich_text().size(15.0).color(muted)).on_hover_text(tip);
        ui.label(egui::RichText::new(text).size(12.0));
    };

    match d.available {
        None => {
            ui.label(egui::RichText::new("Remote monitoring: waiting for data").size(12.0).color(muted));
            return;
        }
        Some(false) => {
            ui.label(egui::RichText::new("Remote monitoring is only available on Linux hosts").size(12.0).color(muted));
            return;
        }
        _ => {}
    }

    ui.spacing_mut().item_spacing.x = 6.0;
    label(ui, ICON_DNS, d.hostname.clone(), if d.os.is_empty() { "Host" } else { &d.os });
    ui.add_space(10.0);
    if !d.user.is_empty() {
        label(ui, ICON_PERSON, d.user.clone(), "User");
        ui.add_space(10.0);
    }
    label(ui, ICON_MEMORY, format!("CPU {:.0}%", d.cpu_pct), &format!("{} cores, load {:.2} {:.2} {:.2}", d.cpus, d.load[0], d.load[1], d.load[2]));
    meter(ui, d.cpu_pct / 100.0);
    ui.add_space(10.0);
    let mem_frac = if d.mem_total > 0 { d.mem_used as f32 / d.mem_total as f32 } else { 0.0 };
    label(
        ui,
        ICON_DEVELOPER_BOARD,
        format!("RAM {} / {}", crate::fs::human_size(d.mem_used), crate::fs::human_size(d.mem_total)),
        &format!("Swap {} / {}", crate::fs::human_size(d.swap_used), crate::fs::human_size(d.swap_total)),
    );
    meter(ui, mem_frac);
    ui.add_space(10.0);
    let disk_frac = if d.disk_total > 0 { d.disk_used as f32 / d.disk_total as f32 } else { 0.0 };
    label(
        ui,
        ICON_STORAGE,
        format!("/ {} / {}", crate::fs::human_size(d.disk_used), crate::fs::human_size(d.disk_total)),
        "Root filesystem",
    );
    meter(ui, disk_frac);
    ui.add_space(10.0);
    label(ui, ICON_ARROW_DOWNWARD, fmt_rate(d.net_rx_rate), "Network receive");
    label(ui, ICON_ARROW_UPWARD, fmt_rate(d.net_tx_rate), "Network transmit");
    ui.add_space(10.0);
    label(ui, ICON_SCHEDULE, fmt_uptime(d.uptime_secs), "Uptime");
    ui.add_space(10.0);
    label(ui, ICON_GROUP, d.users.to_string(), "Logged-in users, including you");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block(cpu: &str, rx: u64, tx: u64) -> String {
        format!(
            "@@H\nweb01\n@@O\nDebian GNU/Linux 12 (bookworm)\n@@S\n{cpu}\n@@C\n4\n@@M\nMemTotal:        8000000 kB\nMemAvailable:    6000000 kB\nSwapTotal:       1000000 kB\nSwapFree:         750000 kB\n\
@@N\n    lo: 999 0 0 0 0 0 0 0 999 0 0 0 0 0 0 0\n  eth0: {rx} 10 0 0 0 0 0 0 {tx} 10 0 0 0 0 0 0\n\
@@D\n/dev/sda1 100000000 25000000 75000000 25% /\n@@U\n93784.12 300000.00\n@@L\n0.50 0.40 0.30 1/200 1234\n@@W\n2\n@@I\nadmin\n@@END\n"
        )
    }

    #[test]
    fn parses_linux_metrics() {
        let mut p = Parser::default();
        let mut d = MonitorData::default();
        assert!(p.feed(block("cpu  100 0 100 800 0 0 0 0 0 0", 1000, 500).as_bytes(), &mut d));
        assert_eq!(d.available, Some(true));
        assert_eq!(d.hostname, "web01");
        assert_eq!(d.user, "admin");
        assert_eq!(d.cpus, 4);
        assert_eq!(d.mem_total, 8_000_000 * 1024);
        assert_eq!(d.mem_used, 2_000_000 * 1024);
        assert_eq!(d.swap_used, 250_000 * 1024);
        assert_eq!(d.disk_total, 100_000_000 * 1024);
        assert_eq!(d.disk_used, 25_000_000 * 1024);
        assert_eq!(d.uptime_secs, 93784);
        assert_eq!(d.users, 2);
        assert!((d.load[0] - 0.5).abs() < 1e-6);

        std::thread::sleep(std::time::Duration::from_millis(80));
        // Second sample: 50 busy + 50 idle jiffies -> 50% CPU. Split across two reads.
        let b = block("cpu  125 0 125 850 0 0 0 0 0 0", 3000, 1500);
        let (a, c) = b.split_at(b.len() / 2);
        assert!(!p.feed(a.as_bytes(), &mut d));
        assert!(p.feed(c.as_bytes(), &mut d));
        assert!((d.cpu_pct - 50.0).abs() < 0.01, "cpu {}", d.cpu_pct);
        assert!(d.net_rx_rate > 0.0 && d.net_tx_rate > 0.0);
        assert_eq!(d.samples, 2);
    }

    #[test]
    fn detects_non_linux() {
        let mut p = Parser::default();
        let mut d = MonitorData::default();
        p.feed(b"@@NOTLINUX\n", &mut d);
        assert_eq!(d.available, Some(false));
    }

    #[test]
    fn script_has_no_single_quotes_inside() {
        let s = script(2);
        let inner = &s["sh -c '".len()..s.len() - 1];
        assert!(!inner.contains('\''));
    }
}
