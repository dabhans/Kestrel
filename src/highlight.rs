//! Colors for terminal text that arrives without any, as from most switches and
//! routers: states, errors, addresses, interface names and prompts.

use std::ops::Range;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Good,
    Warn,
    Bad,
    Address,
    Interface,
    Prompt,
    /// The parts of a switch or router configuration, such as `interface`.
    Section,
    /// Other commands and settings.
    Command,
    /// Descriptions and names.
    Text,
    Comment,
}

impl Kind {
    /// The normal ANSI color (0-7) it is shown in. `device`: output of a switch or router.
    pub fn ansi(self, device: bool) -> usize {
        match self {
            Kind::Bad => 1,
            Kind::Warn if device => 1,
            Kind::Good | Kind::Text => 2,
            Kind::Warn => 3,
            Kind::Interface | Kind::Address if device => 3,
            Kind::Interface | Kind::Comment => 4,
            Kind::Prompt | Kind::Section => 5,
            Kind::Address | Kind::Command => 6,
        }
    }
}

#[rustfmt::skip]
const GOOD: &[&str] = &[
    "up", "ok", "connected", "enabled", "enable", "success", "successful", "successfully", "succeeded", "active", "running",
    "permit", "permitted", "passed", "established", "online", "healthy", "listening", "forwarding", "accepted",
];
#[rustfmt::skip]
const WARN: &[&str] = &[
    "warning", "warnings", "warn", "administratively", "shutdown", "disabled", "disable", "notconnect", "blocked", "blocking",
    "pending", "deprecated", "suspended", "inactive", "degraded", "stopped", "retrying",
];
#[rustfmt::skip]
const BAD: &[&str] = &[
    "down", "error", "errors", "fail", "failed", "failure", "failures", "denied", "deny", "refused", "rejected", "invalid",
    "incomplete", "ambiguous", "critical", "fatal", "panic", "unreachable", "timeout", "dead", "offline", "err-disabled", "errdisabled",
    "aborted", "corrupt", "unauthorized",
];
/// Interface name prefixes; a number has to follow.
#[rustfmt::skip]
const INTERFACES: &[&str] = &[
    "gigabitethernet", "tengigabitethernet", "twogigabitethernet", "fivegigabitethernet", "twentyfivegige", "fortygigabitethernet",
    "hundredgige", "fastethernet", "ethernet", "port-channel", "loopback", "tunnel", "vlan", "serial", "bundle-ether",
    "gi", "te", "tw", "fo", "hu", "fa", "eth", "et", "po", "lo", "tu", "vl", "ge-", "xe-", "ens", "eno", "wlan", "bond", "br", "tun", "veth",
];

/// Words that open a part of a switch or router configuration.
#[rustfmt::skip]
const SECTIONS: &[&str] = &[
    "aaa", "class", "class-map", "control-plane", "interface", "key", "line", "logging", "policy-map", "route-map", "router", "service",
    "service-policy", "spanning-tree", "switchport", "vrf",
];
/// Other words that start a line in one.
#[rustfmt::skip]
const COMMANDS: &[&str] = &[
    "access-class", "access-group", "access-list", "address-family", "archive", "authentication", "auto", "banner", "boot", "bridge",
    "cdp", "channel-group", "clock", "crypto", "default-gateway", "default-router", "dns-server", "dot1x", "duplex", "encapsulation",
    "end", "errdisable", "exec-timeout", "exit", "exit-address-family", "feature", "ip", "ipv6", "lacp", "license", "lldp", "login",
    "mac", "memory", "mls", "monitor", "mtu", "negotiation", "neighbor", "network", "ntp", "object-group", "passive-interface",
    "password", "port-channel", "power", "privilege", "qos", "radius", "radius-server", "redistribute", "redundancy", "router-id",
    "session-timeout", "snmp-server", "speed", "ssh", "standby", "storm-control", "subject-name", "switch", "system", "tacacs",
    "tacacs-server", "transport", "tunnel", "udld", "username", "vlan", "vrrp", "vtp",
];
/// Commands that are also colored later in a line.
const ANYWHERE: &[&str] = &["access-group", "access-list", "duplex", "ip", "ipv6", "mtu", "route", "show", "speed", "vlan"];
/// These lines are free text, where "down" or "error" means nothing.
const TEXT: &[&str] = &["description", "hostname", "name", "remark", "version"];

fn is_word(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '-'
}

/// Characters that make up addresses and interface names besides letters and digits.
fn is_token(c: char) -> bool {
    is_word(c) || matches!(c, '.' | ':' | '/' | '%')
}

/// Whether the text up to the cursor is just the prompt of a switch or router,
/// so it waits for a command: `sw1#`, `sw1(config)#`, `admin@fw1>`.
pub fn is_prompt(line: &str) -> bool {
    let t = line.trim_end();
    let t: Vec<char> = t.rsplit_once('@').map_or(t, |(user, host)| if user.chars().all(is_word) { host } else { t }).chars().collect();
    prompt(&t) == Some(t.len())
}

/// Whether the text up to the cursor is a shell prompt such as `me@host:~$`,
/// `[me@host ~]#` or `$`, with or without something typed after it.
pub fn is_shell_prompt(line: &str) -> bool {
    let t = line.trim_end();
    if ends_like_shell_prompt(t) {
        return true;
    }
    t.match_indices(['$', '#', '%']).find(|(i, _)| t[i + 1..].starts_with(' ')).is_some_and(|(i, _)| {
        let before = &t[..i];
        ends_like_shell_prompt(&t[..=i]) && (before.contains('@') || !before.contains(' '))
    })
}

/// The device a prompt names: `web1` in `me@web1:~$` or `[me@web1 ~]#`, `sw1` in
/// `sw1(config)#`.
pub fn prompt_host(line: &str) -> Option<String> {
    let t = line.trim_end();
    if !is_prompt(t) && !is_shell_prompt(t) {
        return None;
    }
    let host = match t.split_once('@') {
        Some((user, host)) if !user.contains(' ') => host,
        Some(_) => return None,
        None if is_prompt(t) => t,
        None => return None,
    };
    let host: String = host.chars().take_while(|c| is_word(*c) || *c == '.').collect();
    (!host.is_empty()).then(|| host.to_lowercase())
}

/// Whether a command line opens a session on another computer or in a container.
pub fn leads_elsewhere(cmd: &str) -> bool {
    cmd.split([';', '|', '&', '(', ')', '`', '\n']).any(|part| {
        let mut words = part.split_whitespace().peekable();
        while let Some(word) = words.next() {
            let name = word.rsplit(['/', '\\']).next().unwrap_or(word);
            match name {
                // These run the command that follows them.
                "sudo" | "doas" | "env" | "exec" | "nohup" | "time" | "command" | "nice" | "$" => {}
                _ if word.starts_with('-') => {
                    if matches!(word, "-u" | "-g" | "-h" | "-p" | "-n" | "-C" | "-D" | "-R" | "-T") {
                        words.next();
                    }
                }
                _ if word.contains('=') => {}
                "ssh" | "slogin" | "autossh" | "mosh" | "telnet" | "rlogin" | "rsh" | "nsenter" | "chroot" | "screen" | "tmux" | "minicom" | "picocom" | "cu" | "ipmitool" => return true,
                "docker" | "podman" | "kubectl" | "oc" | "lxc" | "incus" | "machinectl" | "virsh" | "vagrant" | "multipass" | "gcloud" => {
                    return words.any(|w| matches!(w, "exec" | "attach" | "run" | "start" | "shell" | "login" | "console" | "ssh" | "debug"));
                }
                _ => return false,
            }
        }
        false
    })
}

/// Whether the text ends the way shell prompts do, and not like a progress
/// display (`45%`, `#####`).
pub fn ends_like_shell_prompt(line: &str) -> bool {
    let mut c = line.trim_end().chars().rev();
    match (c.next(), c.next()) {
        (Some('$'), _) => true,
        (Some('#'), before) => before != Some('#'),
        (Some('%'), before) => !before.is_some_and(|b| b.is_ascii_digit() || b == ' '),
        _ => false,
    }
}

/// Colored ranges in one line, in order and without overlaps. With `device`, also
/// the commands, configuration and ping results of switches and routers.
pub fn spans(line: &[char], device: bool) -> Vec<(Range<usize>, Kind)> {
    let mut out = Vec::new();
    let mut i = 0;
    if let Some(end) = prompt(line) {
        if !device {
            out.push((0..end, Kind::Prompt));
        }
        i = end;
    }
    if device && !device_line(line, &mut i, &mut out) {
        return out;
    }
    while i < line.len() {
        if !is_token(line[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < line.len() && is_token(line[i]) {
            i += 1;
        }
        // Punctuation around the token ("is down." or "up:") is not part of it.
        let mut end = i;
        while end > start && matches!(line[end - 1], '.' | ':' | '/' | '-') && !line[start..end].ends_with(&[':', ':']) {
            end -= 1;
        }
        if end == start || (start > 0 && matches!(line[start - 1], '\\' | '@' | '~' | '$')) {
            continue;
        }
        let text: String = line[start..end].iter().collect::<String>().to_ascii_lowercase();
        if let Some(kind) = classify(&text, line, start, end, device) {
            out.push((start..end, kind));
        }
    }
    out
}

/// Color the start of a line from a switch or router and move `i` past it.
/// False if the rest of the line has no colors.
fn device_line(line: &[char], i: &mut usize, out: &mut Vec<(Range<usize>, Kind)>) -> bool {
    let typed = *i > 0;
    let skip = |mut i: usize| {
        while line.get(i) == Some(&' ') {
            i += 1;
        }
        i
    };
    let mut start = skip(*i);
    if !typed && matches!(line.get(start), Some('!' | '.')) {
        let end = line.iter().rposition(|c| *c != ' ').map_or(0, |p| p + 1);
        let marks = &line[start..end];
        // Ping results; a single "!" is an empty comment.
        if marks.len() > 1 && marks.iter().all(|c| matches!(c, '!' | '.' | 'U')) {
            for (k, c) in marks.iter().enumerate() {
                out.push((start + k..start + k + 1, if *c == '!' { Kind::Good } else { Kind::Bad }));
            }
            return false;
        }
        if marks[0] == '!' {
            if marks.len() > 1 {
                out.push((start..end, Kind::Comment));
            }
            return false;
        }
    }
    loop {
        let len = line[start..].iter().take_while(|c| is_word(**c)).count();
        let end = start + len;
        if len == 0 || line.get(end).is_some_and(|c| *c != ' ') {
            return true;
        }
        let word: String = line[start..end].iter().collect();
        let word = word.as_str();
        if word == "no" && (typed || starts_command(line, skip(end))) {
            out.push((start..end, Kind::Warn));
            start = skip(end);
            *i = end;
            continue;
        }
        if TEXT.contains(&word) {
            let end = line.iter().rposition(|c| *c != ' ').map_or(end, |p| p + 1);
            out.push((start..end, Kind::Text));
            return false;
        }
        if SECTIONS.contains(&word) {
            out.push((start..end, Kind::Section));
            *i = end;
        } else if COMMANDS.contains(&word) || (typed && !WARN.contains(&word)) {
            // Words with a meaning of their own, such as "shutdown", keep their color.
            out.push((start..end, Kind::Command));
            *i = end;
        }
        return word != "banner";
    }
}

fn starts_command(line: &[char], at: usize) -> bool {
    let word: String = line[at..].iter().take_while(|c| is_word(**c)).collect();
    [SECTIONS, COMMANDS, TEXT, WARN].iter().any(|l| l.contains(&word.as_str()))
}

/// Bad words that only name a setting or belong to a legal notice:
/// "timeout is 2 seconds", "Unauthorized access is prohibited".
fn harmless(t: &str, line: &[char], end: usize) -> bool {
    let rest: String = line[end..].iter().take(12).collect::<String>().to_ascii_lowercase();
    let rest = rest.trim_start_matches([' ', ':', '=']);
    match t {
        "timeout" => rest.starts_with("is ") || rest.starts_with(|c: char| c.is_ascii_digit()),
        "unauthorized" => ["access", "use"].iter().any(|w| rest.starts_with(w)),
        _ => false,
    }
}

fn classify(t: &str, line: &[char], start: usize, end: usize, device: bool) -> Option<Kind> {
    if device {
        // As typed: in lower case these are commands, otherwise mostly column titles.
        let word: String = line[start..end].iter().collect();
        if SECTIONS.contains(&word.as_str()) {
            return Some(Kind::Section);
        }
        let after_ip = word == "address" && word_before(line, start).is_some_and(|(w, _)| w == "ip" || w == "ipv6");
        if after_ip || ANYWHERE.contains(&word.as_str()) {
            return Some(Kind::Command);
        }
        if t == "yes" {
            return Some(Kind::Good);
        }
        // Network masks are not addresses.
        if (t.starts_with("255.") || t.starts_with("0.")) && is_ipv4(t) {
            return None;
        }
    }
    if t.chars().all(is_word) {
        if BAD.contains(&t) {
            return (!counts_zero(line, start, end) && !harmless(t, line, end)).then_some(Kind::Bad);
        }
        if WARN.contains(&t) {
            return (!counts_zero(line, start, end)).then_some(Kind::Warn);
        }
        // "OK?" is a column title.
        if GOOD.contains(&t) && line.get(end) != Some(&'?') {
            let rest: String = line[end..].iter().take(20).collect();
            if let Some(rate) = rest.strip_prefix(" rate is ") {
                // The first ping to a host often loses one packet, which is no error.
                return match rate.split(' ').next() {
                    Some("100") => Some(Kind::Good),
                    Some("0") => Some(Kind::Bad),
                    _ => None,
                };
            }
            let negated = matches!(word_before(line, start).map(|(w, _)| w).as_deref(), Some("not" | "never" | "no"));
            return Some(if negated { Kind::Warn } else { Kind::Good });
        }
    }
    if let Some(kind) = log_code(t) {
        return Some(kind);
    }
    if is_ipv4(t) || is_mac(t) || is_ipv6(t) {
        return Some(Kind::Address);
    }
    is_interface(t).then_some(Kind::Interface)
}

/// End of a device prompt at the start of the line: `sw1#`, `sw1>` or `sw1(config-if)#`.
fn prompt(line: &[char]) -> Option<usize> {
    let mut i = line.iter().take_while(|c| is_word(**c) || **c == '.').count();
    if i == 0 || i > 63 || !line[0].is_ascii_alphabetic() {
        return None;
    }
    if line.get(i) == Some(&'(') {
        let inner = line[i + 1..].iter().take_while(|c| is_word(**c)).count();
        if inner == 0 || line.get(i + 1 + inner) != Some(&')') {
            return None;
        }
        i += inner + 2;
    }
    matches!(line.get(i), Some('#' | '>')).then_some(i + 1)
}

/// The word before `at` in the same clause, and where it starts.
fn word_before(line: &[char], at: usize) -> Option<(String, usize)> {
    let mut e = at;
    while e > 0 && line[e - 1] == ' ' {
        e -= 1;
    }
    let mut s = e;
    while s > 0 && is_word(line[s - 1]) {
        s -= 1;
    }
    (s < e).then(|| (line[s..e].iter().collect::<String>().to_ascii_lowercase(), s))
}

/// "0 input errors", "no errors" and "errors: 0" are good news, not bad.
fn counts_zero(line: &[char], start: usize, end: usize) -> bool {
    let mut at = start;
    for _ in 0..3 {
        let Some((w, s)) = word_before(line, at) else { break };
        if w == "0" || w == "no" || w == "without" {
            return true;
        }
        if w.bytes().all(|b| b.is_ascii_digit()) {
            break;
        }
        at = s;
    }
    let mut i = end;
    if !matches!(line.get(i), Some(':' | '=')) {
        return false;
    }
    i += 1;
    while line.get(i) == Some(&' ') {
        i += 1;
    }
    line.get(i) == Some(&'0') && !line.get(i + 1).is_some_and(|c| is_word(*c) || *c == '.')
}

/// Device log codes such as `%LINK-3-UPDOWN`, colored by severity (0-7).
fn log_code(t: &str) -> Option<Kind> {
    let mut parts = t.strip_prefix('%')?.split('-');
    let _facility = parts.next().filter(|p| !p.is_empty())?;
    let severity = parts.find(|p| p.len() == 1 && p.as_bytes()[0].is_ascii_digit())?;
    parts.next()?;
    Some(match severity.as_bytes()[0] {
        b'0'..=b'3' => Kind::Bad,
        b'4' => Kind::Warn,
        _ => Kind::Interface,
    })
}

/// IPv4 address, optionally with a prefix length or port.
fn is_ipv4(t: &str) -> bool {
    let (addr, rest) = match t.find(['/', ':']) {
        Some(i) => (&t[..i], &t[i + 1..]),
        None => (t, "0"),
    };
    addr.parse::<std::net::Ipv4Addr>().is_ok() && rest.parse::<u16>().is_ok()
}

fn is_ipv6(t: &str) -> bool {
    let addr = t.split(['/', '%']).next().unwrap_or(t);
    addr.len() > 3 && addr.parse::<std::net::Ipv6Addr>().is_ok()
}

/// `00:1a:2b:3c:4d:5e`, `00-1a-2b-3c-4d-5e` or `001a.2b3c.4d5e`.
fn is_mac(t: &str) -> bool {
    let groups = |sep: char, n: usize, len: usize| {
        t.split(sep).count() == n && t.split(sep).all(|g| g.len() == len && g.bytes().all(|b| b.is_ascii_hexdigit()))
    };
    groups(':', 6, 2) || groups('-', 6, 2) || groups('.', 3, 4)
}

fn is_interface(t: &str) -> bool {
    INTERFACES.iter().any(|p| {
        t.strip_prefix(p).is_some_and(|n| {
            n.starts_with(|c: char| c.is_ascii_digit())
                && n.ends_with(|c: char| c.is_ascii_digit())
                && n.chars().all(|c| c.is_ascii_digit() || matches!(c, '/' | '.' | ':'))
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(s: &str, device: bool) -> Vec<(String, Kind)> {
        let line: Vec<char> = s.chars().collect();
        spans(&line, device).into_iter().map(|(r, k)| (line[r].iter().collect(), k)).collect()
    }
    fn check(s: &str, device: bool, want: &[(&str, Kind)]) {
        let want: Vec<_> = want.iter().map(|(t, k)| (t.to_string(), *k)).collect();
        assert_eq!(found(s, device), want, "{s}");
    }
    fn has(s: &str, want: &[(&str, Kind)]) {
        check(s, false, want);
    }

    #[test]
    fn finds_the_device_in_a_prompt() {
        for (line, host) in [("me@web1:~$ ", "web1"), ("[me@Web1 ~]# ls", "web1"), ("sw1(config-if)#", "sw1"), ("admin@fw1>", "fw1")] {
            assert_eq!(prompt_host(line).as_deref(), Some(host), "{line}");
        }
        for line in ["$ ", "Password: ", "copying a@b 45%", ""] {
            assert_eq!(prompt_host(line), None, "{line}");
        }
    }

    #[test]
    fn knows_commands_that_lead_elsewhere() {
        for c in ["ssh b", "/usr/bin/ssh b", "sudo -u operator ssh b", "cd x && ssh b", "TERM=xterm telnet b", "docker exec -it a sh", "sudo kubectl -n x exec p -- sh"] {
            assert!(leads_elsewhere(c), "{c}");
        }
        for c in ["ls /etc/ssh", "sudo systemctl restart ssh", "docker ps", "sudo apt install tmux", "cat ssh", "", "grep ssh x | less"] {
            assert!(!leads_elsewhere(c), "{c}");
        }
    }

    #[test]
    fn colors_configuration() {
        use Kind::*;
        let dev = |s: &str, want: &[(&str, Kind)]| check(s, true, want);
        dev("interface Vlan99", &[("interface", Section), ("Vlan99", Interface)]);
        dev(" ip address 10.99.0.3 255.255.255.0", &[("ip", Command), ("address", Command), ("10.99.0.3", Address)]);
        dev(" no ip address", &[("no", Warn), ("ip", Command), ("address", Command)]);
        dev(" no shutdown", &[("no", Warn)]);
        dev(" shutdown", &[("shutdown", Warn)]);
        dev(" switchport access vlan 10", &[("switchport", Section), ("vlan", Command)]);
        dev("!", &[]);
        dev("! Last change at 10:00   ", &[("! Last change at 10:00", Comment)]);
        dev(" description uplink down 10.0.0.1  ", &[("description uplink down 10.0.0.1", Text)]);
        dev(" no description", &[("no", Warn), ("description", Text)]);
        dev("banner login ^CWARNING: Unauthorized access", &[("banner", Command)]);
        dev("sw1#sh config", &[("sh", Command)]);
        dev("sw1(config)#no ip http server", &[("no", Warn), ("ip", Command)]);
        dev("sw1#", &[]);
        dev("Vlan10  unassigned  YES NVRAM  up", &[("Vlan10", Interface), ("YES", Good), ("up", Good)]);
        dev("!!.", &[("!", Good), ("!", Good), (".", Bad)]);
        dev("", &[]);
        dev("   ", &[]);
        dev("no errors found", &[]);
        // Elsewhere these are ordinary words.
        has("interface line version ! no ip", &[]);
    }

    #[test]
    fn recognizes_device_prompts() {
        for p in ["sw1#", "sw1>", "ag-asw-01# ", "sw1(config-if)#", "admin@fw1>"] {
            assert!(is_prompt(p), "{p}");
        }
        for p in ["", "sw1#ping", "me@host:~$", "root@host:/etc#", "PS C:\\>", "C:\\>", "#", ">", "a b#"] {
            assert!(!is_prompt(p), "{p}");
        }
    }

    #[test]
    fn recognizes_shell_prompts() {
        for p in ["me@host:~$", "me@host:~$ ", "root@host:/etc# ls -l", "[me@host ~]$ sudo ", "$", "host%", "bash-5.2$ x", "me@host MINGW64 ~ $"] {
            assert!(is_shell_prompt(p), "{p}");
        }
        for p in ["", ">>>", "...", "> text", "In [1]:", "45%", "disk 45 % used", "#####", "costs 5 $ a day", "Password:", "a#b"] {
            assert!(!is_shell_prompt(p), "{p}");
        }
    }

    #[test]
    fn colors_device_output() {
        use Kind::*;
        has("GigabitEthernet1/0/1 is up, line protocol is down.", &[("GigabitEthernet1/0/1", Interface), ("up", Good), ("down", Bad)]);
        has("Vlan10   10.99.0.3   YES NVRAM  administratively down down", &[
            ("Vlan10", Interface), ("10.99.0.3", Address), ("administratively", Warn), ("down", Bad), ("down", Bad),
        ]);
        has("sw-01#show ip route 10.0.0.0/24", &[("sw-01#", Prompt), ("10.0.0.0/24", Address)]);
        has("sw-01(config-if)#no shut", &[("sw-01(config-if)#", Prompt)]);
        has("%LINK-3-UPDOWN: Interface Gi1/0/2, changed state to up", &[("%LINK-3-UPDOWN", Bad), ("Gi1/0/2", Interface), ("up", Good)]);
        has("  10    001a.2b3c.4d5e    DYNAMIC     Po1", &[("001a.2b3c.4d5e", Address), ("Po1", Interface)]);
        has("inet6 fe80::1/64 via 00:1a:2b:3c:4d:5e", &[("fe80::1/64", Address), ("00:1a:2b:3c:4d:5e", Address)]);
        has("[OK]", &[("OK", Good)]);
        has("Success rate is 100 percent (5/5)", &[("Success", Good)]);
        has("Success rate is 0 percent (0/5)", &[("Success", Bad)]);
        has("Success rate is 80 percent (4/5)", &[]);
        has("connection timeout", &[("timeout", Bad)]);
    }

    #[test]
    fn leaves_harmless_text_alone() {
        has("0 input errors, 0 CRC, 0 frame", &[]);
        has("no errors found, errors: 0, failed=0", &[]);
        has("Sending 5, 100-byte ICMP Echos, timeout is 2 seconds:", &[]);
        has("Unauthorized access is prohibited", &[]);
        has("12 input errors", &[("errors", Kind::Bad)]);
        has("Gi1/0/3 is not connected", &[("Gi1/0/3", Kind::Interface), ("connected", Kind::Warn)]);
        has("error.log /var/log/error my_error up-to-date user@down", &[]);
        has("version 15.2(7)E3, 12:30:45 3.14 1.2.3 :: gig", &[]);
        has("Interface   IP-Address   OK? Method", &[]);
        has("", &[]);
        has("....::::////", &[]);
    }
}
