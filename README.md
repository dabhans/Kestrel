# Kestrel

A fast, lightweight connection manager and terminal for **SSH, SFTP, FTP/FTPS, Telnet, Serial** and **local shells**, written in Rust. It is a native GPU-rendered app (egui + OpenGL): no Electron, no web runtime. It ships as a single ~15 MB executable.

![An SSH session with the file browser and remote monitoring](docs/screenshots/main.png)

## Install

For Windows 10 and 11 (64-bit). Download one of these from the [releases page](https://github.com/dabhans/Kestrel/releases/latest):

- **`kestrel-<version>-setup.exe`** installs Kestrel for your user account, without administrator rights, and adds it to the Start menu. This copy can update itself.
- **`kestrel-<version>-windows-x64.zip`** runs without installing: extract it and start `kestrel.exe`. It tells you about new versions, and you download them yourself.

The setup program has no publisher certificate, so Windows may show "Windows protected your PC". Choose More info > Run anyway if you downloaded it from the page above.

Uninstall it under Windows Settings > Apps. Your sessions, settings and vault stay in `%APPDATA%\Kestrel`; delete that folder too if you no longer need them.

### Updates

Kestrel looks for a new version when it starts and shows "Update available" in the menu bar. Help > About and updates does the same at any time, and Settings > General turns the check at the start off. Nothing is downloaded or installed until you click. Kestrel only installs updates that are signed with the key of its maker. The check asks GitHub for the newest version and sends nothing about you or your sessions.

## Screenshots

All hosts, names and files in these pictures are made up.

| | |
| --- | --- |
| ![A switch with colored output](docs/screenshots/switch.png) A switch, with colors for its commands and states | ![The credential vault](docs/screenshots/vault.png) The credential vault |
| ![The Classic Dark theme](docs/screenshots/dark.png) The Classic Dark theme | |

## Features

- **Session Manager**: a tree view of saved sessions in nested folders (create, rename, delete; drag sessions onto a folder or use Move to), search, duplicate, edit and delete. Quick connect from the toolbar's host field (Alt+R): `user@host:port`, `telnet://host`, `ftp://user@host`.
- **Terminal**: full VT/xterm emulation via `alacritty_terminal`:
  - 256 colors and true color, alternate screen, bracketed paste, mouse reporting (for htop, mc, vim), scrollback.
  - Selection: drag, double-click for a word, triple-click for a line, Alt+drag for a block.
  - Marked text is copied right away, right-click pastes (both can be turned off in Settings); middle-click pastes the marked text.
  - Kestrel asks before pasting several lines that would run, and programs in a session cannot set your clipboard unless you allow it. Both are under Settings > Terminal.
  - At the prompt of a shell, switch or router, pasted lines are sent one at a time, each after the prompt is back. Every output stays below its command, and commands like `ping` don't swallow the next line. If a command asks for a password, the rest waits until you have typed it. If the prompt names another device in the middle of a paste, Kestrel stops and asks about the remaining lines. Ctrl+C stops the paste.
- **SSH (`russh`)**:
  - Host keys are checked against Kestrel's own known_hosts and your OpenSSH `~/.ssh/known_hosts`, with fingerprint prompts and a warning if a known host shows a different key, also one of another type. Wildcards, hashed names and `@revoked` keys work as in OpenSSH.
  - Login with a key file (including passphrase-protected keys), your default keys in `~/.ssh`, a password, or keyboard-interactive / 2FA prompts. Keepalive is configurable.
  - Only algorithms considered safe are offered. For switches, routers and servers that support nothing newer, turn on "Allow older algorithms" in the session; the older ones are then used only if nothing better is available.
  - When a connection fails, the tab says what went wrong and what to check.
  - Sudo: when `sudo` asks for the password of the user you logged in as and it is saved in the vault, Kestrel offers it next to the prompt. Press Enter to use the saved password, or just type another one. The offer is drawn by Kestrel, not printed in the terminal. It only appears after you entered a `sudo` command yourself, at a prompt that names `sudo`, and not while the vault is locked. Once you went on to another computer or container from that shell, it no longer appears in the tab.
- **SFTP browser** (`russh-sftp`) in a side panel for SSH sessions, or full-size for SFTP sessions. It hides itself when the server has no SFTP. Close it with the X in its corner and bring it back with the toolbar's folder button or View > File browser; Kestrel remembers the choice for each saved session:
  - A folder tree: expand folders in place with the chevron, a double-click or the Right arrow (Left collapses); "Open as root" in the context menu makes a folder the top of the tree.
  - Click, Ctrl+click and Shift+click to select; arrow keys, Enter, Backspace, Del, F2, F5 and Ctrl+A work as in a file manager.
  - Double-click a file to open it with its default app; when you save it, Kestrel offers to upload the change. If the file was changed on the server in the meantime, it asks first. A tab whose session ends stays open while changes are not uploaded.
  - New folders and uploads go into the selected folder.
  - Browse, upload, download (files and whole folders), drag files in from Explorer onto the list or onto a folder.
  - Rename, delete, create folders, change permissions (chmod).
  - Transfer progress is shown in the panel.
  - Kestrel asks before opening anything but common document, text, image and media files, before a download replaces a local file, and skips downloads whose names could end up outside the chosen folder.
  - Deleting and uploading folders never follows links.
- **Remote monitoring** for Linux hosts, in a bar at the bottom (always on; it only appears when the host returns data): hostname, user, CPU, RAM, swap, root disk, network up/down, uptime, load and logged-in users. It uses one long-lived exec channel and needs nothing installed on the server.
- **FTP / FTPS** (`suppaftp` with rustls): explicit or implicit TLS, passive or active mode. New sessions use explicit TLS; plain FTP is possible but not encrypted.
- **Telnet** (`libtelnet-rs`): handles ECHO, SGA, NAWS (window size) and TTYPE negotiation. Telnet is not encrypted.
- **Serial** (`serialport`):
  - Pick a port from a list, or type a device path.
  - Baud rate, data bits, parity, stop bits, flow control, local echo.
- **Local shell** (`portable-pty`): ConPTY on Windows, openpty on Linux/macOS.
- **Colors for plain output**: SSH, Telnet and Serial output without colors of its own gets states (up, down, error), addresses, interface names, log codes and prompts colored in the theme's colors. Switches and routers are recognized by their prompt and get their own color scheme, with commands and configuration sections colored too. Turn it off under Settings > Terminal.
- **Credential vault**: save a username, password and/or private key once and link sessions to it, so you never retype it.
  - Pick "New password in vault" when creating a session, or tick "Save to vault" at the login prompt.
  - All credentials are stored in one file encrypted with XChaCha20-Poly1305. The key is wrapped with a mandatory master password (Argon2id, 64 MiB, 3 passes). Unlocking automatically with your OS account (Windows Credential Manager, macOS Keychain, or the Linux kernel keyring, which is empty after a restart) is an optional extra. Nothing secret is written to the session files.
  - Vaults created without a master password are asked to set one on the next start.
  - The vault locks itself after 15 minutes without use; change that under Vault > Security. Locking also removes the saved password from open sessions, which stay connected, and stops logins that use it. Changing or deleting a credential does the same for its sessions. With automatic OS unlock on, the vault does not lock itself.
  - Changes to who can open the vault ask for the master password.
  - Changing the master password, removing a security key or turning automatic unlock off encrypts the vault with new keys, so an old password, a removed key or the old keychain entry does not help, also not with old copies of the file. Security keys registered with version 0.2.5 or older have to be removed and added again for that; Kestrel tells you which.
  - Manage credentials, lock the vault and change the master password from the Vault window.
  - Turn on "Unlock the vault before Kestrel can be used" under Vault > Security to be asked for the master password or security key every time Kestrel opens. Your sessions stay hidden until then, and automatic unlock is turned off. This hides them in the app; the session list itself (hosts and usernames, never passwords) is not encrypted on disk.
  - Security keys (Windows 11 22H2 or newer): register one or more FIDO2 keys such as a YubiKey under Vault > Security. Kestrel uses the key's `hmac-secret` through the Windows WebAuthn API (the standard Windows Security prompt, with the key's PIN). By default any registered key unlocks the vault on its own and the master password still works. Turn on "Require a security key to unlock" to need both the master password and a key; automatic OS unlock is then turned off. Register a spare key: if every registered key is lost in that mode, the vault cannot be opened.
- **Window**: a classic layout with a menu bar in the custom title bar, a toolbar (New, Connect, Reconnect, Disconnect, Local shell, Copy, Paste, Files, Vault, Options, host field), tabs with connection status icons, and a status bar (state, host, cursor position, rows and columns, terminal type, vault state). Toolbar, status bar and Session Manager can be hidden from View. Drag the title bar to move, double-click to maximize, drag the edges to resize. Tabs close themselves when the shell exits.
- **Themes**: seven built-in themes (Classic, Classic Dark, Material Dark, Material Light, Graphite, Midnight Blue, Paper).
  - Duplicate one or create your own, and edit every UI and terminal color (including all 16 ANSI colors) with a live preview.
  - Import and export themes as JSON.
- **Settings**:
  - UI scale, terminal font size, line height and padding, a custom terminal font file.
  - Cursor shape and blink, bold-as-bright, scrollback size, copy/paste behaviour, backspace code.
  - File browser side and width, hidden files, monitoring interval, default shell, download folder, looking for updates.

- **Export and import** (File menu): move your setup to another computer in one encrypted file.
  - Choose what goes in: sessions and folders, settings and your own themes, trusted host keys, and the passwords and keys from the vault. The last ones also need the vault's master password.
  - The file is encrypted with XChaCha20-Poly1305 and a key made from your password with Argon2id (256 MB, 8 rounds). It is as strong as that password, so easy ones are refused and Kestrel can suggest one with 100 random bits. Nobody can open the file without it.
  - An import adds to what is there and replaces things only if you ask for it. It shows which sessions run commands, never changes the default shell or loosens safety settings, and never links a session to a password that did not come with it.
  - Private key files that sessions point to are not part of the file. Copy them yourself, or keep the keys in the vault.

## Build

```powershell
cargo build --release
```

The binary is `target\release\kestrel.exe`. On Linux you also need the usual X11/Wayland and OpenGL development packages, plus `libudev-dev` (for serial ports) and `libdbus-1-dev` (for the keychain).

### Releases

`installer\release.ps1` builds the setup program, the zip file, the checksums and the signed update file into `dist\<version>`; with `-Publish` it also publishes them as a [release](https://github.com/dabhans/Kestrel/releases). Raise the version in `Cargo.toml` first. It needs [Inno Setup 6](https://jrsoftware.org/isinfo.php) and the signing key, which is not in this repository. Keep a backup of that key: without it, installed copies cannot be updated any more.

## Shortcuts

| Keys | Action |
| --- | --- |
| Ctrl+Shift+T | New local shell |
| Ctrl+Shift+N | New session |
| Ctrl+Shift+W | Close tab |
| Ctrl+, | Settings |
| Ctrl+Tab / Ctrl+Shift+Tab | Next / previous tab |
| Ctrl+C | Copy the marked text; sends an interrupt when nothing is marked |
| Ctrl+Shift+C / Ctrl+Shift+V | Copy / paste |
| Ctrl+V | Paste (can be turned off in Settings) |
| Shift+PageUp / PageDown | Scroll the scrollback |

## Where data is stored

Kestrel keeps its files in `%APPDATA%\Kestrel` (Windows) or `~/.config/kestrel` (Linux):

- `settings.json`: settings
- `sessions.json`: saved sessions
- `folders.json`: Session Manager folders
- `themes\*.json`: your themes
- `known_hosts`: trusted SSH host keys
- `vault.json`: the encrypted credential vault

Set `KESTREL_CONFIG_DIR` to use another folder instead (a portable install or a separate profile). Such a profile uses its own OS keychain entry.

## Code layout

| Path | Purpose |
| --- | --- |
| `src/app.rs` | Window layout, sidebar, tabs, dialogs, wiring |
| `src/terminal.rs` | Terminal widget: rendering, keyboard, mouse, selection |
| `src/backend/` | One module per protocol (ssh, telnet, serial, ftp, local) |
| `src/browser.rs` | SFTP/FTP file browser panel |
| `src/monitor.rs` | Remote monitoring collector, parser and status bar |
| `src/settings_ui.rs` | Settings window and theme editor |
| `src/session_editor.rs` | New/edit session dialog |
| `src/vault.rs`, `src/vault_ui.rs` | Encrypted credential vault and its window |
| `src/transfer.rs`, `src/transfer_ui.rs` | Export and import, and their windows |
| `src/fido.rs` | FIDO2 security keys through the Windows WebAuthn API |
| `src/ui_kit.rs` | Shared buttons, fields, title bar controls and fonts |
| `src/update.rs`, `src/update_file.rs` | Updates and the signed file that describes them |
| `src/theme.rs`, `src/config.rs` | Themes, persistence |
| `assets/`, `build.rs` | Icon, and what Windows shows in the properties of the program |
| `installer/`, `examples/sign-update.rs` | Setup program, release script and the tool that signs updates |
