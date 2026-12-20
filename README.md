<div align="center">

<img src="assets/fluxway.png" alt="Fluxway Logo" width="88" height="88" />

# Fluxway

Lightweight, zero-UAC YouTube CDN & MASQUE tunnel manager for Windows 11.

<p>
  <a href="https://github.com/mr-glemsi/Fluxway/releases/latest"><img src="https://img.shields.io/github/v/release/mr-glemsi/Fluxway?style=flat-square&label=Release&color=0284C7" alt="Latest Release" /></a>
  <img src="https://img.shields.io/badge/Rust-1.80%2B-111827?style=flat-square&logo=rust&logoColor=white" alt="Rust" />
  <img src="https://img.shields.io/badge/UI-Slint-111827?style=flat-square" alt="Slint" />
  <img src="https://img.shields.io/badge/Platform-Windows%2011-0078D4?style=flat-square" alt="Windows 11" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-374151?style=flat-square" alt="MIT License" /></a>
</p>

<!-- Screenshots: place captures in assets/ and uncomment
<br />
<img src="assets/preview-main.png" alt="Fluxway Main Window" width="400" />
<img src="assets/preview-mini-popup.png" alt="Fluxway Tray Mini-Popup" width="290" />
-->

</div>

Fluxway routes **only YouTube CDN domains** (and any custom domains you add) through a Cloudflare WARP MASQUE tunnel powered by [`usque`](https://github.com/Diniboy1123/usque). It is built natively with Rust and Slint's CPU-only software renderer, requires no administrator privileges, installs no network drivers, and releases its UI resources completely when closed to the system tray.

> [!IMPORTANT]
> ### Who Is This For? / Who Is This NOT For?
> - **Who this IS for:** Users whose ISP throttles YouTube CDN (`googlevideo.com`) single-stream speeds, experiences UDP/QUIC drops, or suffers from poor peering during peak hours.
> - **Not a magic speed booster:** Fluxway cannot increase your internet plan speed. If your direct route to YouTube is already clean, tunneling will add latency. Run the built-in **YouTube Tunnel Test** to compare Direct vs. Tunnel in seconds.
> - **Not a full-system VPN or privacy tool:** Fluxway does **not** encrypt all system traffic, hide your IP across the web, or bypass general censorship. Only YouTube domains (`youtube.com`, `googlevideo.com`, `ytimg.com`, `ggpht.com`, `youtu.be`) and custom domains added in **Advanced** are routed through the tunnel.
> - **Games and other traffic stay `DIRECT`:** Online games, downloads, and all other websites bypass the tunnel completely and keep their normal ping.

## Install

Download from [Releases](https://github.com/mr-glemsi/Fluxway/releases/latest):

| Edition | File | Notes |
| --- | --- | --- |
| **Installer** | `Fluxway-Setup-*.exe` | Per-user installation with silent in-app updates |
| **Portable** | `Fluxway-Portable-*-win64.zip` | Keeps settings and config in its own folder with self-updating ZIP support |

### First Launch
On first launch, Fluxway automatically downloads the latest Windows release of [`Diniboy1123/usque`](https://github.com/Diniboy1123/usque) with a progress bar and silently registers a free Cloudflare WARP identity in the background.

### Windows SmartScreen
Fluxway is open-source and unsigned, so Windows SmartScreen may warn you on first run. If you prefer not to run prebuilt binaries, you can compile it directly from source below.

## Features

**Lightweight Native Footprint**
- Built with Rust and Slint using CPU-only software rendering with crisp DirectWrite text — no Electron, no WebView2, and no GPU overhead
- Closing the window fully releases the UI and timers from memory while keeping the tunnel running quietly in the system tray

**Direct Bypass & Live Visibility**
- When the Traffic Log is turned off, your browser connects straight to `usque` with no extra proxy layer in between
- Optional **Live Traffic Log** shows active `googlevideo.com` connections without opening browser DevTools, with video-only filtering, copy, and `.txt` export
- Zero-overhead live upload/download speed display while a window is open

**Tray Mini-Popup & Quick Controls**
- Single left-click opens a compact dark **Mini-Popup** above the taskbar that automatically closes when unfocused
- Double-click opens the main window; middle-click toggles the tunnel instantly
- Native Windows 11 dark right-click menu, dynamic status tray icon, and 15-minute / 1-hour pause options

**Self-Healing & Reliability**
- Watchdog monitors tunnel health, restarts stalled connections, falls back from **HTTP/3 to HTTP/2** after repeated drops, and refreshes the WARP identity if needed
- Waits for an active internet connection on startup and recovers smoothly after sleep or network changes
- Ensures the tunnel engine always closes cleanly alongside Fluxway, even after an unexpected crash

**8 Interface Languages**
- Automatically follows your Windows display language on first launch: English, Türkçe, Español, Deutsch, Français, Русский, Português, and 简体中文

## Safety: "Will This Break My Internet?"

- **No Administrator Rights Required:** Fluxway installs no drivers and only manages a per-user Windows proxy autoconfig setting.
- **3-Layer PAC Safety Net:**
  1. Backs up any existing user PAC setting and restores it on disconnect, cleaning up stale entries on launch when auto-connect is off.
  2. Registers a lightweight startup cleanup entry so your internet recovers automatically after a power loss or crash.
  3. Cleans up proxy settings immediately on Windows shutdown or unexpected exit.
- **Manual / FoxyProxy Mode:** If you prefer not to touch Windows proxy settings at all, switch to Manual mode for copyable PAC URL and SOCKS5 addresses.

## Building from Source

Requires [Rust](https://www.rust-lang.org/tools/install) with the MSVC toolchain on Windows. [Inno Setup 7](https://jrsoftware.org/isinfo.php) is optional for building the installer.

```powershell
# Release binary -> target/release/fluxway.exe
cargo build --release

# Portable ZIP -> dist/Fluxway-Portable-vX.Y.Z-win64.zip
powershell -NoProfile -ExecutionPolicy Bypass -File .\installer\build-portable.ps1

# Installer (optional) -> dist/Fluxway-Setup-X.Y.Z.exe
& "C:\Users\$env:USERNAME\AppData\Local\Programs\Inno Setup 7\ISCC.exe" .\installer\Fluxway.iss
```

## Troubleshooting & Issues

When opening an issue, please attach the output of **Settings → Copy Diagnostics**. Private keys and tokens from `config.json` are automatically masked before copying.

## Credits

- **Tunnel engine:** [`Diniboy1123/usque`](https://github.com/Diniboy1123/usque) (MIT License) — downloaded automatically from its official releases on first launch
- **UI framework:** **Made with Slint** ([slint.dev](https://slint.dev))
- **Infrastructure:** Cloudflare WARP / MASQUE free transport

## License

Fluxway is licensed under the [MIT License](LICENSE).
