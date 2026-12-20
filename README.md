<div align="center">

<img src="assets/fluxway.png" alt="Fluxway Logo" width="88" height="88" />

# Fluxway

Ultra-lightweight, zero-UAC YouTube CDN & MASQUE tunnel manager for Windows 11.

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

Fluxway routes **only YouTube CDN domains** (and any custom domains you add) through a Cloudflare WARP MASQUE tunnel powered by [`usque`](https://github.com/Diniboy1123/usque). Built natively with Rust and Slint's CPU-only software renderer, it requires no administrator privileges, installs no network drivers, and drops its entire UI from memory when closed to the system tray.

> [!IMPORTANT]
> ### Who Is This For? / Who Is This NOT For?
> - **Who this IS for:** Users whose ISP throttles YouTube CDN (`googlevideo.com`) single-stream speeds (especially during peak hours), suffers from UDP/QUIC drops, or has poor peering that prevents smooth 4K playback.
> - **Not a magic speed booster:** Fluxway cannot increase your ISP plan bandwidth. If your direct route to YouTube is already clean, tunneling will add extra latency (ms). Verify in ~5 seconds using the built-in **YouTube Tunnel Test (Direct vs. Tunnel)** before leaving it enabled.
> - **Not a full-system VPN or privacy tool:** Fluxway does **not** encrypt all system traffic, hide your IP on other websites, or act as a general-purpose censorship/DPI bypass tool. Only YouTube domains (`youtube.com`, `googlevideo.com`, `ytimg.com`, `ggpht.com`, `youtu.be`) and custom domains you explicitly add in **Advanced** are tunneled.
> - **Games and everything else stay `DIRECT`:** Games (CS2, Rust, etc.), downloads, and all other websites bypass the tunnel completely — zero impact on game ping.

## Install

Download from [Releases](https://github.com/mr-glemsi/Fluxway/releases/latest):

| Edition | File | Notes |
| --- | --- | --- |
| **Installer** | `Fluxway-Setup-*.exe` | Per-user install (No-UAC) with silent in-app updates (`/VERYSILENT /NORESTART`) |
| **Portable** | `Fluxway-Portable-*-win64.zip` | Includes `portable.flag`; keeps settings and WARP config inside its own folder with self-updating ZIP support |

### First Launch
On first launch, Fluxway automatically:
1. Downloads the latest Windows x64 release of [`Diniboy1123/usque`](https://github.com/Diniboy1123/usque) (`usque.exe`) with a progress indicator.
2. Silently runs `usque.exe register` in the background to create a free Cloudflare WARP identity (`config.json`).

### Windows SmartScreen Note
Fluxway is an open-source, unsigned binary. Windows SmartScreen may show an *"Unknown publisher"* warning the first time you run it (`More info → Run anyway`). If you prefer not to run prebuilt binaries, you can build it directly from source below.

## Features & Architecture

**Zero Bloat**
- Native **Rust + Slint** (Skia Software Renderer — crisp DirectWrite text, **0% GPU**, no Electron, no WebView2, no OpenGL context)
- Closing the window (`X`) truly **`drop`s** the Slint window and telemetry timers from memory — running silently in the system tray at **~2–4 MB RAM, 0% CPU, and 0% GPU**

**Zero-Overhead Performance (Direct Bypass)**
- When the Traffic Log is off, your browser connects directly to `usque.exe` with no intermediate proxy layer — zero extra latency or throughput loss
- Optional **Live Traffic Log** lets you inspect active `googlevideo.com` connections without opening browser DevTools (`F12`), with video-only filtering, one-click row copy, bulk copy, and `.txt` export
- Live `↓ / ↑` throughput telemetry via Win32 `GetProcessIoCounters` (runs only while a window is open)

**Tray Mini-Popup & Controls**
- Single left-click the tray icon for a compact, dark **Mini-Popup** above the taskbar (auto-closes and `drop`s on focus loss or `Esc`)
- Double-click the tray icon to open/focus the main window; middle-click to toggle Connect/Disconnect
- Native Windows 11 dark right-click context menu, dynamic status icon (Connected / Warning-Paused / Disconnected), and **15 min / 1 hour** temporary pause

**Self-Healing Engine**
- Background **Watchdog** monitors SOCKS5 health, restarts `usque.exe` on stalls, automatically falls back from **HTTP/3 → HTTP/2** after consecutive drops, and regenerates WARP identity after persistent failures (with a 45-minute cooldown)
- **Smart Boot** waits for active internet connectivity before launching on Windows startup
- Handles sleep/wake (`WM_POWERBROADCAST`) and network changes automatically
- Runs `usque.exe` inside a Win32 **Job Object** (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) so no orphaned engine process can ever survive a crash

**8 Interface Languages**
- Auto-detects Windows UI language on first launch (falls back to English): English, Türkçe, Español, Deutsch, Français, Русский, Português, 简体中文

## Safety: "Will This Break My Internet?"

- **Zero Administrator Privileges (No-UAC):** Fluxway installs no TUN/TAP drivers and never modifies system-wide network adapters. It only sets a per-user Windows `AutoConfigURL` (`HKCU\...\Internet Settings`).
- **3-Layer PAC Safety Net:**
  1. **Startup cleanup & backup:** Backs up any pre-existing non-Fluxway `AutoConfigURL` and restores it on disconnect. Clears stale Fluxway entries automatically at startup if auto-connect is disabled.
  2. **`RunOnce` crash fuse:** Registers a lightweight `FluxwayCleanup` command (`--cleanup-pac`). If your PC loses power or bluescreens while connected, Windows runs it silently before the desktop loads to restore your internet in milliseconds.
  3. **Shutdown & panic hooks:** Synchronously cleans up `AutoConfigURL` on `WM_QUERYENDSESSION` and Rust panics.
- **Manual / FoxyProxy Mode:** Prefer not to touch Windows proxy settings at all? Switch to **Manual** mode for one-click copyable `PAC URL` and `SOCKS5` (`127.0.0.1:<port>`) addresses.

## Building from Source

Requires [Rust](https://www.rust-lang.org/tools/install) (MSVC toolchain on Windows). [Inno Setup 7](https://jrsoftware.org/isinfo.php) is optional for packaging the installer.

```powershell
# Release binary -> target/release/fluxway.exe
cargo build --release

# Portable package -> dist/Fluxway-Portable-vX.Y.Z-win64.zip
powershell -NoProfile -ExecutionPolicy Bypass -File .\installer\build-portable.ps1

# Installer (optional) -> dist/Fluxway-Setup-X.Y.Z.exe
& "C:\Users\$env:USERNAME\AppData\Local\Programs\Inno Setup 7\ISCC.exe" .\installer\Fluxway.iss
```

## Troubleshooting & Issues

When reporting a bug or opening an issue, please include the output of **Advanced → Copy Diagnostics**. Fluxway automatically masks any `private_key` and token fields from `config.json` before copying version details, active protocol, proxy conflict status, and the last 20 log lines to your clipboard.

## Credits

- **Tunnel engine:** [`Diniboy1123/usque`](https://github.com/Diniboy1123/usque) (**MIT License**) — automatically downloaded from its official GitHub Releases on first launch
- **UI framework:** **Made with Slint** ([slint.dev](https://slint.dev))
- **Transport:** Cloudflare WARP / MASQUE free infrastructure

## License

Fluxway is released under the [MIT License](LICENSE).
