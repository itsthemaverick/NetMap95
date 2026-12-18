# Netmap 95

**A cross-platform retro desktop LAN scanner and interactive networking lab that visualizes your local network, measures latency, and teaches TCP port states.**

![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![Platform Windows | Linux](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux-2b4c9b)
![Desktop PyQt5 + QtWebEngine](https://img.shields.io/badge/Desktop-PyQt5%20%2B%20QtWebEngine-41CD52?logo=qt&logoColor=white)
![Backend Flask SSE](https://img.shields.io/badge/Backend-Flask%20SSE-101828?logo=flask&logoColor=white)

![Netmap 95 radial network map, device inspector, latency sparkline, and port scanner](docs/screenshots/network-map.png)

> **Safety notice:** Only scan networks you own or have explicit permission to test. Netmap 95 enforces strict guardrails in code, refusing all public IPs and any subnet larger than `/22` (1,024 addresses).

---

## Why Netmap 95

Understanding how local networks work usually means parsing dense CLI output from `ping`, `arp`, and `nmap` with little context on what the results actually mean. Netmap 95 wraps real local network discovery in an approachable Windows 95-inspired desktop workspace: it finds devices on your router in seconds, plots live round-trip latency, and explains `open`, `closed`, and `filtered` ports in plain language as you inspect them.

---

## Key Features

- **Zero-config LAN detection:** Automatically identifies the active physical Wi-Fi or Ethernet interface, gateway IP, local IP/MAC, and subnet CIDR on Windows and Linux while filtering out virtual adapters (`WSL`, `Docker`, `Hyper-V`, `veth`, VPN tunnels).
- **Hardwired scan guardrails:** Restricts all discovery, ping, and port probes strictly to RFC 1918 private networks (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) of `/22` or smaller.
- **Multi-signal discovery & live streaming:** Combines a 128-worker ICMP ping sweep, OS ARP/neighbor cache inspection (`arp -a`, `ip neigh`, `/proc/net/arp`), optional elevated `scapy` Layer-2 ARP discovery, bounded reverse DNS, and an offline 11,252-prefix MAC OUI database, streaming devices in real time over Server-Sent Events (SSE).
- **Heuristic device fingerprinting:** Classifies nodes into 7 pixel-art icons (`router`, `desktop`, `laptop`, `phone`, `tv`, `printer`, `iot`) using gateway matching, hostname/vendor keywords, battery status (for the local PC), and fast `0.2 s` signature-port hints.
- **Interactive ping & TCP port lab:** Plots 4-probe ICMP RTT sparklines and runs concurrent 32-worker TCP `connect_ex` scans across 11 common ports (`21`, `22`, `23`, `53`, `80`, `139`, `443`, `445`, `3389`, `8080`, `9100`), explaining why a port is `open`, `closed`, or `filtered`.
- **Works without admin/root + offline demo mode:** Runs completely unprivileged using standard OS tools, and falls back to built-in demo data if the UI HTML is opened standalone without the Flask backend.

---

## Screenshots

<table>
  <tr>
    <td width="50%">
      <img src="docs/screenshots/network-map.png" alt="Full LAN radial topology and router inspection" />
      <p><strong>Radial Topology &amp; Inspector:</strong> Live SSE scan populates the map around the default gateway with pixel-art device nodes, OUI vendor lookup, RTT sparkline, and port chips.</p>
    </td>
    <td width="50%">
      <img src="docs/screenshots/port-scan-lesson.png" alt="IoT device port scan with Telnet security explanation" />
      <p><strong>Interactive Port Lessons:</strong> Clicking any scanned port chip (such as port <code>23 Telnet</code> on an Espressif IoT node) explains the service and why <code>open</code>, <code>closed</code>, or <code>filtered</code> occurred.</p>
    </td>
  </tr>
  <tr>
    <td width="50%">
      <img src="docs/screenshots/safety-guardrail.png" alt="Refusing a public CIDR scan in the terminal log" />
      <p><strong>Built-in Safety Guardrails:</strong> Attempting to scan a non-private range like <code>8.8.8.0/24</code> is immediately rejected by backend validation and logged clearly.</p>
    </td>
    <td width="50%">
      <img src="docs/screenshots/mobile-layout.png" alt="Responsive stacked layout below 860px viewport width" />
      <p><strong>Responsive Layout:</strong> Automatically stacks the SVG map, device inspector, and live log when the window narrows below <code>860px</code>.</p>
    </td>
  </tr>
</table>

---

## Tech Stack

| Layer | Technology | Role |
| :--- | :--- | :--- |
| **Desktop Shell** | Python 3.10+, PyQt5, PyQtWebEngine | Native window, HiDPI scaling, embedded Chromium view locked to localhost |
| **Frontend UI** | Vanilla HTML5, CSS Grid, SVG, ES6 | Single-file retro UI (`gui/index.html`) with bundled Silkscreen & IBM Plex Mono WOFF2 fonts |
| **Backend API** | Flask 3, Werkzeug (`make_server`) | Ephemeral-port HTTP server on `127.0.0.1` streaming discovery via SSE |
| **Network Engine** | `ipaddress`, `socket`, `subprocess`, `concurrent.futures` | Cross-platform subnet detection, ICMP ping sweep, ARP parsing, rDNS, OUI lookup, TCP connect probes |
| **Optional L2** | `scapy` (optional, elevated only) | Accelerates Layer-2 ARP discovery when installed and run as Administrator/root |
| **Packaging & Tests** | PyInstaller, Inno Setup 6, `dpkg-deb`, `appimagetool`, `unittest` | Windows `.exe` installer, Linux `.deb` & `AppImage`, and 14 automated unit/API/Qt smoke tests |

---

## Architecture

```mermaid
flowchart LR
    subgraph Desktop["Desktop Process (app.py)"]
        QT["PyQt5 NetmapWindow<br/>QWebEngineView (NetmapPage)"]
        UI["gui/index.html<br/>SVG Map · Sparkline · Lesson UI"]
        FLASK["Flask + Werkzeug<br/>127.0.0.1:&lt;ephemeral_port&gt;"]
    end

    subgraph Engine["Discovery & Validation"]
        NET["netinfo.py<br/>Interface Detection &amp;<br/>RFC 1918 /22 Guardrails"]
        SCAN["scanner.py<br/>ICMP Sweep · ARP/OUI ·<br/>rDNS · TCP connect_ex"]
        OUI["assets/oui.csv<br/>11,252 MAC Prefixes"]
    end

    QT --> UI
    UI -- "GET /api/health, /api/scan (SSE)<br/>POST /api/ping, /api/ports, /api/cancel" --> FLASK
    FLASK --> NET
    FLASK --> SCAN
    SCAN --> OUI
```

### Design Decisions

- **Localhost-locked hybrid desktop architecture:** `app.py` binds Werkzeug's threaded server strictly to `127.0.0.1:0` (ephemeral port) and overrides `QWebEnginePage.acceptNavigationRequest` so the embedded browser can only talk to that exact local port.
- **Cooperative scan cancellation:** Active SSE scans register a `threading.Event` linked to an app-wide `shutdown_event`. Closing the window, navigating away (`navigator.sendBeacon('/api/cancel')`), or disconnecting an `EventSource` client (`GeneratorExit`) immediately halts pending worker sweeps.
- **Unprivileged-first discovery with optional L2 boost:** Rather than requiring raw-socket privileges to open the app, `scanner.py` orchestrates OS `ping` + `arp -a` / `ip neigh` + `socket.connect_ex`, automatically layering in `scapy` ARP broadcasts only if both `scapy` and Admin/root rights are available.
- **Zero external runtime assets:** All fonts (`assets/fonts/*.woff2`), icons (`assets/icon.*`), and the MAC vendor table (`assets/oui.csv`) are resolved via `resource_path()` for seamless execution from source or PyInstaller `--onedir` bundles.

---

## Engineering Highlights

- **Accurate TCP port state classification (`scanner.py`):** `_probe_single_port` explicitly maps cross-platform `errno` values—treating `ECONNREFUSED` (`111` on Linux, `10061` `WSAECONNREFUSED` on Windows) as `closed` and `ETIMEDOUT` / `EHOSTUNREACH` / `ENETUNREACH` (`110`/`113` on Linux, `10060`/`10065`/`10051` on Windows) as `filtered`—giving learners true `SYN/ACK` vs `RST` vs silent-drop behavior.
- **Virtual interface penalty scoring (`netinfo.py`):** Multi-homed developer laptops often have `Docker`, `WSL`, `Hyper-V`, `VMware`, `Tailscale`, or `WireGuard` adapters with lower route metrics. `netinfo.py` penalizes 20 known virtual interface hints and ranks physical Wi-Fi/Ethernet routes first before clamping subnets larger than `/22` to `/24`.
- **Two-phase concurrent scan pipeline (`scanner.py`):** Runs up to `128` ping workers (`700 ms` timeout) followed by OS ARP merging (catching devices that block ICMP), then enriches discovered hosts concurrently across up to `32` workers (bounded `0.5 s` reverse DNS, `lru_cache`-backed OUI lookup, and `0.2 s` signature-port hints) and yields each device over SSE as soon as its thread completes.
- **End-to-end automated verification (`tests/test_netmap95.py`):** Includes 14 tests covering RFC 1918 / `/22` guardrails, Linux `ip route` parsing, OUI & device type heuristics, ARP filtering, real + mocked socket port state detection, Flask HTTP/SSE responses, and a live `QWebEngineView` desktop smoke test verifying zero JS console errors.

---

## Getting Started

### Prerequisites

- **Python 3.10+**
- **Windows 10/11** or **Linux** (on Debian/Ubuntu, ensure QtWebEngine runtime libraries are installed: `sudo apt install libxcb-xinerama0 libnss3 libxkbcommon-x11-0 libegl1`)
- *Optional:* `scapy>=2.5` (for elevated L2 ARP discovery), [Inno Setup 6](https://jrsoftware.org/isinfo.php) (Windows installer), `dpkg-deb` and `appimagetool` (Linux packages)

### Install & Run from Source

**Windows (PowerShell):**
```powershell
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python app.py
```

**Linux (Bash):**
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python app.py
```

### Configuration & Environment

No `.env` file, database, or API keys are required. Optional runtime knobs:

| Variable / Option | Purpose | Default |
| :--- | :--- | :--- |
| `QTWEBENGINE_DISABLE_SANDBOX=1` | Linux fallback for containers or kernels without user namespaces | Unset |
| `scapy>=2.5` (`requirements.txt`) | Uncomment and install to enable Layer-2 ARP broadcasts when run elevated | Disabled |

### Run Tests

Verified locally (`Ran 14 tests in 5.224s — OK`):

```bash
python -m unittest discover -s tests -v
```

### Build Native Installers

<details>
<summary>Windows Installer (Inno Setup) &amp; Linux Packages (.deb / AppImage)</summary>

**Windows (`dist\Netmap95-Setup.exe`):**
Requires Python 3.10+ and Inno Setup 6 (`ISCC.exe`).
```bat
build\build_windows.bat
```

**Linux (`dist/netmap95_1.0.0_<arch>.deb` and `dist/Netmap95-1.0.0-<arch>.AppImage`):**
Requires `python3`, `python3-venv`, `dpkg-deb`, and optionally `appimagetool` on `PATH`.
```bash
chmod +x build/build_linux.sh
./build/build_linux.sh
```

</details>

<details>
<summary>Troubleshooting &amp; Manual Verification Checklist</summary>

- **Windows Firewall prompt:** On first launch, Windows Defender Firewall may prompt to allow Python / `Netmap95.exe` on Private networks. Allowing Private network access lets local port probes and optional ARP checks run smoothly while the Flask server remains bound strictly to `127.0.0.1`.
- **QtWebEngine on Linux:** If the window is blank or fails to start, install Qt/Chromium runtime libraries (`sudo apt install libxcb-xinerama0 libnss3 libxkbcommon-x11-0 libegl1`) or launch with `QTWEBENGINE_DISABLE_SANDBOX=1 netmap95`.
- **Manual test checklist:**
  - Launch `python app.py`: title is **Netmap 95**, mode badge turns green **`live`**, and the Network input auto-fills with your active LAN subnet.
  - Click **Scan network**: radar sweep spins, devices pop onto the map, and your default gateway appears at the center with the router icon.
  - Select a device and click **Ping**: 4 replies log sequentially and plot on the RTT sparkline.
  - Click **Scan ports** and click individual port chips to read service and state explanations.
  - Enter `8.8.8.0/24` or `192.168.0.0/20` and click **Scan network** to verify the refusal message in the log panel.

</details>

---

## Local API Reference

While Netmap 95 is designed as a desktop application, the embedded Flask backend exposes a clean local REST + SSE API on `127.0.0.1:<port>`:

| Method & Path | Description | Example |
| :--- | :--- | :--- |
| `GET /api/health` | Returns server status and auto-detected LAN CIDR | `curl http://127.0.0.1:<port>/api/health` |
| `GET /api/scan?cidr=...` | Streams `device`, `scan_error`, and `done` SSE events | `curl -N "http://127.0.0.1:<port>/api/scan?cidr=192.168.1.0/24"` |
| `POST /api/ping` | Sends 1–10 sequential ICMP pings to a private IP | `curl -X POST http://127.0.0.1:<port>/api/ping -H "Content-Type: application/json" -d "{\"ip\":\"192.168.1.1\",\"count\":4}"` |
| `POST /api/ports` | Concurrent TCP `connect_ex` probe (up to 64 ports) | `curl -X POST http://127.0.0.1:<port>/api/ports -H "Content-Type: application/json" -d "{\"ip\":\"192.168.1.1\",\"ports\":[22,53,80,443]}"` |
| `POST /api/cancel` | Signals all active SSE network scans to stop | `curl -X POST http://127.0.0.1:<port>/api/cancel` |

---

## Project Structure

```text
.
├── app.py                  # PyQt5 + QtWebEngine desktop entry point and local server lifecycle
├── server.py               # Flask HTTP/SSE API (/api/health, /api/scan, /api/ping, /api/ports, /api/cancel)
├── scanner.py              # Concurrent ping sweep, ARP/Scapy discovery, OUI lookup, rDNS, TCP port probing
├── netinfo.py              # Cross-platform LAN interface detection and RFC 1918 /22 validation guardrails
├── gui/
│   └── index.html          # Self-contained retro UI (SVG topology map, sparkline, lessons, offline demo)
├── assets/
│   ├── oui.csv             # 11,252 MAC OUI prefix -> vendor mappings
│   ├── fonts/              # Bundled Silkscreen & IBM Plex Mono WOFF2 fonts + CSS
│   └── icon.{ico,png}      # Application icons for Windows and Linux
├── build/
│   ├── build_windows.bat   # PyInstaller + Inno Setup 6 Windows installer build script
│   ├── build_linux.sh      # PyInstaller + .deb + AppImage Linux build script
│   ├── netmap95.iss        # Inno Setup installer definition
│   └── netmap95.desktop    # Linux desktop entry
├── docs/
│   └── screenshots/        # Verified application screenshots used in this README
├── tests/
│   └── test_netmap95.py    # Unit, Flask API, and QtWebEngine desktop smoke tests (14 tests)
└── requirements.txt        # Runtime Python dependencies
```

---

## Roadmap

- [ ] Add custom port range / port preset input in the GUI (beyond the 11 default educational ports)
- [ ] Export scan topology and port-audit findings to JSON/CSV from the desktop toolbar
- [ ] Add IPv6 neighbor discovery (`ip -6 neigh` / `netsh`) alongside IPv4 RFC 1918 scanning
- [ ] Add GitHub Actions CI workflow for automated unit/API test runs on Windows and Ubuntu

---

## Contributing, License & Author

- **Contributing:** Issues and pull requests are welcome. Please run `python -m unittest discover -s tests -v` before submitting changes, and preserve the private-subnet safety guardrails in `netinfo.py`.
- **License:** `TODO:` Add a `LICENSE` file (e.g., MIT) to the repository and update this section.
- **Author:** `TODO: Your Name` · GitHub: `TODO: https://github.com/<your-username>` · LinkedIn: `TODO: https://linkedin.com/in/<your-handle>`
