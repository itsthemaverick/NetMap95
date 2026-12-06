# Netmap 95

A cross-platform retro desktop LAN scanner built for learning how local networks, ARP discovery, ICMP ping, and TCP port scanning work.

> **Safety notice:** Only scan networks you own or have permission to test. Netmap 95 restricts scans to private RFC 1918 subnets (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) of `/22` or smaller.

## Run from source

Requires Python 3.10+.

### Windows
```powershell
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python app.py
```

### Linux
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python app.py
```

### Run automated tests
```bash
python -m unittest discover -s tests -v
```

## Build Windows installer

Requires Python 3.10+ and [Inno Setup 6](https://jrsoftware.org/isinfo.php) (`ISCC.exe`).

```bat
build\build_windows.bat
```

Output: `dist\Netmap95-Setup.exe` (installs to `Program Files`, adds Start Menu and optional Desktop shortcuts, requests admin rights, includes uninstaller).

## Build Linux installer (`.deb` & `AppImage`)

Requires `python3`, `python3-venv`, `dpkg-deb`, and optionally `appimagetool` on `PATH`.

```bash
chmod +x build/build_linux.sh
./build/build_linux.sh
```

Outputs:
- `dist/netmap95_1.0.0_<arch>.deb` (installs to `/opt/netmap95`, launcher at `/usr/bin/netmap95`, desktop entry & icon)
- `dist/Netmap95-1.0.0-<arch>.AppImage` (created automatically if `appimagetool` is available)

## Troubleshooting

- **Windows Firewall prompt:** On first launch, Windows Defender Firewall may prompt to allow Python / `Netmap95.exe` on Private networks. Allowing Private network access lets local port probes and optional ARP/socket checks run smoothly (the Flask UI server binds strictly to `127.0.0.1`).
- **QtWebEngine on Linux:** If the window is blank or fails to start on Linux, install Qt/Chromium runtime libraries (on Debian/Ubuntu: `sudo apt install libxcb-xinerama0 libnss3 libxkbcommon-x11-0 libegl1`). In containers or older kernels without user namespaces, launch with `QTWEBENGINE_DISABLE_SANDBOX=1 netmap95`.
- **Running without admin/root:** Netmap 95 works fully without Administrator/root rights using OS `ping`, `arp -a` / `ip neigh`, reverse DNS, and TCP `connect_ex`. If `scapy` is installed and you run elevated, Layer-2 ARP discovery runs as an optional accelerator.

## Manual test checklist

- [ ] Launch app: title is **Netmap 95**, mode badge turns green **`live`**, and the Network input auto-fills with your active LAN subnet.
- [ ] **Scan finds my router:** Click **Scan network**; the radar sweep spins, devices pop onto the map, and your default gateway appears at the center with the router icon.
- [ ] **Ping works for online and offline devices:** Select your router and click **Ping** (4 replies logged + sparkline plotted); select an unreachable or sleeping device and click **Ping** (shows timeouts / `no reply`).
- [ ] **Port scan shows open/closed/filtered correctly:** Click **Scan ports** on your router (e.g. `80`/`53`/`443` `open`, unused ports `closed` or `filtered`) and click port chips to read the explanations.
- [ ] **Safety guardrails:** Enter `8.8.8.0/24` or `192.168.0.0/20` and click **Scan network**; verify the log panel displays a clear refusal message.
