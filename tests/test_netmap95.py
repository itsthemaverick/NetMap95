"""Automated tests for Netmap 95 backend, scanner, Flask API, and QtWebEngine UI."""

from __future__ import annotations

import ipaddress
import json
import socket
import sys
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import netinfo
import scanner
import server as srv


class TestValidationAndNetInfo(unittest.TestCase):
    def test_validate_cidr_accepts_private_subnets(self) -> None:
        self.assertEqual(str(netinfo.validate_cidr("192.168.1.42/24")), "192.168.1.0/24")
        self.assertEqual(str(netinfo.validate_cidr("10.10.0.0/22")), "10.10.0.0/22")
        self.assertEqual(str(netinfo.validate_cidr("172.16.5.0/24")), "172.16.5.0/24")

    def test_validate_cidr_refuses_public_and_large_subnets(self) -> None:
        for bad in ("8.8.8.0/24", "1.1.1.0/24", "127.0.0.0/24", "169.254.1.0/24"):
            with self.assertRaises(ValueError):
                netinfo.validate_cidr(bad)

        for too_big in ("192.168.0.0/21", "10.0.0.0/16", "172.16.0.0/12", "10.0.0.0/8"):
            with self.assertRaises(ValueError):
                netinfo.validate_cidr(too_big)

        with self.assertRaises(ValueError):
            netinfo.validate_cidr("not-a-cidr")

    def test_validate_private_ip(self) -> None:
        self.assertEqual(str(netinfo.validate_private_ip("10.0.0.5")), "10.0.0.5")
        self.assertEqual(str(netinfo.validate_private_ip("172.31.255.1")), "172.31.255.1")
        self.assertEqual(str(netinfo.validate_private_ip("192.168.0.1")), "192.168.0.1")
        for bad in ("8.8.8.8", "127.0.0.1", "169.254.0.1", "invalid"):
            with self.assertRaises(ValueError):
                netinfo.validate_private_ip(bad)

    def test_detect_network_live(self) -> None:
        info = netinfo.detect_network()
        net = netinfo.validate_cidr(info.cidr)
        self.assertGreaterEqual(net.prefixlen, 22)
        self.assertTrue(netinfo.is_private_rfc1918_ip(ipaddress.IPv4Address(info.local_ip)))

    def test_detect_linux_parser(self) -> None:
        def fake_run(cmd: list[str], timeout: float = 3.0) -> str:
            if cmd[:3] == ["ip", "-4", "route"]:
                return (
                    "default via 172.17.0.1 dev docker0 proto static metric 400\n"
                    "default via 192.168.50.1 dev wlan0 proto dhcp src 192.168.50.25 metric 600\n"
                )
            if cmd[:3] == ["ip", "-4", "-o"]:
                return "3: wlan0    inet 192.168.50.25/24 brd 192.168.50.255 scope global wlan0\n"
            if cmd[:3] == ["ip", "-o", "link"]:
                return "3: wlan0: <BROADCAST,MULTICAST,UP> link/ether aa:bb:cc:dd:ee:ff brd ff:ff:ff:ff:ff:ff\n"
            return ""

        with patch.object(netinfo, "_run_cmd", side_effect=fake_run):
            info = netinfo._detect_linux()
        self.assertIsNotNone(info)
        assert info is not None
        self.assertEqual(info.cidr, "192.168.50.0/24")
        self.assertEqual(info.local_ip, "192.168.50.25")
        self.assertEqual(info.gateway_ip, "192.168.50.1")
        self.assertEqual(info.interface, "wlan0")
        self.assertEqual(info.local_mac, "AA:BB:CC:DD:EE:FF")


class TestScanner(unittest.TestCase):
    def test_oui_lookup(self) -> None:
        self.assertNotEqual(scanner.lookup_vendor("A4:2B:B0:11:C3:09"), "")
        self.assertIn("Espressif", scanner.lookup_vendor("24-6f-28-b1-09-ac"))
        self.assertEqual(scanner.lookup_vendor("invalid"), "")

    def test_guess_device_type(self) -> None:
        self.assertEqual(
            scanner.guess_device_type("192.168.1.1", "192.168.1.1", "Dell", "my-pc", {3389}),
            "router",
        )
        self.assertEqual(
            scanner.guess_device_type("192.168.1.40", "192.168.1.1", "HP", "printer", {80, 9100}),
            "printer",
        )
        self.assertEqual(
            scanner.guess_device_type("192.168.1.57", "192.168.1.1", "Espressif", "192.168.1.57", {23, 80}),
            "iot",
        )
        self.assertEqual(
            scanner.guess_device_type("192.168.1.23", "192.168.1.1", "Samsung", "galaxy-s23", set()),
            "phone",
        )
        self.assertEqual(
            scanner.guess_device_type("192.168.1.31", "192.168.1.1", "Samsung", "living-room-tv", {8080}),
            "tv",
        )

    def test_read_arp_table_filters_multicast_and_incomplete(self) -> None:
        sample = (
            "Interface: 192.168.1.10 --- 0x7\n"
            "  192.168.1.1           a4-2b-b0-11-c3-09     dynamic\n"
            "  192.168.1.255         ff-ff-ff-ff-ff-ff     static\n"
            "  224.0.0.251           01-00-5e-00-00-fb     static\n"
            "  192.168.1.50          00-00-00-00-00-00     incomplete\n"
            "  192.168.1.57          24:6f:28:b1:09:ac     REACHABLE\n"
        )

        class FakeProc:
            stdout = sample

        with patch.object(scanner.subprocess, "run", return_value=FakeProc()):
            res = scanner.read_arp_table(ipaddress.IPv4Network("192.168.1.0/24"))

        self.assertEqual(
            res,
            {
                "192.168.1.1": "A4:2B:B0:11:C3:09",
                "192.168.1.57": "24:6F:28:B1:09:AC",
            },
        )

    def test_scan_ports_open_closed_and_filtered(self) -> None:
        info = netinfo.detect_network()
        local_ip = info.local_ip
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.bind((local_ip, 0))
        sock.listen(1)
        open_port = sock.getsockname()[1]

        try:
            results = scanner.scan_ports(local_ip, [open_port])
        finally:
            sock.close()

        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["port"], open_port)
        self.assertEqual(results[0]["state"], "open")

        # Verify closed (ECONNREFUSED) and filtered (ETIMEDOUT) state rules
        import errno

        class FakeSocket:
            def __init__(self, *_args, **_kwargs) -> None:
                pass

            def settimeout(self, _t: float) -> None:
                pass

            def connect_ex(self, addr: tuple[str, int]) -> int:
                return errno.ECONNREFUSED if addr[1] == 22 else errno.ETIMEDOUT

            def close(self) -> None:
                pass

        with patch.object(scanner.socket, "socket", FakeSocket):
            res2 = scanner.scan_ports("192.168.1.10", [22, 23])

        by_port = {r["port"]: r for r in res2}
        self.assertEqual(by_port[22]["state"], "closed")
        self.assertEqual(by_port[23]["state"], "filtered")


class TestFlaskAPI(unittest.TestCase):
    def setUp(self) -> None:
        self.shutdown_event = threading.Event()
        self.app = srv.create_app(shutdown_event=self.shutdown_event)
        self.client = self.app.test_client()

    def test_static_and_health(self) -> None:
        with self.client.get("/") as resp:
            self.assertEqual(resp.status_code, 200)
            self.assertIn(b"Netmap 95", resp.data)
            self.assertIn(b"/assets/fonts/fonts.css", resp.data)

        with self.client.get("/assets/fonts/fonts.css") as font_css:
            self.assertEqual(font_css.status_code, 200)

        health = self.client.get("/api/health")
        self.assertEqual(health.status_code, 200)
        data = health.get_json()
        self.assertTrue(data["ok"])
        netinfo.validate_cidr(data["cidr"])

    def test_scan_refuses_non_private_and_oversized_cidr(self) -> None:
        for bad in ("8.8.8.0/24", "192.168.0.0/20"):
            resp = self.client.get(f"/api/scan?cidr={bad}")
            self.assertEqual(resp.status_code, 200)
            body = resp.get_data(as_text=True)
            self.assertIn("event: scan_error", body)
            self.assertIn("event: done", body)

    def test_scan_streams_devices_sse(self) -> None:
        fake_devs = [
            {
                "ip": "192.168.1.1",
                "host": "router",
                "mac": "A4:2B:B0:11:C3:09",
                "vendor": "TP-Link",
                "type": "router",
                "up": True,
                "me": False,
                "rtt": 2,
            }
        ]
        with patch.object(srv, "scan_network", return_value=iter(fake_devs)):
            resp = self.client.get("/api/scan?cidr=192.168.1.0/24")
            body = resp.get_data(as_text=True)
        self.assertIn("event: device", body)
        self.assertIn('"ip":"192.168.1.1"', body)
        self.assertIn("event: done", body)

    def test_ping_and_ports_endpoints(self) -> None:
        bad_ping = self.client.post("/api/ping", json={"ip": "8.8.8.8", "count": 2})
        self.assertEqual(bad_ping.status_code, 400)

        with patch.object(srv, "ping_sequence", return_value=[2, 3]):
            ok_ping = self.client.post("/api/ping", json={"ip": "192.168.1.1", "count": 2})
            self.assertEqual(ok_ping.status_code, 200)
            self.assertEqual(ok_ping.get_json(), {"results": [2, 3]})

        bad_ports = self.client.post("/api/ports", json={"ip": "8.8.8.8", "ports": [80]})
        self.assertEqual(bad_ports.status_code, 400)

        with patch.object(srv, "scan_ports", return_value=[{"port": 80, "state": "open", "ms": 2}]):
            ok_ports = self.client.post("/api/ports", json={"ip": "192.168.1.1", "ports": [80]})
            self.assertEqual(ok_ports.status_code, 200)
            self.assertEqual(
                ok_ports.get_json(),
                {"results": [{"port": 80, "state": "open", "ms": 2}]},
            )


class TestQtDesktopSmoke(unittest.TestCase):
    def test_qtwebengine_loads_live_ui_without_errors(self) -> None:
        from PyQt5.QtCore import QTimer, Qt
        from PyQt5.QtWebEngineWidgets import QWebEnginePage
        from PyQt5.QtWidgets import QApplication
        from werkzeug.serving import make_server
        import app as desktop_app

        shutdown_event = threading.Event()
        flask_app = srv.create_app(shutdown_event=shutdown_event)
        http_server = make_server("127.0.0.1", 0, flask_app, threaded=True)
        srv_thread = threading.Thread(target=http_server.serve_forever, daemon=True)
        srv_thread.start()

        qt_app = QApplication.instance() or QApplication(["test"])
        js_errors: list[str] = []

        class InspectPage(desktop_app.NetmapPage):
            def javaScriptConsoleMessage(self, level, message, lineNumber, sourceID) -> None:
                if level == QWebEnginePage.ErrorMessageLevel:
                    js_errors.append(f"{lineNumber}: {message}")

        win = desktop_app.NetmapWindow(
            server=http_server, flask_app=flask_app, shutdown_event=shutdown_event
        )
        page = InspectPage(http_server.server_port, win.view)
        win.view.setPage(page)
        from PyQt5.QtCore import QUrl

        win.view.load(QUrl(f"http://127.0.0.1:{http_server.server_port}/"))

        state: dict[str, object] = {}

        def check_dom() -> None:
            page.runJavaScript(
                "({mode: document.querySelector('#mode').textContent, "
                "cidr: document.querySelector('#cidr').value, "
                "notice: document.querySelector('#log').textContent})",
                on_js_done,
            )

        def on_js_done(val: object) -> None:
            state["dom"] = val
            win.close()
            qt_app.quit()

        win.view.loadFinished.connect(lambda _ok: QTimer.singleShot(350, check_dom))
        QTimer.singleShot(8000, qt_app.quit)
        qt_app.exec_()

        shutdown_event.set()
        http_server.shutdown()

        self.assertEqual(js_errors, [])
        dom = state.get("dom")
        self.assertIsInstance(dom, dict)
        assert isinstance(dom, dict)
        self.assertEqual(dom.get("mode"), "live")
        self.assertIn("Only scan networks you own", str(dom.get("notice", "")))
        netinfo.validate_cidr(str(dom.get("cidr", "")))


if __name__ == "__main__":
    unittest.main(verbosity=2)
