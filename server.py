"""Flask HTTP/SSE backend API for Netmap 95."""

from __future__ import annotations

import json
import logging
import threading
from typing import Any, Iterator

from flask import Flask, Response, jsonify, request, send_from_directory

from netinfo import detect_network, validate_cidr, validate_private_ip
from scanner import COMMON_PORTS, ping_sequence, resource_path, scan_network, scan_ports

logger = logging.getLogger("netmap95.server")


def _sse(event: str, payload: dict[str, Any]) -> str:
    """Format a Server-Sent Events frame."""
    return f"event: {event}\ndata: {json.dumps(payload, separators=(',', ':'))}\n\n"


def create_app(shutdown_event: threading.Event | None = None) -> Flask:
    """Create and configure the Flask application for Netmap 95."""
    gui_dir = resource_path("gui")
    assets_dir = resource_path("assets")
    app = Flask(__name__, static_folder=None)

    app_shutdown = shutdown_event or threading.Event()
    active_lock = threading.Lock()
    active_cancels: set[threading.Event] = set()

    def cancel_all_scans() -> None:
        with active_lock:
            for ev in list(active_cancels):
                ev.set()

    app.config["CANCEL_SCANS"] = cancel_all_scans

    @app.get("/")
    def index() -> Response:
        return send_from_directory(str(gui_dir), "index.html")

    @app.get("/assets/<path:filename>")
    def assets(filename: str) -> Response:
        return send_from_directory(str(assets_dir), filename)

    @app.get("/favicon.ico")
    def favicon() -> Response:
        return send_from_directory(str(assets_dir), "icon.ico")

    @app.get("/api/health")
    def health() -> Response:
        info = detect_network()
        return jsonify({"ok": True, "cidr": info.cidr})

    @app.post("/api/cancel")
    def cancel() -> Response:
        cancel_all_scans()
        return jsonify({"ok": True})

    @app.get("/api/scan")
    def scan() -> Response:
        cidr_param = request.args.get("cidr", "")

        def generate() -> Iterator[str]:
            try:
                network = validate_cidr(cidr_param)
            except ValueError as exc:
                logger.warning("Refused scan CIDR '%s': %s", cidr_param, exc)
                yield _sse("scan_error", {"error": str(exc)})
                yield _sse("done", {"cancelled": False, "error": True})
                return

            cancel_ev = threading.Event()
            # Link per-scan cancel with app-wide shutdown event
            with active_lock:
                active_cancels.add(cancel_ev)

            # Background watcher propagates shutdown_event -> cancel_ev immediately
            stop_watch = threading.Event()

            def _watch_shutdown() -> None:
                while not stop_watch.is_set():
                    if app_shutdown.wait(timeout=0.1):
                        cancel_ev.set()
                        return

            watcher = threading.Thread(target=_watch_shutdown, daemon=True)
            watcher.start()

            try:
                net_info = detect_network()
                for device in scan_network(
                    str(network), net_info=net_info, cancel_event=cancel_ev
                ):
                    if cancel_ev.is_set() or app_shutdown.is_set():
                        break
                    yield _sse("device", device)
                yield _sse("done", {"cancelled": cancel_ev.is_set()})
            except GeneratorExit:
                cancel_ev.set()
                logger.info("SSE client disconnected; scan cancelled")
            except Exception as exc:
                logger.exception("Unexpected error during scan of %s", network)
                yield _sse("scan_error", {"error": f"Scan failed: {exc}"})
                yield _sse("done", {"cancelled": False, "error": True})
            finally:
                cancel_ev.set()
                stop_watch.set()
                with active_lock:
                    active_cancels.discard(cancel_ev)

        return Response(
            generate(),
            mimetype="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "Connection": "keep-alive",
                "X-Accel-Buffering": "no",
            },
        )

    @app.post("/api/ping")
    def ping() -> tuple[Response, int] | Response:
        data = request.get_json(silent=True) or {}
        ip_raw = str(data.get("ip", "")).strip()
        try:
            validate_private_ip(ip_raw)
            count = int(data.get("count", 4))
            if not 1 <= count <= 10:
                raise ValueError("Ping count must be between 1 and 10.")
        except (TypeError, ValueError) as exc:
            return jsonify({"error": str(exc)}), 400

        results = ping_sequence(ip_raw, count=count)
        return jsonify({"results": results})

    @app.post("/api/ports")
    def ports() -> tuple[Response, int] | Response:
        data = request.get_json(silent=True) or {}
        ip_raw = str(data.get("ip", "")).strip()
        raw_ports = data.get("ports")
        try:
            validate_private_ip(ip_raw)
            if raw_ports is None:
                port_list = list(COMMON_PORTS)
            elif isinstance(raw_ports, list):
                port_list = [int(p) for p in raw_ports]
            else:
                raise ValueError("'ports' must be a list of port numbers.")
            results = scan_ports(ip_raw, port_list)
        except (TypeError, ValueError) as exc:
            return jsonify({"error": str(exc)}), 400

        return jsonify({"results": results})

    return app
