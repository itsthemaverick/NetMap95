"""Desktop entry point for Netmap 95 (PyQt5 + QtWebEngine + local Flask server)."""

from __future__ import annotations

import logging
import os
import sys
import threading
from logging.handlers import RotatingFileHandler
from pathlib import Path

from PyQt5.QtCore import QUrl, Qt
from PyQt5.QtGui import QIcon
from PyQt5.QtWebEngineWidgets import QWebEnginePage, QWebEngineView
from PyQt5.QtWidgets import QApplication, QMainWindow
from werkzeug.serving import make_server

from scanner import resource_path
from server import create_app


def get_user_data_dir() -> Path:
    """Return the per-user application data directory for logs and state."""
    if sys.platform == "win32":
        base = Path(os.environ.get("LOCALAPPDATA") or (Path.home() / "AppData" / "Local"))
        return base / "Netmap95"
    xdg = os.environ.get("XDG_DATA_HOME")
    base = Path(xdg) if xdg else (Path.home() / ".local" / "share")
    return base / "netmap95"


def configure_logging() -> Path:
    """Configure rotating file logging inside the user data directory."""
    log_dir = get_user_data_dir() / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    log_file = log_dir / "netmap95.log"

    root = logging.getLogger("netmap95")
    root.setLevel(logging.INFO)
    if not root.handlers:
        fmt = logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s")
        file_handler = RotatingFileHandler(
            log_file, maxBytes=1_000_000, backupCount=3, encoding="utf-8"
        )
        file_handler.setFormatter(fmt)
        root.addHandler(file_handler)

        if sys.stderr is not None:
            stream_handler = logging.StreamHandler()
            stream_handler.setFormatter(fmt)
            root.addHandler(stream_handler)

    return log_file


class NetmapPage(QWebEnginePage):
    """Restrict navigation to the local Netmap 95 server."""

    def __init__(self, allowed_port: int, parent: QWebEngineView) -> None:
        super().__init__(parent)
        self._allowed_port = allowed_port

    def acceptNavigationRequest(
        self, url: QUrl, nav_type: QWebEnginePage.NavigationType, is_main_frame: bool
    ) -> bool:
        if url.host() in ("127.0.0.1", "localhost") and url.port() == self._allowed_port:
            return True
        return False


class NetmapWindow(QMainWindow):
    """Full-size retro desktop window hosting the QtWebEngine view."""

    def __init__(self, server, flask_app, shutdown_event: threading.Event) -> None:
        super().__init__()
        self._server = server
        self._flask_app = flask_app
        self._shutdown_event = shutdown_event

        self.setWindowTitle("Netmap 95")
        icon_file = resource_path(
            "assets/icon.ico" if sys.platform == "win32" else "assets/icon.png"
        )
        if icon_file.is_file():
            self.setWindowIcon(QIcon(str(icon_file)))

        self.view = QWebEngineView(self)
        self.view.setContextMenuPolicy(Qt.NoContextMenu)
        page = NetmapPage(server.server_port, self.view)
        self.view.setPage(page)
        self.view.load(QUrl(f"http://127.0.0.1:{server.server_port}/"))
        self.setCentralWidget(self.view)

    def closeEvent(self, event) -> None:
        """Cancel any active scan and stop the local Flask server cleanly."""
        logging.getLogger("netmap95.app").info("Closing Netmap 95 window")
        self._shutdown_event.set()
        cancel_fn = self._flask_app.config.get("CANCEL_SCANS")
        if callable(cancel_fn):
            cancel_fn()
        # Clear the page to close any open SSE EventSource before shutting down HTTP
        self.view.setUrl(QUrl("about:blank"))
        threading.Thread(target=self._server.shutdown, daemon=True).start()
        super().closeEvent(event)


def main() -> int:
    """Start the local Flask server thread and launch the full-size PyQt5 window."""
    log_file = configure_logging()
    logger = logging.getLogger("netmap95.app")
    logger.info("Starting Netmap 95 (log=%s)", log_file)

    shutdown_event = threading.Event()
    flask_app = create_app(shutdown_event=shutdown_event)
    server = make_server("127.0.0.1", 0, flask_app, threaded=True)
    port = server.server_port
    logger.info("Local server listening on http://127.0.0.1:%d", port)

    server_thread = threading.Thread(
        target=server.serve_forever, name="netmap95-flask", daemon=True
    )
    server_thread.start()

    # Enable crisp HiDPI rendering and avoid Linux GPU sandbox issues when needed
    QApplication.setAttribute(Qt.AA_EnableHighDpiScaling, True)
    QApplication.setAttribute(Qt.AA_UseHighDpiPixmaps, True)

    qt_app = QApplication(sys.argv)
    qt_app.setApplicationName("Netmap 95")
    icon_file = resource_path(
        "assets/icon.ico" if sys.platform == "win32" else "assets/icon.png"
    )
    if icon_file.is_file():
        qt_app.setWindowIcon(QIcon(str(icon_file)))

    win = NetmapWindow(server=server, flask_app=flask_app, shutdown_event=shutdown_event)
    win.showMaximized()

    exit_code = qt_app.exec_()
    shutdown_event.set()
    server.shutdown()
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
