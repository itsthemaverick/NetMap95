#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${ROOT_DIR}"

APP_NAME="netmap95"
APP_VERSION="1.0.0"

err() {
    echo "ERROR: $*" >&2
}

if ! command -v python3 >/dev/null 2>&1; then
    err "python3 is not installed. Please install Python 3.10+ and python3-venv."
    exit 1
fi

if ! python3 -m venv --help >/dev/null 2>&1; then
    err "python3-venv is missing. Install it (e.g. sudo apt install python3-venv)."
    exit 1
fi

if ! command -v dpkg-deb >/dev/null 2>&1; then
    err "dpkg-deb is not installed. Install dpkg (e.g. sudo apt install dpkg) to build the .deb package."
    exit 1
fi

if [ ! -d ".venv" ]; then
    echo "[Netmap 95] Creating virtual environment..."
    python3 -m venv .venv
fi

echo "[Netmap 95] Installing Python dependencies and PyInstaller..."
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -r requirements.txt pyinstaller

echo "[Netmap 95] Building Linux bundle with PyInstaller..."
rm -rf "dist/${APP_NAME}" build_tmp
.venv/bin/pyinstaller \
    --noconfirm \
    --clean \
    --noconsole \
    --onedir \
    --name "${APP_NAME}" \
    --icon assets/icon.png \
    --add-data "gui:gui" \
    --add-data "assets:assets" \
    --workpath build_tmp \
    --distpath dist \
    app.py

ARCH="$(dpkg --print-architecture 2>/dev/null || echo amd64)"
DEB_STAGE="build_tmp/deb_pkg"
rm -rf "${DEB_STAGE}"
mkdir -p "${DEB_STAGE}/DEBIAN"
mkdir -p "${DEB_STAGE}/opt/${APP_NAME}"
mkdir -p "${DEB_STAGE}/usr/bin"
mkdir -p "${DEB_STAGE}/usr/share/applications"
mkdir -p "${DEB_STAGE}/usr/share/icons/hicolor/256x256/apps"
mkdir -p "${DEB_STAGE}/usr/share/pixmaps"

cp -a "dist/${APP_NAME}/." "${DEB_STAGE}/opt/${APP_NAME}/"
cp "build/netmap95.desktop" "${DEB_STAGE}/usr/share/applications/netmap95.desktop"
cp "assets/icon.png" "${DEB_STAGE}/usr/share/icons/hicolor/256x256/apps/netmap95.png"
cp "assets/icon.png" "${DEB_STAGE}/usr/share/pixmaps/netmap95.png"

cat > "${DEB_STAGE}/usr/bin/netmap95" << 'EOF'
#!/usr/bin/env bash
exec /opt/netmap95/netmap95 "$@"
EOF
chmod 0755 "${DEB_STAGE}/usr/bin/netmap95"

cat > "${DEB_STAGE}/DEBIAN/control" << EOF
Package: ${APP_NAME}
Version: ${APP_VERSION}
Section: net
Priority: optional
Architecture: ${ARCH}
Maintainer: Netmap 95 <support@example.com>
Depends: libxcb-xinerama0, libnss3, libxkbcommon-x11-0
Description: Retro LAN scanner for learning networking and port scanning
 Netmap 95 discovers devices on your local network, renders them as
 retro pixel-art nodes, and provides ping and TCP port scanning lessons.
EOF
chmod 0755 "${DEB_STAGE}/DEBIAN"

DEB_OUT="dist/${APP_NAME}_${APP_VERSION}_${ARCH}.deb"
echo "[Netmap 95] Building Debian package ${DEB_OUT}..."
dpkg-deb --build --root-owner-group "${DEB_STAGE}" "${DEB_OUT}"
echo "[Netmap 95] Built ${DEB_OUT}"

if command -v appimagetool >/dev/null 2>&1; then
    APPDIR="build_tmp/AppDir"
    rm -rf "${APPDIR}"
    mkdir -p "${APPDIR}/usr/bin"
    cp -a "dist/${APP_NAME}/." "${APPDIR}/usr/bin/"
    cp "assets/icon.png" "${APPDIR}/netmap95.png"
    cp "build/netmap95.desktop" "${APPDIR}/netmap95.desktop"
    sed -i 's|^Exec=.*|Exec=netmap95|' "${APPDIR}/netmap95.desktop"

    cat > "${APPDIR}/AppRun" << 'EOF'
#!/usr/bin/env bash
HERE="$(dirname "$(readlink -f "$0")")"
exec "${HERE}/usr/bin/netmap95" "$@"
EOF
    chmod 0755 "${APPDIR}/AppRun"

    APPIMAGE_OUT="dist/Netmap95-${APP_VERSION}-${ARCH}.AppImage"
    echo "[Netmap 95] Building AppImage ${APPIMAGE_OUT}..."
    ARCH="${ARCH}" appimagetool "${APPDIR}" "${APPIMAGE_OUT}"
    echo "[Netmap 95] Built ${APPIMAGE_OUT}"
else
    err "appimagetool not found on PATH; skipping AppImage creation (.deb was built at ${DEB_OUT})."
    err "Install appimagetool from https://github.com/AppImage/appimagetool/releases to also build an AppImage."
fi
