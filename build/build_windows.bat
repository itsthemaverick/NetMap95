@echo off
setlocal enabledelayedexpansion

REM Resolve project root (parent of build\)
cd /d "%~dp0.."

echo [Netmap 95] Checking Python...
where python >nul 2>nul
if errorlevel 1 (
    echo ERROR: Python 3.10+ was not found on PATH. Please install Python and try again.
    exit /b 1
)

if not exist ".venv\Scripts\python.exe" (
    echo [Netmap 95] Creating virtual environment...
    python -m venv .venv
    if errorlevel 1 (
        echo ERROR: Failed to create virtual environment.
        exit /b 1
    )
)

echo [Netmap 95] Installing dependencies and PyInstaller...
".venv\Scripts\python.exe" -m pip install --upgrade pip
if errorlevel 1 exit /b 1
".venv\Scripts\python.exe" -m pip install -r requirements.txt pyinstaller
if errorlevel 1 (
    echo ERROR: Failed to install Python packages.
    exit /b 1
)

echo [Netmap 95] Building executable with PyInstaller...
if exist "dist\Netmap95" rmdir /s /q "dist\Netmap95"
".venv\Scripts\pyinstaller.exe" ^
    --noconfirm ^
    --clean ^
    --noconsole ^
    --onedir ^
    --name Netmap95 ^
    --icon assets\icon.ico ^
    --add-data "gui;gui" ^
    --add-data "assets;assets" ^
    --workpath build_tmp ^
    --distpath dist ^
    app.py
if errorlevel 1 (
    echo ERROR: PyInstaller build failed.
    exit /b 1
)

set "ISCC_BIN="
where ISCC.exe >nul 2>nul
if not errorlevel 1 (
    for /f "delims=" %%I in ('where ISCC.exe') do set "ISCC_BIN=%%I"
)
if not defined ISCC_BIN if exist "%ProgramFiles(x86)%\Inno Setup 6\ISCC.exe" (
    set "ISCC_BIN=%ProgramFiles(x86)%\Inno Setup 6\ISCC.exe"
)
if not defined ISCC_BIN if exist "%ProgramFiles%\Inno Setup 6\ISCC.exe" (
    set "ISCC_BIN=%ProgramFiles%\Inno Setup 6\ISCC.exe"
)

if not defined ISCC_BIN (
    echo ERROR: Inno Setup compiler ^(ISCC.exe^) not found on PATH or in Program Files.
    echo Please install Inno Setup 6 and re-run this script.
    exit /b 1
)

echo [Netmap 95] Compiling Windows installer with Inno Setup...
"%ISCC_BIN%" "build\netmap95.iss"
if errorlevel 1 (
    echo ERROR: Inno Setup compilation failed.
    exit /b 1
)

echo [Netmap 95] Done! Installer created at dist\Netmap95-Setup.exe
endlocal
