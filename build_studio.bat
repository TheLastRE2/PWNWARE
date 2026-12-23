@echo off
REM Rebuild the PWNWARE Studio Windows launcher exe from current sources.
REM Run this on Windows (PyInstaller cannot cross-build a Windows exe from WSL/Linux).
setlocal
cd /d "%~dp0"

python -m PyInstaller --version >nul 2>nul
if errorlevel 1 (
    echo [studio] installing PyInstaller...
    python -m pip install --upgrade pyinstaller || exit /b 1
)

echo [studio] building PWNWARE.exe from ui\studio_launcher.py ...
python -m PyInstaller --noconfirm --clean PWNWARE_Studio.spec || exit /b 1
if not exist "dist\PWNWARE.exe" exit /b 1

copy /y "dist\PWNWARE.exe" "%~dp0PWNWARE.exe" >nul || exit /b 1
echo.
echo [studio] OK -^> %~dp0PWNWARE.exe
echo [studio] Keep PWNWARE.exe in this folder next to bin\, targets\ and ui\
exit /b 0
