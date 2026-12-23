@echo off
setlocal
title pwnware - x86 and Memory Debugger (Web UI)
cd /d "%~dp0"
if not exist "bin\PWNWARE.exe" (
    echo [pwnware] Assembling 32-bit MASM engine first...
    call "%~dp03_Build_MASM_Code.bat" || exit /b 1
)
echo Starting pwnware Multi-Pane x86 and Memory Debugger...
python -B ui\visual_debugger.py --open
