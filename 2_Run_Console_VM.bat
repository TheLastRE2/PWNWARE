@echo off
setlocal
title pwnware - 32-Bit MASM Console VM and Debugger
cd /d "%~dp0"
if not exist "bin\PWNWARE.exe" (
    echo [pwnware] Assembling 32-bit MASM engine first...
    call "%~dp03_Build_MASM_Code.bat" || exit /b 1
)
bin\PWNWARE.exe %*
