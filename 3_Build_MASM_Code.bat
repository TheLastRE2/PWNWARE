@echo off
setlocal
cd /d "%~dp0"
if "%IRVINE%"=="" set IRVINE=C:\Irvine
if not exist bin mkdir bin
if not exist obj mkdir obj

ml /nologo /c /coff /Zi /I . /I src /I "%IRVINE%" /Foobj\main.obj /Flobj\main.lst "%~dp0PWNWARE.asm"
if errorlevel 1 goto fail

link /nologo /SUBSYSTEM:CONSOLE /SAFESEH:NO /INCREMENTAL:NO /LIBPATH:"%IRVINE%" obj\main.obj irvine32.lib kernel32.lib user32.lib /OUT:bin\PWNWARE.exe
if errorlevel 1 goto fail

rmdir /s /q obj 2>nul
del /q bin\*.ilk bin\*.pdb 2>nul

echo.
echo Build OK  -^>  bin\PWNWARE.exe
exit /b 0

:fail
rmdir /s /q obj 2>nul
echo.
echo BUILD FAILED
exit /b 1
