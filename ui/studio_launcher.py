"""PWNWARE Studio - desktop window for the pwnware multi-pane debugger.

Starts the local debugger server (ui/visual_debugger.py, which drives the
32-bit MASM engine bin/PWNWARE.exe --api) and shows it in a standalone
Microsoft Edge app window (no tabs, no address bar). Closing the window
stops the server.
"""
import os, sys, shutil, subprocess, tempfile, threading, http.server, time

# Folder that holds bin\PWNWARE.exe and targets\ (next to the Studio exe)
if getattr(sys, "frozen", False):
    ROOT = os.path.dirname(os.path.abspath(sys.executable))
else:
    ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(ROOT)
sys.path.insert(0, os.path.join(ROOT, "ui"))

import visual_debugger as vd  # noqa: E402

vd.ROOT = ROOT
vd.EXE = os.path.join(ROOT, "bin", "PWNWARE.exe")


def fail(msg):
    import ctypes
    ctypes.windll.user32.MessageBoxW(0, msg, "PWNWARE Studio", 0x10)
    sys.exit(1)


def find_edge():
    cands = [
        os.path.expandvars(r"%ProgramFiles(x86)%\Microsoft\Edge\Application\msedge.exe"),
        os.path.expandvars(r"%ProgramFiles%\Microsoft\Edge\Application\msedge.exe"),
        os.path.expandvars(r"%LocalAppData%\Microsoft\Edge\Application\msedge.exe"),
        os.path.expandvars(r"%ProgramFiles%\Google\Chrome\Application\chrome.exe"),
        os.path.expandvars(r"%ProgramFiles(x86)%\Google\Chrome\Application\chrome.exe"),
        os.path.expandvars(r"%LocalAppData%\Google\Chrome\Application\chrome.exe"),
    ]
    for c in cands:
        if os.path.isfile(c):
            return c
    return shutil.which("msedge") or shutil.which("chrome")


def main():
    if not os.path.isfile(vd.EXE):
        fail(f"Engine not found:\n{vd.EXE}\n\nKeep PWNWARE_Studio.exe in the project folder next to bin\\.")

    srv, port = None, vd.PORT
    for cand in range(vd.PORT, vd.PORT + 10):
        try:
            http.server.ThreadingHTTPServer.allow_reuse_address = False
            srv = http.server.ThreadingHTTPServer(("127.0.0.1", cand), vd.Handler)
            port = cand
            break
        except OSError:
            continue
    if srv is None:
        fail("Could not bind local port 8790..8799")
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{port}"

    browser = find_edge()
    if not browser:
        import webbrowser
        webbrowser.open(url)
        while True:
            time.sleep(3600)

    profile = os.path.join(tempfile.gettempdir(), "pwnware_studio_profile")
    proc = subprocess.Popen([
        browser, f"--app={url}", f"--user-data-dir={profile}",
        "--window-size=1600,920", "--no-first-run", "--no-default-browser-check",
        "--disable-features=Translate",
    ])
    proc.wait()  # window closed -> exit
    srv.shutdown()


if __name__ == "__main__":
    main()
