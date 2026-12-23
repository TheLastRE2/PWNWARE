# PWNWARE

**PWNWARE-ASM** is a 32-bit MASM + Irvine32 educational stack virtual machine and memory-safety debugger, paired with **pwnware**: a multi-pane x86 CPU & memory debugger with a browser-based web UI. It compiles small C/C++ targets into VM bytecode and steps through them instruction by instruction, showing stack frames, heap chunks, registers, and memory layouts in the style of pwndbg.

Built as a Computer Organization & Assembly Language (COAL) project by **Raza Abbas Shah (2500674 - 3A)**.

## Highlights

- **MASM stack VM engine** — `PWNWARE.asm` plus modular `src\*.inc` files implement the VM, memory model, mini-C compiler, interactive debugger shell, and a JSON bridge.
- **Memory-safety teaching targets** — real C/C++ programs in `targets\` demonstrate stack overflows, heap overflows, and use-after-free, with optional protections toggled at runtime: **NX**, **ASLR**, **CANARY**, and **BOUNDS**.
- **Multi-pane web debugger** — `ui\visual_debugger.py` serves a local UI (default `http://127.0.0.1:8790`, falling back through `8799`) with a 64 KB x86 ISA sandbox, pwndbg-style panes, plain-English step explanations, and scenario loaders.
- **Scenario loaders** — `./demo`, `./bof`, `./bof-nx`, `./bof-stub`, `./heap`, `./uaf`, plus the `re2 1..5` menu inside the console VM.
- **Console VM and CLI modes** — interactive 32-bit MASM console VM, plus `--api`, `--pipe`, and `--run` modes used by the web UI and batch workflows.
- **Windows Studio launcher** — `ui\studio_launcher.py` opens the debugger in a standalone Edge/Chrome app window and can be packaged into `PWNWARE.exe` with PyInstaller.

## Requirements

- **Windows** (the engine is a 32-bit MASM console executable; the provided build/packaging batch files target Windows).
- **Visual Studio / MSBuild** with the **MASM** build customization (project uses platform toolset `v143`, `Win32`).
- **Irvine32** at `C:\Irvine`, or set the `IRVINE` environment variable to its directory.
- **Python 3** to run the web debugger UI.
- **PyInstaller** (installed automatically by `build_studio.bat`) only if you want to rebuild the Studio executable.

Compiled binaries are intentionally not committed to this repository; build them locally.

## Build

### 1. Build the 32-bit MASM engine

From a Windows command prompt in the project root:

```bat
3_Build_MASM_Code.bat
```

On success it prints `Build OK  ->  bin\PWNWARE.exe`. You can also open `PWNWARE.sln` in Visual Studio and build the `Win32` configuration.

### 2. (Optional) Build the PWNWARE Studio launcher

```bat
build_studio.bat
```

This runs PyInstaller against `PWNWARE_Studio.spec`, producing `PWNWARE.exe` in the project root. Keep it next to `bin\`, `targets\`, and `ui\`. PyInstaller cannot cross-build the Windows executable from Linux/WSL.

## Usage

### Web UI (multi-pane debugger)

```bat
1_Run_Visual_Debugger.bat
```

Or directly:

```bat
python -B ui\visual_debugger.py --open
```

The script builds `bin\PWNWARE.exe` automatically if it is missing. The server listens on `127.0.0.1` starting at port `8790` and opens the UI in your default browser when `--open` is passed.

In the UI you can load scenarios such as `./demo`, `./bof`, `./bof-nx`, `./bof-stub`, `./heap`, and `./uaf`, or run the built-in x86 assembly sandbox benchmarks.

### Console VM

```bat
2_Run_Console_VM.bat
```

This builds the engine if needed and starts `bin\PWNWARE.exe` interactively. Use the on-screen menu to toggle protections (NX/ASLR/CANARY/BOUNDS), pick a target, and open the `re2` debugger. Typing `re2` inside the VM opens the multi-pane RE2 debugger, and `re2 1..5` jumps directly to a scenario.

### CLI modes

```text
PWNWARE.exe --pipe <target.c>
PWNWARE.exe --run  <target.c> [vector.bin]
```

- `--pipe <target.c>` reads raw binary input bytes from stdin.
- `--run <target.c> [vector.bin]` reads raw binary input bytes from a file.

`bin\PWNWARE.exe --api` starts the machine-readable JSON pipe backend used by `ui\visual_debugger.py`.

## Repository layout

```text
PWNWARE.asm               Main MASM entry: VM, CLI dispatch, menus, target launch
PWNWARE.sln               Visual Studio solution (Win32)
PWNWARE.vcxproj           MASM/Irvine32 project definition
PWNWARE_Studio.spec       PyInstaller build definition for the Studio launcher
1_Run_Visual_Debugger.bat Launches the web UI (auto-builds the engine if missing)
2_Run_Console_VM.bat      Launches the interactive console VM
3_Build_MASM_Code.bat     Assembles and links bin\PWNWARE.exe
build_studio.bat          Packages the Studio launcher as PWNWARE.exe
src/                      MASM include modules
  constants_and_opcodes.inc
  memory_mmu.inc
  cpu_instructions.inc
  c_compiler.inc
  debugger.inc
  vm_shell.inc
  json_bridge.inc
targets/                  C/C++ teaching targets and pwnware_compat.h
  demo.c
  stack_overflow.c
  heap_overflow.c
  uaf_demo.cpp
  pwnware_compat.h
ui/                       Python web UI and Studio launcher
  visual_debugger.py
  studio_launcher.py
```

## Notes

- The C/C++ files in `targets\` are deliberately vulnerable teaching examples meant to be executed only inside this VM/debugger, not compiled as native code.
- Only run this project on machines and targets you own or are authorized to test.

## License

[MIT](LICENSE) © Raza Abbas Shah (TheLastRE2)
