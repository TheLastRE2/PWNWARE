# PWNWARE

![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)
![Platform: Windows / MASM x86](https://img.shields.io/badge/platform-Windows%20%7C%20MASM%20x86-0078D6)
![UI: Python 3](https://img.shields.io/badge/UI-Python%203-3776AB)

<img src="docs/screenshots/re2-bof.png" alt="PWNWARE re2 debugger stepping through a stack overflow scenario until EIP enters admin_shell" width="820">

**PWNWARE** is a **COAL project**, **stack-based VM**, **x86 debugger**, and **assembly learning tool** in one: a 32-bit MASM + Irvine32 educational stack virtual machine and memory-safety debugger, paired with **pwnware**, a multi-pane x86 CPU & memory debugger with a browser-based web UI.

More than a simulator, PWNWARE is an **exploit-learning lab** built around its `re2` mode. It compiles deliberately vulnerable C/C++ teaching targets into VM bytecode, then lets you step them line by line, watch registers and stack frames change, inspect heap chunk headers and aliasing, and toggle real mitigations (**NX**, **ASLR**, **CANARY**, **BOUNDS**) to see exactly what stops each exploit class.

Built as a Computer Organization & Assembly Language (COAL) project by **Raza Abbas Shah (2500674 - 3A)**.

## The lab at a glance

- **`re2` interactive debugger mode** — source-line stepping (`ni`), instruction stepping (`si`), auto-walk (`walk`), breakpoints, watchpoints, reverse stepping, memory dumps, heap visualisation, call-frame walks, and plain-English explanations for each step.
- **Real vulnerable targets, safely sandboxed** — stack return-address overwrite, stack code-in-data (shellcode), heap neighbour overwrite, and use-after-free, all running inside a 64 KB x86 VM rather than on your host CPU.
- **Protection toggles** — turn `nx`, `aslr`, `canary`, and `bounds` on or off at runtime, reload the target, and compare how the same input behaves.
- **Protection Matrix benchmark** — run `matrix` in `re2` to compare exploit outcomes across an 8-configuration protection matrix.
- **Multi-pane web debugger** — `ui\visual_debugger.py` serves a local UI (default `http://127.0.0.1:8790`, falling back through `8799`) with pwndbg-style panes, plain-English step explanations, scenario loaders, and an x86 assembly sandbox.
- **Console VM and CLI modes** — interactive 32-bit MASM console VM, plus `--api`, `--pipe`, and `--run` modes used by the web UI and batch workflows.
- **Windows Studio launcher** — `ui\studio_launcher.py` opens the debugger in a standalone Edge/Chrome app window and can be packaged into `PWNWARE.exe` with PyInstaller.

## Quick start: open the lab

### Web UI (multi-pane debugger)

```bat
1_Run_Visual_Debugger.bat
```

Or directly:

```bat
python -B ui\visual_debugger.py --open
```

The script builds `bin\PWNWARE.exe` automatically if it is missing. The server listens on `127.0.0.1` starting at port `8790` and opens the UI in your default browser when `--open` is passed.

In the terminal pane type `re2` to enter the debugger, then load a target:

```text
pwnware [re2]> ./bof
pwnware [re2 ./bof]> ni
```

### Console VM

```bat
2_Run_Console_VM.bat
```

This builds the engine if needed and starts `bin\PWNWARE.exe` interactively. Use the on-screen menu to toggle protections, pick a target, or enter the `re2` debugger. Typing `re2` opens the debugger on the default stack scenario; `re2 1..5` jumps directly to a scenario:

```text
1 -> targets\demo.c        (safe C tour)
2 -> stack_overflow.c      (A1 stack code-in-data / shellcode)
3 -> stack_overflow.c      (A2 ret2func return-address overwrite)
4 -> heap_overflow.c       (B heap function-pointer overwrite)
5 -> uaf_demo.cpp          (C use-after-free)
```

## `re2` mode: the exploit-learning workflow

The normal `re2` loop is: **load a target -> inspect the baseline -> step to the vulnerable operation -> observe the overwrite -> follow control flow into the privileged routine -> toggle a protection and try again.**

Example session against the stack return-address overwrite target:

```text
pwnware [re2]> ./bof
pwnware [re2 ./bof]> ni
pwnware [re2 ./bof]> ni
pwnware [re2 ./bof]> bt
pwnware [re2 ./bof]> diff
pwnware [re2 ./bof]> set canary on
pwnware [re2 ./bof]> r
```

Useful commands while stepping through a scenario:

| Command | What it does |
| --- | --- |
| `ni` / `si` / `walk` | Step one source line / one VM opcode / auto-step the program |
| `c` | Continue until a breakpoint, watchpoint, fault, or halt |
| `rb` | Reverse step one instruction |
| `b <line\|fn\|0xaddr>`, `info b`, `del <id>` | Set, list, and delete breakpoints |
| `watch <ret\|can\|0xaddr>` | Break when a watched 32-bit word changes |
| `diff` | Show bytes or slots overwritten by the last `gets()` |
| `x <addr\|sp\|bp\|heap>`, `tel` | Hex/ASCII memory dump and pointer telescope |
| `vis` / `heap` | Visualise heap chunks and detect header corruption |
| `bt` | Walk call frames and detect overwritten return addresses |
| `vmmap` / `checksec` | Show region permissions (R/W/X) and protection flags |
| `set <nx\|aslr\|canary\|bounds> on\|off` | Toggle a protection, then `r` to reload |
| `r` / `vm` / `help` | Restart target / return to the VM shell / list commands |

## Scenarios and live captures

All screenshots below are live captures of the running web UI while stepping through a target in `re2` mode.

### `./bof` — stack return-address overwrite (ret2func)

`vuln()` reserves a 16-byte `buf[16]` on the stack and calls `gets(buf)`. A crafted 24-byte input spills past the buffer, overwrites the saved `EBP` with `0x42424242`, and replaces the saved return address with `0x1000` (`admin_shell()`). When `vuln()` executes `LEAVE; RET`, EIP lands directly inside the privileged routine.

![re2 stepping through the stack overflow target until EIP enters admin_shell](docs/screenshots/re2-bof.png)

**Try it:** run `./bof`, step to the overwritten `RET`, inspect the stack with `bt` and `diff`, then enable `canary` or `bounds` and reload with `r`.

### `./bof-nx` — stack code-in-data (shellcode)

`vuln()` receives 24 bytes into a 16-byte stack buffer. The payload writes machine opcodes into `buf` and redirects the return address to `0xEFD0` in the stack region so the injected code can execute. This is the scenario for comparing NX off vs. NX on: with NX enabled the stack is RW- (not executable), so fetching the injected bytes at the stack address raises a permission fault instead of running them.

![re2 stepping through the stack code-in-data target until EIP reaches the injected stack address](docs/screenshots/re2-bof-nx.png)

**Try it:** run `./bof-nx`, step until EIP points at the stack, then use `set nx on`, `r`, and step again to see the NX block.

### `./heap` — heap neighbour overwrite

`main()` allocates `name` (16 bytes at `0x6008`) followed by `*handler` (4 bytes at `0x6020`), and stores `greet` (`0x1000`) into `*handler`. `gets(name)` is given 28 bytes, spilling past `name`, across the adjacent heap chunk header at `0x6018`, and into `*handler`, replacing `greet` with `admin_panel` (`0x100d`). The indirect call `(*handler)()` then enters `admin_panel()`.

![re2 stepping through the heap neighbour overwrite until the indirect call enters admin_panel](docs/screenshots/re2-heap.png)

**Try it:** run `./heap`, call `heap` before and after the long `gets()` to watch `*handler` change from `greet` to `admin_panel`, and note that a stack canary does not cover heap overwrites.

### `./uaf` — use-after-free

`main()` allocates `fn_slot` at `0x6008`, stores `normal_fn` in it, and frees it. A subsequent `malloc` returns the same chunk as `note`. `gets(note)` writes four bytes into the reused chunk, placing `admin_panel` into the slot; the stale `(*fn_slot)()` call then jumps to `admin_panel()` with **zero overflow**.

![re2 stepping through the use-after-free target until the stale function pointer enters admin_panel](docs/screenshots/re2-uaf.png)

**Try it:** run `./uaf`, step past `free(fn_slot)` and the second `malloc`, watch `HEAP ALIASING` report that `note` and stale `fn_slot` both point at `0x6008`, and compare with `./heap` where an overflow is required.

## Protection toggles and lab exercises

Toggle protections from `re2` with `set <nx|aslr|canary|bounds> on|off` followed by `r`, or use the controls in the web UI. `checksec` shows the current state; `vmmap` shows region permissions and ASLR offsets.

| Protection | What it demonstrates |
| --- | --- |
| `bounds` | `gets()` stops at the destination buffer's declared size, preventing overflow writes before they happen |
| `canary` | A canary before the saved `EBP` is checked by `LEAVE`, catching stack return overwrites |
| `nx` | Stack/heap are RW- (no execute); injected stack code cannot run |
| `aslr` | Region bases are randomized, so hardcoded address payloads miss valid memory |

Suggested exercises on your local instance:

1. **Map the overwrite:** on `./bof`, use `diff`, `bt`, and `tel` to find the exact offset from `buf` to the saved `EIP`, then enable `bounds` and observe the write being blocked.
2. **Canary vs. heap:** show that `canary` stops `./bof`, then test whether it affects `./heap` and explain why.
3. **NX comparison:** run `./bof-nx` with `nx off`, then `set nx on` and `r`; identify the fault and the `vmmap` permissions behind it.
4. **Real-world payload constraint:** enable `aslr`, reload a target, and observe why absolute addresses such as `0x1000` no longer land where expected.
5. **Run the matrix:** type `matrix` in `re2` (or use the UI's protection-matrix controls) to compare NX/ASLR/CANARY combinations across the stack and heap scenarios.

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

## CLI modes

```text
PWNWARE.exe --pipe <target.c>
PWNWARE.exe --run  <target.c> [vector.bin]
```

- `--pipe <target.c>` reads raw binary input bytes from stdin.
- `--run <target.c> [vector.bin]` reads raw binary input bytes from a file.
- `--api` starts the machine-readable JSON pipe backend used by `ui\visual_debugger.py`.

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
docs/screenshots/         Live captures of re2 mode used in this README
```

## Notes

- The C/C++ files in `targets\` are deliberately vulnerable teaching examples meant to be executed only inside this VM/debugger, not compiled as native code.
- Only run this project on machines and targets you own or are authorized to test.

## Support the project

If PWNWARE helps you learn x86 assembly, stack VMs, debugging, or exploitation, give the repository a star and share it with classmates or your security study group. Stars and forks help other students searching for a **COAL project**, **stack-based VM**, **debugger**, or **assembly learning tool** find it.

## License

[MIT](LICENSE) © Raza Abbas Shah (TheLastRE2)
