r"""PWNWARE-ASM — 1-to-1 pwndbg ++ Educational x86 CPU & Memory Debugger.
Combines the real 32-bit MASM `bin\PWNWARE.exe --api` C/VM engine with a complete
64 KB x86 ISA execution & teaching engine, ./bof / ./uaf / ./heap / ./demo loaders,
and 1-to-1 pwndbg terminal panes + plain-English educational guides.
"""
import http.server
import json
import os
import re
import struct
import subprocess
import sys
import threading

if getattr(sys, "frozen", False):
    ROOT = os.path.dirname(os.path.abspath(sys.executable))
else:
    ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXE = os.path.join(ROOT, "bin", "PWNWARE.exe")
PORT = 8790

# Scenario table supporting ./bof, ./uaf, ./heap, ./demo, ./bof-nx AND re2 1..5
SCENARIOS = {
    "./demo":     ("0", r"targets\demo.c", "./demo", "Safe C Tour (demo.c): local stack variables, while-loop countdown, square(7) CALL/RET, and malloc(8) store/load."),
    "./bof-nx":   ("1", r"targets\stack_overflow.c", "./bof-nx", "Stack Code-in-Data Teaching (./bof-nx): vuln() has 16B buf[16]; 24B input writes machine opcodes into buf and redirects RET to 0xEFD0 (STACK) — toggle NX to compare!"),
    "./bof-stub": ("1", r"targets\stack_overflow.c", "./bof-stub", "Stack Code-in-Data Teaching (./bof-stub): vuln() has 16B buf[16]; 24B input writes machine opcodes into buf and redirects RET to 0xEFD0 (STACK)."),
    "./bof":      ("2", r"targets\stack_overflow.c", "./bof", "Stack Buffer Boundary Teaching (./bof): vuln() reserves 16B buf[16] on the STACK; 24B input spills +9B past buf to overwrite saved RET with admin_shell() (0x1000)."),
    "./heap":     ("3", r"targets\heap_overflow.c", "./heap", "Heap Neighbor Boundary Teaching (./heap): name (16B @ 0x6008) sits right before function pointer handler (@ 0x6020); 28B input spills across the heap into *handler."),
    "./uaf":      ("4", r"targets\uaf_demo.cpp", "./uaf", "Use-After-Free Teaching (./uaf): fn_slot (@ 0x6008) is freed, note (@ 0x6008) reuses that freed chunk, gets(note) writes a pointer, and stale (*fn_slot)() calls it!"),
}
SCENARIO_ALIASES = {
    "1": "./demo", "demo": "./demo",
    "2": "./bof-nx", "shellcode": "./bof-nx", "./shellcode": "./bof-nx",
    "3": "./bof", "bof": "./bof", "./stack": "./bof", "./ret2win": "./bof",
    "4": "./heap", "heap": "./heap", "./hof": "./heap",
    "5": "./uaf", "uaf": "./uaf",
}

ASM_BENCHMARKS = {
    "./fact": (
        "5! Factorial Loop (./fact)",
        "; Computes 5! = 120 in EAX using IMUL + LOOP\n"
        "mov eax, 1\n"
        "mov ecx, 5\n"
        "fact_loop:\n"
        "imul eax, ecx\n"
        "loop fact_loop\n"
        "push eax\n"
        "hlt\n",
    ),
    "./fib": (
        "Fibonacci Sequence (./fib)",
        "; Computes 7th Fibonacci number (13) in EAX\n"
        "mov eax, 0\n"
        "mov ebx, 1\n"
        "mov ecx, 7\n"
        "fib_loop:\n"
        "mov edx, eax\n"
        "add eax, ebx\n"
        "mov ebx, edx\n"
        "loop fib_loop\n"
        "push eax\n"
        "hlt\n",
    ),
    "./endian": (
        "Endianness & Sub-Register Lab (./endian)",
        "; Demonstrates BSWAP, AH/AL lanes, MOVZX & Stack\n"
        "mov eax, 0x12345678\n"
        "bswap eax\n"
        "movzx ebx, ax\n"
        "shr eax, 16\n"
        "push ebx\n"
        "pop ecx\n"
        "hlt\n",
    ),
}

RE2_LINE_GUIDES = {
    ("demo.c", 3): "Entered square(x): pushed caller frame and created stack space to compute x * x.",
    ("demo.c", 4): "Computed x * x (7 * 7 = 49) inside the ALU and placed return value 49 in EAX / vRV.",
    ("demo.c", 5): "Returned from square(7) back to main() carrying 49.",
    ("demo.c", 7): "Entered main(): saved caller EBP and allocated stack frame for local variables a, b, sum, i, sq, and p.",
    ("demo.c", 8): "Stored 10 into local variable 'a' inside main's STACK frame.",
    ("demo.c", 9): "Stored 20 into local variable 'b' inside main's STACK frame.",
    ("demo.c", 10): "Read a (10) and b (20) from STACK, added them (30), and stored 30 in local variable 'sum'.",
    ("demo.c", 11): "Printed '10 + 20 = 30' from sum.",
    ("demo.c", 13): "Initialized loop counter 'i' = 5 on the STACK.",
    ("demo.c", 14): "Printed countdown header string.",
    ("demo.c", 15): "Evaluated while (i > 0): continues loop while i > 0, exits past line 18 once i == 0.",
    ("demo.c", 16): "Printed current loop counter i.",
    ("demo.c", 17): "Decremented i by 1 on the STACK and jumped back to test while (i > 0).",
    ("demo.c", 19): "Loop completed (i == 0) — printed newline.",
    ("demo.c", 21): "Called square(7): pushed argument 7 + return address onto STACK, ran square(), and stored 49 in 'sq'.",
    ("demo.c", 22): "Printed 'square(7) via CALL = 49'.",
    ("demo.c", 24): "malloc(8) carved an 8B HEAP chunk at 0x6008 (header at 0x6000) and saved pointer 0x6008 in 'p'.",
    ("demo.c", 25): "Dereferenced pointer p (0x6008) and wrote 1234 (0x4d2) into HEAP[0x6008].",
    ("demo.c", 26): "Read *p (1234) back from HEAP[0x6008] and printed it.",
    ("demo.c", 28): "Checked (3 < 4) -> true, taking the if-branch on line 29.",
    ("demo.c", 29): "Printed '(3 < 4) ? : yes'.",
    ("demo.c", 33): "Restored stack frame and returned 0 from main() — safe execution complete.",

    ("stack_overflow.c", 3): "Entered admin_shell() (0x1000) — control flow arrived here via the overwritten return address!",
    ("stack_overflow.c", 4): "Printed privileged admin_shell() banner.",
    ("stack_overflow.c", 5): "Executed priv_op() inside admin_shell(), confirming control-flow redirection.",
    ("stack_overflow.c", 8): "Entered vuln(): saved caller EBP, pushed Stack Canary (if ON), and reserved 16B on STACK for buf[16].",
    ("stack_overflow.c", 10): "Printed prompt — look at STACK: buf[16] sits directly above saved EBP and saved RET!",
    ("stack_overflow.c", 11): "gets(buf) copied 24 bytes into 16B buf without bounds checking — spilling +9B over saved EBP and saved RET!",
    ("stack_overflow.c", 12): "Printed 'Hello, ...' — execution has NOT jumped yet because RET only runs when vuln() exits on line 13!",
    ("stack_overflow.c", 13): "Leaving vuln(): LEAVE checks Stack Canary (if ON), then RET pops the overwritten return slot into EIP!",
    ("stack_overflow.c", 15): "Entered main(): initialized main's stack frame.",
    ("stack_overflow.c", 16): "main() called vuln(): pushed return address 0x103a onto STACK and jumped to vuln() (0x100e).",
    ("stack_overflow.c", 17): "vuln() returned cleanly to main().",
    ("stack_overflow.c", 18): "main() returned 0 cleanly.",

    ("heap_overflow.c", 3): "Entered safe greet() function via intact *handler pointer.",
    ("heap_overflow.c", 7): "Entered admin_panel()! Spilling past heap chunk 'name' overwrote adjacent chunk '*handler' (Stack Canary cannot detect heap overwrites).",
    ("heap_overflow.c", 9): "Executed priv_op() inside admin_panel().",
    ("heap_overflow.c", 12): "Entered main(): set up stack frame for heap pointers 'name' and 'handler'.",
    ("heap_overflow.c", 13): "malloc(16) allocated Heap Chunk #0 for 'name' at 0x6008 (header @ 0x6000).",
    ("heap_overflow.c", 14): "malloc(4) allocated Heap Chunk #1 for 'handler' at 0x6020 — right next door to 'name' in HEAP!",
    ("heap_overflow.c", 15): "Wrote address of greet() (0x1000) into *handler at HEAP[0x6020].",
    ("heap_overflow.c", 17): "Printed username prompt — observe Chunk #0 (0x6008) and Chunk #1 (0x6020) adjacent in HEAP!",
    ("heap_overflow.c", 18): "gets(name) wrote 28 bytes from 0x6008, crossing Chunk #1's header (0x6018) to overwrite *handler (0x6020) with admin_panel()!",
    ("heap_overflow.c", 20): "Indirect call (*handler)(): CPU fetched the pointer at HEAP[0x6020] and jumped to it!",

    ("uaf_demo.cpp", 3): "Entered normal_fn() via intact function pointer.",
    ("uaf_demo.cpp", 7): "Entered admin_panel() via Use-After-Free! 'note' reused freed fn_slot (0x6008), letting gets(note) replace *fn_slot with zero overflow!",
    ("uaf_demo.cpp", 9): "Executed priv_op() inside admin_panel().",
    ("uaf_demo.cpp", 12): "Entered main(): set up stack frame for 'fn_slot' and 'note'.",
    ("uaf_demo.cpp", 13): "malloc(16) allocated HEAP chunk 0x6008 for function pointer 'fn_slot'.",
    ("uaf_demo.cpp", 14): "Initialized *fn_slot (HEAP[0x6008]) to normal_fn() (0x1000).",
    ("uaf_demo.cpp", 15): "free(fn_slot) marked HEAP[0x6008] FREED — Defect: pointer 'fn_slot' was NOT set to NULL (dangling pointer)!",
    ("uaf_demo.cpp", 17): "malloc(16) for 'note' reused the freed 16B chunk at 0x6008 — now 'note' and stale 'fn_slot' alias the SAME address!",
    ("uaf_demo.cpp", 18): "Printed prompt — watch HEAP[0x6008] as gets(note) writes into the reused block!",
    ("uaf_demo.cpp", 19): "gets(note) wrote 4 bytes into 0x6008, placing admin_panel()'s address inside the reused slot with 0 overflow!",
    ("uaf_demo.cpp", 21): "Dereferenced dangling pointer (*fn_slot)(): CPU jumped to the address now stored at 0x6008 (admin_panel)!",
}


def u32(v):
    return v & 0xFFFFFFFF

def s32(v):
    v &= 0xFFFFFFFF
    return v - 0x100000000 if v & 0x80000000 else v

def parity8(v):
    b = v & 0xFF
    return 1 if (bin(b).count("1") % 2 == 0) else 0


class X86SandboxCPU:
    """Full 64 KB 32-bit x86 interactive CPU so users can execute ANY x86 assembly instruction."""
    REG32 = ("eax", "ebx", "ecx", "edx", "esi", "edi", "esp", "ebp", "eip")
    ALIAS64 = {"rax": "eax", "rbx": "ebx", "rcx": "ecx", "rdx": "edx",
               "rsi": "esi", "rdi": "edi", "rsp": "esp", "rbp": "ebp", "rip": "eip"}
    REG16 = {"ax": "eax", "bx": "ebx", "cx": "ecx", "dx": "edx",
             "si": "esi", "di": "edi", "sp": "esp", "bp": "ebp"}
    REG8L = {"al": "eax", "bl": "ebx", "cl": "ecx", "dl": "edx", "sil": "esi", "dil": "edi"}
    REG8H = {"ah": "eax", "bh": "ebx", "ch": "ecx", "dh": "edx"}

    def __init__(self):
        self.reset()

    def reset(self):
        self.mem = bytearray(0x10000)
        self.regs = {r: 0 for r in self.REG32}
        self.regs["eip"] = 0x1000
        self.regs["esp"] = 0xEFF0
        self.regs["ebp"] = 0xEFF0
        self.flags = {"cf": 0, "pf": 1, "af": 0, "zf": 0, "sf": 0, "if": 1, "df": 0, "of": 0}
        self.prev_regs = dict(self.regs)
        self.prev_flags = dict(self.flags)
        self.steps = 0
        self.write_cursor = 0x1000
        self.heap_next = 0x6000
        self.chunks = []  # {"hdr": 0x6000, "ptr": 0x6008, "size": 16, "status": "ALLOCATED"}
        self.code_log = []  # {"addr": int, "bytes": str, "asm": str}
        self.labels = {}    # label_lower -> addr
        self.prog_map = {}  # addr -> (asm_line, byte_len)
        self.halted = False
        self.cycles = 0
        self.mix = {"alu": 0, "mem": 0, "stack": 0, "branch": 0, "heap": 0}
        self.peak_stack = 0
        self.history = []
        self.nx = 0
        self.aslr = 0
        self.canary = 0
        self.bounds = 0
        self.last_ran_addr = None

    def snapshot_push(self):
        if len(self.history) >= 24:
            self.history.pop(0)
        self.history.append((
            bytes(self.mem), dict(self.regs), dict(self.flags),
            self.steps, self.write_cursor, self.heap_next,
            [dict(c) for c in self.chunks], [dict(c) for c in self.code_log], self.last_ran_addr
        ))

    def step_back(self):
        if not self.history:
            return False
        self.prev_regs = dict(self.regs)
        self.prev_flags = dict(self.flags)
        (m, r, fl, st, wc, hn, ch, cl, lra) = self.history.pop()
        self.mem[:] = m
        self.regs = r
        self.flags = fl
        self.steps = st
        self.write_cursor = wc
        self.heap_next = hn
        self.chunks = ch
        self.code_log = cl
        self.last_ran_addr = lra
        return True

    def eflags_int(self):
        f = self.flags
        return (0x0002
                | (f["cf"] << 0) | (f["pf"] << 2) | (f["af"] << 4)
                | (f["zf"] << 6) | (f["sf"] << 7) | (f["if"] << 9)
                | (f["df"] << 10) | (f["of"] << 11))

    def is_reg(self, tok):
        t = tok.lower()
        return t in self.REG32 or t in self.ALIAS64 or t in self.REG16 or t in self.REG8L or t in self.REG8H

    def get_reg(self, tok):
        t = tok.lower()
        if t in self.ALIAS64:
            t = self.ALIAS64[t]
        if t in self.REG32:
            return self.regs[t], 32, t.upper()
        if t in self.REG16:
            base = self.REG16[t]
            return self.regs[base] & 0xFFFF, 16, t.upper()
        if t in self.REG8L:
            base = self.REG8L[t]
            return self.regs[base] & 0xFF, 8, t.upper()
        if t in self.REG8H:
            base = self.REG8H[t]
            return (self.regs[base] >> 8) & 0xFF, 8, t.upper()
        raise ValueError(f"Unknown register '{tok}'")

    def set_reg(self, tok, val):
        t = tok.lower()
        if t in self.ALIAS64:
            t = self.ALIAS64[t]
        if t in self.REG32:
            self.regs[t] = u32(val)
            return t.upper()
        if t in self.REG16:
            base = self.REG16[t]
            self.regs[base] = (self.regs[base] & 0xFFFF0000) | (val & 0xFFFF)
            return t.upper()
        if t in self.REG8L:
            base = self.REG8L[t]
            self.regs[base] = (self.regs[base] & 0xFFFFFF00) | (val & 0xFF)
            return t.upper()
        if t in self.REG8H:
            base = self.REG8H[t]
            self.regs[base] = (self.regs[base] & 0xFFFF00FF) | ((val & 0xFF) << 8)
            return t.upper()
        raise ValueError(f"Unknown register '{tok}'")

    def read_mem(self, addr, bits=32):
        n = bits // 8
        if addr < 0 or addr + n > 0x10000:
            raise ValueError(f"Memory read out of 64 KB range at 0x{addr:04X}")
        b = self.mem[addr:addr + n]
        if n == 1:
            return b[0]
        if n == 2:
            return struct.unpack("<H", b)[0]
        return struct.unpack("<I", b)[0]

    def write_mem(self, addr, val, bits=32):
        n = bits // 8
        if addr < 0 or addr + n > 0x10000:
            raise ValueError(f"Memory write out of 64 KB range at 0x{addr:04X}")
        if 0x1000 <= addr < 0x1800:
            raise ValueError(f"MMU Protection Fault: CODE segment (0x{addr:04X}) is read-only (R-X)")
        if n == 1:
            self.mem[addr] = val & 0xFF
        elif n == 2:
            self.mem[addr:addr + 2] = struct.pack("<H", val & 0xFFFF)
        else:
            self.mem[addr:addr + 4] = struct.pack("<I", u32(val))

    def parse_imm(self, expr):
        s = expr.strip()
        if s.lower() in self.labels:
            return self.labels[s.lower()]
        if len(s) >= 3 and s[0] == "'" and s[-1] == "'":
            return ord(s[1])
        if s.lower().endswith("h") and len(s) > 1 and all(c in "0123456789abcdefABCDEF" for c in s[:-1]):
            return int(s[:-1], 16)
        return int(s, 0)

    def eval_addr_expr(self, inner):
        """Evaluates [eax + ecx*4 - 0x8] style effective address expressions."""
        expr = inner.strip()
        # Tokenize + and - terms
        tokens = re.findall(r'[+-]?[^+-]+', expr)
        total = 0
        for raw_t in tokens:
            t = raw_t.strip()
            sign = -1 if t.startswith("-") else 1
            if t[0] in "+-":
                t = t[1:].strip()
            if "*" in t:
                a, b = [p.strip() for p in t.split("*", 1)]
                if self.is_reg(a):
                    rv, _, _ = self.get_reg(a)
                    total += sign * rv * self.parse_imm(b)
                else:
                    rv, _, _ = self.get_reg(b)
                    total += sign * self.parse_imm(a) * rv
            elif self.is_reg(t):
                rv, _, _ = self.get_reg(t)
                total += sign * rv
            else:
                total += sign * self.parse_imm(t)
        return total & 0xFFFF

    def parse_operand(self, op_str, default_bits=32):
        s = op_str.strip()
        bits = default_bits
        m_ptr = re.match(r'^(byte|word|dword)\s+(?:ptr\s+)?(.*)$', s, re.I)
        if m_ptr:
            sz_kw = m_ptr.group(1).lower()
            bits = {"byte": 8, "word": 16, "dword": 32}[sz_kw]
            s = m_ptr.group(2).strip()
        if s.startswith("[") and s.endswith("]"):
            addr = self.eval_addr_expr(s[1:-1])
            return ("mem", addr, bits, f"[0x{addr:04X}]")
        if self.is_reg(s):
            val, rbits, rname = self.get_reg(s)
            return ("reg", s, rbits, rname)
        val = self.parse_imm(s)
        return ("imm", val, bits, str(val))

    def read_op(self, parsed):
        kind, ref, bits, _ = parsed
        if kind == "reg":
            v, _, _ = self.get_reg(ref)
            return v
        if kind == "mem":
            return self.read_mem(ref, bits)
        return ref & ((1 << bits) - 1)

    def write_op(self, parsed, val):
        kind, ref, bits, _ = parsed
        if kind == "reg":
            self.set_reg(ref, val)
        elif kind == "mem":
            self.write_mem(ref, val, bits)
        else:
            raise ValueError("Destination operand cannot be an immediate constant")

    def update_flags_arith(self, a, b, res_unmasked, bits=32, is_sub=False):
        mask = (1 << bits) - 1
        sign_bit = 1 << (bits - 1)
        r = res_unmasked & mask
        self.flags["zf"] = 1 if r == 0 else 0
        self.flags["sf"] = 1 if (r & sign_bit) else 0
        self.flags["pf"] = parity8(r)
        if is_sub:
            self.flags["cf"] = 1 if (a & mask) < (b & mask) else 0
            self.flags["of"] = 1 if (((a ^ b) & (a ^ r)) & sign_bit) else 0
            self.flags["af"] = 1 if ((a & 0xF) < (b & 0xF)) else 0
        else:
            self.flags["cf"] = 1 if res_unmasked > mask else 0
            self.flags["of"] = 1 if ((~(a ^ b) & (a ^ r)) & sign_bit) else 0
            self.flags["af"] = 1 if (((a & 0xF) + (b & 0xF)) > 0xF) else 0

    def update_flags_logic(self, res, bits=32):
        mask = (1 << bits) - 1
        sign_bit = 1 << (bits - 1)
        r = res & mask
        self.flags["cf"] = 0
        self.flags["of"] = 0
        self.flags["zf"] = 1 if r == 0 else 0
        self.flags["sf"] = 1 if (r & sign_bit) else 0
        self.flags["pf"] = parity8(r)

    def cond_true(self, cc):
        f = self.flags
        c = cc.lower()
        table = {
            "e": f["zf"] == 1, "z": f["zf"] == 1,
            "ne": f["zf"] == 0, "nz": f["zf"] == 0,
            "b": f["cf"] == 1, "c": f["cf"] == 1, "nae": f["cf"] == 1,
            "ae": f["cf"] == 0, "nb": f["cf"] == 0, "nc": f["cf"] == 0,
            "be": f["cf"] == 1 or f["zf"] == 1, "na": f["cf"] == 1 or f["zf"] == 1,
            "a": f["cf"] == 0 and f["zf"] == 0, "nbe": f["cf"] == 0 and f["zf"] == 0,
            "s": f["sf"] == 1, "ns": f["sf"] == 0,
            "o": f["of"] == 1, "no": f["of"] == 0,
            "p": f["pf"] == 1, "pe": f["pf"] == 1, "np": f["pf"] == 0, "po": f["pf"] == 0,
            "l": f["sf"] != f["of"], "nge": f["sf"] != f["of"],
            "ge": f["sf"] == f["of"], "nl": f["sf"] == f["of"],
            "le": f["zf"] == 1 or (f["sf"] != f["of"]), "ng": f["zf"] == 1 or (f["sf"] != f["of"]),
            "g": f["zf"] == 0 and (f["sf"] == f["of"]), "nle": f["zf"] == 0 and (f["sf"] == f["of"]),
        }
        if c not in table:
            raise ValueError(f"Unknown condition code '{cc}'")
        return table[c]

    def push32(self, val):
        nsp = (self.regs["esp"] - 4) & 0xFFFF
        self.write_mem(nsp, val, 32)
        self.regs["esp"] = nsp

    def pop32(self):
        sp = self.regs["esp"]
        val = self.read_mem(sp, 32)
        self.regs["esp"] = (sp + 4) & 0xFFFF
        return val

    def encode_preview_bytes(self, mnem, ops_raw):
        """Produces compact realistic x86 machine bytes to store in CODE[0x1000+]."""
        m = mnem.lower()
        reg_idx = {"eax": 0, "ecx": 1, "edx": 2, "ebx": 3, "esp": 4, "ebp": 5, "esi": 6, "edi": 7}
        if m == "nop":
            return bytes([0x90])
        if m in ("ret", "retn"):
            return bytes([0xC3])
        if m == "leave":
            return bytes([0xC9])
        if m in ("hlt", "halt"):
            return bytes([0xF4])
        if m in ("pushad", "pusha"):
            return bytes([0x60])
        if m in ("popad", "popa"):
            return bytes([0x61])
        if m == "cdq":
            return bytes([0x99])
        if m == "clc":
            return bytes([0xF8])
        if m == "stc":
            return bytes([0xF9])
        if len(ops_raw) == 2 and m == "mov":
            r = ops_raw[0].strip().lower()
            if r in reg_idx:
                try:
                    imm = self.parse_imm(ops_raw[1])
                    return bytes([0xB8 + reg_idx[r]]) + struct.pack("<I", u32(imm))
                except Exception:
                    pass
        if len(ops_raw) == 1 and m == "push":
            r = ops_raw[0].strip().lower()
            if r in reg_idx:
                return bytes([0x50 + reg_idx[r]])
            try:
                imm = self.parse_imm(ops_raw[0])
                if -128 <= imm <= 127:
                    return bytes([0x6A, imm & 0xFF])
                return bytes([0x68]) + struct.pack("<I", u32(imm))
            except Exception:
                pass
        if len(ops_raw) == 1 and m == "pop":
            r = ops_raw[0].strip().lower()
            if r in reg_idx:
                return bytes([0x58 + reg_idx[r]])
        if len(ops_raw) == 1 and m == "inc":
            r = ops_raw[0].strip().lower()
            if r in reg_idx:
                return bytes([0x40 + reg_idx[r]])
        if len(ops_raw) == 1 and m == "dec":
            r = ops_raw[0].strip().lower()
            if r in reg_idx:
                return bytes([0x48 + reg_idx[r]])
        # Generic deterministic 3-byte opcode hash for arbitrary x86 forms
        h = sum(ord(c) for c in (m + "".join(ops_raw))) & 0xFF
        return bytes([0x89 if m == "mov" else 0x01 if m == "add" else 0x29 if m == "sub" else 0x0F, 0xC0 | (h & 0x3F)])

    def split_operands(self, arg_str):
        if not arg_str.strip():
            return []
        out, cur, depth = [], [], 0
        for ch in arg_str:
            if ch == "[":
                depth += 1
            elif ch == "]":
                depth = max(0, depth - 1)
            if ch == "," and depth == 0:
                out.append("".join(cur).strip())
                cur = []
            else:
                cur.append(ch)
        if cur:
            out.append("".join(cur).strip())
        return [x for x in out if x]

    def execute_instruction(self, raw_line, fixed_addr=None, fixed_len=None):
        line = raw_line.strip()
        if fixed_addr is None and ";" in line and not ("'" in line):
            parts = [p.strip() for p in line.split(";") if p.strip()]
            if len(parts) > 1:
                guide = ""
                for p in parts:
                    guide = self.execute_instruction(p)
                return guide

        if fixed_addr is None and line.endswith(":"):
            lbl = line[:-1].strip().lower()
            self.labels[lbl] = self.write_cursor
            return f"Defined label '{lbl}' at CODE address 0x{self.write_cursor:04X}."

        self.snapshot_push()
        self.prev_regs = dict(self.regs)
        self.prev_flags = dict(self.flags)

        m_head = re.match(r'^([a-zA-Z][a-zA-Z0-9_]*)\s*(.*)$', line)
        if not m_head:
            self.history.pop()
            raise ValueError(f"Invalid assembly syntax: '{line}'")
        mnem = m_head.group(1).lower()
        rest = m_head.group(2).strip()
        ops_raw = self.split_operands(rest)

        # Convenience heap/mem intrinsics (malloc, free, store, load)
        if mnem == "malloc":
            sz = self.parse_imm(ops_raw[0]) if ops_raw else self.pop32()
            sz_aligned = max(4, (sz + 3) & ~3)
            # Reuse freed chunk first (First-Fit!)
            reused = None
            for ch in self.chunks:
                if ch["status"] == "FREED" and ch["size"] >= sz_aligned:
                    ch["status"] = "ALLOCATED"
                    reused = ch
                    break
            if reused:
                uptr, hdr = reused["ptr"], reused["hdr"]
            else:
                hdr = self.heap_next
                uptr = hdr + 8
                self.write_mem(hdr, sz_aligned, 32)
                self.write_mem(hdr + 4, 0x414C4F43, 32)
                self.heap_next += 8 + sz_aligned
                self.chunks.append({"hdr": hdr, "ptr": uptr, "size": sz_aligned, "status": "ALLOCATED"})
            self.regs["eax"] = uptr
            self.push32(uptr)
            enc = bytes([0xE8, sz_aligned & 0xFF, 0, 0, 0])
            self._record_code(enc, f"malloc {sz_aligned}")
            return f"Allocated {sz_aligned}B on HEAP (8B header @ 0x{hdr:04X}, usable ptr @ 0x{uptr:04X}), stored 0x{uptr:04X} in EAX and pushed onto STACK."

        if mnem == "free":
            ptr = self.parse_imm(ops_raw[0]) if ops_raw else self.pop32()
            found = next((c for c in self.chunks if c["ptr"] == ptr), None)
            if not found:
                self.history.pop()
                raise ValueError(f"Invalid heap pointer 0x{ptr:04X}")
            found["status"] = "FREED"
            self._record_code(bytes([0xE8, 0xFF, 0, 0, 0]), f"free 0x{ptr:04X}")
            return f"Marked HEAP chunk at 0x{ptr:04X} as FREED (next malloc of <= {found['size']}B will reuse 0x{ptr:04X})."

        if mnem == "store":
            if len(ops_raw) == 2:
                addr = self.parse_imm(ops_raw[0])
                val = self.parse_imm(ops_raw[1])
            else:
                addr = self.pop32()
                val = self.pop32()
            self.write_mem(addr, val, 32)
            self._record_code(bytes([0xC7, 0x05]) + struct.pack("<H", addr & 0xFFFF), f"mov dword [0x{addr:04X}], {val}")
            return f"Wrote 32-bit value {s32(val)} (0x{u32(val):08X}) into memory address 0x{addr:04X}."

        if mnem == "load":
            addr = self.parse_imm(ops_raw[0]) if ops_raw else self.pop32()
            val = self.read_mem(addr, 32)
            self.regs["eax"] = val
            self.push32(val)
            self._record_code(bytes([0xA1]) + struct.pack("<H", addr & 0xFFFF), f"mov eax, [0x{addr:04X}]")
            return f"Read 32-bit value {s32(val)} (0x{u32(val):08X}) from memory[0x{addr:04X}] into EAX and pushed onto STACK."

        # Standard x86 ISA execution
        enc = self.encode_preview_bytes(mnem, ops_raw)
        ip_Moved = False
        guide = ""

        if mnem == "nop":
            guide = "Executed NOP (No Operation): CPU advanced EIP by 1 byte with no register or flag changes."
        elif mnem in ("hlt", "halt"):
            self.halted = True
            guide = f"Executed HLT: halted instruction stream with EAX = {s32(self.regs['eax'])} (0x{self.regs['eax']:08X})."
        elif mnem in ("clc", "stc", "cmc", "cld", "std"):
            if mnem == "clc": self.flags["cf"] = 0; guide = "Cleared Carry Flag (CF = 0)."
            elif mnem == "stc": self.flags["cf"] = 1; guide = "Set Carry Flag (CF = 1)."
            elif mnem == "cmc": self.flags["cf"] ^= 1; guide = f"Toggled Carry Flag (CF = {self.flags['cf']})."
            elif mnem == "cld": self.flags["df"] = 0; guide = "Cleared Direction Flag (DF = 0 — string ops move forward)."
            elif mnem == "std": self.flags["df"] = 1; guide = "Set Direction Flag (DF = 1 — string ops move backward)."
        elif mnem == "cdq":
            self.regs["edx"] = 0xFFFFFFFF if (self.regs["eax"] & 0x80000000) else 0
            guide = f"Sign-extended EAX ({s32(self.regs['eax'])}) into EDX:EAX (EDX = 0x{self.regs['edx']:08X}) for signed division."
        elif mnem == "cwde":
            ax = self.regs["eax"] & 0xFFFF
            self.regs["eax"] = u32(ax - 0x10000 if ax & 0x8000 else ax)
            guide = f"Sign-extended 16-bit AX into 32-bit EAX ({s32(self.regs['eax'])})."
        elif mnem == "cbw":
            al = self.regs["eax"] & 0xFF
            sx = (al - 0x100 if al & 0x80 else al) & 0xFFFF
            self.regs["eax"] = (self.regs["eax"] & 0xFFFF0000) | sx
            guide = f"Sign-extended 8-bit AL into 16-bit AX (0x{sx:04X})."
        elif mnem in ("pushad", "pusha"):
            tmp_esp = self.regs["esp"]
            for r in ("eax", "ecx", "edx", "ebx"):
                self.push32(self.regs[r])
            self.push32(tmp_esp)
            for r in ("ebp", "esi", "edi"):
                self.push32(self.regs[r])
            guide = f"Pushed all 8 general-purpose x86 registers onto the STACK (ESP: 0x{tmp_esp:04X} -> 0x{self.regs['esp']:04X})."
        elif mnem in ("popad", "popa"):
            p_esp = self.regs["esp"]
            self.regs["edi"] = self.pop32()
            self.regs["esi"] = self.pop32()
            self.regs["ebp"] = self.pop32()
            _ = self.pop32()  # skip saved ESP
            self.regs["ebx"] = self.pop32()
            self.regs["edx"] = self.pop32()
            self.regs["ecx"] = self.pop32()
            self.regs["eax"] = self.pop32()
            guide = f"Restored all general-purpose registers from the STACK (ESP: 0x{p_esp:04X} -> 0x{self.regs['esp']:04X})."
        elif mnem in ("pushfd", "pushf"):
            ef = self.eflags_int()
            self.push32(ef)
            guide = f"Pushed 32-bit EFLAGS (0x{ef:08X}) onto the STACK at 0x{self.regs['esp']:04X}."
        elif mnem in ("popfd", "popf"):
            ef = self.pop32()
            self.flags["cf"] = (ef >> 0) & 1
            self.flags["pf"] = (ef >> 2) & 1
            self.flags["af"] = (ef >> 4) & 1
            self.flags["zf"] = (ef >> 6) & 1
            self.flags["sf"] = (ef >> 7) & 1
            self.flags["of"] = (ef >> 11) & 1
            guide = f"Popped 0x{ef:08X} from the STACK into EFLAGS."
        elif mnem == "mov":
            dst = self.parse_operand(ops_raw[0])
            src = self.parse_operand(ops_raw[1], dst[2])
            val = self.read_op(src)
            old_v = self.read_op(dst)
            self.write_op(dst, val)
            guide = f"Copied {s32(val) if dst[2]==32 else val} (0x{val:X}) from {src[3]} into {dst[3]} (was {s32(old_v) if dst[2]==32 else old_v})."
        elif mnem in ("movzx", "movsx"):
            dst = self.parse_operand(ops_raw[0])
            src = self.parse_operand(ops_raw[1], 8)
            val = self.read_op(src)
            sbits = src[2]
            if mnem == "movsx" and (val & (1 << (sbits - 1))):
                val = u32(val - (1 << sbits))
            self.write_op(dst, val)
            kind_w = "Sign-extended" if mnem == "movsx" else "Zero-extended"
            guide = f"{kind_w} {sbits}-bit {src[3]} into {dst[2]}-bit {dst[3]} = {s32(val)} (0x{u32(val):08X})."
        elif mnem == "lea":
            dst = self.parse_operand(ops_raw[0])
            m_br = ops_raw[1].strip()
            if not (m_br.startswith("[") and m_br.endswith("]")):
                raise ValueError("LEA second operand must be a memory expression like [ebx+ecx*4+8]")
            ea = self.eval_addr_expr(m_br[1:-1])
            self.write_op(dst, ea)
            guide = f"Computed effective address {m_br} = 0x{ea:04X} ({ea}) and loaded the address itself into {dst[3]} (without reading memory)."
        elif mnem == "xchg":
            op1 = self.parse_operand(ops_raw[0])
            op2 = self.parse_operand(ops_raw[1], op1[2])
            v1, v2 = self.read_op(op1), self.read_op(op2)
            self.write_op(op1, v2)
            self.write_op(op2, v1)
            guide = f"Swapped {op1[3]} and {op2[3]} directly ({op1[3]}: {s32(v1)} -> {s32(v2)}, {op2[3]}: {s32(v2)} -> {s32(v1)})."
        elif mnem == "bswap":
            op1 = self.parse_operand(ops_raw[0])
            v = self.read_op(op1)
            sw = ((v & 0xFF) << 24) | (((v >> 8) & 0xFF) << 16) | (((v >> 16) & 0xFF) << 8) | ((v >> 24) & 0xFF)
            self.write_op(op1, sw)
            guide = f"Reversed byte order (endianness swap) of {op1[3]}: 0x{v:08X} -> 0x{sw:08X}."
        elif mnem in ("add", "adc", "sub", "sbb", "cmp"):
            if len(ops_raw) == 0 and mnem in ("add", "sub"):
                b, a = self.pop32(), self.pop32()
                res = (a + b) if mnem == "add" else (a - b)
                self.update_flags_arith(a, b, res, 32, is_sub=(mnem == "sub"))
                self.push32(res)
                guide = f"Popped {s32(a)} and {s32(b)} from STACK, computed {mnem.upper()} = {s32(res)}, and pushed onto STACK."
            else:
                dst = self.parse_operand(ops_raw[0])
                src = self.parse_operand(ops_raw[1], dst[2])
                a, b = self.read_op(dst), self.read_op(src)
                carry = self.flags["cf"] if mnem in ("adc", "sbb") else 0
                is_sub = mnem in ("sub", "sbb", "cmp")
                res = (a - b - carry) if is_sub else (a + b + carry)
                self.update_flags_arith(a, b + carry, res, dst[2], is_sub=is_sub)
                if mnem != "cmp":
                    self.write_op(dst, res)
                    sym = "-" if is_sub else "+"
                    guide = f"Computed {dst[3]} ({s32(a)}) {sym} {s32(b)} = {s32(res)} (0x{u32(res):08X}), stored in {dst[3]}, and updated EFLAGS (ZF={self.flags['zf']}, SF={self.flags['sf']}, CF={self.flags['cf']})."
                else:
                    rel = "EQUAL (ZF=1)" if self.flags["zf"] else ("LESS (SF!=OF)" if self.flags["sf"] != self.flags["of"] else "GREATER")
                    guide = f"Compared {dst[3]} ({s32(a)}) against {s32(b)} by subtracting without modifying {dst[3]} — result: {rel}."
        elif mnem in ("inc", "dec"):
            dst = self.parse_operand(ops_raw[0])
            a = self.read_op(dst)
            old_cf = self.flags["cf"]
            res = (a + 1) if mnem == "inc" else (a - 1)
            self.update_flags_arith(a, 1, res, dst[2], is_sub=(mnem == "dec"))
            self.flags["cf"] = old_cf  # x86 INC/DEC preserves CF!
            self.write_op(dst, res)
            guide = f"{'Incremented' if mnem=='inc' else 'Decremented'} {dst[3]} by 1 ({s32(a)} -> {s32(res)}) while preserving CF."
        elif mnem == "neg":
            dst = self.parse_operand(ops_raw[0])
            a = self.read_op(dst)
            res = -s32(a)
            self.update_flags_arith(0, a, res, dst[2], is_sub=True)
            self.flags["cf"] = 0 if a == 0 else 1
            self.write_op(dst, res)
            guide = f"Two's-complement negated {dst[3]}: {s32(a)} -> {s32(res)} (0x{u32(res):08X})."
        elif mnem == "not":
            dst = self.parse_operand(ops_raw[0])
            a = self.read_op(dst)
            res = (~a) & ((1 << dst[2]) - 1)
            self.write_op(dst, res)
            guide = f"Inverted every bit of {dst[3]} (bitwise NOT): 0x{a:08X} -> 0x{res:08X}."
        elif mnem in ("and", "or", "xor", "test"):
            dst = self.parse_operand(ops_raw[0])
            src = self.parse_operand(ops_raw[1], dst[2])
            a, b = self.read_op(dst), self.read_op(src)
            res = (a & b) if mnem in ("and", "test") else ((a | b) if mnem == "or" else (a ^ b))
            self.update_flags_logic(res, dst[2])
            if mnem == "test":
                guide = f"Bitwise-AND tested {dst[3]} (0x{a:X}) & 0x{b:X} -> ZF={self.flags['zf']} ({'zero' if self.flags['zf'] else 'non-zero'}) without modifying {dst[3]}."
            elif mnem == "xor" and dst[0] == "reg" and src[0] == "reg" and dst[3] == src[3]:
                self.write_op(dst, 0)
                guide = f"Cleared {dst[3]} to 0 by XORing it with itself (classic x86 zeroing idiom; ZF=1)."
            else:
                self.write_op(dst, res)
                guide = f"Computed bitwise {mnem.upper()} of {dst[3]} (0x{a:X}) and 0x{b:X} -> stored 0x{res:X} ({s32(res)}) in {dst[3]}."
        elif mnem in ("shl", "sal", "shr", "sar", "rol", "ror"):
            dst = self.parse_operand(ops_raw[0])
            cnt_op = self.parse_operand(ops_raw[1]) if len(ops_raw) > 1 else ("imm", 1, 8, "1")
            cnt = self.read_op(cnt_op) & 0x1F
            a = self.read_op(dst)
            bits = dst[2]
            mask = (1 << bits) - 1
            if cnt == 0:
                res = a
            elif mnem in ("shl", "sal"):
                res = (a << cnt) & mask
                self.flags["cf"] = (a >> (bits - cnt)) & 1 if cnt <= bits else 0
                self.update_flags_logic(res, bits)
            elif mnem == "shr":
                res = (a >> cnt) & mask
                self.flags["cf"] = (a >> (cnt - 1)) & 1
                self.update_flags_logic(res, bits)
            elif mnem == "sar":
                sa = a - (1 << bits) if (a & (1 << (bits - 1))) else a
                res = (sa >> cnt) & mask
                self.flags["cf"] = (a >> (cnt - 1)) & 1
                self.update_flags_logic(res, bits)
            elif mnem == "rol":
                c = cnt % bits
                res = ((a << c) | (a >> (bits - c))) & mask
                self.flags["cf"] = res & 1
            else:
                c = cnt % bits
                res = ((a >> c) | (a << (bits - c))) & mask
                self.flags["cf"] = (res >> (bits - 1)) & 1
            self.write_op(dst, res)
            guide = f"Bitwise {mnem.upper()} {dst[3]} by {cnt} bit(s): {s32(a)} (0x{a:X}) -> {s32(res)} (0x{res:X})."
        elif mnem in ("mul", "imul"):
            if len(ops_raw) == 0:
                b, a = self.pop32(), self.pop32()
                self.push32(a * b)
                guide = f"Popped {s32(a)} and {s32(b)}, multiplied = {s32(a*b)}, and pushed onto STACK."
            elif len(ops_raw) == 1:
                op1 = self.parse_operand(ops_raw[0])
                v = self.read_op(op1)
                if mnem == "mul":
                    prod = self.regs["eax"] * v
                    self.regs["eax"] = u32(prod)
                    self.regs["edx"] = u32(prod >> 32)
                else:
                    prod = s32(self.regs["eax"]) * s32(v)
                    self.regs["eax"] = u32(prod)
                    self.regs["edx"] = u32(prod >> 32)
                guide = f"Multiplied EAX by {op1[3]} -> 64-bit product stored in EDX:EAX (EAX = {s32(self.regs['eax'])}, EDX = 0x{self.regs['edx']:X})."
            elif len(ops_raw) == 2:
                dst = self.parse_operand(ops_raw[0])
                src = self.parse_operand(ops_raw[1], dst[2])
                a, b = s32(self.read_op(dst)), s32(self.read_op(src))
                res = a * b
                self.write_op(dst, res)
                guide = f"Multiplied {dst[3]} ({a}) * {b} = {s32(res)} (0x{u32(res):08X}) and stored in {dst[3]}."
            else:
                dst = self.parse_operand(ops_raw[0])
                src = self.parse_operand(ops_raw[1], dst[2])
                imm = s32(self.read_op(self.parse_operand(ops_raw[2], dst[2])))
                v = s32(self.read_op(src))
                res = v * imm
                self.write_op(dst, res)
                guide = f"Multiplied {src[3]} ({v}) * {imm} = {s32(res)} and stored in {dst[3]}."
        elif mnem in ("div", "idiv"):
            if len(ops_raw) == 0:
                b, a = self.pop32(), self.pop32()
                if b == 0:
                    self.history.pop(); raise ValueError("Division by zero")
                self.push32(a // b)
                guide = f"Divided {a} / {b} = {a // b} on STACK."
            else:
                op1 = self.parse_operand(ops_raw[0])
                d = self.read_op(op1)
                if d == 0:
                    self.history.pop(); raise ValueError("CPU Fault #DE: Division by zero")
                if mnem == "div":
                    num = (self.regs["edx"] << 32) | self.regs["eax"]
                    q, rem = num // d, num % d
                else:
                    hi = s32(self.regs["edx"])
                    num = (hi << 32) | self.regs["eax"]
                    sd = s32(d)
                    q = int(num / sd)
                    rem = num - q * sd
                self.regs["eax"] = u32(q)
                self.regs["edx"] = u32(rem)
                guide = f"Divided EDX:EAX by {op1[3]} ({s32(d) if mnem=='idiv' else d}) -> Quotient EAX = {s32(self.regs['eax'])}, Remainder EDX = {s32(self.regs['edx'])}."
        elif mnem == "push":
            src = self.parse_operand(ops_raw[0])
            val = self.read_op(src)
            old_sp = self.regs["esp"]
            self.push32(val)
            guide = f"Decremented ESP by 4 (0x{old_sp:04X} -> 0x{self.regs['esp']:04X}) and pushed {s32(val)} (0x{u32(val):08X}) onto top of STACK."
        elif mnem == "pop":
            old_sp = self.regs["esp"]
            val = self.pop32()
            if ops_raw:
                dst = self.parse_operand(ops_raw[0])
                self.write_op(dst, val)
                guide = f"Popped {s32(val)} (0x{u32(val):08X}) from STACK[0x{old_sp:04X}] into {dst[3]} and incremented ESP to 0x{self.regs['esp']:04X}."
            else:
                guide = f"Popped 0x{u32(val):08X} off STACK[0x{old_sp:04X}] -> ESP = 0x{self.regs['esp']:04X}."
        elif mnem == "enter":
            n_loc = self.parse_imm(ops_raw[0]) if ops_raw else 0
            old_bp = self.regs["ebp"]
            self.push32(old_bp)
            self.regs["ebp"] = self.regs["esp"]
            self.regs["esp"] = (self.regs["esp"] - n_loc) & 0xFFFF
            guide = f"Function prologue: pushed caller EBP (0x{old_bp:04X}), set EBP = 0x{self.regs['ebp']:04X}, and reserved {n_loc}B local stack space (ESP = 0x{self.regs['esp']:04X})."
        elif mnem == "leave":
            self.regs["esp"] = self.regs["ebp"]
            self.regs["ebp"] = self.pop32()
            guide = f"Function epilogue (LEAVE): restored ESP and popped saved EBP = 0x{self.regs['ebp']:04X}."
        elif mnem == "call":
            tgt = self.read_op(self.parse_operand(ops_raw[0]))
            ret_ip = self.write_cursor + len(enc)
            self.push32(ret_ip)
            self.regs["eip"] = tgt & 0xFFFF
            ip_Moved = True
            guide = f"Pushed return address 0x{ret_ip:04X} onto STACK and jumped EIP to 0x{self.regs['eip']:04X}."
        elif mnem in ("ret", "retn"):
            ra = self.pop32()
            if ops_raw:
                self.regs["esp"] = (self.regs["esp"] + self.parse_imm(ops_raw[0])) & 0xFFFF
            self.regs["eip"] = ra & 0xFFFF
            ip_Moved = True
            guide = f"Popped return address 0x{ra:04X} from STACK into EIP."
        elif mnem == "jmp":
            tgt = self.read_op(self.parse_operand(ops_raw[0]))
            self.regs["eip"] = tgt & 0xFFFF
            ip_Moved = True
            guide = f"Unconditionally jumped EIP to 0x{self.regs['eip']:04X}."
        elif mnem == "loop":
            tgt = self.read_op(self.parse_operand(ops_raw[0]))
            self.regs["ecx"] = u32(self.regs["ecx"] - 1)
            if self.regs["ecx"] != 0:
                self.regs["eip"] = tgt & 0xFFFF
                ip_Moved = True
                guide = f"Decremented ECX to {self.regs['ecx']} (!= 0) and looped EIP to 0x{self.regs['eip']:04X}."
            else:
                guide = "Decremented ECX to 0 — loop finished, falling through to next instruction."
        elif mnem.startswith("j") and len(mnem) >= 2:
            cc = mnem[1:]
            tgt = self.read_op(self.parse_operand(ops_raw[0]))
            taken = self.cond_true(cc)
            if taken:
                self.regs["eip"] = tgt & 0xFFFF
                ip_Moved = True
                guide = f"Condition '{cc.upper()}' is TRUE -> jumped EIP to 0x{self.regs['eip']:04X}."
            else:
                guide = f"Condition '{cc.upper()}' is FALSE -> branch not taken, advancing to next instruction."
        elif mnem.startswith("set") and len(mnem) >= 4:
            cc = mnem[3:]
            dst = self.parse_operand(ops_raw[0], 8)
            v = 1 if self.cond_true(cc) else 0
            self.write_op(dst, v)
            guide = f"Set {dst[3]} = {v} because condition '{cc.upper()}' is {'TRUE' if v else 'FALSE'}."
        elif mnem.startswith("cmov") and len(mnem) >= 5:
            cc = mnem[4:]
            dst = self.parse_operand(ops_raw[0])
            src = self.parse_operand(ops_raw[1], dst[2])
            if self.cond_true(cc):
                v = self.read_op(src)
                self.write_op(dst, v)
                guide = f"Condition '{cc.upper()}' TRUE -> moved {s32(v)} (0x{v:X}) into {dst[3]}."
            else:
                guide = f"Condition '{cc.upper()}' FALSE -> kept {dst[3]} unchanged."
        elif mnem in ("bt", "bts", "btr", "btc"):
            op1 = self.parse_operand(ops_raw[0])
            bit = self.read_op(self.parse_operand(ops_raw[1])) & 31
            v = self.read_op(op1)
            self.flags["cf"] = (v >> bit) & 1
            if mnem == "bts": self.write_op(op1, v | (1 << bit))
            elif mnem == "btr": self.write_op(op1, v & ~(1 << bit))
            elif mnem == "btc": self.write_op(op1, v ^ (1 << bit))
            guide = f"Tested bit #{bit} of {op1[3]} -> CF = {self.flags['cf']}."
        elif mnem in ("int", "syscall"):
            num = self.parse_imm(ops_raw[0]) if ops_raw else 0x80
            if num == 3:
                guide = "Software breakpoint trap (INT 3 / 0xCC) triggered at current EIP."
            else:
                sys_nr = self.regs["eax"]
                guide = f"Triggered interrupt/syscall 0x{num:X} with syscall number EAX={sys_nr} (EBX=0x{self.regs['ebx']:X}, ECX=0x{self.regs['ecx']:X}, EDX=0x{self.regs['edx']:X})."
        else:
            self.history.pop()
            raise ValueError(f"Unsupported mnemonic '{mnem}'. Try any x86 instruction (mov, lea, add, sub, imul, idiv, and, or, xor, shl, shr, cmp, test, push, pop, jmp, je, call, ret, etc.) or ./bof, ./uaf, ./heap, ./demo")

        self._account_telemetry(mnem, ops_raw)
        if fixed_addr is not None:
            self.last_ran_addr = fixed_addr
            if not ip_Moved:
                self.regs["eip"] = fixed_addr + (fixed_len or len(enc))
            self.steps += 1
        else:
            self._record_code(enc, line, update_eip=not ip_Moved)
        return guide

    def _account_telemetry(self, mnem, ops_raw):
        stk_used = max(0, 0xEFF0 - self.regs["esp"])
        if stk_used > self.peak_stack:
            self.peak_stack = stk_used
        if mnem in ("malloc", "free"):
            self.mix["heap"] += 1; self.cycles += 8
        elif mnem in ("push", "pop", "pushad", "pusha", "popad", "popa", "pushfd", "popfd", "enter", "leave"):
            self.mix["stack"] += 1; self.cycles += 3
        elif mnem.startswith("j") or mnem in ("loop", "call", "ret", "retn", "int", "syscall"):
            self.mix["branch"] += 1; self.cycles += 2
        elif mnem in ("mul", "imul", "div", "idiv"):
            self.mix["alu"] += 1; self.cycles += 4
        elif any("[" in o for o in ops_raw) or mnem in ("store", "load"):
            self.mix["mem"] += 1; self.cycles += 3
        else:
            self.mix["alu"] += 1; self.cycles += 1

    def load_program(self, source_text):
        """2-pass assembler: resolves labels, encodes program into CODE[0x1000..], parks EIP=0x1000."""
        self.reset()
        raw_lines = []
        for ln in source_text.splitlines():
            clean = ln.split(";")[0].split("#")[0].strip()
            if clean:
                raw_lines.append(clean)
        # Pass 1: compute instruction lengths & label addresses
        cur_addr = 0x1000
        staged = []
        for item in raw_lines:
            if item.endswith(":"):
                lbl = item[:-1].strip().lower()
                self.labels[lbl] = cur_addr
                staged.append(("label", lbl, cur_addr))
            else:
                mh = re.match(r'^([a-zA-Z][a-zA-Z0-9_]*)\s*(.*)$', item)
                if not mh:
                    raise ValueError(f"Syntax error in assembly line: '{item}'")
                mn, rest = mh.group(1).lower(), mh.group(2).strip()
                # Reserve 5 bytes for branch/imm instructions so labels stay exact
                ops = self.split_operands(rest)
                enc_len = 1 if mn in ("nop", "hlt", "halt", "ret", "leave", "cdq", "pushad", "popad") else 5
                staged.append(("ins", item, cur_addr, mn, ops, enc_len))
                cur_addr += enc_len
        # Pass 2: write bytes & build code_log
        cur_lbl = ""
        for entry in staged:
            if entry[0] == "label":
                cur_lbl = entry[1]
            else:
                _, item, addr, mn, ops, enc_len = entry
                raw_enc = self.encode_preview_bytes(mn, ops)
                enc = (raw_enc + bytes(enc_len))[:enc_len]
                for i, b in enumerate(enc):
                    self.mem[addr + i] = b
                self.prog_map[addr] = (item, enc_len)
                self.code_log.append({
                    "addr": addr, "addrHex": f"0x{addr:04x}",
                    "bytes": " ".join(f"{b:02x}" for b in enc),
                    "asm": item, "func": cur_lbl,
                })
        self.write_cursor = cur_addr
        self.regs["eip"] = 0x1000
        self.last_ran_addr = None
        return len(self.prog_map)

    def step_program(self):
        eip = self.regs["eip"]
        if self.halted or eip not in self.prog_map:
            return "Program already reached HLT / end of assembled instructions (type 'r' to restart at 0x1000)."
        asm_line, b_len = self.prog_map[eip]
        return self.execute_instruction(asm_line, fixed_addr=eip, fixed_len=b_len)

    def _record_code(self, enc_bytes, asm_text, update_eip=True):
        addr = self.write_cursor
        for i, b in enumerate(enc_bytes):
            if 0x1000 <= addr + i < 0x1800:
                self.mem[addr + i] = b
        self.last_ran_addr = addr
        self.code_log.append({
            "addr": addr,
            "addrHex": f"0x{addr:04x}",
            "bytes": " ".join(f"{b:02x}" for b in enc_bytes),
            "asm": asm_text,
        })
        self.write_cursor += len(enc_bytes)
        if update_eip:
            self.regs["eip"] = self.write_cursor
        self.steps += 1

    def export_state(self):
        stack_rows = []
        sp = self.regs["esp"]
        start = min(sp, 0xEFF0)
        for i in range(10):
            ad = start + i * 4
            if ad + 4 > 0xF000:
                break
            val = self.read_mem(ad, 32)
            raw4 = self.mem[ad:ad + 4]
            asc = "".join(chr(b) if 32 <= b < 127 else "." for b in raw4)
            lbl = ""
            if ad == self.regs["ebp"]:
                lbl = "saved ebp"
            elif ad == self.regs["ebp"] + 4:
                lbl = "ret addr"
            ptr_reg = "CODE" if 0x1000 <= val < 0x1800 else ("HEAP" if 0x6000 <= val < 0x6800 else ("STACK" if 0xE800 <= val < 0xF000 else "NONE"))
            stack_rows.append({
                "addr": ad, "addrHex": f"0x{ad:04x}", "val": f"0x{val:08x}",
                "ascii": asc, "label": lbl, "ptrRegion": ptr_reg, "modified": (ad == sp and sp < self.prev_regs["esp"]),
            })
        heap_rows = []
        for idx, ch in enumerate(self.chunks):
            dv = self.read_mem(ch["ptr"], 32)
            raw4 = self.mem[ch["ptr"]:ch["ptr"] + 4]
            asc = "".join(chr(b) if 32 <= b < 127 else "." for b in raw4)
            heap_rows.append({
                "idx": idx, "addr": f"0x{ch['hdr']:04x}", "ptr": f"0x{ch['ptr']:04x}",
                "size": ch["size"], "status": ch["status"], "dataHex": f"0x{dv:08x}", "ascii": asc,
            })
        ran = next((c for c in reversed(self.code_log) if c["addr"] == self.last_ran_addr), None)
        return {
            "ok": True, "target": "", "protections": {"nx": self.nx, "aslr": self.aslr, "canary": self.canary, "bounds": self.bounds},
            "vm": {
                "ip": self.regs["eip"], "ipHex": f"0x{self.regs['eip']:04x}",
                "sp": self.regs["esp"], "spHex": f"0x{self.regs['esp']:04x}",
                "bp": self.regs["ebp"], "bpHex": f"0x{self.regs['ebp']:04x}",
                "eax": s32(self.regs["eax"]), "eaxHex": f"0x{self.regs['eax']:08x}",
                "ebx": s32(self.regs["ebx"]), "ebxHex": f"0x{self.regs['ebx']:08x}",
                "ecx": s32(self.regs["ecx"]), "ecxHex": f"0x{self.regs['ecx']:08x}",
                "edx": s32(self.regs["edx"]), "edxHex": f"0x{self.regs['edx']:08x}",
                "esi": s32(self.regs["esi"]), "esiHex": f"0x{self.regs['esi']:08x}",
                "edi": s32(self.regs["edi"]), "ediHex": f"0x{self.regs['edi']:08x}",
                "eflags": self.eflags_int(), "flags": dict(self.flags),
                "zf": self.flags["zf"], "sf": self.flags["sf"],
                "steps": self.steps, "hist": len(self.history), "result": 0,
                "curFunc": "", "curLine": 0,
                "lastInsAddr": f"0x{(self.last_ran_addr or 0x1000):04x}",
                "codeHex": ran["bytes"] if ran else "",
            },
            "regions": [
                {"name": "[code]",  "base": 0x1000, "end": 0x17FF, "size": 0x800, "perm": "r-xp", "delta": 0},
                {"name": "[heap]",  "base": 0x6000, "end": 0x67FF, "size": 0x800, "perm": "rw-p" if self.nx else "rwxp", "delta": 0},
                {"name": "[stack]", "base": 0xE800, "end": 0xEFFF, "size": 0x800, "perm": "rw-p" if self.nx else "rwxp", "delta": 0},
            ],
            "stack": stack_rows,
            "heap": heap_rows,
            "backtrace": [{"frame": 0, "addr": f"0x{self.regs['eip']:04x}", "func": "<asm>", "line": 0}],
            "breakpoints": [],
        }


class PwndbgEngine:
    def __init__(self):
        self.lock = threading.Lock()
        self.proc = None
        self.x86 = X86SandboxCPU()
        self.mode = "asm"  # "asm" (full x86) or "dbg" (compiled C target via PWNWARE.exe --api)
        self.binary_tag = ""
        self.prev_state = None
        self.cur_state = None
        self.last_explain = None
        self.last_extra = ""
        self._start_masm()

    def _start_masm(self):
        with self.lock:
            if self.proc and self.proc.poll() is None:
                try:
                    self.proc.kill()
                except Exception:
                    pass
            self.proc = subprocess.Popen(
                [EXE, "--api"], cwd=ROOT,
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                text=True, encoding="latin-1", bufsize=1,
            )
            self._rpc("VM_INIT")
            self.x86.reset()
            self.mode = "asm"
            self.binary_tag = ""
            self.cur_state = self.x86.export_state()
            self.prev_state = self.cur_state
            self.last_explain = {
                "guide": "VM mode active (64 KB x86 CPU) — run any assembly instruction, or type 're2' to switch to the debugger.",
                "fetch": "EIP = 0x1000 ([code])  ·  ESP = EBP = 0xeff0 ([stack])  ·  HEAP = 0x6000",
                "decode": "Mode: VM (type 're2' for debugger)",
                "deltas": ["CODE 0x1000 (r-xp)", "HEAP 0x6000 (rwxp)", "STACK 0xe800..0xefff"],
                "alert": "", "alertKind": "info",
            }

    def _rpc(self, line):
        self.proc.stdin.write(line + "\n")
        self.proc.stdin.flush()
        raw = self.proc.stdout.readline()
        return json.loads(raw) if raw else {"ok": False, "error": "Backend exited"}

    def _normalize_dbg_state(self, st):
        vm = st.get("vm", {})
        vm.setdefault("esi", 0); vm.setdefault("esiHex", "0x00000000")
        vm.setdefault("edi", 0); vm.setdefault("ediHex", "0x00000000")
        fl = {"cf": 0, "pf": 1 if vm.get("zf") else 0, "af": 0, "zf": vm.get("zf", 0), "sf": vm.get("sf", 0), "if": 1, "df": 0, "of": 0}
        vm["flags"] = fl
        vm["eflags"] = 0x202 | (fl["zf"] << 6) | (fl["sf"] << 7) | (fl["pf"] << 2)
        return st

    def _code_rows(self, st):
        if self.mode == "asm":
            cur_ip = self.x86.regs["eip"]
            return [{
                "addr": c["addr"], "addrHex": c["addrHex"], "bytes": c["bytes"],
                "asm": c["asm"], "func": c.get("func", ""), "funcOff": 0,
                "justRan": (c["addr"] == self.x86.last_ran_addr),
                "isNext": (c["addr"] == cur_ip),
            } for c in self.x86.code_log]
        vm = st.get("vm", {})
        raw_hex = (vm.get("codeHex") or "").strip()
        raw_b = [int(x, 16) for x in raw_hex.split()] if raw_hex else []
        base = (st.get("regions") or [{"base": 0x1000}])[0]["base"]
        cur_ip = vm.get("ip", 0x1000)
        prev_ip = (self.prev_state or {}).get("vm", {}).get("ip", cur_ip)
        steps_n = vm.get("steps", 0)
        rows = []
        for d in st.get("disasm", []):
            ad = d["addr"]
            off = ad - base
            ln = 5 if d.get("hasArg") else 1
            bs = raw_b[off:off + ln] if 0 <= off < len(raw_b) else []
            op = d.get("op", "").strip().lower()
            arg = d.get("arg", "")
            ran_here = False
            if steps_n > 0 and prev_ip != cur_ip:
                if 0 < (cur_ip - prev_ip) <= 32:
                    ran_here = (prev_ip <= ad < cur_ip)
                else:
                    ran_here = (ad == prev_ip)
            rows.append({
                "addr": ad, "addrHex": d["addrHex"].lower(),
                "bytes": " ".join(f"{b:02x}" for b in bs),
                "asm": f"{op:6s} {arg.lower()}".strip(),
                "func": d.get("func", ""), "funcOff": d.get("funcOff", 0),
                "justRan": ran_here,
                "isNext": (ad == cur_ip),
            })
        return rows

    def _source_rows(self, st):
        tgt = st.get("target", "")
        if not tgt:
            return []
        fp = os.path.join(ROOT, tgt)
        if not os.path.isfile(fp):
            return []
        cur_ln = st.get("vm", {}).get("curLine", 0)
        bps = {b["val"] for b in st.get("breakpoints", []) if b.get("kind") == 2}
        out = []
        with open(fp, "r", encoding="utf-8", errors="replace") as fh:
            for i, line in enumerate(fh, 1):
                out.append({"line": i, "code": line.rstrip("\r\n"), "active": i == cur_ln, "bp": i in bps})
        return out

    def _deltas(self, prev, cur):
        pvm, cvm = (prev or {}).get("vm", {}), (cur or {}).get("vm", {})
        ds = []
        for k in ("eax", "ebx", "ecx", "edx", "esi", "edi"):
            if pvm.get(k, 0) != cvm.get(k, 0):
                ds.append(f"*{k.upper()}: {pvm.get(k,0)} -> {cvm.get(k,0)} ({cvm.get(k+'Hex','')})")
        if pvm.get("sp") != cvm.get("sp"):
            d = cvm.get("sp", 0) - pvm.get("sp", 0)
            ds.append(f"*ESP: {pvm.get('spHex')} -> {cvm.get('spHex')} ({d:+d}B)")
        if pvm.get("bp") != cvm.get("bp"):
            ds.append(f"*EBP: {pvm.get('bpHex')} -> {cvm.get('bpHex')}")
        pf, cf = pvm.get("flags", {}), cvm.get("flags", {})
        fchg = [k.upper() + "=" + str(cf[k]) for k in ("cf", "zf", "sf", "of") if pf.get(k) != cf.get(k)]
        if fchg:
            ds.append("FLAGS: " + " ".join(fchg))
        pheap = {c["addr"]: c for c in (prev or {}).get("heap", [])}
        for ch in cur.get("heap", []):
            old = pheap.get(ch["addr"])
            uptr = ch.get("ptr") or f"0x{int(ch['addr'],16)+8:04x}"
            if not old:
                ds.append(f"*HEAP[{uptr}]: allocated {ch['size']}B")
            elif old["status"] != ch["status"]:
                ds.append(f"*HEAP[{uptr}]: {old['status']} -> {ch['status']}")
            elif old["dataHex"] != ch["dataHex"]:
                ds.append(f"*HEAP[{uptr}]: {old['dataHex']} -> {ch['dataHex']}")
        if pvm.get("ip") != cvm.get("ip"):
            ds.append(f"EIP: {pvm.get('ipHex')} -> {cvm.get('ipHex')}")
        return ds or ["No register change"]

    def _dbg_guide_and_alert(self, cmd, prev, cur, rows):
        pvm, cvm = (prev or {}).get("vm", {}), cur.get("vm", {})
        res = cvm.get("result", 0)
        fa = cvm.get("faultAddr", "0x0000")
        ipx = cvm.get("ipHex", "0x1000")
        res_map = {
            1: ("PRIVILEGED TARGET REACHED: execution entered privileged routine!", "err") if cvm.get("priv") else ("Process exited normally (status 0).", "ok"),
            2: (f"SIGSEGV / NX FAULT: blocked instruction fetch from non-executable memory at {fa}", "ok"),
            3: (f"SIGSEGV: invalid memory access at unmapped address {fa}", "err"),
            4: (f"STACK SMASHING DETECTED: Stack Canary altered at frame EBP={fa} — halted before RET!", "ok"),
            5: (f"SIGILL: illegal opcode at {fa}", "err"),
            6: (f"SIGSEGV: write to read-only memory at {fa}", "ok"),
            7: (f"BOUNDS CHECK BLOCKED: prevented out-of-bounds write at {fa}", "ok"),
            8: (f"Breakpoint hit at {ipx}", "warn"),
            9: (f"Hardware watchpoint hit: memory at {cvm.get('watchHitAddr')} modified!", "warn"),
            10: ("Step limit (8000) reached.", "warn"),
        }
        alert, kind = res_map.get(res, ("", "info"))
        if res == 2:
            return f"Protection worked! CPU tried to execute data on STACK/HEAP ({fa}), and NX immediately raised a fault.", alert, kind
        if res == 3:
            return f"Execution faulted at unmapped address {fa} (with ASLR ON, randomized segment bases cause hardcoded addresses to miss).", alert, kind
        if res == 4:
            return f"Protection worked! LEAVE checked the frame's Stack Canary ({fa}), saw it was overwritten, and aborted before RET!", alert, kind
        if res == 7:
            return f"Protection worked! Bounds Check knew exact destination capacity and stopped the overflow at {fa} before neighbor memory changed.", alert, kind
        if res == 8:
            fn = f" in {cvm.get('curFunc')}()" if cvm.get("curFunc") else ""
            return f"Stopped at breakpoint {ipx}{fn} (Line {cvm.get('curLine')}) before executing it — inspect STACK/HEAP or step with 'ni' / 'si'.", alert, kind
        if res == 9:
            return f"Watchpoint triggered! The instruction just overwrote watched slot {cvm.get('watchHitAddr')} — inspect the red row in STACK/HEAP!", alert, kind
        if res == 1 and cvm.get("priv"):
            return "Control-flow transfer complete: the overwritten pointer redirected EIP into the privileged target routine!", alert, kind
        if res == 1:
            return "Program finished all C statements and returned 0 cleanly.", alert, kind

        tgt = os.path.basename((cur.get("target") or "").replace("\\", "/"))
        pln, cln = pvm.get("curLine", 0), cvm.get("curLine", 0)
        nxt = f" [Next -> Line {cln}]" if cln else ""
        # Detect LEAVE; RET control-flow transitions accurately before line-table lookup
        if tgt == "stack_overflow.c" and pvm.get("curFunc") == "vuln" and cvm.get("curFunc") == "admin_shell":
            return f"vuln() executed LEAVE; RET — popped overwritten Return Address {ipx} into EIP, redirecting execution into admin_shell()!{nxt}", alert, "err"
        if tgt == "stack_overflow.c" and pvm.get("curFunc") == "admin_shell" and cvm.get("curFunc") != "admin_shell":
            return f"admin_shell() executed LEAVE; RET — popped {ipx} into EIP (EBP={cvm.get('bpHex')}).{nxt}", alert, kind
        if pln and pln != cln and (tgt, pln) in RE2_LINE_GUIDES:
            g = RE2_LINE_GUIDES[(tgt, pln)]
            if pln in (11, 18) and "gets(" in g:
                df = cur.get("diff", {})
                if df.get("valid") and df.get("overflow", 0) == 0:
                    return f"Line {pln}: gets() copied {df.get('copied',0)}B safely within the {df.get('bound',16)}B buffer (0 overflow)." + nxt, alert, kind
            return f"Line {pln}: {g}{nxt}", alert, kind
        verb = cmd.split()[0].lower()
        if verb in ("si", "stepi", "s") and cln and (tgt, cln) in RE2_LINE_GUIDES:
            ran = next((r for r in rows if r["justRan"]), None)
            ins = ran["asm"] if ran else "instruction"
            return f"Stepped '{ins}' (inside C Line {cln}): {RE2_LINE_GUIDES[(tgt, cln)]}", alert, kind
        if cvm.get("steps", 0) < pvm.get("steps", 0):
            return f"Rewound time backward 1 step ({pvm.get('steps')} -> {cvm.get('steps')}), restoring exact prior registers, STACK, and HEAP!", alert, kind
        return f"Executed '{cmd}' — EIP is now at {ipx} (Step {cvm.get('steps',0)}){nxt}.", alert, kind

    def _cyclic(self, n):
        alpha = b"abcdefghijklmnopqrstuvwxyz"
        out = bytearray()
        for i in range(26):
            for j in range(26):
                for k in range(26):
                    if len(out) >= n:
                        return out[:n].decode("ascii")
                    out.extend((alpha[i], alpha[j], alpha[k], alpha[k]))
        return out[:n].decode("ascii")

    def execute(self, raw_cmd):
        cmd = raw_cmd.strip()
        if not cmd:
            return self.snapshot()
        with self.lock:
            self.prev_state = self.cur_state
            self.last_extra = ""
            parts = cmd.split()
            verb = parts[0].lower()
            arg1 = parts[1] if len(parts) > 1 else ""
            arg2 = parts[2] if len(parts) > 2 else ""

            # 0. Comment
            if cmd.startswith("#"):
                self.last_explain = {
                    "guide": "Comment skipped.", "fetch": "No fetch", "decode": cmd,
                    "deltas": ["Unchanged"], "alert": "", "alertKind": "info",
                }
                return self._snap()

            # 0b. Mode switches: 're2' enters debugger; 'vm' (or 'q'/'quit'/'exit' inside re2) returns to VM!
            if verb == "re2":
                self.mode = "dbg"
                if arg1:
                    k = arg1.lower()
                    load_key = k if k in SCENARIOS else SCENARIO_ALIASES.get(k)
                    if load_key:
                        vec_id, rel_path, tag, story = SCENARIOS[load_key]
                        self.binary_tag = tag
                        self.cur_state = self._normalize_dbg_state(self._rpc(f"LOAD {vec_id} {rel_path}"))
                        ln0 = self.cur_state["vm"].get("curLine", 0)
                        self.last_explain = {
                            "guide": f"Entered re2 & loaded {story} Paused at main() (Line {ln0}) — press Enter or type 'ni' to step line by line, 'walk' to auto-step, or 'vm' to return to VM.",
                            "fetch": f"Loaded {tag} ({rel_path})", "decode": f"Entry @ {self.cur_state['vm']['ipHex']} <main>",
                            "deltas": [f"MODE -> re2 ({tag})"], "alert": "", "alertKind": "info",
                        }
                        return self._snap()
                self.binary_tag = ""
                self.last_explain = {
                    "guide": "Switched to re2 Debugger Mode — now run ./bof, ./bof-nx, ./heap, ./uaf, or ./demo to debug step by step (type 'vm' anytime to return to normal VM).",
                    "fetch": "Debugger active (no target loaded yet)",
                    "decode": "Run ./bof, ./bof-nx, ./heap, ./uaf, or ./demo",
                    "deltas": ["MODE: vm -> re2"], "alert": "", "alertKind": "info",
                }
                return self._snap()

            if verb in ("vm", "asm") or (self.mode == "dbg" and verb in ("q", "quit", "exit")):
                self.mode = "asm"
                self.binary_tag = ""
                self.cur_state = self.x86.export_state()
                self.last_explain = {
                    "guide": "Switched back to Normal VM Mode — run any x86 assembly instruction (type 're2' anytime to re-open the debugger).",
                    "fetch": f"EIP = {self.cur_state['vm']['ipHex']}", "decode": "Mode: VM",
                    "deltas": ["MODE: re2 -> vm"], "alert": "", "alertKind": "info",
                }
                return self._snap()

            if verb in ("clear", "cls"):
                if self.mode == "dbg":
                    if self.binary_tag:
                        self.cur_state = self._normalize_dbg_state(self._rpc("RESTART"))
                        self.prev_state = self.cur_state
                        g = f"Cleared terminal and restarted {self.binary_tag} at main() — staying in re2 mode."
                    else:
                        g = "Cleared terminal — staying in re2 mode (run ./bof, ./bof-nx, ./heap, ./uaf, or ./demo)."
                    self.last_explain = {"guide": g, "fetch": "Mode: re2", "decode": "clear", "deltas": ["Terminal cleared"], "alert": "", "alertKind": "info"}
                    return self._snap()
                self.x86.reset()
                self._rpc("VM_INIT")
                self.mode = "asm"
                self.binary_tag = ""
                self.cur_state = self.x86.export_state()
                self.prev_state = self.cur_state
                self.last_explain = {
                    "guide": "Cleared terminal, REGISTERS, DISASM, and STACK — CPU reset at EIP = 0x1000, staying in VM mode.",
                    "fetch": "EIP = 0x1000", "decode": "Ready for next instruction",
                    "deltas": ["All registers = 0", "DISASM & 64 KB RAM cleared"], "alert": "", "alertKind": "info",
                }
                return self._snap()

            if verb == "reset":
                self.x86.reset()
                self._rpc("VM_INIT")
                self.mode = "asm"
                self.binary_tag = ""
                self.cur_state = self.x86.export_state()
                self.prev_state = self.cur_state
                self.last_explain = {
                    "guide": "Cleared terminal, REGISTERS, DISASM, STACK, and HEAP — CPU reset at EIP = 0x1000, ready for your next instruction.",
                    "fetch": "EIP = 0x1000", "decode": "Ready for next instruction",
                    "deltas": ["All registers = 0", "DISASM & 64 KB RAM cleared"], "alert": "", "alertKind": "info",
                }
                return self._snap()

            # 1. Target binary loaders inside re2: ./bof, ./uaf, ./heap, ./demo, ./bof-nx
            if (verb in SCENARIOS or (verb in SCENARIO_ALIASES and verb.startswith("./"))) and self.mode != "dbg":
                self.last_explain = {
                    "guide": f"You are currently in Normal VM Mode — type 're2' first to enable the debugger, then run '{verb}'.",
                    "fetch": "Currently in VM mode", "decode": f"Type: re2   (then {verb})",
                    "deltas": ["Unchanged"], "alert": "", "alertKind": "warn",
                }
                return self._snap()

            load_key = None
            if verb in SCENARIOS:
                load_key = verb
            elif verb in SCENARIO_ALIASES and verb.startswith("./"):
                load_key = SCENARIO_ALIASES[verb]
            elif verb in ("file", "re2", "target"):
                k = arg1.lower() if arg1 else ("./bof" if verb == "file" else "2")
                if k in SCENARIOS:
                    load_key = k
                elif k in SCENARIO_ALIASES:
                    load_key = SCENARIO_ALIASES[k]
                else:
                    self.last_extra = "Available targets: ./demo  |  ./bof  |  ./bof-nx  |  ./heap  |  ./uaf"
                    self.last_explain = {
                        "guide": "Specify one of the teaching binaries: ./demo, ./bof, ./bof-nx, ./heap, or ./uaf.",
                        "fetch": "Target not found", "decode": cmd, "deltas": ["Unchanged"], "alert": "", "alertKind": "warn",
                    }
                    return self._snap()

            if load_key:
                vec_id, rel_path, tag, story = SCENARIOS[load_key]
                self.mode = "dbg"
                self.binary_tag = tag
                self.cur_state = self._normalize_dbg_state(self._rpc(f"LOAD {vec_id} {rel_path}"))
                comp = self.cur_state.get("compiled", {})
                ln0 = self.cur_state["vm"].get("curLine", 0)
                self.last_explain = {
                    "guide": f"Loaded {story} Paused at main() (Line {ln0}) — press Enter or type 'ni' to step line by line, 'si' for 1 opcode, 'walk' to auto-step, or 'c' to run.",
                    "fetch": f"Reading symbols from {rel_path}... compiled {comp.get('codeLen',0)}B bytecode ({comp.get('fnCount',0)} functions)",
                    "decode": f"Entry point @ {self.cur_state['vm']['ipHex']} <main>  |  Vector: {self.cur_state.get('vectorName')}",
                    "deltas": [f"EIP -> {self.cur_state['vm']['ipHex']}", f"ESP -> {self.cur_state['vm']['spHex']}"],
                    "alert": "", "alertKind": "info",
                }
                return self._snap()

            # 3. Help (only when explicitly requested!)
            if verb in ("help", "h", "?"):
                self.last_extra = (
                    "Mode Switch            : re2 (enter C debugger)  |  vm (return to x86 VM)  |  edit (live C / ASM code studio)\n"
                    "COAL ASM Benchmarks    : ./fact (5! loop)  |  ./fib (Fibonacci)  |  ./endian (BSWAP & AH/AL)  [in vm mode]\n"
                    "Targets (in re2)    : ./bof  |  ./bof-nx  |  ./heap  |  ./uaf  |  ./demo\n"
                    "Step-by-Step Control   : ni (next line) | si (step opcode) | walk (auto-step) | rb (rewind) | c | r\n"
                    "Architecture & Viva    : bits [reg|val] (32-bit binary/lanes) | frame (stack anatomy) | stats (cycles & CPI)\n"
                    "Breakpoints & Watch    : b <fn|line|*0xaddr> | info b | del <id> | watch <ret|canary|0xaddr|off>\n"
                    "Memory Inspection      : x/<N>wx <addr|$esp> | p $eax | retaddr | canary | bt | diff | cyclic 32 | matrix\n"
                    "Mitigation Switches    : set <nx|aslr|canary|bounds> <on|off>"
                )
                self.last_explain = {
                    "guide": "Displayed pwnware debugger command, COAL benchmarks, and x86 ISA reference below.",
                    "fetch": "Help reference", "decode": cmd, "deltas": ["Unchanged"], "alert": "", "alertKind": "info",
                }
                return self._snap()

            # 3b. Architecture Power Tools: bits / frame / stats (hard-coded fixed-width ASCII tables)
            if verb == "bits":
                lbl_tok = (arg1 or "EAX").lstrip("$").upper()
                expr = arg1 or "$eax"
                if not expr.startswith("$") and self.x86.is_reg(expr):
                    expr = "$" + expr
                val = u32(self._resolve_dbg_expr(expr))
                sv = s32(val)
                b32 = f"{val:032b}"
                grouped = f"{b32[0:4]} {b32[4:8]} | {b32[8:12]} {b32[12:16]} | {b32[16:20]} {b32[20:24]} | {b32[24:28]} {b32[28:32]}"
                b3, b2, b1, b0 = (val >> 24) & 0xFF, (val >> 16) & 0xFF, (val >> 8) & 0xFF, val & 0xFF
                ax16 = val & 0xFFFF
                asc = "".join(chr(x) if 32 <= x < 127 else "." for x in (b0, b1, b2, b3))
                t_rows = [
                    ("Hex / Signed / Unsig", f"0x{val:08x}  |  Signed: {sv}  |  Unsigned: {val}  |  LE: '{asc}'"),
                    ("Bit Index Ruler",      "[31..24  B3 ]   [23..16  B2 ]   [15..08  AH ]   [07..00  AL ]"),
                    ("32-Bit Binary",        grouped),
                    ("Sub-Reg Lanes",        f"B3=0x{b3:02x} ({b3:3d}) | B2=0x{b2:02x} ({b2:3d}) | AH=0x{b1:02x} | AL=0x{b0:02x} | AX=0x{ax16:04x}"),
                    ("ALU Bit Properties",   f"Sign(b31)={(val>>31)&1} ({'neg' if sv<0 else 'pos'})  |  LSB(b0)={val&1}  |  1-bits(popcount)={b32.count('1')}"),
                ]
                self.last_extra = self._box_table(
                    f"32-BIT REGISTER & TWO'S-COMPLEMENT INSPECTOR ({lbl_tok})",
                    ("Field", "Exact Bit / Byte Representation"),
                    t_rows,
                    (20, 62),
                )
                self.last_explain = {
                    "guide": f"32-bit binary & sub-register breakdown of {lbl_tok}: Signed = {sv}, Unsigned = {val}, AH = 0x{b1:02x}, AL = 0x{b0:02x}.",
                    "fetch": "Bitwise ALU view", "decode": cmd, "deltas": ["Unchanged"], "alert": "", "alertKind": "info",
                }
                return self._snap()

            if verb == "frame":
                st = self.cur_state or {}
                vm = st.get("vm", {})
                sp, bp = vm.get("sp", 0xEFF0), vm.get("bp", 0xEFF0)
                can_on = st.get("protections", {}).get("canary", 0)
                loc_end = (bp - 4) if can_on else bp
                loc_sz = max(0, loc_end - sp)
                f_rows = [
                    (f"0x{sp:04x} .. 0x{max(sp, loc_end):04x}", "Local Frame / Buffers", f"{loc_sz:3d} B", f"ESP = 0x{sp:04x} (top of locals)"),
                ]
                if can_on:
                    cv = self._peek32(bp - 4)
                    c_ok = "INTACT" if vm.get("canaryIntact", 1) else "MODIFIED!"
                    f_rows.append((f"0x{(bp-4)&0xFFFF:04x} .. 0x{(bp-1)&0xFFFF:04x}", "Stack Canary Guard", "  4 B", f"0x{cv:08x} [{c_ok}]"))
                sbp = self._peek32(bp)
                ra = self._peek32(bp + 4)
                ra_tag = "CODE -> valid" if 0x1000 <= ra < 0x1800 else ("STACK -> stub!" if 0xE800 <= ra < 0xF000 else "NON-CODE / 0")
                f_rows.append((f"0x{bp:04x} .. 0x{(bp+3)&0xFFFF:04x}", "Saved Frame Ptr (EBP)", "  4 B", f"0x{sbp:08x} (caller EBP)"))
                f_rows.append((f"0x{(bp+4)&0xFFFF:04x} .. 0x{(bp+7)&0xFFFF:04x}", "Saved Return Addr",     "  4 B", f"0x{ra:08x} ({ra_tag})"))
                self.last_extra = self._box_table(
                    "ACTIVE STACK FRAME ANATOMY (LOW -> HIGH ADDR)",
                    ("Address Range", "Frame Region", "Size", "Live Value & Role"),
                    f_rows,
                    (16, 21, 5, 34),
                )
                self.last_explain = {
                    "guide": f"Rendered active stack frame layout: {loc_sz}B locals at ESP=0x{sp:04x}, saved EBP at 0x{bp:04x}, and saved RET at 0x{(bp+4)&0xFFFF:04x} (0x{ra:08x}).",
                    "fetch": "Stack frame geometry", "decode": "frame", "deltas": ["Unchanged"], "alert": "", "alertKind": "info",
                }
                return self._snap()

            if verb in ("stats", "cpi"):
                vm = (self.cur_state or {}).get("vm", {})
                steps = vm.get("steps", 0)
                if self.mode == "asm":
                    cyc = self.x86.cycles
                    cpi = (cyc / steps) if steps else 0.0
                    mx = self.x86.mix
                    stk_pk = self.x86.peak_stack
                    hp_b = sum(c["size"] + 8 for c in self.x86.chunks)
                    code_b = self.x86.write_cursor - 0x1000
                else:
                    cyc = steps * 2
                    cpi = 2.0 if steps else 0.0
                    mx = {"alu": steps // 2, "mem": steps - (steps // 2), "stack": 0, "branch": 0, "heap": len((self.cur_state or {}).get("heap", []))}
                    stk_pk = max(0, 0xEFF0 - vm.get("sp", 0xEFF0))
                    hp_b = sum(c["size"] + 8 for c in (self.cur_state or {}).get("heap", []))
                    code_b = (self.cur_state or {}).get("compiled", {}).get("codeLen", 0)
                s_rows = [
                    ("Instructions Retired", f"{steps} instructions executed"),
                    ("Clock & CPI",          f"Simulated Cycles: {cyc}  |  Effective CPI: {cpi:.2f}"),
                    ("Memory Footprint",     f"Code: {code_b} B / 2048 B  |  Peak Stack: {stk_pk} B  |  Heap: {hp_b} B"),
                    ("Instruction Mix",      f"ALU={mx['alu']}   Mem={mx['mem']}   Stack={mx['stack']}   Branch={mx['branch']}   Heap={mx['heap']}"),
                ]
                self.last_extra = self._box_table(
                    "CPU MICROARCHITECTURE & MEMORY TELEMETRY",
                    ("Metric", "Observed Hardware Value"),
                    s_rows,
                    (20, 58),
                )
                self.last_explain = {
                    "guide": f"CPU Microarchitecture Telemetry: {steps} instructions retired in {cyc} clock cycles (CPI = {cpi:.2f}), peak stack = {stk_pk}B, heap = {hp_b}B.",
                    "fetch": "Performance counters", "decode": "stats", "deltas": ["Unchanged"], "alert": "", "alertKind": "info",
                }
                return self._snap()

            if self.mode == "asm" and verb in ASM_BENCHMARKS:
                title, src = ASM_BENCHMARKS[verb]
                n_ins = self.x86.load_program(src)
                self.binary_tag = verb
                self.cur_state = self.x86.export_state()
                self.last_explain = {
                    "guide": f"Assembled {title} ({n_ins} instructions with labels) into CODE[0x1000] — press Enter or 'si' to step instruction by instruction, or 'walk' to animate!",
                    "fetch": f"2-pass x86 assemble -> {n_ins} instructions @ 0x1000", "decode": f"Entry @ 0x1000 ({verb})",
                    "deltas": ["EIP -> 0x1000", f"Labels: {', '.join(f'{k}=0x{v:04x}' for k,v in self.x86.labels.items()) or 'none'}"],
                    "alert": "", "alertKind": "info",
                }
                return self._snap()

            if self.mode == "asm" and self.x86.prog_map and verb in ("si", "stepi", "s", "ni", "nexti", "n", "c", "continue", "r", "run", "restart"):
                if verb in ("r", "run", "restart"):
                    self.x86.regs = {r: 0 for r in self.x86.REG32}
                    self.x86.regs["eip"] = 0x1000; self.x86.regs["esp"] = 0xEFF0; self.x86.regs["ebp"] = 0xEFF0
                    self.x86.halted = False; self.x86.last_ran_addr = None; self.x86.steps = 0
                    self.cur_state = self.x86.export_state()
                    self.last_explain = {"guide": "Restarted assembled program at EIP = 0x1000.", "fetch": "EIP = 0x1000", "decode": "restart", "deltas": ["EIP -> 0x1000"], "alert": "", "alertKind": "info"}
                    return self._snap()
                if verb in ("c", "continue"):
                    g = ""
                    for _ in range(256):
                        if self.x86.halted or self.x86.regs["eip"] not in self.x86.prog_map:
                            break
                        g = self.x86.step_program()
                    self.cur_state = self.x86.export_state()
                    self.last_explain = {"guide": g or "Program completed.", "fetch": f"EIP = {self.cur_state['vm']['ipHex']}", "decode": "continue", "deltas": self._deltas(self.prev_state, self.cur_state), "alert": "", "alertKind": "ok"}
                    return self._snap()
                g = self.x86.step_program()
                self.cur_state = self.x86.export_state()
                rows = self._code_rows(self.cur_state)
                ran = next((r for r in rows if r["justRan"]), None)
                self.last_explain = {
                    "guide": g,
                    "fetch": f"FETCH @ {ran['addrHex']} [{ran['bytes']}]" if ran else f"EIP = {self.cur_state['vm']['ipHex']}",
                    "decode": ran["asm"] if ran else cmd,
                    "deltas": self._deltas(self.prev_state, self.cur_state),
                    "alert": "", "alertKind": "info",
                }
                return self._snap(rows)

            # 4. GDB x/<N><f> examiner & p / print & cyclic & retaddr & matrix
            if verb.startswith("x/") or verb == "x":
                cnt = 8
                target_tok = arg1 or "$esp"
                m_x = re.match(r'^x/(\d+)?([a-zA-Z]*)$', verb)
                if m_x and m_x.group(1):
                    cnt = min(32, max(1, int(m_x.group(1))))
                addr = self._resolve_dbg_expr(target_tok)
                lines = []
                for i in range(0, cnt, 4):
                    row_vals = []
                    for j in range(min(4, cnt - i)):
                        a = (addr + (i + j) * 4) & 0xFFFF
                        v = self._peek32(a)
                        row_vals.append(f"0x{v:08x}")
                    lines.append(f"0x{(addr + i*4)&0xFFFF:04x}:  " + "  ".join(row_vals))
                self.last_extra = "\n".join(lines)
                self.last_explain = {
                    "guide": f"Examined {cnt} 32-bit words in memory starting at 0x{addr:04x}.",
                    "fetch": f"Memory examine @ 0x{addr:04x}", "decode": cmd, "deltas": ["Unchanged"], "alert": "", "alertKind": "info",
                }
                return self._snap()

            if verb in ("p", "print", "p/x", "p/d"):
                val = self._resolve_dbg_expr(arg1 or "$eax")
                self.last_extra = f"$1 = {s32(val)} (0x{u32(val):08x})"
                self.last_explain = {
                    "guide": f"Evaluated '{arg1 or '$eax'}' = {s32(val)} (0x{u32(val):08x}).",
                    "fetch": "Expression print", "decode": cmd, "deltas": ["Unchanged"], "alert": "", "alertKind": "info",
                }
                return self._snap()

            if verb == "cyclic":
                if arg1 == "-l" and arg2:
                    pat = self._cyclic(256)
                    try:
                        v = int(arg2, 0)
                        needle = struct.pack("<I", u32(v)).decode("latin-1")
                        off = pat.find(needle)
                    except Exception:
                        off = pat.find(arg2)
                    self.last_extra = f"Cyclic offset = {off}" if off >= 0 else "Pattern not found in first 256 bytes"
                    g = f"Located De Bruijn pattern offset = {off} bytes to pinpoint exact buffer distance."
                else:
                    n = min(200, max(4, int(arg1, 0))) if arg1.isdigit() else 32
                    self.last_extra = self._cyclic(n)
                    g = f"Generated {n}-byte De Bruijn cyclic pattern so any overwritten pointer reveals its exact byte offset."
                self.last_explain = {"guide": g, "fetch": "cyclic utility", "decode": cmd, "deltas": ["Unchanged"], "alert": "", "alertKind": "info"}
                return self._snap()

            if verb == "matrix":
                mx = self._rpc("MATRIX")
                lines = [
                    "PROTECTION MATRIX (24 automated runs across ./bof-nx, ./bof, and ./heap):",
                    "+-----+------+--------+----------------+----------------+----------------+",
                    "| NX  | ASLR | CANARY | ./bof-nx (A1)  | ./bof (A2)     | ./heap (B)     |",
                    "+-----+------+--------+----------------+----------------+----------------+",
                ]
                for row in mx.get("rows", [])[:8]:
                    lines.append(f"| {'ON ' if row['nx'] else '-  '} | {'ON  ' if row['aslr'] else '-   '} | {'ON    ' if row['canary'] else '-     '} | {row['a1Msg']:14} | {row['a2Msg']:14} | {row['bMsg']:14} |")
                lines.append("+-----+------+--------+----------------+----------------+----------------+")
                if len(mx.get("rows", [])) >= 9:
                    b9 = mx["rows"][8]
                    lines.append(f"With BOUNDS CHECK ON  : ./bof-nx={b9['a1Msg'].strip()}, ./bof={b9['a2Msg'].strip()}, ./heap={b9['bMsg'].strip()}")
                self.last_extra = "\n".join(lines)
                self.last_explain = {
                    "guide": "Tested all 8 combinations of NX, ASLR, and Stack Canary across stack & heap targets to show which mitigation blocks each mechanism.",
                    "fetch": "24 VM trials completed", "decode": "matrix", "deltas": ["State preserved"], "alert": "", "alertKind": "info",
                }
                return self._snap()

            # 5. Mitigation switches (`set nx on`, `set $eax = 5`)
            if verb == "set":
                if arg1.startswith("$") and len(parts) >= 3:
                    rname = arg1[1:]
                    val_tok = parts[-1]
                    if self.mode == "asm":
                        v = self.x86.parse_imm(val_tok)
                        self.x86.set_reg(rname, v)
                        self.cur_state = self.x86.export_state()
                        self.last_explain = {"guide": f"Set register {rname.upper()} = {s32(v)} (0x{u32(v):08x}).", "fetch": "Register write", "decode": cmd, "deltas": self._deltas(self.prev_state, self.cur_state), "alert": "", "alertKind": "info"}
                        return self._snap()
                pn, pv = arg1.lower(), arg2.lower()
                if pn not in ("nx", "aslr", "canary", "bounds") or pv not in ("on", "off", "1", "0"):
                    self.last_extra = "Usage: set <nx|aslr|canary|bounds> <on|off>"
                    return self._snap()
                bit = 1 if pv in ("on", "1") else 0
                setattr(self.x86, pn, bit)
                st = self._rpc(f"SET {pn} {bit}")
                if self.mode == "dbg":
                    self.cur_state = self._normalize_dbg_state(st)
                else:
                    self.cur_state = self.x86.export_state()
                why = {
                    "nx": "marks STACK & HEAP non-executable (rw-p) so data bytes cannot run as instructions",
                    "aslr": "randomizes segment base addresses on reload so hardcoded addresses miss",
                    "canary": "places a guard word before saved RET and checks it in LEAVE",
                    "bounds": "validates destination buffer capacity before copying input",
                }[pn]
                self.last_explain = {
                    "guide": f"Set {pn.upper()} = {'ON' if bit else 'OFF'} ({why})" + (" — run 'r' to reload target with this protection." if self.mode == "dbg" else "."),
                    "fetch": "Protection updated", "decode": cmd, "deltas": [f"{pn.upper()}: {'ON' if bit else 'OFF'}"], "alert": "", "alertKind": "info",
                }
                return self._snap()

            # 6. pwndbg inspection commands (vmmap, checksec, canary, retaddr, bt, vis, tel, diff)
            if verb in ("vmmap", "lm"):
                regs = self.cur_state.get("regions", [])
                self.last_extra = "LEGEND: STACK | HEAP | CODE | RWX\n     Start        End Perm     Size Offset File\n" + "\n".join(
                    f"    0x{r['base']:04x}     0x{r['end']+1:04x} {r['perm']:4s}    0x{r['size']:x}      0 {r['name'].strip()}" for r in regs
                )
                self.last_explain = {"guide": "Displayed virtual memory map (vmmap): CODE (0x1000), HEAP (0x6000), and STACK (0xe800..0xf000) with r/w/x permissions.", "fetch": "MMU page table query", "decode": "vmmap", "deltas": ["Unchanged"], "alert": "", "alertKind": "info"}
                return self._snap()

            if verb in ("checksec", "canary", "retaddr", "context", "ctx", "regs", "nearpc", "disasm", "u", "telescope", "tel", "stack", "vis", "vis_heap_chunks", "heap"):
                p = self.cur_state.get("protections", {})
                vm = self.cur_state.get("vm", {})
                if verb == "retaddr":
                    ra = next((s for s in self.cur_state.get("stack", []) if "ret" in (s.get("label") or "")), None)
                    self.last_extra = f"Saved return address slot: {ra['addrHex']} —▸ {ra['val']}" if ra else f"EBP+4 @ 0x{(vm.get('bp',0)+4)&0xFFFF:04x}"
                    g = "Located the current stack frame's saved return address slot."
                elif verb == "canary":
                    self.last_extra = f"Canary: {'ENABLED' if p.get('canary') else 'DISABLED'}  |  Value: {vm.get('canaryVal', '0x00000000')}  |  Intact: {bool(vm.get('canaryIntact',1))}"
                    g = "Checked active Stack Canary guard status."
                else:
                    self.last_extra = f"Arch:     i386-32-little (PWNWARE 64KB)\nNX:       {'NX enabled' if p.get('nx') else 'NX disabled (RWX data)'}\nASLR:     {'ASLR enabled' if p.get('aslr') else 'No ASLR (fixed bases)'}\nCanary:   {'Canary found' if p.get('canary') else 'No canary found'}\nBounds:   {'Bounds guard enabled' if p.get('bounds') else 'No bounds check'}"
                    g = "Refreshed debugger context & binary security mitigations."
                self.last_explain = {"guide": g, "fetch": "Inspection", "decode": cmd, "deltas": ["Unchanged"], "alert": "", "alertKind": "info"}
                return self._snap()

            if verb in ("bt", "backtrace") and self.mode == "dbg":
                bt = self.cur_state.get("backtrace", [])
                self.last_extra = "\n".join(f" {'►' if i==0 else ' '} {f['frame']}   {f['addr'].lower()} {f['func'] or '_start'}" + (f" (line {f['line']})" if f.get("line") else "") for i, f in enumerate(bt))
                self.last_explain = {"guide": f"Unwound {len(bt)} active call frame(s) via saved EBP pointers on the STACK.", "fetch": "Frame unwind", "decode": "bt", "deltas": ["Unchanged"], "alert": "", "alertKind": "info"}
                return self._snap()

            if verb == "diff" and self.mode == "dbg":
                df = self.cur_state.get("diff", {})
                if not df.get("valid"):
                    self.last_extra = "No buffer input copy has run yet."
                    g = "No gets() copy recorded yet — step past gets() or run 'c' first."
                else:
                    self.last_extra = f"Dest {df['label']} @ {df['dst']} | Copied={df['copied']}B | Bound={df['bound']}B | Overflow=+{df['overflow']}B\n" + "\n".join(f"  {c['addr']}: {c['before']} -> {c['after']}" for c in df.get("changes", []))
                    g = f"Compared word-by-word memory changes from gets(): {df['copied']}B written into {df['bound']}B '{df['label']}'."
                self.last_explain = {"guide": g, "fetch": "Memory diff", "decode": "diff", "deltas": ["Unchanged"], "alert": "", "alertKind": "info"}
                return self._snap()

            # 7. Stepping / Breakpoints / Watchpoints in Debugger Mode (or reverse-step in ASM mode!)
            if verb == "rb":
                if self.mode == "asm":
                    ok = self.x86.step_back()
                    self.cur_state = self.x86.export_state()
                    g = "Rewound x86 CPU backward by 1 instruction, restoring previous registers, flags, STACK, and HEAP!" if ok else "Already at earliest state in history."
                    self.last_explain = {"guide": g, "fetch": "Time-travel snapshot restore", "decode": "rb", "deltas": self._deltas(self.prev_state, self.cur_state), "alert": "", "alertKind": "info"}
                    return self._snap()
                self.cur_state = self._normalize_dbg_state(self._rpc("BACK"))
                rows = self._code_rows(self.cur_state)
                g, al, ak = self._dbg_guide_and_alert(cmd, self.prev_state, self.cur_state, rows)
                self.last_explain = {"guide": g, "fetch": "Snapshot restored", "decode": "rb", "deltas": self._deltas(self.prev_state, self.cur_state), "alert": al, "alertKind": ak}
                return self._snap(rows)

            if self.mode == "dbg" and verb in ("si", "stepi", "s", "ni", "nexti", "n", "c", "continue", "r", "run", "restart", "start", "entry", "b", "break", "info", "i", "d", "del", "delete", "watch", "input"):
                if verb in ("si", "stepi", "s"):
                    self.cur_state = self._normalize_dbg_state(self._rpc("STEP"))
                elif verb in ("ni", "nexti", "n"):
                    self.cur_state = self._normalize_dbg_state(self._rpc("NEXT"))
                elif verb in ("c", "continue"):
                    self.cur_state = self._normalize_dbg_state(self._rpc("CONT"))
                elif verb in ("r", "run", "restart", "start", "entry"):
                    self.cur_state = self._normalize_dbg_state(self._rpc("RESTART"))
                elif verb in ("b", "break"):
                    if not arg1:
                        self.last_extra = "Usage: b <func | line | *0xaddr>"
                        return self._snap()
                    clean_bp = arg1.lstrip("*")
                    self.cur_state = self._normalize_dbg_state(self._rpc(f"BP_ADD {clean_bp}"))
                    bps = self.cur_state.get("breakpoints", [])
                    self.last_extra = ", ".join(f"Breakpoint #{b['id']} @ {'line '+str(b['val']) if b['kind']==2 else b['addrHex']}" for b in bps)
                    self.last_explain = {"guide": f"Set breakpoint on '{clean_bp}' — run 'c' to execute until EIP reaches this target.", "fetch": "Breakpoint added", "decode": cmd, "deltas": ["Unchanged"], "alert": "", "alertKind": "info"}
                    return self._snap()
                elif verb in ("info", "i") and arg1.lower().startswith("b"):
                    bps = self.cur_state.get("breakpoints", [])
                    self.last_extra = "\n".join(f"#{b['id']}  {'line '+str(b['val']) if b['kind']==2 else b['addrHex']}" for b in bps) or "No breakpoints."
                    self.last_explain = {"guide": f"Listed {len(bps)} active breakpoint(s).", "fetch": "Breakpoint table", "decode": cmd, "deltas": ["Unchanged"], "alert": "", "alertKind": "info"}
                    return self._snap()
                elif verb in ("d", "del", "delete"):
                    self.cur_state = self._normalize_dbg_state(self._rpc("BP_CLEAR" if (not arg1 or arg1 == "all") else f"BP_DEL {arg1}"))
                    self.last_explain = {"guide": "Deleted breakpoint(s).", "fetch": "Breakpoint removed", "decode": cmd, "deltas": ["Unchanged"], "alert": "", "alertKind": "info"}
                    return self._snap()
                elif verb == "watch":
                    if not arg1:
                        self.last_extra = "Usage: watch <ret | canary | *0xaddr | off>"
                        return self._snap()
                    wt = arg1.lstrip("*").lower()
                    self.cur_state = self._normalize_dbg_state(self._rpc(f"WATCH {wt}"))
                    waddr = self.cur_state["vm"].get("watchAddr", "0x0000")
                    g = "Cleared watchpoint." if wt == "off" else f"Armed hardware-style write watchpoint on {waddr} ({wt}) — execution will stop the instant those 4 bytes change."
                    self.last_explain = {"guide": g, "fetch": "Watchpoint updated", "decode": cmd, "deltas": ["Unchanged"], "alert": "", "alertKind": "info"}
                    return self._snap()
                elif verb == "input":
                    self.cur_state = self._normalize_dbg_state(self._rpc(f"INPUT {cmd[5:].strip()}"))

                rows = self._code_rows(self.cur_state)
                ran = next((r for r in rows if r["justRan"]), None)
                g, al, ak = self._dbg_guide_and_alert(cmd, self.prev_state, self.cur_state, rows)
                co = (self.cur_state.get("consoleOut") or "").strip()
                if co:
                    self.last_extra = co
                if verb in ("r", "run", "restart", "start", "entry"):
                    g = f"Reloaded {self.binary_tag} at entry main() ({self.cur_state['vm']['ipHex']}) with current mitigations."
                self.last_explain = {
                    "guide": g,
                    "fetch": f"FETCH @ {ran['addrHex']} [{ran['bytes']}]" if ran else f"EIP = {self.cur_state['vm']['ipHex']}",
                    "decode": ran["asm"] if ran else cmd,
                    "deltas": self._deltas(self.prev_state, self.cur_state),
                    "alert": al, "alertKind": ak,
                }
                return self._snap(rows)

            # 8. Otherwise: Execute ANY x86 Assembly Instruction directly!
            if self.mode == "dbg":
                if not self.binary_tag:
                    self.last_explain = {
                        "guide": "re2 is active, but no target binary is loaded yet — run ./bof, ./bof-nx, ./heap, ./uaf, or ./demo (or type 'vm' to return to assembly VM).",
                        "fetch": "re2 idle", "decode": cmd,
                        "deltas": ["Unchanged"], "alert": "", "alertKind": "warn",
                    }
                    return self._snap()
                self.last_explain = {
                    "guide": f"Unknown re2 command '{verb}' — use 'ni' (step line), 'si' (step opcode), 'walk' (auto-step), 'c' (run), 'rb' (rewind), or 'vm' (switch back to VM).",
                    "fetch": "re2 command", "decode": cmd,
                    "deltas": ["Unchanged"], "alert": "", "alertKind": "warn",
                }
                return self._snap()
            try:
                guide = self.x86.execute_instruction(cmd)
                self.cur_state = self.x86.export_state()
                rows = self._code_rows(self.cur_state)
                ran = next((r for r in reversed(rows) if r["justRan"]), None)
                self.last_explain = {
                    "guide": guide,
                    "fetch": f"FETCH @ {ran['addrHex']} [{ran['bytes']}]" if ran else f"EIP = {self.cur_state['vm']['ipHex']}",
                    "decode": ran["asm"] if ran else cmd,
                    "deltas": self._deltas(self.prev_state, self.cur_state),
                    "alert": "", "alertKind": "info",
                }
            except Exception as exc:
                self.cur_state = self.x86.export_state()
                self.last_explain = {
                    "guide": str(exc),
                    "fetch": "Instruction rejected", "decode": cmd,
                    "deltas": ["CPU state unchanged"], "alert": str(exc), "alertKind": "err",
                }
            return self._snap()

    def _resolve_dbg_expr(self, tok):
        t = tok.strip().lstrip("*").lower()
        vm = (self.cur_state or {}).get("vm", {})
        if t.startswith("$"):
            rn = t[1:]
            rmap = {"eax": vm.get("eax", 0), "ebx": vm.get("ebx", 0), "ecx": vm.get("ecx", 0), "edx": vm.get("edx", 0),
                    "esi": vm.get("esi", 0), "edi": vm.get("edi", 0), "esp": vm.get("sp", 0xEFF0), "sp": vm.get("sp", 0xEFF0),
                    "ebp": vm.get("bp", 0xEFF0), "bp": vm.get("bp", 0xEFF0), "eip": vm.get("ip", 0x1000), "ip": vm.get("ip", 0x1000)}
            return u32(rmap.get(rn, 0))
        try:
            return int(t, 0)
        except Exception:
            return vm.get("sp", 0xEFF0)

    def _peek32(self, addr):
        if self.mode == "asm":
            return self.x86.read_mem(addr & 0xFFFC, 32)
        for s in (self.cur_state or {}).get("stack", []):
            if s["addr"] == addr:
                return int(s["val"], 16)
        for h in (self.cur_state or {}).get("heap", []):
            hp = int(h.get("ptr") or f"0x{int(h['addr'],16)+8:04x}", 16)
            if hp == addr:
                return int(h["dataHex"], 16)
        return 0

    @staticmethod
    def _box_table(title, headers, rows, widths):
        sep = "+" + "+".join("-" * (w + 2) for w in widths) + "+"
        inner_w = len(sep) - 2
        t_str = f" {title} "[:inner_w]
        pad_l = max(0, (inner_w - len(t_str)) // 2)
        pad_r = max(0, inner_w - len(t_str) - pad_l)
        top = "+" + ("-" * pad_l) + t_str + ("-" * pad_r) + "+"
        hdr = "|" + "|".join(f" {str(h)[:w]:<{w}s} " for h, w in zip(headers, widths)) + "|"
        body = ["|" + "|".join(f" {str(c)[:w]:<{w}s} " for c, w in zip(r, widths)) + "|" for r in rows]
        return "\n".join([top, hdr, sep, *body, sep])

    def _build_step_guide(self, rows, src_rows):
        st = self.cur_state or {}
        pst = self.prev_state or {}
        vm, pvm = st.get("vm", {}), pst.get("vm", {})
        sp, bp, ip = vm.get("sp", 0xEFF0), vm.get("bp", 0xEFF0), vm.get("ip", 0x1000)
        psp, pbp, pip = pvm.get("sp", sp), pvm.get("bp", bp), pvm.get("ip", ip)

        # 1. REGISTERS line
        r_parts = []
        for k, nm in (("eax", "EAX"), ("ebx", "EBX"), ("ecx", "ECX"), ("edx", "EDX"), ("esi", "ESI"), ("edi", "EDI")):
            if pvm.get(k, 0) != vm.get(k, 0):
                r_parts.append(f"{nm}: {pvm.get(k,0)} -> {vm.get(k,0)} ({vm.get(k+'Hex','')})")
        if psp != sp:
            r_parts.append(f"ESP: 0x{psp:04x} -> 0x{sp:04x} ({sp - psp:+d}B stack)")
        else:
            r_parts.append(f"ESP=0x{sp:04x}")
        if pbp != bp:
            r_parts.append(f"EBP: 0x{pbp:04x} -> 0x{bp:04x}")
        else:
            r_parts.append(f"EBP=0x{bp:04x}")
        fn_lbl = f" <{vm.get('curFunc')}>" if vm.get("curFunc") else ""
        if pip != ip:
            r_parts.append(f"EIP: 0x{pip:04x} -> 0x{ip:04x}{fn_lbl}")
        else:
            r_parts.append(f"EIP=0x{ip:04x}{fn_lbl}")
        regs_line = "  |  ".join(r_parts)

        # 2. DISASM line
        ran_list = [r for r in rows if r.get("justRan")]
        nxt_row = next((r for r in rows if r.get("isNext")), None)
        if ran_list and nxt_row:
            chain = " -> ".join(f"{r['asm']}" for r in ran_list[:4])
            dis_line = f"Ran @ {ran_list[0]['addrHex']}: {chain}  |  Next @ {nxt_row['addrHex']}: {nxt_row['asm']}"
        elif nxt_row:
            dis_line = f"Queued @ {nxt_row['addrHex']}: {nxt_row['asm']} [{nxt_row['bytes']}]"
        elif ran_list:
            chain = " -> ".join(f"{r['asm']}" for r in ran_list[:4])
            dis_line = f"Ran @ {ran_list[0]['addrHex']}: {chain}"
        else:
            dis_line = f"EIP @ 0x{ip:04x} (ready to assemble & execute at CODE[0x1000])"

        # 3. STACK & HEAP MEMORY line (scenario-aware for ./bof, ./bof-nx, ./heap, ./uaf, ./demo)
        tgt = os.path.basename((st.get("target") or "").replace("\\", "/"))
        hp = st.get("heap", [])
        if self.mode == "dbg" and tgt == "stack_overflow.c":
            sbp = self._peek32(bp)
            ra = self._peek32(bp + 4)
            can_on = st.get("protections", {}).get("canary", 0)
            can_txt = ""
            if can_on:
                cv = self._peek32(bp - 4)
                can_txt = f"  |  Canary[0x{(bp-4)&0xFFFF:04x}]=0x{cv:08x} ({'OK' if vm.get('canaryIntact',1) else 'CORRUPTED!'})"
            if vm.get("curFunc") == "vuln":
                ra_note = "<main+10> intact" if 0x1030 <= ra < 0x1050 else ("<admin_shell> OVERWRITTEN!" if ra == 0x1000 else ("STACK stub OVERWRITTEN!" if 0xE800 <= ra < 0xF000 else "MODIFIED!"))
                mem_line = f"STACK in vuln(): buf[16] @ 0x{sp:04x}..0x{(sp+15)&0xFFFF:04x}{can_txt}  |  Saved EBP[0x{bp:04x}]=0x{sbp:08x}  |  Saved RET[0x{(bp+4)&0xFFFF:04x}]=0x{ra:08x} ({ra_note})"
            elif vm.get("curFunc") == "admin_shell":
                mem_line = f"STACK: RET popped overwritten address 0x{ip:04x} into EIP -> CPU is now inside privileged admin_shell()!"
            else:
                mem_line = f"STACK in {vm.get('curFunc') or 'main'}(): ESP=0x{sp:04x}, Saved EBP[0x{bp:04x}]=0x{sbp:08x}, Saved RET[0x{(bp+4)&0xFFFF:04x}]=0x{ra:08x}"
        elif self.mode == "dbg" and tgt == "heap_overflow.c":
            if len(hp) >= 2:
                c0, c1 = hp[0], hp[1]
                p0 = c0.get("ptr", "0x6008")
                p1 = c1.get("ptr", "0x6020")
                fn_v = int(c1.get("dataHex", "0x0"), 16)
                fn_note = "<greet> (safe)" if fn_v == 0x1000 else ("<admin_panel> (OVERWRITTEN across header!)" if fn_v >= 0x1008 else "uninitialized")
                mem_line = f"HEAP: Chunk#0 name[16] @ {p0} ({c0['status']})  |  Chunk#1 *handler @ {p1} = 0x{fn_v:08x} {fn_note}"
            elif len(hp) == 1:
                mem_line = f"HEAP: Chunk#0 name[16] allocated @ {hp[0].get('ptr','0x6008')} (hdr @ {hp[0]['addr']}) — next malloc(4) will sit right beside it!"
            else:
                mem_line = f"HEAP @ 0x6000 (0 chunks yet)  |  STACK frame @ ESP=0x{sp:04x} holds pointers 'name' & 'handler'"
        elif self.mode == "dbg" and tgt == "uaf_demo.cpp":
            if hp:
                c0 = hp[0]
                p0 = c0.get("ptr", "0x6008")
                fv = int(c0.get("dataHex", "0x0"), 16)
                cln = vm.get("curLine", 0)
                if c0["status"] == "FREED":
                    mem_line = f"HEAP UAF STATE: Chunk#0 @ {p0} is FREED, but local pointer 'fn_slot' on STACK still holds {p0} (dangling pointer)!"
                elif cln >= 18:
                    fn_note = "<normal_fn>" if fv == 0x1000 else ("<admin_panel> (reused slot overwritten!)" if fv >= 0x1008 else f"0x{fv:08x}")
                    mem_line = f"HEAP ALIASING: 'note' reused freed {p0} -> BOTH 'note' & stale 'fn_slot' point to {p0} (*{p0} = {fn_note})"
                else:
                    mem_line = f"HEAP: Chunk#0 fn_slot @ {p0} ({c0['status']}) -> *fn_slot = 0x{fv:08x} {'<normal_fn>' if fv==0x1000 else ''}"
            else:
                mem_line = f"HEAP @ 0x6000 (0 chunks yet)  |  STACK frame @ ESP=0x{sp:04x} holds 'fn_slot' & 'note'"
        else:
            top_v = self._peek32(sp)
            hp_txt = f"{len(hp)} heap chunk(s)" if hp else "0 heap chunks"
            mem_line = f"STACK top [0x{sp:04x}] = 0x{top_v:08x}  |  Frame base EBP = 0x{bp:04x}  |  HEAP: {hp_txt}"

        # 4. NEXT STEP line
        act_src = next((s for s in src_rows if s.get("active")), None)
        if act_src:
            next_line = f"Paused before C Line {act_src['line']}: {act_src['code'].strip()}  (press Enter / 'ni' for next C line, 'si' for 1 opcode)"
        elif nxt_row:
            next_line = f"Next instruction @ {nxt_row['addrHex']}: {nxt_row['asm']}  (press Enter / 'si' to step, 'c' to run)"
        elif vm.get("result", 0) != 0:
            next_line = "Execution halted — type 'rb' to rewind 1 step, 'r' to restart target, or 'clear' to reset everything."
        else:
            next_line = "Type any x86 instruction (e.g. mov eax, 10), './fact', or 're2' to debug ./bof, ./heap, ./uaf."

        return {"regs": regs_line, "disasm": dis_line, "mem": mem_line, "next": next_line}

    def _snap(self, rows=None):
        st = self.cur_state or {}
        if rows is None:
            rows = self._code_rows(st)
        src_rows = self._source_rows(st)
        return {
            "mode": self.mode,
            "binary": self.binary_tag,
            "state": st,
            "prevVm": (self.prev_state or {}).get("vm", {}),
            "codeRows": rows,
            "sourceLines": src_rows,
            "stepGuide": self._build_step_guide(rows, src_rows),
            "explain": self.last_explain,
            "extra": self.last_extra,
        }

    @staticmethod
    def _detect_and_prepare(kind, code_text):
        raw = code_text.strip()
        if not raw:
            return kind, ""
        # Auto-detect language so clicking the wrong tab/button still works seamlessly
        non_comment = [ln.strip() for ln in raw.splitlines() if ln.strip() and not ln.strip().startswith((";", "//", "#"))]
        has_c_fn = bool(re.search(r'\b(int|void|char)\s+[A-Za-z_]\w*\s*\(', raw)) and "{" in raw and "}" in raw
        looks_asm = (not has_c_fn) and bool(non_comment) and bool(
            re.match(r'^([A-Za-z_]\w*:|(mov|movzx|movsx|lea|add|sub|imul|mul|idiv|div|inc|dec|xor|and|or|not|neg|shl|shr|bswap|push|pop|cmp|test|jmp|je|jz|jne|jnz|jg|jge|jl|jle|loop|call|ret|nop|hlt|halt)\b)', non_comment[0], re.I)
        )
        actual = "c" if has_c_fn else ("asm" if looks_asm else kind)
        if actual == "asm":
            return "asm", raw
        # Normalize common C sugar (#include <...>, ++, --, +=, -=, *=) for the MASM C-subset compiler
        out_lines = []
        for ln in raw.splitlines():
            s = ln.strip()
            if s.startswith("#include") and "<" in s and ">" in s:
                continue
            if '"' not in ln:
                ln = re.sub(r'\b([A-Za-z_]\w*)\s*\+\+', r'\1 = \1 + 1', ln)
                ln = re.sub(r'\+\+\s*([A-Za-z_]\w*)\b', r'\1 = \1 + 1', ln)
                ln = re.sub(r'\b([A-Za-z_]\w*)\s*--', r'\1 = \1 - 1', ln)
                ln = re.sub(r'--\s*([A-Za-z_]\w*)\b', r'\1 = \1 - 1', ln)
                ln = re.sub(r'\b([A-Za-z_]\w*)\s*\+=\s*([^;]+);', r'\1 = \1 + (\2);', ln)
                ln = re.sub(r'\b([A-Za-z_]\w*)\s*-=\s*([^;]+);', r'\1 = \1 - (\2);', ln)
                ln = re.sub(r'\b([A-Za-z_]\w*)\s*\*=\s*([^;]+);', r'\1 = \1 * (\2);', ln)
            out_lines.append(ln)
        norm_c = "\n".join(out_lines).strip()
        if '#include "pwnware_compat.h"' not in norm_c:
            norm_c = '#include "pwnware_compat.h"\n\n' + norm_c
        return "c", norm_c

    def compile_custom(self, kind, code_text):
        with self.lock:
            self.prev_state = self.cur_state
            self.last_extra = ""
            actual_kind, prepared = self._detect_and_prepare(kind, code_text)
            if actual_kind == "asm":
                try:
                    self.mode = "asm"
                    n_ins = self.x86.load_program(prepared)
                    self.binary_tag = "custom.asm"
                    self.cur_state = self.x86.export_state()
                    note = " (auto-detected x86 assembly)" if kind != "asm" else ""
                    self.last_explain = {
                        "guide": f"Assembled custom x86 program ({n_ins} instructions){note} into CODE[0x1000] — press Enter / 'si' to step or 'walk' to animate!",
                        "fetch": f"Assembled {n_ins} instructions", "decode": "custom.asm @ 0x1000",
                        "deltas": ["EIP -> 0x1000"], "alert": "", "alertKind": "info",
                    }
                except Exception as exc:
                    self.last_explain = {
                        "guide": f"x86 Assembly error: {exc}",
                        "fetch": "Assemble failed", "decode": "custom.asm",
                        "deltas": ["Unchanged"], "alert": str(exc), "alertKind": "err",
                    }
                snap = self._snap()
                snap["loadedKind"] = "asm"
                return snap
            else:
                if "main" not in prepared or "{" not in prepared:
                    self.last_explain = {
                        "guide": "C compilation error: define a main() function (e.g. int main() { ... }) — click 'Reset Sample' in [edit] for a working template!",
                        "fetch": "Compile failed", "decode": "custom.c",
                        "deltas": ["Unchanged"], "alert": "Missing main() function", "alertKind": "err",
                    }
                    snap = self._snap()
                    snap["loadedKind"] = "c"
                    return snap
                rel_p = r"targets\custom.c"
                full_p = os.path.join(ROOT, rel_p)
                with open(full_p, "w", encoding="utf-8") as fh:
                    fh.write(prepared + "\n")
                self.mode = "dbg"
                self.binary_tag = "./custom"
                st = self._rpc(f"LOAD 0 {rel_p}")
                if not st.get("ok", True):
                    self.last_explain = {
                        "guide": "C compilation error: supported C subset includes int/char/pointers, if/else, while, functions, printf/puts/gets/malloc/free (click 'Reset Sample' for an example).",
                        "fetch": "Compile failed", "decode": rel_p,
                        "deltas": ["Unchanged"], "alert": st.get("error", "Compile failed"), "alertKind": "err",
                    }
                    snap = self._snap()
                    snap["loadedKind"] = "c"
                    return snap
                self.cur_state = self._normalize_dbg_state(st)
                comp = self.cur_state.get("compiled", {})
                ln0 = self.cur_state["vm"].get("curLine", 0)
                self.last_explain = {
                    "guide": f"MASM C-Compiler compiled your custom C program ({comp.get('codeLen',0)}B bytecode, {comp.get('fnCount',0)} functions) — paused at main() Line {ln0}! Press Enter / 'ni' to step!",
                    "fetch": f"Compiled {rel_p} -> {comp.get('codeLen',0)}B bytecode", "decode": f"Entry @ {self.cur_state['vm']['ipHex']} <main>",
                    "deltas": [f"EIP -> {self.cur_state['vm']['ipHex']}", f"ESP -> {self.cur_state['vm']['spHex']}"],
                    "alert": "", "alertKind": "ok",
                }
                snap = self._snap()
                snap["loadedKind"] = "c"
                return snap

    def snapshot(self):
        with self.lock:
            return self._snap()


engine = PwndbgEngine()

HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>pwnware — x86 & Memory Debugger</title>
<style>
  :root {
    --bg:       #121417;
    --bg-sub:   #16191e;
    --line:     #262b33;
    --fg:       #d8dee9;
    --dim:      #6c7686;
    --hdr:      #81a1c1;
    --code:     #d08770;
    --stack:    #ebcb8b;
    --heap:     #88c0d0;
    --data:     #b48ead;
    --chg:      #bf616a;
    --ok:       #a3be8c;
    --bg-art:   url("__BG_ART__");
  }
  * { box-sizing: border-box; }
  ::-webkit-scrollbar { width: 6px; height: 6px; }
  ::-webkit-scrollbar-track { background: var(--bg); }
  ::-webkit-scrollbar-thumb { background: #2e3440; border-radius: 3px; }
  html { background: var(--bg); }
  body {
    margin: 0; padding: 6px 14px;
    background: transparent; color: var(--fg);
    font-family: 'JetBrains Mono', 'Cascadia Mono', 'Consolas', monospace;
    font-size: 12px; line-height: 1.38;
    height: 100vh; display: flex; flex-direction: column; gap: 4px; overflow: hidden;
  }
  /* Barely-visible x86/CPU blueprint backdrop layered under the whole UI */
  body::before {
    content: ""; position: fixed; inset: 0; z-index: -1;
    background: var(--bg-art) center / cover no-repeat;
    opacity: 0.36; pointer-events: none;
  }

  /* Flat, muted natural-toned terminal palette (no neon boxes or rainbow pills) */
  .legend-bar {
    display: flex; justify-content: space-between; align-items: center;
    font-size: 11.6px; color: var(--dim); padding-bottom: 2px;
  }
  .lg-stack  { color: var(--stack); }
  .lg-heap   { color: var(--heap); }
  .lg-code   { color: var(--code); }
  .lg-data   { color: var(--data); }
  .lg-rwx    { color: var(--chg); text-decoration: underline; }
  .lg-rodata { color: var(--fg); }

  .sec-hdr {
    display: flex; align-items: center; color: var(--hdr); font-weight: 600;
    font-size: 11.4px; margin: 2px 0; white-space: nowrap;
  }
  .sec-hdr::before {
    content: ""; width: 20px; height: 1px; background: var(--line); margin-right: 7px;
  }
  .sec-hdr::after {
    content: ""; flex: 1; height: 1px; background: var(--line); margin-left: 7px;
  }

  /* Step-by-step live architecture & pane guide strip */
  .edu-strip {
    background: rgba(22,25,30,0.78); border-left: 2px solid var(--hdr);
    padding: 6px 10px; font-size: 12.1px; color: var(--fg);
  }
  .edu-grid {
    display: grid; grid-template-columns: 74px 1fr; row-gap: 2px; column-gap: 6px;
    margin-top: 4px; font-size: 11.4px; line-height: 1.36;
  }
  .eg-k { color: var(--hdr); font-weight: 600; }
  .eg-v { color: #9aa5b5; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }

  .alert-row {
    padding: 4px 10px; font-size: 12px; font-weight: 600;
    background: rgba(22,25,30,0.78); border-left: 2px solid var(--chg); color: var(--fg);
  }
  .al-ok   { border-left-color: var(--ok); color: var(--ok); }
  .al-warn { border-left-color: var(--stack); color: var(--stack); }
  .al-err  { border-left-color: var(--chg); color: #e2969d; }

  /* 2-Column Split: Terminal on Left, Registers / Disasm / Source / Stack / Backtrace on Right */
  .main-split {
    flex: 1; display: grid; grid-template-columns: 1.06fr 0.94fr; gap: 14px; min-height: 0;
  }
  .left-col {
    display: flex; flex-direction: column; min-height: 0;
  }
  .right-col {
    display: flex; flex-direction: column; gap: 6px; min-height: 0; overflow-y: auto;
    border-left: 1px solid var(--line); padding-left: 12px;
  }
  .top-panes { display: grid; grid-template-columns: 0.95fr 1.05fr; gap: 10px; }
  .top-panes.with-src { grid-template-columns: 0.95fr 1.05fr; }
  .mid-panes { display: grid; grid-template-columns: 1.25fr 0.75fr; gap: 10px; }
  .pane-box {
    max-height: 132px; overflow-y: auto; white-space: pre;
    font-size: 11.4px; line-height: 1.34; padding: 2px 2px;
    resize: vertical;
  }
  .top-panes .pane-box {
    height: 186px; max-height: 186px;
  }
  #srcWrap .pane-box {
    height: 135px; max-height: 135px;
  }
  .pane-card { position: relative; }
  .pane-acts {
    opacity: 0; transition: opacity 0.14s ease;
    display: inline-flex; gap: 5px; margin-left: 8px;
  }
  .pane-card:hover .pane-acts { opacity: 1; }
  .pane-btn {
    cursor: pointer; user-select: none; color: var(--dim);
    font-size: 10.8px; font-weight: 600; padding: 0 3px;
  }
  .pane-btn:hover { color: var(--fg); }
  .pane-card.collapsed .pane-box { display: none !important; }
  .pane-card.expanded .pane-box {
    height: 360px !important; max-height: 460px !important;
  }
  .r-chg { color: var(--chg); font-weight: 700; }
  .r-std { color: var(--hdr); font-weight: 600; }
  .fl-on { color: var(--fg); font-weight: 700; }
  .fl-off { color: var(--dim); }
  .cur-arrow { color: var(--ok); font-weight: 700; }
  .ran-mark  { color: var(--stack); }
  .src-ln { cursor: pointer; user-select: none; color: var(--dim); }
  .src-ln:hover { color: var(--fg); }

  .chk-item {
    cursor: pointer; user-select: none; margin-left: 8px; font-size: 11.3px;
  }
  .chk-on  { color: var(--ok); }
  .chk-off { color: var(--dim); }

  /* Flat Inline Terminal Stream */
  #term {
    flex: 1; border-top: 1px solid var(--line);
    padding: 5px 4px; overflow-y: auto; min-height: 160px; cursor: text;
  }
  .h-entry { margin-bottom: 7px; }
  .h-cmd-line { color: var(--fg); }
  .h-note { color: var(--fg); padding-left: 14px; font-size: 11.9px; font-weight: 500; }
  .h-step-sub { color: #8c97a8; padding-left: 14px; font-size: 11.4px; white-space: pre-wrap; }
  .h-step-k { color: var(--hdr); font-weight: 600; }
  .h-delta { color: var(--dim); padding-left: 14px; font-size: 11.4px; }
  .h-out {
    color: var(--fg); padding-left: 14px; white-space: pre; overflow-x: auto;
    font-size: 11.8px; line-height: 1.36; margin-top: 3px;
  }
  .prompt-row { display: flex; align-items: center; white-space: pre; padding: 2px 0; }
  .pwnware-p { color: var(--chg); font-weight: 700; }
  .pwnware-b { color: var(--hdr); }
  #inlineText { color: var(--fg); }
  .cursor {
    display: inline-block; width: 7.5px; height: 14px; background: var(--fg);
    vertical-align: text-bottom; animation: blink 1s step-end infinite;
  }
  @keyframes blink { 50% { opacity: 0; } }
  #hiddenKey { position: fixed; opacity: 0; pointer-events: none; left: -9999px; }
  /* Clean collapsible Code Studio overlay (only visible when opened via 'edit' or [edit]) */
  #studioModal {
    display: none; position: fixed; inset: 0; background: rgba(8,10,13,0.82); z-index: 50;
    align-items: center; justify-content: center;
  }
  .studio-card {
    background: var(--bg-sub); border: 1px solid var(--line); border-radius: 6px;
    width: min(720px, 92vw); padding: 12px 14px; display: flex; flex-direction: column; gap: 8px;
  }
  .studio-top { display: flex; justify-content: space-between; align-items: center; color: var(--hdr); font-weight: 600; }
  #studioCode {
    width: 100%; height: 240px; background: var(--bg); color: var(--fg);
    border: 1px solid var(--line); border-radius: 4px; padding: 8px 10px;
    font-family: inherit; font-size: 12.2px; line-height: 1.42; resize: vertical;
  }
  #studioCode:focus { outline: none; border-color: var(--hdr); }
  .studio-btn {
    background: #1f2630; color: var(--fg); border: 1px solid var(--line);
    padding: 4px 11px; border-radius: 4px; font-family: inherit; font-size: 11.8px; cursor: pointer;
  }
  .studio-btn.pri { border-color: var(--hdr); color: var(--hdr); font-weight: 600; }
</style>
</head>
<body onclick="hk.focus()">

<div class="legend-bar">
  <div>
    LEGEND: <span class="lg-stack">STACK</span> | <span class="lg-heap">HEAP</span> | <span class="lg-code">CODE</span> | <span class="lg-data">DATA</span> | <span class="lg-rwx">RWX</span> | <span class="lg-rodata">RODATA</span>
  </div>
  <div id="chkBar" title="Click protection flag to toggle"></div>
</div>

<div class="edu-strip">
  <div id="exGuide" style="font-weight:600">—</div>
  <div class="edu-grid" id="exStepGrid"></div>
</div>
<div id="alertBox"></div>

<div class="main-split">
  <div class="left-col">
    <div id="term">
      <div style="color:var(--dim);margin-bottom:4px">pwnware: x86 ISA &amp; memory debugger initialized (64 KB address space)</div>
      <div id="termHistory"></div>
      <div class="prompt-row">
        <span id="promptLbl"><span class="pwnware-p">pwnware&gt;</span> </span><span id="inlineText"></span><span class="cursor"></span>
      </div>
    </div>
  </div>

  <div class="right-col">
    <div class="top-panes" id="topPanes">
      <div class="pane-card" id="cardRegs">
        <div class="sec-hdr">[ REGISTERS ]<span class="pane-acts"><span class="pane-btn" title="Expand" onclick="event.stopPropagation();togglePane('cardRegs','expand')">[+]</span><span class="pane-btn" title="Crop / Close" onclick="event.stopPropagation();togglePane('cardRegs','collapse')">[-]</span></span></div>
        <div class="pane-box" id="regsPane"></div>
      </div>
      <div class="pane-card" id="cardDisasm">
        <div class="sec-hdr">[ DISASM ]<span class="pane-acts"><span class="pane-btn" title="Expand" onclick="event.stopPropagation();togglePane('cardDisasm','expand')">[+]</span><span class="pane-btn" title="Crop / Close" onclick="event.stopPropagation();togglePane('cardDisasm','collapse')">[-]</span></span></div>
        <div class="pane-box" id="disasmPane"></div>
      </div>
    </div>

    <div class="pane-card" id="srcWrap" style="display:none">
      <div class="sec-hdr">[ SOURCE (CODE) ]<span class="pane-acts"><span class="pane-btn" title="Expand" onclick="event.stopPropagation();togglePane('srcWrap','expand')">[+]</span><span class="pane-btn" title="Crop / Close" onclick="event.stopPropagation();togglePane('srcWrap','collapse')">[-]</span></span></div>
      <div class="pane-box" id="srcPane"></div>
    </div>

    <div class="mid-panes">
      <div class="pane-card" id="cardStack">
        <div class="sec-hdr">[ STACK ]<span class="pane-acts"><span class="pane-btn" title="Expand" onclick="event.stopPropagation();togglePane('cardStack','expand')">[+]</span><span class="pane-btn" title="Crop / Close" onclick="event.stopPropagation();togglePane('cardStack','collapse')">[-]</span></span></div>
        <div class="pane-box" id="stackPane"></div>
      </div>
      <div class="pane-card" id="cardHeap">
        <div class="sec-hdr">[ HEAP ]<span class="pane-acts"><span class="pane-btn" title="Expand" onclick="event.stopPropagation();togglePane('cardHeap','expand')">[+]</span><span class="pane-btn" title="Crop / Close" onclick="event.stopPropagation();togglePane('cardHeap','collapse')">[-]</span></span></div>
        <div class="pane-box" id="heapPane"></div>
      </div>
      <div class="pane-card" id="cardBt">
        <div class="sec-hdr">[ BACKTRACE ]<span class="pane-acts"><span class="pane-btn" title="Expand" onclick="event.stopPropagation();togglePane('cardBt','expand')">[+]</span><span class="pane-btn" title="Crop / Close" onclick="event.stopPropagation();togglePane('cardBt','collapse')">[-]</span></span></div>
        <div class="pane-box" id="btPane"></div>
      </div>
    </div>

    <div class="pane-card" id="cardExplain">
      <div class="sec-hdr">[ EXPLANATION &amp; OVERWRITES ]<span class="pane-acts"><span class="pane-btn" title="Expand" onclick="event.stopPropagation();togglePane('cardExplain','expand')">[+]</span><span class="pane-btn" title="Crop / Close" onclick="event.stopPropagation();togglePane('cardExplain','collapse')">[-]</span></span></div>
      <div class="pane-box" id="explainPane" style="white-space:pre-wrap;max-height:115px;"></div>
    </div>
  </div>
</div>
<input id="hiddenKey" type="text" autocomplete="off" spellcheck="false" />

<div id="studioModal" onclick="closeStudio()">
  <div class="studio-card" onclick="event.stopPropagation()">
    <div class="studio-top">
      <div style="display:flex;align-items:center;gap:8px">
        <span id="studioTitle">Live Code Studio</span>
        <button class="studio-btn" id="tabAsm" onclick="switchStudioTab('asm')">x86 Assembly ([vm])</button>
        <button class="studio-btn" id="tabC" onclick="switchStudioTab('c')">C Program ([re2])</button>
      </div>
      <div style="display:flex;gap:6px">
        <button class="studio-btn" onclick="resetStudioSample()">Reset Sample</button>
        <button class="studio-btn" onclick="closeStudio()">Close (Esc)</button>
      </div>
    </div>
    <textarea id="studioCode" spellcheck="false"></textarea>
    <div style="display:flex;justify-content:space-between;align-items:center">
      <span style="color:var(--dim);font-size:11.2px" id="studioHint">Ctrl+Enter to assemble &amp; load into 64 KB VM</span>
      <div style="display:flex;gap:6px">
        <button class="studio-btn pri" id="studioRunBtn" onclick="submitStudio()">Assemble &amp; Load x86 ([vm])</button>
      </div>
    </div>
  </div>
</div>

<script>
const hk = document.getElementById('hiddenKey');
const inlineText = document.getElementById('inlineText');
const term = document.getElementById('term');
const histEl = document.getElementById('termHistory');
let cmdHistory = [];
let histIdx = -1;
let lastRepeat = '';
let curProt = {nx:0, aslr:0, canary:0, bounds:0};
let curMode = 'asm';

function esc(s) {
  return String(s ?? '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
}
function u32(hexStr) { return (parseInt(hexStr, 16) >>> 0); }
function s32(hexStr) { const u = u32(hexStr); return u >= 0x80000000 ? u - 0x100000000 : u; }

function colorAddr(val) {
  const u = typeof val === 'number' ? val : u32(val);
  const hx = '0x' + u.toString(16);
  if (u >= 0x1000 && u < 0x1800) return `<span class="lg-code">${hx}</span>`;
  if (u >= 0x6000 && u < 0x6800) return `<span class="lg-heap">${hx}</span>`;
  if (u >= 0xE800 && u < 0xF000) return `<span class="lg-stack">${hx}</span>`;
  return `<span style="color:var(--dim)">${hx}</span>`;
}

function togglePane(cardId, action) {
  const el = document.getElementById(cardId);
  if (!el) return;
  if (action === 'collapse') {
    el.classList.remove('expanded');
    el.classList.toggle('collapsed');
  } else {
    if (el.classList.contains('collapsed')) {
      el.classList.remove('collapsed');
    } else {
      el.classList.toggle('expanded');
    }
  }
}

async function toggleProt(k) {
  await window.execPwndbg(`set ${k} ${curProt[k] ? 'off' : 'on'}`);
  if (curMode === 'dbg') await window.execPwndbg('r');
}
async function toggleBp(ln, hasBp, bps) {
  if (!hasBp) await window.execPwndbg(`b ${ln}`);
  else {
    const m = (bps || []).find(b => b.kind === 2 && b.val === ln);
    if (m !== undefined) await window.execPwndbg(`del ${m.id}`);
  }
}

hk.addEventListener('input', () => { inlineText.textContent = hk.value; });
hk.addEventListener('keydown', async (e) => {
  if (e.key === 'Enter') {
    e.preventDefault();
    let c = hk.value.trim();
    hk.value = ''; inlineText.textContent = '';
    if (!c && lastRepeat) c = lastRepeat;
    if (c) await window.execPwndbg(c);
  } else if (e.key === 'ArrowUp') {
    e.preventDefault();
    if (cmdHistory.length && histIdx > 0) { histIdx--; hk.value = cmdHistory[histIdx]; inlineText.textContent = hk.value; }
  } else if (e.key === 'ArrowDown') {
    e.preventDefault();
    if (histIdx < cmdHistory.length - 1) { histIdx++; hk.value = cmdHistory[histIdx]; }
    else { histIdx = cmdHistory.length; hk.value = ''; }
    inlineText.textContent = hk.value;
  } else if (e.ctrlKey && e.key.toLowerCase() === 'l') {
    e.preventDefault(); histEl.innerHTML = '';
  }
});
document.addEventListener('keydown', (e) => {
  if (document.getElementById('studioModal').style.display === 'flex') {
    if (e.key === 'Escape') closeStudio();
    if (e.ctrlKey && e.key === 'Enter') submitStudio();
    return;
  }
  if (document.activeElement !== hk && !e.ctrlKey && !e.metaKey && !e.altKey) hk.focus();
});

const SAMPLE_ASM = `; Write any multi-line x86 program with labels!\nmov eax, 1\nmov ecx, 5\nfact_loop:\nimul eax, ecx\nloop fact_loop\npush eax\nhlt`;
const SAMPLE_C = `int factorial(int n) {\n    int res = 1;\n    while (n > 1) {\n        res = res * n;\n        n = n - 1;\n    }\n    return res;\n}\n\nint main() {\n    int ans = factorial(5);\n    printf("  factorial(5) = %d\\n", ans);\n    return 0;\n}`;
let studioTab = 'asm';
const studioBuf = { asm: SAMPLE_ASM, c: SAMPLE_C };

function syncStudioUI() {
  const isC = studioTab === 'c';
  document.getElementById('tabAsm').className = 'studio-btn' + (!isC ? ' pri' : '');
  document.getElementById('tabC').className = 'studio-btn' + (isC ? ' pri' : '');
  document.getElementById('studioRunBtn').textContent = isC ? 'Compile & Debug C in MASM ([re2])' : 'Assemble & Load x86 ([vm])';
  document.getElementById('studioHint').textContent = isC
    ? 'Supports int/char/pointers, if/else, while, functions, printf/puts/gets/malloc/free (Ctrl+Enter)'
    : 'Supports 75+ x86 instructions & labels (Ctrl+Enter to assemble into CODE[0x1000])';
}
function switchStudioTab(nextTab) {
  const ta = document.getElementById('studioCode');
  studioBuf[studioTab] = ta.value;
  studioTab = nextTab;
  ta.value = studioBuf[studioTab];
  syncStudioUI();
  ta.focus();
}
function resetStudioSample() {
  studioBuf[studioTab] = (studioTab === 'c') ? SAMPLE_C : SAMPLE_ASM;
  document.getElementById('studioCode').value = studioBuf[studioTab];
}
function openStudio() {
  const m = document.getElementById('studioModal');
  const ta = document.getElementById('studioCode');
  studioTab = (curMode === 'dbg') ? 'c' : 'asm';
  ta.value = studioBuf[studioTab];
  syncStudioUI();
  m.style.display = 'flex';
  ta.focus();
}
function closeStudio() {
  studioBuf[studioTab] = document.getElementById('studioCode').value;
  document.getElementById('studioModal').style.display = 'none';
  hk.focus();
}
async function submitStudio() {
  const code = document.getElementById('studioCode').value;
  studioBuf[studioTab] = code;
  const kind = studioTab;
  closeStudio();
  const r = await fetch('/studio', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({kind, code}) });
  const d = await r.json();
  const actualKind = d.loadedKind || kind;
  lastRepeat = actualKind === 'c' ? 'ni' : 'si';
  render(d);
  const ex = d.explain || {};
  const entry = document.createElement('div');
  entry.className = 'h-entry';
  entry.innerHTML = `<div class="h-cmd-line"><span class="pwnware-p">pwnware</span> <span class="pwnware-b">[studio]</span><span class="pwnware-p">&gt;</span> loaded ${actualKind === 'c' ? 'custom.c (MASM C-compiler)' : 'custom.asm (2-pass x86)'}</div>` +
    `<div class="h-note">↳ ${esc(ex.guide || '')}</div>`;
  histEl.appendChild(entry);
  term.scrollTop = term.scrollHeight;
}

function render(d) {
  const st = d.state || {};
  const vm = st.vm || {};
  const pvm = d.prevVm || {};
  const ex = d.explain || {};
  const p = st.protections || {};
  curProt = p; curMode = d.mode || 'asm';

  const flagItem = (k, lbl, on) => `<span class="chk-item ${on ? 'chk-on' : 'chk-off'}" onclick="event.stopPropagation();toggleProt('${k}')">${lbl}:${on?'on':'off'}</span>`;
  const modeSwitch = d.mode === 'dbg'
    ? `<span class="chk-item" style="color:var(--dim)" onclick="event.stopPropagation();execPwndbg('vm')">[vm]</span><span class="chk-item chk-on" style="font-weight:700">[re2${d.binary ? ' '+esc(d.binary) : ''}]</span>`
    : `<span class="chk-item chk-on" style="font-weight:700">[vm]</span><span class="chk-item" style="color:var(--dim)" onclick="event.stopPropagation();execPwndbg('re2')">[re2]</span>`;
  document.getElementById('chkBar').innerHTML =
    modeSwitch +
    `<span class="chk-item" style="color:var(--hdr)" onclick="event.stopPropagation();openStudio()">[edit]</span>` +
    `<span class="chk-item" style="color:var(--dim)" onclick="event.stopPropagation();execPwndbg('clear')" title="Reset CPU, DISASM, REGISTERS &amp; terminal">[clear]</span>` +
    `<span style="margin-left:8px;color:var(--line)">|</span>` +
    flagItem('nx','nx',p.nx) + flagItem('aslr','aslr',p.aslr) + flagItem('canary','canary',p.canary) + flagItem('bounds','bounds',p.bounds);

  document.getElementById('exGuide').textContent = ex.guide || '—';
  const sg = d.stepGuide || {};
  document.getElementById('exStepGrid').innerHTML =
    `<span class="eg-k">[REGS]</span><span class="eg-v" title="${esc(sg.regs||'')}">${esc(sg.regs||'—')}</span>` +
    `<span class="eg-k">[DISASM]</span><span class="eg-v" title="${esc(sg.disasm||'')}">${esc(sg.disasm||'—')}</span>` +
    `<span class="eg-k">[MEMORY]</span><span class="eg-v" title="${esc(sg.mem||'')}">${esc(sg.mem||'—')}</span>` +
    `<span class="eg-k">[NEXT]</span><span class="eg-v" style="color:var(--stack)" title="${esc(sg.next||'')}">${esc(sg.next||'—')}</span>`;

  const ab = document.getElementById('alertBox');
  if (ex.alert) {
    const cls = ex.alertKind === 'err' ? 'al-err' : (ex.alertKind === 'ok' ? 'al-ok' : 'al-warn');
    ab.innerHTML = `<div class="alert-row ${cls}">${esc(ex.alert)}</div>`;
  } else ab.innerHTML = '';

  // REGISTERS pane
  const regList = [
    ['EAX', vm.eax ?? 0, pvm.eax, vm.eaxHex || '0x0'],
    ['EBX', vm.ebx ?? 0, pvm.ebx, vm.ebxHex || '0x0'],
    ['ECX', vm.ecx ?? 0, pvm.ecx, vm.ecxHex || '0x0'],
    ['EDX', vm.edx ?? 0, pvm.edx, vm.edxHex || '0x0'],
    ['EDI', vm.edi ?? 0, pvm.edi, vm.ediHex || '0x0'],
    ['ESI', vm.esi ?? 0, pvm.esi, vm.esiHex || '0x0'],
    ['EBP', vm.bp ?? 0xEFF0, pvm.bp, vm.bpHex || '0xeff0'],
    ['ESP', vm.sp ?? 0xEFF0, pvm.sp, vm.spHex || '0xeff0'],
    ['EIP', vm.ip ?? 0x1000, pvm.ip, vm.ipHex || '0x1000'],
  ];
  const stkMap = {};
  (st.stack || []).forEach(s => { stkMap[s.addr] = s; });
  const regLines = regList.map(([nm, cur, prev, hx]) => {
    const chg = (prev !== undefined && cur !== prev);
    const clickBit = `style="cursor:pointer" title="Click to inspect ${nm} in 32-bit binary" onclick="event.stopPropagation();execPwndbg('bits $${nm.toLowerCase()}')"`;
    const pfx = chg ? `<span class="r-chg" ${clickBit}>*${nm.padEnd(4)}</span>` : ` <span class="r-std" ${clickBit}>${nm.padEnd(4)}</span>`;
    const u = u32(hx);
    let tail = '';
    if (nm === 'EIP') {
      const fn = vm.curFunc ? ` <span style="color:var(--dim)">&lt;${esc(vm.curFunc)}&gt;</span>` : '';
      const nxtRow = (d.codeRows || []).find(r => r.isNext);
      const hijacked = (d.mode === 'dbg' && (vm.curFunc === 'admin_shell' || vm.curFunc === 'admin_panel' || u < 0x1000 || u >= 0x1800));
      const tag = hijacked ? ` <span class="r-chg">[${u >= 0x1000 && u < 0x1800 ? 'REDIRECTED' : 'NON-CODE!'}]</span>` : '';
      tail = fn + (nxtRow ? ` ◂— ${esc(nxtRow.asm)}` : '') + tag;
    } else if (nm === 'EBP' && (u === 0x42424242 || u === 0x41414141 || (d.mode === 'dbg' && u !== 0 && (u < 0xE800 || u >= 0xF000)))) {
      tail = ` <span class="r-chg">[CORRUPTED]</span>`;
    } else if ((nm === 'ESP' || nm === 'EBP') && stkMap[u]) {
      tail = ` —▸ ${colorAddr(stkMap[u].val)} <span style="color:var(--dim)">(${esc(stkMap[u].ascii)})</span>`;
    } else if (u !== 0) {
      tail = ` ◂— ${cur}`;
    }
    const was = (chg && prev !== undefined && nm !== 'EIP') ? ` <span style="color:var(--dim)">(was ${nm==='ESP'||nm==='EBP' ? '0x'+(prev>>>0).toString(16) : prev})</span>` : '';
    return `${pfx} ${colorAddr(u)}${tail}${was}`;
  });
  const fl = vm.flags || {};
  const fBits = ['cf','pf','af','zf','sf','if','df','of'].map(k =>
    fl[k] ? `<span class="fl-on">${k.toUpperCase()}</span>` : `<span class="fl-off">${k}</span>`
  ).join(' ');
  regLines.push(` <span class="r-std">EFLAGS</span> 0x${(vm.eflags ?? 0x202).toString(16)} [ ${fBits} ]`);
  document.getElementById('regsPane').innerHTML = regLines.join('\n');

  // DISASM + SOURCE panes
  const tp = document.getElementById('topPanes');
  const sw = document.getElementById('srcWrap');
  const bpsJson = JSON.stringify(st.breakpoints || []).replace(/"/g, '&quot;');
  if (d.sourceLines && d.sourceLines.length) {
    tp.classList.add('with-src'); sw.style.display = 'block';
    document.getElementById('srcPane').innerHTML = d.sourceLines.map(s => {
      const m = s.bp ? '<span style="color:var(--chg)">●</span>' : (s.active ? '<span class="cur-arrow">►</span>' : ' ');
      const stTxt = s.active ? 'color:var(--fg);font-weight:600;' : 'color:var(--dim);';
      return `<div style="${stTxt}" ${s.active?'id="actSrc"':''}>${m} <span class="src-ln" onclick="event.stopPropagation();toggleBp(${s.line},${s.bp},${bpsJson})">${String(s.line).padStart(2)}</span>  ${esc(s.code)}</div>`;
    }).join('');
    const as = document.getElementById('actSrc'); if (as) as.scrollIntoView({block:'nearest'});
  } else {
    tp.classList.remove('with-src'); sw.style.display = 'none';
  }

  const cRows = d.codeRows || [];
  let disHtml = cRows.map(r => {
    const ptr = r.isNext ? '<span class="cur-arrow">►</span>' : (r.justRan ? '<span class="ran-mark">·</span>' : ' ');
    const sym = r.func ? ` <span style="color:var(--dim)">&lt;${esc(r.func)}${r.funcOff ? '+'+r.funcOff : ''}&gt;</span>` : '';
    const fg = r.isNext ? 'color:var(--fg);font-weight:600;' : 'color:#b8c1cf;';
    return `<div style="${fg}" ${r.isNext?'id="actDis"':''}> ${ptr} <span class="lg-code">${esc(r.addrHex)}</span>${sym.padEnd(10)} <span style="color:var(--dim)">${esc((r.bytes||'').padEnd(14))}</span> ${esc(r.asm)}</div>`;
  }).join('');
  if (d.mode === 'asm') {
    disHtml += `<div id="actDis"> <span class="cur-arrow">►</span> <span class="lg-code">${esc(vm.ipHex||'0x1000')}</span> <span style="color:var(--dim)">&lt;eip&gt;</span></div>`;
  }
  document.getElementById('disasmPane').innerHTML = disHtml;
  const ad = document.getElementById('actDis'); if (ad) ad.scrollIntoView({block:'nearest'});

  // STACK (telescope) pane
  const stk = st.stack || [];
  document.getElementById('stackPane').innerHTML = stk.map((s, idx) => {
    const off = (idx * 4).toString(16).padStart(4, '0');
    const idxHex = idx.toString(16).padStart(2, '0');
    let regTag = '    ';
    if (s.addr === vm.sp && s.addr === vm.bp) regTag = '<span style="color:var(--stack)">sp,bp</span>';
    else if (s.addr === vm.sp) regTag = '<span style="color:var(--stack)">esp </span>';
    else if (s.addr === vm.bp) regTag = '<span style="color:var(--hdr)">ebp </span>';
    const vU = u32(s.val);
    const valDisp = (vU >= 0x1000 && vU < 0xF000) ? `—▸ ${colorAddr(vU)}` : `◂— 0x${vU.toString(16)} <span style="color:var(--dim)">(${s32(s.val)})</span>`;
    const asc = s.ascii && s.ascii !== '....' ? ` <span style="color:var(--dim)">'${esc(s.ascii)}'</span>` : '';
    const isCorruptBp = (s.label === 'saved BP' && (vU === 0x42424242 || vU === 0x41414141));
    const isHijackRet = (s.label === 'ret addr' && (vU === 0x1000 || (vU >= 0xE800 && vU < 0xF000)));
    const abused = isCorruptBp || isHijackRet;
    const roleTag = isHijackRet ? ` <span class="r-chg">[OVERWRITTEN -> ${vU===0x1000?'admin_shell':'STACK'}]</span>`
      : (isCorruptBp ? ` <span class="r-chg">[CORRUPTED saved BP]</span>`
      : (s.label ? ` <span style="color:var(--data)">[${esc(s.label)}]</span>` : ''));
    const modStyle = abused ? 'background:rgba(191,97,106,0.16);border-left:2px solid var(--chg);padding-left:4px;' : (s.modified ? 'color:#e2969d;' : '');
    return `<div style="${modStyle}"><span style="color:var(--dim)">${idxHex}:${off}│</span> ${regTag} <span class="lg-stack">${esc(s.addrHex.toLowerCase())}</span> ${valDisp}${asc}${roleTag}</div>`;
  }).join('') || '<span style="color:var(--dim)">(empty)</span>';

  // BACKTRACE pane
  const bt = st.backtrace || [];
  document.getElementById('btPane').innerHTML = bt.map((f, i) => {
    const m = i === 0 ? '<span class="cur-arrow">►</span>' : ' ';
    const fn = f.func || '_start';
    const ln = f.line ? `<span style="color:var(--dim)">:${f.line}</span>` : '';
    return ` ${m} <span style="color:var(--dim)">${f.frame}</span>   ${colorAddr(f.addr)} ${esc(fn)}${ln}`;
  }).join('\n');

  const hpEl = document.getElementById('heapPane');
  if (hpEl) {
    const heap = st.heap || [];
    if (!heap.length) {
      hpEl.innerHTML = `<span style="color:var(--dim)">0x6000..0x67ff (no heap chunks allocated)</span>`;
    } else {
      hpEl.innerHTML = heap.map((ch, idx) => {
        const addr = ch.addrHex || ('0x' + Number(ch.addr || 0).toString(16));
        const sz = ch.size || 0;
        const isFree = !!ch.freed;
        const isBad = !!ch.corrupted;
        const stCol = isBad ? 'var(--rwx)' : (isFree ? 'var(--dim)' : 'var(--heap)');
        const stTxt = isBad ? 'CORRUPTED' : (isFree ? 'FREED' : 'ALLOCATED');
        const val = ch.valHex || ch.dataHex || '';
        return `<span style="color:var(--dim)">#${idx}</span> ${colorAddr(addr)} <span style="color:var(--dim)">${sz}B</span> <span style="color:${stCol};font-weight:600">${stTxt}</span>${val ? ' <span style="color:var(--dim)">' + esc(val) + '</span>' : ''}`;
      }).join('\n');
    }
  }

  const modeLbl = d.mode === 'dbg'
    ? `<span class="pwnware-b">[re2${d.binary ? ' ' + esc(d.binary) : ''}]</span>`
    : `<span style="color:var(--dim)">[vm]</span>`;
  document.getElementById('promptLbl').innerHTML = `<span class="pwnware-p">pwnware</span> ${modeLbl}<span class="pwnware-p">&gt;</span> `;

  // Right-side live [ EXPLANATION & OVERWRITES ] card
  const ep = document.getElementById('explainPane');
  if (ep) {
    const sg2 = d.stepGuide || {};
    const guideLine = esc((d.explain && d.explain.guide) || '—');
    const memLine = esc(sg2.mem || '—');
    const regLine = esc(sg2.regs || '—');
    ep.innerHTML =
      `<div style="color:var(--fg);font-weight:600;margin-bottom:2px">${guideLine}</div>` +
      `<div style="color:var(--stack)"><span style="color:var(--hdr);font-weight:600">[ADDR/MEM]</span> ${memLine}</div>` +
      `<div style="color:var(--dim)"><span style="color:var(--hdr);font-weight:600">[REGS]</span>     ${regLine}</div>`;
  }
}

window.execPwndbg = async function(cmd) {
  const clean = String(cmd ?? '').trim();
  const low = clean.toLowerCase();
  if (low === 'clear' || low === 'cls') {
    histEl.innerHTML = '';
    lastRepeat = '';
    const r0 = await fetch('/exec', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({cmd:'clear'}) });
    const d0 = await r0.json();
    render(d0);
    return d0;
  }
  if (low === 'edit' || low === 'studio') { openStudio(); return; }
  if (low === 'walk') {
    for (let step = 0; step < 32; step++) {
      const stepCmd = curMode === 'dbg' ? 'ni' : 'si';
      const res = await window.execPwndbg(stepCmd);
      const rCode = ((res && res.state && res.state.vm) ? res.state.vm.result : 0);
      const guideTxt = (res && res.explain && res.explain.guide) || '';
      if (rCode !== 0 || guideTxt.includes('HLT') || guideTxt.includes('already reached HLT')) break;
      await new Promise(r => setTimeout(r, 850));
    }
    return;
  }
  if (clean) {
    cmdHistory.push(clean); histIdx = cmdHistory.length;
    const v0 = clean.split(/\s+/)[0].toLowerCase();
    if (['ni','nexti','n','si','stepi','s','c','rb'].includes(v0)) lastRepeat = v0;
    else if (['./bof','./bof-nx','./bof-stub','./heap','./uaf','./demo'].includes(v0)) lastRepeat = 'ni';
    else if (['./fact','./fib','./endian'].includes(v0)) lastRepeat = 'si';
    else if (v0 === 'vm' || v0 === 're2' || v0 === 'reset') lastRepeat = '';
  }
  const r = await fetch('/exec', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({cmd:clean}) });
  const d = await r.json();
  render(d);
  if (clean) {
    const ex = d.explain || {};
    const sg = d.stepGuide || {};
    const v0 = clean.split(/\s+/)[0].toLowerCase();
    const showStepBreakdown = (
      ['ni','nexti','n','si','stepi','s','c','continue','rb','r','run','restart','./bof','./bof-nx','./bof-stub','./heap','./uaf','./demo'].includes(v0)
      || (d.mode === 'asm' && !['bits','frame','stats','cpi','help','h','?','matrix','re2','vm','set'].includes(v0))
    );
    const mTag = d.mode === 'dbg'
      ? `<span class="pwnware-b">[re2${d.binary ? ' ' + esc(d.binary) : ''}]</span>`
      : `<span style="color:var(--dim)">[vm]</span>`;
    const stepHtml = showStepBreakdown && sg.regs ? (
      `<div class="h-step-sub"><span class="h-step-k">[REGS]  </span> ${esc(sg.regs)}</div>` +
      `<div class="h-step-sub"><span class="h-step-k">[DISASM]</span> ${esc(sg.disasm)}</div>` +
      `<div class="h-step-sub"><span class="h-step-k">[MEMORY]</span> ${esc(sg.mem)}</div>`
    ) : '';
    const entry = document.createElement('div');
    entry.className = 'h-entry';
    entry.innerHTML =
      `<div class="h-cmd-line"><span class="pwnware-p">pwnware</span> ${mTag}<span class="pwnware-p">&gt;</span> ${esc(clean)}</div>` +
      `<div class="h-note">↳ ${esc(ex.guide || '')}</div>` +
      stepHtml +
      (d.extra ? `<div class="h-out">${esc(d.extra)}</div>` : '');
    histEl.appendChild(entry);
    term.scrollTop = term.scrollHeight;
  }
  return d;
};

(async () => {
  const r = await fetch('/state');
  render(await r.json());
  hk.focus();
})();
</script>
</body>
</html>
"""

_BG_ART_URI = (
    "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"
)
HTML = HTML.replace("__BG_ART__", "data:image/png;base64," + _BG_ART_URI)

class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass
    def do_GET(self):
        if self.path == "/state":
            body = json.dumps(engine.snapshot()).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)
        else:
            body = HTML.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(body)
    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length) if length else b"{}"
        payload = json.loads(raw.decode("utf-8"))
        if self.path == "/studio":
            snap = engine.compile_custom(payload.get("kind", "asm"), payload.get("code", ""))
        else:
            snap = engine.execute(payload.get("cmd", ""))
        body = json.dumps(snap).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body)

if __name__ == "__main__":
    import sys, webbrowser
    port = PORT
    srv = None
    for cand in range(PORT, PORT + 10):
        try:
            http.server.ThreadingHTTPServer.allow_reuse_address = False
            srv = http.server.ThreadingHTTPServer(("127.0.0.1", cand), Handler)
            port = cand
            break
        except OSError:
            continue
    if srv is None:
        raise SystemExit("Could not bind local port 8790..8799")
    url = f"http://127.0.0.1:{port}"
    print(f"pwnware Visual Debugger Live -> {url}", flush=True)
    if "--open" in sys.argv:
        threading.Timer(0.35, lambda: webbrowser.open(url)).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass