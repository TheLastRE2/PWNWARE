;=============================================================================
;  PWNWARE-ASM  |  src/defs.inc
;  Constants, Opcodes, VM Registers, Memory Regions, Symbol & Debugger Tables
;=============================================================================

;---------------------------- memory geometry --------------------------------
MEM_SIZE        = 10000h        ; 64 KB virtual address space
REG_SIZE        = 800h          ; 2 KB per region (CODE, HEAP, STACK)
CODE_DEFAULT    = 1000h         ; default CODE base  (ASLR off)
HEAP_DEFAULT    = 6000h         ; default HEAP base  (ASLR off)
STACK_DEFAULT   = 0F000h        ; default STACK top  (ASLR off)
ASLR_STEP       = 800h          ; randomisation granularity
ASLR_SLOTS      = 7             ; k = 1..7 -> non-overlapping slots
STACK_GAP       = 16            ; bytes above _start frame
MAX_STEPS       = 8000          ; infinite-loop safeguard

;---------------------------- region permissions -----------------------------
PERM_R          = 1
PERM_W          = 2
PERM_X          = 4

;---------------------------- VM execution results ---------------------------
RES_RUNNING     = 0
RES_HALT        = 1
RES_NX          = 2
RES_SEGV        = 3
RES_CANARY      = 4
RES_BADOP       = 5
RES_PERM        = 6
RES_BOUNDS      = 7
RES_BREAK       = 8
RES_WATCH       = 9
RES_LIMIT       = 10

;---------------------------- stack-VM opcodes -------------------------------
OP_NOP          = 00h
OP_PUSH         = 01h           ; imm32
OP_POP          = 02h
OP_DUP          = 03h
OP_SWAP         = 04h
OP_ADD          = 05h
OP_SUB          = 06h
OP_MUL          = 07h
OP_DIV          = 08h
OP_NEG          = 09h
OP_EQ           = 0Ah
OP_NE           = 0Bh
OP_LT           = 0Ch
OP_GT           = 0Dh
OP_LE           = 0Eh
OP_GE           = 0Fh
OP_JMP          = 10h           ; code-relative off32
OP_JZ           = 11h           ; code-relative off32
OP_JNZ          = 12h           ; code-relative off32
OP_CALL         = 13h           ; code-relative off32
OP_CALLI        = 14h           ; indirect call via TOS
OP_RET          = 15h
OP_LOAD         = 16h
OP_STORE        = 17h
OP_LOADB        = 18h
OP_STOREB       = 19h
OP_ENTER        = 1Ah           ; localBytes32
OP_LEAVE        = 1Bh
OP_LEABP        = 1Ch           ; signed off32 relative to BP
OP_ADDR         = 1Dh           ; code-relative off32 -> codeBase + off
OP_MALLOC       = 1Eh
OP_FREE         = 1Fh
OP_GETS         = 20h
OP_PUTS         = 21h
OP_PRINTF       = 22h           ; totalArgs32 (fmt + args)
OP_PRIV         = 23h           ; simulated privileged target
OP_SETRV        = 24h
OP_GETRV        = 25h
OP_POPN         = 26h           ; pop count32 dwords
OP_HALT         = 27h           ; nonzero so stubs contain no NUL bytes
OP_MOV_EAX      = 28h           ; mov eax, imm32
OP_MOV_EBX      = 29h           ; mov ebx, imm32
OP_MOV_ECX      = 2Ah           ; mov ecx, imm32
OP_MOV_EDX      = 2Bh           ; mov edx, imm32
OP_PUSHR        = 2Ch           ; push reg (0=EAX,1=EBX,2=ECX,3=EDX)
OP_POPR         = 2Dh           ; pop reg  (0=EAX,1=EBX,2=ECX,3=EDX)
OP_ALU_RR       = 2Eh           ; packed: (aluOp<<16)|(dstReg<<8)|srcReg
OP_PRINT        = 2Fh           ; pop and print signed int + newline
OP_ADDI_EAX     = 30h           ; add eax, imm32
OP_ADDI_EBX     = 31h           ; add ebx, imm32
OP_ADDI_ECX     = 32h           ; add ecx, imm32
OP_ADDI_EDX     = 33h           ; add edx, imm32
OP_SUBI_EAX     = 34h           ; sub eax, imm32
OP_SUBI_EBX     = 35h           ; sub ebx, imm32
OP_SUBI_ECX     = 36h           ; sub ecx, imm32
OP_SUBI_EDX     = 37h           ; sub edx, imm32
OP_MULI_EAX     = 38h           ; mul eax, imm32
OP_MULI_EBX     = 39h           ; mul ebx, imm32
OP_MULI_ECX     = 3Ah           ; mul ecx, imm32
OP_MULI_EDX     = 3Bh           ; mul edx, imm32
OP_CMPI_EAX     = 3Ch           ; cmp eax, imm32
OP_CMPI_EBX     = 3Dh           ; cmp ebx, imm32
OP_CMPI_ECX     = 3Eh           ; cmp ecx, imm32
OP_CMPI_EDX     = 3Fh           ; cmp edx, imm32
OP_INC_R        = 40h           ; inc reg (0..3)
OP_DEC_R        = 41h           ; dec reg (0..3)
OP_XOR_RR       = 42h           ; xor dst, src ((dst<<8)|src)
OP_XCHG_RR      = 43h           ; xchg dst, src ((dst<<8)|src)
NUM_OPS         = 44h

;---------------------------- compiler / debug limits ------------------------
SRC_BUF_MAX     = 16384         ; 16 KB max C source file
CODE_BUF_MAX    = 1536          ; max compiled bytecode bytes
DATA_BUF_MAX    = 1024          ; max constant strings
MAX_LINES       = 256
MAX_FUNCS       = 32
MAX_SYMS        = 128
MAX_FIXUPS      = 128
MAX_BPOINTS     = 16
NAME_STRIDE     = 32            ; max identifier length (incl. NUL)

SYM_SCALAR      = 0
SYM_PTR         = 1
SYM_CHAR_ARR    = 2
SYM_INT_ARR     = 3

;---------------------------- time-travel history ----------------------------
; Snapshot = 32-byte header + 2 KB HEAP + 2 KB STACK = 4128 bytes
HIST_REGS_SZ    = 32
HIST_SLOT_SZ    = HIST_REGS_SZ + REG_SIZE + REG_SIZE
HIST_MAX        = 24            ; 24-step reverse execution ring buffer

;---------------------------- scenario vector modes --------------------------
VEC_NONE        = 0
VEC_A_STUB      = 1             ; stack overflow -> stack stub (OP_PRIV; OP_HALT)
VEC_A_RET2FN    = 2             ; stack overflow -> admin_shell()
VEC_B_HEAP      = 3             ; heap overflow  -> admin_panel()
VEC_C_UAF       = 4             ; heap UAF reuse -> admin_panel()
VEC_TYPED       = 5             ; user-supplied input string

;=============================================================================
.data
;=============================================================================

;---------------------------- region table -----------------------------------
; index 0=CODE, 1=HEAP, 2=STACK
regBase         DWORD 3 DUP(0)
regSize         DWORD REG_SIZE, REG_SIZE, REG_SIZE
regPerm         DWORD 3 DUP(0)
regName         DWORD sRegCODE, sRegHEAP, sRegSTACK
sRegCODE        BYTE "CODE ",0
sRegHEAP        BYTE "HEAP ",0
sRegSTACK       BYTE "STACK",0

;---------------------------- CPU / VM state ---------------------------------
codeBase        DWORD CODE_DEFAULT
heapBase        DWORD HEAP_DEFAULT
stackTop        DWORD STACK_DEFAULT
heapNext        DWORD HEAP_DEFAULT
vIP             DWORD 0
vSP             DWORD 0
vBP             DWORD 0
vRV             DWORD 0
vRegs           DWORD 4 DUP(0)  ; vEAX, vEBX, vECX, vEDX
prevRegs        DWORD 4 DUP(0)  ; previous step EAX..EDX (for '*' highlight)
prevIP          DWORD 0
prevSP          DWORD 0
prevBP          DWORD 0
prevRV          DWORD 0
vZF             DWORD 0         ; Zero Flag
vSF             DWORD 0         ; Sign Flag
canaryVal       DWORD 0
vmResult        DWORD RES_RUNNING
faultAddr       DWORD 0
privFlag        DWORD 0
stepCount       DWORD 0
haltStubOff     DWORD 0
curIP           DWORD 0
curOp           DWORD 0
curArg          DWORD 0
loadedOK        DWORD 0

;---------------------------- protection toggles -----------------------------
nxOn            DWORD 0
aslrOn          DWORD 0
canaryOn        DWORD 0
boundsOn        DWORD 0
dbgMode         DWORD 1         ; 1 = pwndbg interactive debugger, 0 = direct
typedInput      DWORD 0         ; 1 = prompt user for GETS input
quietOn         DWORD 0         ; 1 = suppress normal VM output (matrix mode)
apiMode         DWORD 0         ; 1 = JSON pipe server (--api) for Web/Backend UI

;---------------------------- active target info -----------------------------
curTargetPath   BYTE 128 DUP(0)
curScenarioVec  DWORD VEC_NONE
pathDemo        BYTE "targets\demo.c",0
pathStack       BYTE "targets\stack_overflow.c",0
pathHeap        BYTE "targets\heap_overflow.c",0
pathUAF         BYTE "targets\uaf_demo.cpp",0
customPathBuf   BYTE 128 DUP(0)

;---------------------------- input vector buffer ----------------------------
inBuf           BYTE 256 DUP(0)
inLen           DWORD 0
inBufName       BYTE 64 DUP(0)

;---------------------------- debugger state ---------------------------------
bpActive        DWORD MAX_BPOINTS DUP(0)
bpKind          DWORD MAX_BPOINTS DUP(0)    ; 1=addr, 2=line
bpVal           DWORD MAX_BPOINTS DUP(0)    ; address or line number
watchActive     DWORD 0
watchAddr       DWORD 0
watchLastVal    DWORD 0
watchHitAddr    DWORD 0

;---------------------------- time-travel ring buffer ------------------------
histHead        DWORD 0
histCount       DWORD 0

;---------------------------- post-GETS memory diff --------------------------
diffValid       DWORD 0
diffDstAddr     DWORD 0
diffBytesCopied DWORD 0
diffBufBound    DWORD 0
diffTargetLabel BYTE 32 DUP(0)

;---------------------------- compiler metadata ------------------------------
srcLen          DWORD 0
lineCount       DWORD 0
lineOff         DWORD MAX_LINES DUP(0)
codeLen         DWORD 0
dataLen         DWORD 0
totalProgLen    DWORD 0
mainFuncIdx     DWORD -1

fnCount         DWORD 0
fnAddr          DWORD MAX_FUNCS DUP(0)
fnEnd           DWORD MAX_FUNCS DUP(0)
fnParams        DWORD MAX_FUNCS DUP(0)
fnDefined       DWORD MAX_FUNCS DUP(0)
fnLocalBytes    DWORD MAX_FUNCS DUP(0)

symCount        DWORD 0
symFunc         DWORD MAX_SYMS DUP(0)
symOff          SDWORD MAX_SYMS DUP(0)
symSize         DWORD MAX_SYMS DUP(0)
symKind         DWORD MAX_SYMS DUP(0)

fixCount        DWORD 0
fixCodeOff      DWORD MAX_FIXUPS DUP(0)
fixKind         DWORD MAX_FIXUPS DUP(0)     ; 1=func call/addr, 2=data addr
fixTarget       DWORD MAX_FIXUPS DUP(0)     ; funcIdx or dataOff

;=============================================================================
.data?
;=============================================================================
vmMem           BYTE MEM_SIZE DUP(?)
srcBuf          BYTE SRC_BUF_MAX DUP(?)
emitCode        BYTE CODE_BUF_MAX DUP(?)
emitData        BYTE DATA_BUF_MAX DUP(?)
bcLine          WORD CODE_BUF_MAX DUP(?)    ; C line number per bytecode byte

fnNames         BYTE (MAX_FUNCS * NAME_STRIDE) DUP(?)
symNames        BYTE (MAX_SYMS * NAME_STRIDE) DUP(?)

preHeap         BYTE REG_SIZE DUP(?)
preStack        BYTE REG_SIZE DUP(?)
postHeap        BYTE REG_SIZE DUP(?)
postStack       BYTE REG_SIZE DUP(?)

histBuf         BYTE (HIST_MAX * HIST_SLOT_SZ) DUP(?)
tmpLineBuf      BYTE 256 DUP(?)
tmpStrBuf       BYTE 256 DUP(?)
cmdBuf          BYTE 160 DUP(?)
