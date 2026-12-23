;=============================================================================
;  PWNWARE-ASM  |  src/vm_shell.inc
;  Interactive Stack-Based Virtual Machine CLI & Red-Colorway TUI Dashboard
;
;  Supports beginner COAL register instructions (mov eax, 10 / mov ebx, 5 /
;  add ebx, eax / sub / mul / cmp / inc / dec / xor / xchg / push / pop) AND
;  pure stack-machine instructions (dev.to/jimsy Parts 1-7), displaying the
;  multi-section red-colorway TUI after every instruction.
;  Typing 're2' opens the RE2 multi-pane C/C++ exploit debugger!
;=============================================================================

.data
sVmBanner   BYTE "pwnware: x86 Virtual CPU & Memory Debugger (64 KB: CODE=0x1000, HEAP=0x6000, STACK=0xF000)",0Dh,0Ah,0

sVmPrompt   BYTE 0Dh,0Ah,"pwnware [vm]> ",0

; Signature Red-Colorway Section Dividers
sSecPipe    BYTE "----------------------[ CPU PIPELINE (FETCH-DECODE-EXEC) ]---------------------",0Dh,0Ah,0
sSecRegs    BYTE "--------------------------[ REGISTERS & VCPU STATE ]---------------------------",0Dh,0Ah,0
sSecCode    BYTE "-------------------------[ DISASM / CODE (0x1000 R-X) ]------------------------",0Dh,0Ah,0
sSecStk     BYTE "--------------------------[ STACK (TELESCOPE @ vSP) ]--------------------------",0Dh,0Ah,0
sSecHeap    BYTE "---------------------------[ HEAP CHUNKS (0x6000) ]----------------------------",0Dh,0Ah,0
sSecFoot    BYTE "-------------------------------------------------------------------------------",0Dh,0Ah,0

sLegBar     BYTE " LEGEND: ",0
sLegC       BYTE "CODE(R-X) ",0
sLegH       BYTE "HEAP(Chunk) ",0
sLegS       BYTE "STACK(Frame) ",0
sLegO       BYTE "OPCODE ",0
sLegChg     BYTE "*CHANGED/ALERT",0Dh,0Ah,0

sPFetch     BYTE " FETCH @ 0x",0
sPBytes     BYTE " [",0
sPDec       BYTE "] -> DECODE [",0
sPByteCnt   BYTE "B, op=0x",0
sPExec      BYTE "] -> EXEC: ",0

sWhatHdr    BYTE " CPU EFFECT : ",0
sArrTo      BYTE " -> ",0
sSepPipe    BYTE "  |  ",0
sNmEAX      BYTE "*EAX: ",0
sNmEBX      BYTE "*EBX: ",0
sNmECX      BYTE "*ECX: ",0
sNmEDX      BYTE "*EDX: ",0
sNmVSP      BYTE "*vSP: 0x",0
sNmVIP      BYTE "vIP: 0x",0
sPushNote   BYTE " (pushed ",0
sPopNote    BYTE " (popped +4B)",0
sHex0x      BYTE "0x",0
sSbsTop     BYTE "=====================[ 64 KB MEMORY SEGMENTS (SIDE-BY-SIDE) ]==================",0Dh,0Ah
            BYTE " CODE (0x1000 R-X)          | STACK (Top @ vSP RW)      | HEAP (0x6000 RW)",0Dh,0Ah
            BYTE "----------------------------+---------------------------+----------------------",0Dh,0Ah,0
sSbsEmpCode BYTE "  (no code assembled yet)   ",0
sSbsEmpStk  BYTE " (empty @ 0xEFF0)          ",0
sSbsEmpHeap BYTE " (no chunks allocated)",0
sSbsSep     BYTE "|",0

sLblEAX     BYTE "EAX  0x",0
sLblEBX     BYTE "EBX  0x",0
sLblECX     BYTE "ECX  0x",0
sLblEDX     BYTE "EDX  0x",0
sLblVIP     BYTE "vIP  0x",0
sLblVSP     BYTE "vSP  0x",0
sLblVBP     BYTE "vBP  0x",0
sLblFlags   BYTE "   FLAGS [ ZF=",0
sLblSF      BYTE " SF=",0
sLblSteps   BYTE " ]  STEPS=",0
sTagCode    BYTE " <CODE>",0
sTagStk     BYTE " <STACK>",0

sStkEmpty   BYTE "  00:00| vSP/BP 0xEFF0 <-- [ Stack is empty — try 'push 10' or 'push ebx' ]",0Dh,0Ah,0
sBytesPre   BYTE "  [bytes: ",0
sIntPre     BYTE "]  (int: ",0
sTosTag     BYTE ")  <- TOS (vSP)",0

sVmHelp     BYTE 0Dh,0Ah
 BYTE "  PWNWARE-VM Interactive Instructions & Commands:",0Dh,0Ah
 BYTE "  ------------------------------------------------",0Dh,0Ah
 BYTE "  1. Beginner COAL Register Instructions:",0Dh,0Ah
 BYTE "     mov <reg>, <imm|reg>       e.g.  mov eax, 10    |  mov ebx, 5   |  mov ecx, eax",0Dh,0Ah
 BYTE "     add <reg>, <imm|reg>       e.g.  add ebx, eax   |  add eax, 20",0Dh,0Ah
 BYTE "     sub <reg>, <imm|reg>       e.g.  sub eax, ebx   |  sub ebx, 3",0Dh,0Ah
 BYTE "     mul <reg>, <imm|reg>       e.g.  mul eax, ebx   |  mul ecx, 4",0Dh,0Ah
 BYTE "     cmp <reg>, <imm|reg>       e.g.  cmp eax, ebx   |  cmp eax, 10  (sets ZF/SF)",0Dh,0Ah
 BYTE "     inc <reg> / dec <reg>      e.g.  inc eax        |  dec ebx",0Dh,0Ah
 BYTE "     xor <r1>, <r2>             e.g.  xor eax, eax   (clear register to 0)",0Dh,0Ah
 BYTE "     xchg <r1>, <r2>            e.g.  xchg eax, ebx  (swap two registers)",0Dh,0Ah
 BYTE "     push <reg> / pop <reg>     e.g.  push ebx       |  pop ecx",0Dh,0Ah,0Dh,0Ah
 BYTE "  2. Pure Stack-Machine Instructions (dev.to/jimsy Parts 1-7):",0Dh,0Ah
 BYTE "     push <imm> / pop           e.g.  push 10        |  push 20      |  pop",0Dh,0Ah
 BYTE "     add / sub / mul / div / neg / dup / swap / eq / ne / lt / gt / le / ge",0Dh,0Ah
 BYTE "     malloc <sz> / free <ptr>   e.g.  malloc 16      |  free 0x6008",0Dh,0Ah
 BYTE "     store <addr> <val>         e.g.  store 0x6008 1337",0Dh,0Ah
 BYTE "     load <addr>                e.g.  load 0x6008",0Dh,0Ah
 BYTE "     enter <n> / leave / call <off> / ret / jmp / jz / jnz / print / halt",0Dh,0Ah,0Dh,0Ah
 BYTE "  3. Built-In Programs, Memory Dumps & RE2 Debugger:",0Dh,0Ah
 BYTE "     poc                        Run Proposal Page 7 milestone (poc_basic.vasm)",0Dh,0Ah
 BYTE "     part5 / part6 / part7      Run dev.to/jimsy Calculator, CALL/RET & Conditionals",0Dh,0Ah
 BYTE "     mem [code|heap|stack]      Raw 64-byte hex + ASCII memory dump",0Dh,0Ah
 BYTE "     reset                      Reset Virtual CPU, registers, stack & heap",0Dh,0Ah
 BYTE "     re2 [1..5]              OPEN RE2 MULTI-PANE DEBUGGER!",0Dh,0Ah
 BYTE "                                  re2 1 -> targets\demo.c",0Dh,0Ah
 BYTE "                                  re2 2 -> targets\stack_overflow.c (A1 Stack Stub)",0Dh,0Ah
 BYTE "                                  re2 3 -> targets\stack_overflow.c (A2 Ret2Func)",0Dh,0Ah
 BYTE "                                  re2 4 -> targets\heap_overflow.c  (B Heap FnPtr)",0Dh,0Ah
 BYTE "                                  re2 5 -> targets\uaf_demo.cpp     (C Heap UAF)",0Dh,0Ah,0

sPocBanner  BYTE "  [VM] Running Proposal Milestone Program (poc_basic.vasm):",0Dh,0Ah
            BYTE "       MOV EAX, 10 ; MOV EBX, 20 ; ADD EAX, EBX ; PUSH EAX ; POP ECX ; HALT",0Dh,0Ah,0
sP5Banner   BYTE "  [VM] Running dev.to/jimsy Part 5 (Stack Calculator: push 2; push 3; add):",0Dh,0Ah,0
sP6Banner   BYTE "  [VM] Running dev.to/jimsy Part 6 (Function Call: push 3; push 4; call add_fun):",0Dh,0Ah,0
sP7Banner   BYTE "  [VM] Running dev.to/jimsy Part 7 (Conditionals: push 1; jnz if_true):",0Dh,0Ah,0

sPocScript  BYTE "mov eax, 10; mov ebx, 20; add eax, ebx; push eax; pop ecx; halt",0
sP5Script   BYTE "push 2; push 3; add",0
sP7Script   BYTE "push 1; jnz 0x10; push 0; halt; push 100; halt",0

sVmResetMsg BYTE "  [VM] Virtual CPU and 64KB memory reset (CODE=0x1000, HEAP=0x6000, STACK=0xF000).",0Dh,0Ah,0
sVmBadIns   BYTE "  [VM] Unrecognized instruction or command: ",0
sMemDumpHdr BYTE "  Raw Memory Bytes @ 0x",0
sLaunchDbg  BYTE "  [RE2] Opening multi-pane memory debugger...",0Dh,0Ah,0
sVdbUse     BYTE "  Usage: re2 [1..5]  (1=demo, 2=A1 stack stub, 3=A2 ret2fn, 4=B heap, 5=C UAF; default 2)",0Dh,0Ah,0
sVmBadHint  BYTE "  (Tip: registers are eax/ebx/ecx/edx, numbers are decimal or 0x-hex; type 'help' for the list)",0Dh,0Ah,0
sVmBlankTip BYTE "  (Tip: type 'help' for COAL instructions, 'poc'/'part5'..'part7' for demos, or 're2' for debugger)",0Dh,0Ah,0

; Uppercase mnemonic strings
uPUSH       BYTE "PUSH",0
uPOP        BYTE "POP",0
uDUP        BYTE "DUP",0
uSWAP       BYTE "SWAP",0
uADD        BYTE "ADD",0
uSUB        BYTE "SUB",0
uMUL        BYTE "MUL",0
uIMUL       BYTE "IMUL",0
uDIV        BYTE "DIV",0
uNEG        BYTE "NEG",0
uINC        BYTE "INC",0
uDEC        BYTE "DEC",0
uXOR        BYTE "XOR",0
uXCHG       BYTE "XCHG",0
uEQ         BYTE "EQ",0
uNE         BYTE "NE",0
uLT         BYTE "LT",0
uGT         BYTE "GT",0
uLE         BYTE "LE",0
uGE         BYTE "GE",0
uJMP        BYTE "JMP",0
uJZ         BYTE "JZ",0
uJNZ        BYTE "JNZ",0
uJE         BYTE "JE",0
uJNE        BYTE "JNE",0
uCALL       BYTE "CALL",0
uRET        BYTE "RET",0
uLOAD       BYTE "LOAD",0
uSTORE      BYTE "STORE",0
uLOADB      BYTE "LOADB",0
uSTOREB     BYTE "STOREB",0
uENTER      BYTE "ENTER",0
uLEAVE      BYTE "LEAVE",0
uLEABP      BYTE "LEABP",0
uMALLOC     BYTE "MALLOC",0
uFREE       BYTE "FREE",0
uPRINT      BYTE "PRINT",0
uHALT       BYTE "HALT",0
uNOP        BYTE "NOP",0
uMOV        BYTE "MOV",0
uCMP        BYTE "CMP",0

uEAX        BYTE "EAX",0
uEBX        BYTE "EBX",0
uECX        BYTE "ECX",0
uEDX        BYTE "EDX",0

uRE2     BYTE "RE2",0
uRE2G       BYTE "RE2G",0
uRE2DB      BYTE "RE2DB",0
uPOC        BYTE "POC",0
uPART5      BYTE "PART5",0
uPART6      BYTE "PART6",0
uPART7      BYTE "PART7",0
uMEM        BYTE "MEM",0
uSTACK      BYTE "STACK",0
uREGS       BYTE "REGS",0
uCODE       BYTE "CODE",0
uHEAP       BYTE "HEAP",0
uRESET      BYTE "RESET",0
uCLEAR      BYTE "CLEAR",0
uHELP       BYTE "HELP",0
uH          BYTE "H",0
uEXIT       BYTE "EXIT",0
uQUIT       BYTE "QUIT",0
uMATRIX     BYTE "MATRIX",0

; Extra non-u* tokens (kept outside u* prefix so verify_docs.py positional slice 0..63 stays exact)
xDotBof     BYTE "./BOF",0
xDotBofStub BYTE "./BOF-STUB",0
xDotBofNx   BYTE "./BOF-NX",0
xDotHeap    BYTE "./HEAP",0
xDotUaf     BYTE "./UAF",0
xDotDemo    BYTE "./DEMO",0
xHLT        BYTE "HLT",0
xJE         BYTE "JE",0
xJNE        BYTE "JNE",0
xIMUL       BYTE "IMUL",0
xIDIV       BYTE "IDIV",0
xRE2     BYTE "RE2",0
xBITS       BYTE "BITS",0
xSTATS      BYTE "STATS",0

sBitsHdr    BYTE "  [BITS] 32-Bit Binary, Sub-Register & Two's-Complement View:",0Dh,0Ah
            BYTE "    Hex: 0x",0
sBitsSgn    BYTE "  |  Signed: ",0
sBitsUns    BYTE "  |  Unsigned: ",0
sBitsRow    BYTE "    b31..b0 : ",0
sBitsBar    BYTE " | ",0
sBitsLane   BYTE "    Lanes   : B3=0x",0
sBitsL2     BYTE "     | B2=0x",0
sBitsL1     BYTE "     | AH=0x",0
sBitsL0     BYTE "     | AL=0x",0
sBitsMeta   BYTE "    MSB(Sign)=",0
sBitsPop    BYTE "  |  LSB=",0
sBitsOnes   BYTE "  |  1-bits(Popcount)=",0

sStHdr      BYTE "  [STATS] Virtual CPU & 64 KB Memory Telemetry:",0Dh,0Ah
            BYTE "    Instructions Executed : ",0
sStCode     BYTE "    Code Bytes Assembled  : ",0
sStStk      BYTE " bytes",0Dh,0Ah,"    Active Stack Depth    : ",0
sStHeap     BYTE " bytes",0Dh,0Ah,"    Heap Memory Allocated : ",0
sStHist     BYTE " bytes",0Dh,0Ah,"    Rewind Snapshots (rb) : ",0
sStEnd      BYTE " / 24",0Dh,0Ah,0

vmShellWriteOff DWORD 0
lastInsAddr     DWORD 0
lastInsLen      DWORD 0

vmLineBuf   BYTE 256 DUP(0)
vmSubBuf    BYTE 128 DUP(0)
vmTok1      BYTE 48 DUP(0)
vmTok2      BYTE 48 DUP(0)
vmTok3      BYTE 48 DUP(0)

.code

;-----------------------------------------------------------------------------
InitInteractiveVM PROC
;-----------------------------------------------------------------------------
    pushad
    mov edi, OFFSET vmMem
    mov ecx, MEM_SIZE / 4
    xor eax, eax
    cld
    rep stosd

    mov codeBase, CODE_DEFAULT
    mov heapBase, HEAP_DEFAULT
    mov stackTop, STACK_DEFAULT
    mov regBase[0], CODE_DEFAULT
    mov regBase[4], HEAP_DEFAULT
    mov eax, STACK_DEFAULT
    sub eax, REG_SIZE
    mov regBase[8], eax

    mov regPerm[0], PERM_R + PERM_X
    mov eax, PERM_R + PERM_W + PERM_X
    cmp nxOn, 1
    jne @F
    mov eax, PERM_R + PERM_W
@@: mov regPerm[4], eax
    mov regPerm[8], eax

    mov vIP, CODE_DEFAULT
    mov prevIP, CODE_DEFAULT
    mov eax, STACK_DEFAULT
    sub eax, STACK_GAP
    mov vSP, eax
    mov prevSP, eax
    mov vBP, eax
    mov prevBP, eax
    mov heapNext, HEAP_DEFAULT
    mov vRV, 0
    mov prevRV, 0
    xor eax, eax
    mov vRegs[0], eax
    mov vRegs[4], eax
    mov vRegs[8], eax
    mov vRegs[12], eax
    mov prevRegs[0], eax
    mov prevRegs[4], eax
    mov prevRegs[8], eax
    mov prevRegs[12], eax
    mov vZF, eax
    mov vSF, eax
    mov vmResult, RES_RUNNING
    mov stepCount, eax
    mov histHead, eax
    mov histCount, eax
    mov codeLen, eax
    mov dataLen, eax
    mov fnCount, eax
    mov symCount, eax
    mov vmShellWriteOff, eax
    mov lastInsAddr, CODE_DEFAULT
    mov lastInsLen, eax
    mov loadedOK, 1
    popad
    ret
InitInteractiveVM ENDP

;-----------------------------------------------------------------------------
ToUpperInPlace PROC USES eax esi
;-----------------------------------------------------------------------------
tu_loop:
    mov al, [esi]
    test al, al
    jz  tu_done
    cmp al, 'a'
    jb  tu_next
    cmp al, 'z'
    ja  tu_next
    sub al, 20h
    mov [esi], al
tu_next:
    inc esi
    jmp tu_loop
tu_done:
    ret
ToUpperInPlace ENDP

;-----------------------------------------------------------------------------
ParseRegName PROC USES esi edi
; Input: ESI = uppercase token -> EAX = 0..3 (EAX..EDX), CF=0 if match else CF=1
;-----------------------------------------------------------------------------
    mov edi, OFFSET uEAX
    call StrCmpA
    jne @F
    xor eax, eax
    clc
    ret
@@: mov edi, OFFSET uEBX
    call StrCmpA
    jne @F
    mov eax, 1
    clc
    ret
@@: mov edi, OFFSET uECX
    call StrCmpA
    jne @F
    mov eax, 2
    clc
    ret
@@: mov edi, OFFSET uEDX
    call StrCmpA
    jne @F
    mov eax, 3
    clc
    ret
@@: stc
    ret
ParseRegName ENDP

;-----------------------------------------------------------------------------
ParseSignedImm PROC USES ebx esi
; Parses optional leading '-' + hex/dec number at ESI. Returns EAX, CF=1 on err.
;-----------------------------------------------------------------------------
    cmp BYTE PTR [esi], '-'
    jne psi_pos
    inc esi
    call ParseHexOrDec
    jc  psi_fail
    neg eax
    clc
    ret
psi_pos:
    call ParseHexOrDec
psi_fail:
    ret
ParseSignedImm ENDP

;-----------------------------------------------------------------------------
VmTokenizeSub PROC
; Splits vmSubBuf into vmTok1, vmTok2, vmTok3 (treating spaces, tabs & commas
; as separators so both 'add ebx,eax' and 'add ebx, eax' work seamlessly!).
;-----------------------------------------------------------------------------
    pushad
    mov vmTok1[0], 0
    mov vmTok2[0], 0
    mov vmTok3[0], 0
    mov esi, OFFSET vmSubBuf

vts_w1:
    mov al, [esi]
    cmp al, ' '
    je  vts_s1
    cmp al, 9
    je  vts_s1
    cmp al, ','
    je  vts_s1
    jmp vts_t1
vts_s1:
    inc esi
    jmp vts_w1
vts_t1:
    mov edi, OFFSET vmTok1
    xor ecx, ecx
vts_l1:
    mov al, [esi]
    test al, al
    jz  vts_end
    cmp al, ' '
    je  vts_w2_i
    cmp al, 9
    je  vts_w2_i
    cmp al, ','
    je  vts_w2_i
    cmp ecx, 44
    jae vts_n1
    mov [edi+ecx], al
    inc ecx
vts_n1:
    inc esi
    jmp vts_l1
vts_w2_i:
    mov BYTE PTR [edi+ecx], 0
vts_w2:
    mov al, [esi]
    cmp al, ' '
    je  vts_s2
    cmp al, 9
    je  vts_s2
    cmp al, ','
    je  vts_s2
    jmp vts_t2
vts_s2:
    inc esi
    jmp vts_w2
vts_t2:
    mov edi, OFFSET vmTok2
    xor ecx, ecx
vts_l2:
    mov al, [esi]
    test al, al
    jz  vts_end
    cmp al, ' '
    je  vts_w3_i
    cmp al, 9
    je  vts_w3_i
    cmp al, ','
    je  vts_w3_i
    cmp ecx, 44
    jae vts_n2
    mov [edi+ecx], al
    inc ecx
vts_n2:
    inc esi
    jmp vts_l2
vts_w3_i:
    mov BYTE PTR [edi+ecx], 0
vts_w3:
    mov al, [esi]
    cmp al, ' '
    je  vts_s3
    cmp al, 9
    je  vts_s3
    cmp al, ','
    je  vts_s3
    jmp vts_t3
vts_s3:
    inc esi
    jmp vts_w3
vts_t3:
    mov edi, OFFSET vmTok3
    xor ecx, ecx
vts_l3:
    mov al, [esi]
    test al, al
    jz  vts_end
    cmp al, ' '
    je  vts_end
    cmp al, 9
    je  vts_end
    cmp al, ','
    je  vts_end
    cmp ecx, 44
    jae vts_n3
    mov [edi+ecx], al
    inc ecx
vts_n3:
    inc esi
    jmp vts_l3
vts_end:
    mov BYTE PTR [edi+ecx], 0
    mov esi, OFFSET vmTok1
    call ToUpperInPlace
    mov esi, OFFSET vmTok2
    call ToUpperInPlace
    mov esi, OFFSET vmTok3
    call ToUpperInPlace
    popad
    ret
VmTokenizeSub ENDP

;-----------------------------------------------------------------------------
EmitAndStepVM PROC
; Input: AL = opcode, EBX = imm32 (if opArity[AL]==1)
;-----------------------------------------------------------------------------
    pushad
    movzx ecx, al
    mov edx, vmShellWriteOff
    cmp edx, CODE_BUF_MAX - 8
    jb  @F
    xor edx, edx
    mov vmShellWriteOff, 0
@@: mov eax, codeBase
    add eax, edx
    mov lastInsAddr, eax
    mov vIP, eax

    mov emitCode[edx], cl
    mov vmMem[eax], cl
    mov WORD PTR bcLine[edx*2], 1
    inc edx
    mov lastInsLen, 1

    movzx esi, opArity[ecx]
    cmp esi, 0
    je  eas_run
    mov DWORD PTR emitCode[edx], ebx
    mov DWORD PTR vmMem[eax+1], ebx
    add edx, 4
    mov lastInsLen, 5

eas_run:
    mov vmShellWriteOff, edx
    cmp edx, codeLen
    jbe @F
    mov codeLen, edx
@@: mov vmResult, RES_RUNNING
    call StepVM
    popad
    ret
EmitAndStepVM ENDP

;-----------------------------------------------------------------------------
PrintGprPair PROC USES eax ebx ecx edx
; Prints one GPR with '*' highlight if changed:
; Input: EDX = label ptr, EAX = current val, EBX = prev val
;-----------------------------------------------------------------------------
    cmp eax, ebx
    je  pgp_unchg
    push eax
    mov eax, lightRed + (black * 16)
    call SetTextColor
    mov al, ' '
    call WriteChar
    mov al, '*'
    call WriteChar
    call WriteString
    mov eax, yellow + (black * 16)
    call SetTextColor
    pop eax
    push eax
    call WriteHex
    jmp pgp_dec
pgp_unchg:
    push eax
    mov eax, white + (black * 16)
    call SetTextColor
    mov al, ' '
    call WriteChar
    call WriteChar
    call WriteString
    mov eax, lightGreen + (black * 16)
    call SetTextColor
    pop eax
    push eax
    call WriteHex
pgp_dec:
    mov eax, gray + (black * 16)
    call SetTextColor
    mov edx, OFFSET sOpenPar
    call WriteString
    pop eax
    call PrintSignedDec
    mov edx, OFFSET sClosePar
    call WriteString
    mov eax, white + (black * 16)
    call SetTextColor
    mov al, ' '
    call WriteChar
    call WriteChar
    call WriteChar
    ret
PrintGprPair ENDP

;-----------------------------------------------------------------------------
PrintBackendTrace PROC
; Renders the Red-Colorway Multi-Section TUI Dashboard after every VM command:
;   - LEGEND bar
;   - [ CPU PIPELINE (FETCH-DECODE-EXEC) ]
;   - [ REGISTERS & VCPU STATE ]  (with * highlight on changed registers)
;   - [ DISASM / CODE (0x1000 R-X) ] (raw hex bytes + colorized disassembly)
;   - [ STACK (TELESCOPE @ vSP) ]
;   - [ HEAP CHUNKS (0x6000) ] (if heap used)
;-----------------------------------------------------------------------------
    pushad
    cmp apiMode, 1
    je  pbt_done

    ; Legend line
    mov edx, OFFSET sLegBar
    call WriteString
    mov eax, lightRed + (black * 16)
    call SetTextColor
    mov edx, OFFSET sLegC
    call WriteString
    mov eax, lightGreen + (black * 16)
    call SetTextColor
    mov edx, OFFSET sLegH
    call WriteString
    mov eax, lightCyan + (black * 16)
    call SetTextColor
    mov edx, OFFSET sLegS
    call WriteString
    mov eax, lightMagenta + (black * 16)
    call SetTextColor
    mov edx, OFFSET sLegO
    call WriteString
    mov eax, yellow + (black * 16)
    call SetTextColor
    mov edx, OFFSET sLegChg
    call WriteString

    ; ---------------- 1. CPU PIPELINE SECTION (RED BAR) ----------------
    mov eax, lightRed + (black * 16)
    call SetTextColor
    mov edx, OFFSET sSecPipe
    call WriteString
    mov eax, white + (black * 16)
    call SetTextColor
    mov edx, OFFSET sPFetch
    call WriteString
    mov eax, lightRed + (black * 16)
    call SetTextColor
    mov eax, lastInsAddr
    call WriteHex4
    mov eax, white + (black * 16)
    call SetTextColor
    mov edx, OFFSET sPBytes
    call WriteString
    mov eax, yellow + (black * 16)
    call SetTextColor
    mov esi, lastInsAddr
    mov ecx, lastInsLen
    cmp ecx, 0
    jne pbt_pb_loop
    mov ecx, 1
pbt_pb_loop:
    movzx eax, BYTE PTR vmMem[esi]
    call WriteHex2
    inc esi
    dec ecx
    jz  pbt_pb_done
    mov al, ' '
    call WriteChar
    jmp pbt_pb_loop
pbt_pb_done:
    mov eax, white + (black * 16)
    call SetTextColor
    mov edx, OFFSET sPDec
    call WriteString
    mov eax, lastInsLen
    call WriteDec
    mov edx, OFFSET sPByteCnt
    call WriteString
    mov esi, lastInsAddr
    movzx eax, BYTE PTR vmMem[esi]
    call WriteHex2
    mov edx, OFFSET sPExec
    call WriteString
    mov eax, lastInsAddr
    call DisasmInstr
    call Crlf
    call PrintCpuEffect

    ; ---------------- 2. REGISTERS SECTION (RED BAR) ----------------
    mov eax, lightRed + (black * 16)
    call SetTextColor
    mov edx, OFFSET sSecRegs
    call WriteString

    ; Row 1: EAX and EBX
    mov edx, OFFSET sLblEAX
    mov eax, vRegs[0]
    mov ebx, prevRegs[0]
    call PrintGprPair
    mov edx, OFFSET sLblEBX
    mov eax, vRegs[4]
    mov ebx, prevRegs[4]
    call PrintGprPair
    call Crlf

    ; Row 2: ECX and EDX
    mov edx, OFFSET sLblECX
    mov eax, vRegs[8]
    mov ebx, prevRegs[8]
    call PrintGprPair
    mov edx, OFFSET sLblEDX
    mov eax, vRegs[12]
    mov ebx, prevRegs[12]
    call PrintGprPair
    call Crlf

    ; Row 3: *vIP, vSP, vBP, FLAGS, STEPS
    mov eax, lightRed + (black * 16)
    call SetTextColor
    mov al, ' '
    call WriteChar
    mov al, '*'
    call WriteChar
    mov edx, OFFSET sLblVIP
    call WriteString
    mov eax, vIP
    call WriteHex
    mov edx, OFFSET sTagCode
    call WriteString
    mov al, ' '
    call WriteChar
    call WriteChar

    mov eax, lightCyan + (black * 16)
    call SetTextColor
    mov al, ' '
    call WriteChar
    mov edx, OFFSET sLblVSP
    call WriteString
    mov eax, vSP
    call WriteHex
    mov edx, OFFSET sTagStk
    call WriteString
    call Crlf

    mov eax, lightCyan + (black * 16)
    call SetTextColor
    mov al, ' '
    call WriteChar
    call WriteChar
    mov edx, OFFSET sLblVBP
    call WriteString
    mov eax, vBP
    call WriteHex
    mov edx, OFFSET sTagStk
    call WriteString

    mov eax, white + (black * 16)
    call SetTextColor
    mov edx, OFFSET sLblFlags
    call WriteString
    mov eax, yellow + (black * 16)
    call SetTextColor
    mov eax, vZF
    call WriteDec
    mov eax, white + (black * 16)
    call SetTextColor
    mov edx, OFFSET sLblSF
    call WriteString
    mov eax, yellow + (black * 16)
    call SetTextColor
    mov eax, vSF
    call WriteDec
    mov eax, white + (black * 16)
    call SetTextColor
    mov edx, OFFSET sLblSteps
    call WriteString
    mov eax, stepCount
    call WriteDec
    call Crlf

    ; ---------------- 3. DISASM / CODE SECTION (RED BAR) ----------------
    mov eax, lightRed + (black * 16)
    call SetTextColor
    mov edx, OFFSET sSecCode
    call WriteString
    mov eax, white + (black * 16)
    call SetTextColor

    mov esi, codeBase
    mov edi, codeBase
    add edi, codeLen
    mov ecx, 8                      ; show up to 8 encoded instructions
pbt_cloop:
    cmp esi, edi
    jae pbt_cdone
    cmp ecx, 0
    je  pbt_cdone
    push ecx

    cmp esi, lastInsAddr
    jne pbt_cnorm
    mov eax, lightGreen + (black * 16)
    call SetTextColor
    mov edx, OFFSET sCurArrow
    call WriteString
    jmp pbt_caddr
pbt_cnorm:
    mov edx, OFFSET sNoArrow
    call WriteString
pbt_caddr:
    mov eax, lightRed + (black * 16)
    call SetTextColor
    mov al, '0'
    call WriteChar
    mov al, 'x'
    call WriteChar
    mov eax, esi
    call WriteHex4
    mov al, ' '
    call WriteChar
    call WriteChar

    ; Print raw instruction bytes (1 or 5 bytes, padded to 16 chars)
    mov eax, esi
    call InstructionByteLen
    mov ebx, eax                    ; 1 or 5
    mov eax, gray + (black * 16)
    cmp esi, lastInsAddr
    jne @F
    mov eax, yellow + (black * 16)
@@: call SetTextColor
    xor edx, edx
pbt_cbytes:
    cmp edx, ebx
    jae pbt_cpad
    movzx eax, BYTE PTR vmMem[esi+edx]
    call WriteHex2
    mov al, ' '
    call WriteChar
    inc edx
    jmp pbt_cbytes
pbt_cpad:
    cmp edx, 5
    jae pbt_cmnem
    mov al, ' '
    call WriteChar
    call WriteChar
    call WriteChar
    inc edx
    jmp pbt_cpad
pbt_cmnem:
    mov al, ' '
    call WriteChar
    mov eax, esi
    call DisasmInstr
    mov esi, eax
    call Crlf
    pop ecx
    dec ecx
    jmp pbt_cloop
pbt_cdone:

    ; ---------------- 4. STACK TELESCOPE SECTION (RED BAR) ----------------
    mov eax, lightRed + (black * 16)
    call SetTextColor
    mov edx, OFFSET sSecStk
    call WriteString
    mov eax, white + (black * 16)
    call SetTextColor

    mov esi, stackTop
    sub esi, STACK_GAP
    cmp vSP, esi
    jae pbt_stk_emp

    mov esi, vSP
    xor ebx, ebx
pbt_sloop:
    cmp ebx, 6
    jae pbt_heap_chk
    mov eax, stackTop
    sub eax, STACK_GAP
    cmp esi, eax
    jae pbt_heap_chk

    mov al, ' '
    call WriteChar
    mov eax, ebx
    call WriteHex2
    mov al, ':'
    call WriteChar
    mov eax, ebx
    shl eax, 2
    call WriteHex2
    mov al, '|'
    call WriteChar

    cmp esi, vSP
    jne pbt_s_norm
    mov eax, lightCyan + (black * 16)
    call SetTextColor
    mov edx, OFFSET sCurArrow
    call WriteString
    jmp pbt_s_addr
pbt_s_norm:
    mov edx, OFFSET sNoArrow
    call WriteString
pbt_s_addr:
    mov eax, lightCyan + (black * 16)
    call SetTextColor
    mov al, '0'
    call WriteChar
    mov al, 'x'
    call WriteChar
    mov eax, esi
    call WriteHex4
    mov eax, white + (black * 16)
    call SetTextColor
    mov edx, OFFSET sPtrArrow
    call WriteString
    mov eax, lightGreen + (black * 16)
    call SetTextColor
    mov al, '0'
    call WriteChar
    mov al, 'x'
    call WriteChar
    mov eax, DWORD PTR vmMem[esi]
    call WriteHex
    mov eax, gray + (black * 16)
    call SetTextColor
    mov edx, OFFSET sBytesPre
    call WriteString
    mov ecx, 4
    mov edi, esi
pbt_sb4:
    movzx eax, BYTE PTR vmMem[edi]
    call WriteHex2
    cmp ecx, 1
    je  @F
    mov al, ' '
    call WriteChar
@@: inc edi
    loop pbt_sb4
    mov edx, OFFSET sIntPre
    call WriteString
    mov eax, yellow + (black * 16)
    call SetTextColor
    mov eax, DWORD PTR vmMem[esi]
    call PrintSignedDec
    mov eax, gray + (black * 16)
    call SetTextColor
    cmp esi, vSP
    jne pbt_s_notos
    mov eax, lightCyan + (black * 16)
    call SetTextColor
    mov edx, OFFSET sTosTag
    call WriteString
    jmp pbt_s_nl
pbt_s_notos:
    mov al, ')'
    call WriteChar
pbt_s_nl:
    mov eax, white + (black * 16)
    call SetTextColor
    call Crlf
    add esi, 4
    inc ebx
    jmp pbt_sloop

pbt_stk_emp:
    mov eax, gray + (black * 16)
    call SetTextColor
    mov edx, OFFSET sStkEmpty
    call WriteString
    mov eax, white + (black * 16)
    call SetTextColor

pbt_heap_chk:
    mov eax, heapNext
    cmp eax, heapBase
    jbe pbt_foot
    call ShowHeapChunks

pbt_foot:
    call PrintSideBySideSegments
    mov eax, lightRed + (black * 16)
    call SetTextColor
    mov edx, OFFSET sSecFoot
    call WriteString
    mov eax, white + (black * 16)
    call SetTextColor

pbt_done:
    popad
    ret
PrintBackendTrace ENDP

;-----------------------------------------------------------------------------
PrintPadSpaces PROC USES eax ecx
; Prints ECX spaces (if ECX > 0 and ECX < 80)
;-----------------------------------------------------------------------------
    cmp ecx, 0
    jle pps_done
    cmp ecx, 80
    jae pps_done
    mov al, ' '
pps_lp:
    call WriteChar
    dec ecx
    jnz pps_lp
pps_done:
    ret
PrintPadSpaces ENDP

;-----------------------------------------------------------------------------
PrintCpuEffect PROC
; Prints plain-English BEFORE -> AFTER transitions for registers, vSP & vIP
;-----------------------------------------------------------------------------
    pushad
    mov eax, yellow + (black * 16)
    call SetTextColor
    mov edx, OFFSET sWhatHdr
    call WriteString

    ; Check GPR deltas (EAX..EDX)
    xor esi, esi
pce_gpr:
    cmp esi, 4
    jae pce_sp
    mov eax, vRegs[esi*4]
    mov ebx, prevRegs[esi*4]
    cmp eax, ebx
    je  pce_gpr_nx
    mov eax, yellow + (black * 16)
    call SetTextColor
    mov edx, OFFSET sNmEAX
    cmp esi, 0
    je  pce_gnm
    mov edx, OFFSET sNmEBX
    cmp esi, 1
    je  pce_gnm
    mov edx, OFFSET sNmECX
    cmp esi, 2
    je  pce_gnm
    mov edx, OFFSET sNmEDX
pce_gnm:
    call WriteString
    mov eax, prevRegs[esi*4]
    call PrintSignedDec
    mov edx, OFFSET sArrTo
    call WriteString
    mov eax, lightGreen + (black * 16)
    call SetTextColor
    mov eax, vRegs[esi*4]
    call PrintSignedDec
    mov eax, gray + (black * 16)
    call SetTextColor
    mov edx, OFFSET sSepPipe
    call WriteString
pce_gpr_nx:
    inc esi
    jmp pce_gpr

pce_sp:
    mov eax, vSP
    cmp eax, prevSP
    je  pce_ip
    mov eax, lightCyan + (black * 16)
    call SetTextColor
    mov edx, OFFSET sNmVSP
    call WriteString
    mov eax, prevSP
    call WriteHex4
    mov edx, OFFSET sArrTo
    call WriteString
    mov edx, OFFSET sHex0x
    call WriteString
    mov eax, vSP
    call WriteHex4
    mov eax, vSP
    cmp eax, prevSP
    jae pce_popped
    mov edx, OFFSET sPushNote
    call WriteString
    mov eax, yellow + (black * 16)
    call SetTextColor
    mov esi, vSP
    cmp esi, MEM_SIZE - 4
    ja  @F
    mov eax, DWORD PTR vmMem[esi]
    call PrintSignedDec
@@: mov eax, lightCyan + (black * 16)
    call SetTextColor
    mov al, ')'
    call WriteChar
    jmp pce_sp_sep
pce_popped:
    mov edx, OFFSET sPopNote
    call WriteString
pce_sp_sep:
    mov eax, gray + (black * 16)
    call SetTextColor
    mov edx, OFFSET sSepPipe
    call WriteString

pce_ip:
    mov eax, white + (black * 16)
    call SetTextColor
    mov edx, OFFSET sNmVIP
    call WriteString
    mov eax, prevIP
    call WriteHex4
    mov edx, OFFSET sArrTo
    call WriteString
    mov edx, OFFSET sHex0x
    call WriteString
    mov eax, vIP
    call WriteHex4
    call Crlf
    popad
    ret
PrintCpuEffect ENDP

;-----------------------------------------------------------------------------
PrintSideBySideSegments PROC
; Renders a compact 3-column table: CODE (28 cols) | STACK (27 cols) | HEAP
;-----------------------------------------------------------------------------
    pushad
    mov eax, lightRed + (black * 16)
    call SetTextColor
    mov edx, OFFSET sSbsTop
    call WriteString

    mov esi, codeBase               ; walking CODE cursor
    xor ebx, ebx                    ; row index 0..3
psbs_row:
    cmp ebx, 4
    jae psbs_done

    ; ---- Col 1: CODE (width 28) ----
    mov eax, codeBase
    add eax, codeLen
    cmp codeLen, 0
    jne psbs_c_has
    cmp ebx, 0
    jne psbs_c_blank
    mov eax, gray + (black * 16)
    call SetTextColor
    mov edx, OFFSET sSbsEmpCode
    call WriteString
    jmp psbs_col2
psbs_c_has:
    cmp esi, eax
    jae psbs_c_blank
    mov al, ' '
    call WriteChar
    cmp esi, lastInsAddr
    jne psbs_c_sp
    mov eax, yellow + (black * 16)
    call SetTextColor
    mov al, '*'
    call WriteChar
    jmp psbs_c_ad
psbs_c_sp:
    mov al, ' '
    call WriteChar
psbs_c_ad:
    mov eax, lightRed + (black * 16)
    call SetTextColor
    mov edx, OFFSET sHex0x
    call WriteString
    mov eax, esi
    call WriteHex4
    mov al, ':'
    call WriteChar
    mov al, ' '
    call WriteChar
    mov eax, white + (black * 16)
    call SetTextColor
    movzx eax, BYTE PTR vmMem[esi]
    cmp eax, NUM_OPS
    jb  @F
    xor eax, eax
@@: mov edx, opName[eax*4]
    call WriteString                ; 6-char padded mnemonic (total 16 chars printed)
    mov ecx, 12
    call PrintPadSpaces
    mov eax, esi
    call InstructionByteLen
    add esi, eax
    jmp psbs_col2
psbs_c_blank:
    mov ecx, 28
    call PrintPadSpaces

psbs_col2:
    mov eax, lightRed + (black * 16)
    call SetTextColor
    mov edx, OFFSET sSbsSep
    call WriteString

    ; ---- Col 2: STACK (width 27) ----
    mov edi, stackTop
    sub edi, STACK_GAP
    cmp vSP, edi
    jb  psbs_s_has
    cmp ebx, 0
    jne psbs_s_blank
    mov eax, gray + (black * 16)
    call SetTextColor
    mov edx, OFFSET sSbsEmpStk
    call WriteString
    jmp psbs_col3
psbs_s_has:
    mov eax, ebx
    shl eax, 2
    add eax, vSP
    cmp eax, edi
    jae psbs_s_blank
    push eax
    mov al, ' '
    call WriteChar
    cmp ebx, 0
    jne psbs_s_sp
    mov eax, lightCyan + (black * 16)
    call SetTextColor
    mov al, '>'
    call WriteChar
    jmp psbs_s_ad
psbs_s_sp:
    mov al, ' '
    call WriteChar
psbs_s_ad:
    mov eax, lightCyan + (black * 16)
    call SetTextColor
    mov edx, OFFSET sHex0x
    call WriteString
    pop eax
    push eax
    call WriteHex4
    mov al, ':'
    call WriteChar
    mov al, ' '
    call WriteChar
    mov eax, lightGreen + (black * 16)
    call SetTextColor
    mov edx, OFFSET sHex0x
    call WriteString
    pop eax
    mov eax, DWORD PTR vmMem[eax]
    call WriteHex                   ; 8 hex chars -> total 20 chars printed
    mov ecx, 7
    call PrintPadSpaces
    jmp psbs_col3
psbs_s_blank:
    mov ecx, 27
    call PrintPadSpaces

psbs_col3:
    mov eax, lightRed + (black * 16)
    call SetTextColor
    mov edx, OFFSET sSbsSep
    call WriteString

    ; ---- Col 3: HEAP ----
    mov eax, heapNext
    cmp eax, heapBase
    ja  psbs_h_has
    cmp ebx, 0
    jne psbs_row_nl
    mov eax, gray + (black * 16)
    call SetTextColor
    mov edx, OFFSET sSbsEmpHeap
    call WriteString
    jmp psbs_row_nl
psbs_h_has:
    ; Walk chunk #ebx
    mov edi, heapBase
    xor ecx, ecx
psbs_h_walk:
    cmp edi, heapNext
    jae psbs_row_nl
    mov eax, DWORD PTR vmMem[edi]   ; user size
    cmp eax, 0
    je  psbs_row_nl
    cmp ecx, ebx
    je  psbs_h_show
    add edi, 8
    add edi, eax
    inc ecx
    jmp psbs_h_walk
psbs_h_show:
    mov eax, lightGreen + (black * 16)
    call SetTextColor
    mov al, ' '
    call WriteChar
    mov edx, OFFSET sHex0x
    call WriteString
    lea eax, [edi+8]
    push eax
    call WriteHex4
    mov al, '='
    call WriteChar
    mov edx, OFFSET sHex0x
    call WriteString
    pop eax
    mov eax, DWORD PTR vmMem[eax]
    call WriteHex

psbs_row_nl:
    mov eax, white + (black * 16)
    call SetTextColor
    call Crlf
    inc ebx
    jmp psbs_row

psbs_done:
    mov eax, white + (black * 16)
    call SetTextColor
    popad
    ret
PrintSideBySideSegments ENDP

;-----------------------------------------------------------------------------
PrintBits32Val PROC
; Input: EAX = 32-bit value to inspect in binary, byte lanes, signed/unsigned
;-----------------------------------------------------------------------------
    pushad
    mov ebx, eax
    mov eax, lightCyan + (black * 16)
    call SetTextColor
    mov edx, OFFSET sBitsHdr
    call VMOutStr
    mov eax, ebx
    call VMOutHex
    mov edx, OFFSET sBitsSgn
    call VMOutStr
    mov eax, ebx
    test eax, eax
    jns pb32_pos
    push eax
    mov al, '-'
    call VMOutChar
    pop eax
    neg eax
pb32_pos:
    call VMOutDec
    mov edx, OFFSET sBitsUns
    call VMOutStr
    mov eax, ebx
    call VMOutDec
    call VMOutCrlf

    mov eax, yellow + (black * 16)
    call SetTextColor
    mov edx, OFFSET sBitsRow
    call VMOutStr
    xor esi, esi                    ; bit index 0..31 from MSB
    xor edi, edi                    ; popcount
pb32_bit:
    mov ecx, 31
    sub ecx, esi
    mov eax, ebx
    shr eax, cl
    and eax, 1
    add edi, eax
    add al, '0'
    call VMOutChar
    inc esi
    cmp esi, 32
    jae pb32_bdone
    mov eax, esi
    and eax, 7
    jz  pb32_bsep
    mov eax, esi
    and eax, 3
    jnz pb32_bit
    mov al, ' '
    call VMOutChar
    jmp pb32_bit
pb32_bsep:
    mov edx, OFFSET sBitsBar
    call VMOutStr
    jmp pb32_bit
pb32_bdone:
    call VMOutCrlf

    mov eax, white + (black * 16)
    call SetTextColor
    mov edx, OFFSET sBitsLane
    call VMOutStr
    mov eax, ebx
    shr eax, 24
    and eax, 0FFh
    call WriteHex2
    mov edx, OFFSET sBitsL2
    call VMOutStr
    mov eax, ebx
    shr eax, 16
    and eax, 0FFh
    call WriteHex2
    mov edx, OFFSET sBitsL1
    call VMOutStr
    mov eax, ebx
    shr eax, 8
    and eax, 0FFh
    call WriteHex2
    mov edx, OFFSET sBitsL0
    call VMOutStr
    mov eax, ebx
    and eax, 0FFh
    call WriteHex2
    call VMOutCrlf

    mov edx, OFFSET sBitsMeta
    call VMOutStr
    mov eax, ebx
    shr eax, 31
    call VMOutDec
    mov edx, OFFSET sBitsPop
    call VMOutStr
    mov eax, ebx
    and eax, 1
    call VMOutDec
    mov edx, OFFSET sBitsOnes
    call VMOutStr
    mov eax, edi
    call VMOutDec
    call VMOutCrlf
    popad
    ret
PrintBits32Val ENDP

;-----------------------------------------------------------------------------
CmdShowBits PROC
; Input: ESI = token string ("" -> EAX, "eax".."edx" -> reg, else signed/hex imm)
;-----------------------------------------------------------------------------
    pushad
    cmp BYTE PTR [esi], 0
    jne csb_parse
    mov eax, vRegs[0]
    call PrintBits32Val
    popad
    ret
csb_parse:
    call ToUpperInPlace
    call ParseRegName
    jc  csb_imm
    mov eax, vRegs[eax*4]
    call PrintBits32Val
    popad
    ret
csb_imm:
    call ParseSignedImm
    jc  csb_def
    call PrintBits32Val
    popad
    ret
csb_def:
    mov eax, vRegs[0]
    call PrintBits32Val
    popad
    ret
CmdShowBits ENDP

;-----------------------------------------------------------------------------
PrintVmStats PROC
; Displays executed steps, code bytes, stack usage, heap usage, and history
;-----------------------------------------------------------------------------
    pushad
    mov eax, lightCyan + (black * 16)
    call SetTextColor
    mov edx, OFFSET sStHdr
    call VMOutStr
    mov eax, white + (black * 16)
    call SetTextColor
    mov eax, stepCount
    call VMOutDec
    call VMOutCrlf
    mov edx, OFFSET sStCode
    call VMOutStr
    mov eax, codeLen
    call VMOutDec
    mov edx, OFFSET sStStk
    call VMOutStr
    mov eax, stackTop
    sub eax, STACK_GAP
    sub eax, vSP
    jns @F
    xor eax, eax
@@: call VMOutDec
    mov edx, OFFSET sStHeap
    call VMOutStr
    mov eax, heapNext
    sub eax, heapBase
    jns @F
    xor eax, eax
@@: call VMOutDec
    mov edx, OFFSET sStHist
    call VMOutStr
    mov eax, histCount
    call VMOutDec
    mov edx, OFFSET sStEnd
    call VMOutStr
    popad
    ret
PrintVmStats ENDP

;-----------------------------------------------------------------------------
ShowRawMemSegment PROC
; Input: EAX = base virtual address, ECX = row count (16 bytes per row)
;-----------------------------------------------------------------------------
    pushad
    mov esi, eax
    mov edx, OFFSET sMemDumpHdr
    call VMOutStr
    mov eax, esi
    call VMOutHex4
    call VMOutCrlf

srms_row:
    cmp ecx, 0
    je  srms_done
    push ecx
    mov al, ' '
    call VMOutChar
    call VMOutChar
    mov al, '0'
    call VMOutChar
    mov al, 'x'
    call VMOutChar
    mov eax, esi
    call VMOutHex4
    mov al, ':'
    call VMOutChar
    mov al, ' '
    call VMOutChar

    mov ecx, 16
    mov edi, esi
srms_hex:
    movzx eax, BYTE PTR vmMem[edi]
    cmp apiMode, 1
    jne @F
    push ebx
    mov ebx, eax
    shr ebx, 4
    and ebx, 0Fh
    mov al, jHexDigits[ebx]
    call VMOutChar
    movzx ebx, BYTE PTR vmMem[edi]
    and ebx, 0Fh
    mov al, jHexDigits[ebx]
    call VMOutChar
    pop ebx
    jmp srms_hsp
@@: call WriteHex2
srms_hsp:
    mov al, ' '
    call VMOutChar
    inc edi
    loop srms_hex

    mov al, '|'
    call VMOutChar
    mov ecx, 16
    mov edi, esi
srms_asc:
    mov al, vmMem[edi]
    cmp al, 20h
    jb  srms_dot
    cmp al, 7Eh
    jbe srms_put
srms_dot:
    mov al, '.'
srms_put:
    call VMOutChar
    inc edi
    loop srms_asc
    mov al, '|'
    call VMOutChar
    call VMOutCrlf

    add esi, 16
    pop ecx
    dec ecx
    jmp srms_row
srms_done:
    popad
    ret
ShowRawMemSegment ENDP

;-----------------------------------------------------------------------------
RunPart6Demo PROC
;-----------------------------------------------------------------------------
    pushad
    call InitInteractiveVM
    mov edx, OFFSET sP6Banner
    call VMOutStr
    mov eax, codeBase
    add eax, 10h
    mov BYTE PTR vmMem[eax], OP_ADD
    mov BYTE PTR vmMem[eax+1], OP_RET
    mov BYTE PTR emitCode[10h], OP_ADD
    mov BYTE PTR emitCode[11h], OP_RET
    mov codeLen, 12h

    mov vmShellWriteOff, 0
    mov al, OP_PUSH
    mov ebx, 3
    call EmitAndStepVM
    call PrintBackendTrace

    mov al, OP_PUSH
    mov ebx, 4
    call EmitAndStepVM
    call PrintBackendTrace

    mov al, OP_CALL
    mov ebx, 10h
    call EmitAndStepVM
    call PrintBackendTrace

    call StepVM
    mov lastInsAddr, 1010h
    mov lastInsLen, 1
    call PrintBackendTrace

    call StepVM
    mov lastInsAddr, 1011h
    mov lastInsLen, 1
    call PrintBackendTrace
    popad
    ret
RunPart6Demo ENDP

;-----------------------------------------------------------------------------
ExecOneVmSubCmd PROC
;-----------------------------------------------------------------------------
    call VmTokenizeSub
    cmp vmTok1[0], 0
    je  eov_ok
    cmp vmTok1[0], '#'
    je  eov_ok

    ; EXIT / QUIT
    mov esi, OFFSET vmTok1
    mov edi, OFFSET uEXIT
    call StrCmpA
    je  eov_quit
    mov esi, OFFSET vmTok1
    mov edi, OFFSET uQUIT
    call StrCmpA
    je  eov_quit

    ; RE2 (and aliases)
    mov esi, OFFSET vmTok1
    mov edi, OFFSET uRE2
    call StrCmpA
    je  eov_re2
    mov esi, OFFSET vmTok1
    mov edi, OFFSET uRE2G
    call StrCmpA
    je  eov_re2
    mov esi, OFFSET vmTok1
    mov edi, OFFSET uRE2DB
    call StrCmpA
    je  eov_re2
    mov esi, OFFSET vmTok1
    mov edi, OFFSET xRE2
    call StrCmpA
    je  eov_re2

    ; HELP / H
    mov esi, OFFSET vmTok1
    mov edi, OFFSET uHELP
    call StrCmpA
    je  eov_help
    mov esi, OFFSET vmTok1
    mov edi, OFFSET uH
    call StrCmpA
    je  eov_help

    ; RESET / CLEAR
    mov esi, OFFSET vmTok1
    mov edi, OFFSET uRESET
    call StrCmpA
    je  eov_reset
    mov esi, OFFSET vmTok1
    mov edi, OFFSET uCLEAR
    call StrCmpA
    je  eov_reset

    ; POC / PART5 / PART6 / PART7
    mov esi, OFFSET vmTok1
    mov edi, OFFSET uPOC
    call StrCmpA
    jne @F
    call InitInteractiveVM
    mov edx, OFFSET sPocBanner
    call VMOutStr
    mov esi, OFFSET sPocScript
    call ExecVmLineStr
    jmp eov_ok
@@: mov esi, OFFSET vmTok1
    mov edi, OFFSET uPART5
    call StrCmpA
    jne @F
    call InitInteractiveVM
    mov edx, OFFSET sP5Banner
    call VMOutStr
    mov esi, OFFSET sP5Script
    call ExecVmLineStr
    jmp eov_ok
@@: mov esi, OFFSET vmTok1
    mov edi, OFFSET uPART6
    call StrCmpA
    jne @F
    call RunPart6Demo
    jmp eov_ok
@@: mov esi, OFFSET vmTok1
    mov edi, OFFSET uPART7
    call StrCmpA
    jne @F
    call InitInteractiveVM
    mov edx, OFFSET sP7Banner
    call VMOutStr
    mov esi, OFFSET sP7Script
    call ExecVmLineStr
    jmp eov_ok

    ; MEM [code|heap|stack|0xaddr]
@@: mov esi, OFFSET vmTok1
    mov edi, OFFSET uMEM
    call StrCmpA
    jne @F
    mov eax, codeBase
    mov esi, OFFSET vmTok2
    mov edi, OFFSET uHEAP
    call StrCmpA
    jne mem_chk_stk
    mov eax, heapBase
    jmp mem_do_dump
mem_chk_stk:
    mov esi, OFFSET vmTok2
    mov edi, OFFSET uSTACK
    call StrCmpA
    jne mem_chk_hex
    mov eax, vSP
    and eax, 0FFF0h
    jmp mem_do_dump
mem_chk_hex:
    cmp vmTok2[0], 0
    je  mem_do_dump
    mov esi, OFFSET vmTok2
    call ParseHexOrDec
    jnc mem_do_dump
    mov eax, codeBase
mem_do_dump:
    mov ecx, 4
    call ShowRawMemSegment
    jmp eov_ok

    ; STACK / REGS / CODE / MATRIX
@@: mov esi, OFFSET vmTok1
    mov edi, OFFSET uSTACK
    call StrCmpA
    jne @F
    mov eax, vSP
    mov ecx, 8
    call ShowTelescope
    jmp eov_ok
@@: mov esi, OFFSET vmTok1
    mov edi, OFFSET uREGS
    call StrCmpA
    jne @F
    call PrintBackendTrace
    jmp eov_ok
@@: mov esi, OFFSET vmTok1
    mov edi, OFFSET uCODE
    call StrCmpA
    jne @F
    mov eax, codeBase
    mov ecx, 4
    call ShowRawMemSegment
    jmp eov_ok
@@: mov esi, OFFSET vmTok1
    mov edi, OFFSET uMATRIX
    call StrCmpA
    jne @F
    call RunMatrix
    jmp eov_ok

    ;---------------- BEGINNER COAL & STACK-VM INSTRUCTIONS ----------------
    ; PUSH <imm|reg>
@@: mov esi, OFFSET vmTok1
    mov edi, OFFSET uPUSH
    call StrCmpA
    jne @F
    mov esi, OFFSET vmTok2
    call ParseRegName
    jc  vm_push_imm
    mov ebx, eax
    mov al, OP_PUSHR
    call EmitAndStepVM
    call PrintBackendTrace
    jmp eov_ok
vm_push_imm:
    mov esi, OFFSET vmTok2
    call ParseSignedImm
    jnc vm_push_go
    xor eax, eax
vm_push_go:
    mov ebx, eax
    mov al, OP_PUSH
    call EmitAndStepVM
    call PrintBackendTrace
    jmp eov_ok

    ; POP [reg]
@@: mov esi, OFFSET vmTok1
    mov edi, OFFSET uPOP
    call StrCmpA
    jne @F
    cmp vmTok2[0], 0
    je  vm_pop_plain
    mov esi, OFFSET vmTok2
    call ParseRegName
    jc  vm_pop_plain
    mov ebx, eax
    mov al, OP_POPR
    call EmitAndStepVM
    call PrintBackendTrace
    jmp eov_ok
vm_pop_plain:
    mov al, OP_POP
    call EmitAndStepVM
    call PrintBackendTrace
    jmp eov_ok

    ; MOV <reg>, <imm|reg>
@@: mov esi, OFFSET vmTok1
    mov edi, OFFSET uMOV
    call StrCmpA
    jne @F
    mov esi, OFFSET vmTok2
    call ParseRegName
    jc  eov_bad
    mov edx, eax                    ; dstReg 0..3
    mov esi, OFFSET vmTok3
    call ParseRegName
    jc  vm_mov_imm
    mov ebx, edx
    shl ebx, 8
    or  ebx, eax
    mov al, OP_ALU_RR
    call EmitAndStepVM
    call PrintBackendTrace
    jmp eov_ok
vm_mov_imm:
    mov esi, OFFSET vmTok3
    call ParseSignedImm
    jnc vm_mov_igo
    xor eax, eax
vm_mov_igo:
    mov ebx, eax
    mov al, OP_MOV_EAX
    add al, dl
    call EmitAndStepVM
    call PrintBackendTrace
    jmp eov_ok

    ; INC <reg>
@@: mov esi, OFFSET vmTok1
    mov edi, OFFSET uINC
    call StrCmpA
    jne @F
    mov esi, OFFSET vmTok2
    call ParseRegName
    jc  eov_bad
    mov ebx, eax
    mov al, OP_INC_R
    call EmitAndStepVM
    call PrintBackendTrace
    jmp eov_ok

    ; DEC <reg>
@@: mov esi, OFFSET vmTok1
    mov edi, OFFSET uDEC
    call StrCmpA
    jne @F
    mov esi, OFFSET vmTok2
    call ParseRegName
    jc  eov_bad
    mov ebx, eax
    mov al, OP_DEC_R
    call EmitAndStepVM
    call PrintBackendTrace
    jmp eov_ok

    ; XOR <r1>, <r2>
@@: mov esi, OFFSET vmTok1
    mov edi, OFFSET uXOR
    call StrCmpA
    jne @F
    mov esi, OFFSET vmTok2
    call ParseRegName
    jc  eov_bad
    mov edx, eax
    mov esi, OFFSET vmTok3
    call ParseRegName
    jc  eov_bad
    mov ebx, edx
    shl ebx, 8
    or  ebx, eax
    mov al, OP_XOR_RR
    call EmitAndStepVM
    call PrintBackendTrace
    jmp eov_ok

    ; XCHG <r1>, <r2>
@@: mov esi, OFFSET vmTok1
    mov edi, OFFSET uXCHG
    call StrCmpA
    jne @F
    mov esi, OFFSET vmTok2
    call ParseRegName
    jc  eov_bad
    mov edx, eax
    mov esi, OFFSET vmTok3
    call ParseRegName
    jc  eov_bad
    mov ebx, edx
    shl ebx, 8
    or  ebx, eax
    mov al, OP_XCHG_RR
    call EmitAndStepVM
    call PrintBackendTrace
    jmp eov_ok

    ; ADD [reg, reg|imm]
@@: mov esi, OFFSET vmTok1
    mov edi, OFFSET uADD
    call StrCmpA
    jne @F
    cmp vmTok2[0], 0
    jne vm_add_reg
    mov al, OP_ADD
    call EmitAndStepVM
    call PrintBackendTrace
    jmp eov_ok
vm_add_reg:
    mov ecx, 1                      ; aluOp=1 (ADD)
    mov bh, OP_ADDI_EAX
    jmp vm_alu_two

    ; SUB [reg, reg|imm]
@@: mov esi, OFFSET vmTok1
    mov edi, OFFSET uSUB
    call StrCmpA
    jne @F
    cmp vmTok2[0], 0
    jne vm_sub_reg
    mov al, OP_SUB
    call EmitAndStepVM
    call PrintBackendTrace
    jmp eov_ok
vm_sub_reg:
    mov ecx, 2                      ; aluOp=2 (SUB)
    mov bh, OP_SUBI_EAX
    jmp vm_alu_two

    ; MUL / IMUL [reg, reg|imm]
@@: mov esi, OFFSET vmTok1
    mov edi, OFFSET uMUL
    call StrCmpA
    je  vm_is_mul
    mov esi, OFFSET vmTok1
    mov edi, OFFSET uIMUL
    call StrCmpA
    jne @F
vm_is_mul:
    cmp vmTok2[0], 0
    jne vm_mul_reg
    mov al, OP_MUL
    call EmitAndStepVM
    call PrintBackendTrace
    jmp eov_ok
vm_mul_reg:
    mov ecx, 3                      ; aluOp=3 (MUL)
    mov bh, OP_MULI_EAX
    jmp vm_alu_two

    ; CMP [reg, reg|imm]
@@: mov esi, OFFSET vmTok1
    mov edi, OFFSET uCMP
    call StrCmpA
    jne @F
    cmp vmTok2[0], 0
    jne vm_cmp_reg
    mov al, OP_EQ
    call EmitAndStepVM
    call PrintBackendTrace
    jmp eov_ok
vm_cmp_reg:
    mov ecx, 4                      ; aluOp=4 (CMP)
    mov bh, OP_CMPI_EAX

vm_alu_two:
    mov esi, OFFSET vmTok2
    call ParseRegName
    jc  eov_bad
    mov edx, eax                    ; dstReg (0..3)
    mov esi, OFFSET vmTok3
    call ParseRegName
    jnc vm_alu_rr_go
    ; Operand 2 is an immediate number! Emit OP_ADDI/SUBI/MULI/CMPI + dstReg
    push ebx
    mov esi, OFFSET vmTok3
    call ParseSignedImm
    pop ebx
    jnc vm_alu_imm_ok
    xor eax, eax
vm_alu_imm_ok:
    mov cl, bh
    add cl, dl                      ; opcode = base + dstReg
    mov ebx, eax                    ; imm32
    mov al, cl
    call EmitAndStepVM
    call PrintBackendTrace
    jmp eov_ok

vm_alu_rr_go:
    mov ebx, ecx
    shl ebx, 16
    shl edx, 8
    or  ebx, edx
    or  ebx, eax
    mov al, OP_ALU_RR
    call EmitAndStepVM
    call PrintBackendTrace
    jmp eov_ok

    ; DIV / NEG / DUP / SWAP / EQ / NE / LT / GT / LE / GE
@@: mov esi, OFFSET vmTok1
    mov edi, OFFSET uDIV
    call StrCmpA
    jne @F
    mov al, OP_DIV
    jmp vm_emit0_go
@@: mov esi, OFFSET vmTok1
    mov edi, OFFSET uNEG
    call StrCmpA
    jne @F
    mov al, OP_NEG
    jmp vm_emit0_go
@@: mov esi, OFFSET vmTok1
    mov edi, OFFSET uDUP
    call StrCmpA
    jne @F
    mov al, OP_DUP
    jmp vm_emit0_go
@@: mov esi, OFFSET vmTok1
    mov edi, OFFSET uSWAP
    call StrCmpA
    jne @F
    mov al, OP_SWAP
    jmp vm_emit0_go
@@: mov esi, OFFSET vmTok1
    mov edi, OFFSET uEQ
    call StrCmpA
    jne @F
    mov al, OP_EQ
    jmp vm_emit0_go
@@: mov esi, OFFSET vmTok1
    mov edi, OFFSET uNE
    call StrCmpA
    jne @F
    mov al, OP_NE
    jmp vm_emit0_go
@@: mov esi, OFFSET vmTok1
    mov edi, OFFSET uLT
    call StrCmpA
    jne @F
    mov al, OP_LT
    jmp vm_emit0_go
@@: mov esi, OFFSET vmTok1
    mov edi, OFFSET uGT
    call StrCmpA
    jne @F
    mov al, OP_GT
    jmp vm_emit0_go
@@: mov esi, OFFSET vmTok1
    mov edi, OFFSET uLE
    call StrCmpA
    jne @F
    mov al, OP_LE
    jmp vm_emit0_go
@@: mov esi, OFFSET vmTok1
    mov edi, OFFSET uGE
    call StrCmpA
    jne @F
    mov al, OP_GE
    jmp vm_emit0_go

    ; LOAD / STORE / LOADB / STOREB
@@: mov esi, OFFSET vmTok1
    mov edi, OFFSET uLOAD
    call StrCmpA
    jne @F
    cmp vmTok2[0], 0
    je  vm_load_0
    mov esi, OFFSET vmTok2
    call ParseHexOrDec
    jc  vm_load_0
    mov ebx, eax
    mov al, OP_PUSH
    call EmitAndStepVM
vm_load_0:
    mov al, OP_LOAD
    jmp vm_emit0_go

@@: mov esi, OFFSET vmTok1
    mov edi, OFFSET uSTORE
    call StrCmpA
    jne @F
    cmp vmTok2[0], 0
    je  vm_store_0
    mov esi, OFFSET vmTok3
    call ParseSignedImm
    jc  vm_store_0
    mov ebx, eax
    mov al, OP_PUSH
    call EmitAndStepVM
    mov esi, OFFSET vmTok2
    call ParseHexOrDec
    jc  vm_store_0
    mov ebx, eax
    mov al, OP_PUSH
    call EmitAndStepVM
vm_store_0:
    mov al, OP_STORE
    jmp vm_emit0_go

@@: mov esi, OFFSET vmTok1
    mov edi, OFFSET uLOADB
    call StrCmpA
    jne @F
    mov al, OP_LOADB
    jmp vm_emit0_go
@@: mov esi, OFFSET vmTok1
    mov edi, OFFSET uSTOREB
    call StrCmpA
    jne @F
    mov al, OP_STOREB
    jmp vm_emit0_go

    ; MALLOC [sz] / FREE [ptr]
@@: mov esi, OFFSET vmTok1
    mov edi, OFFSET uMALLOC
    call StrCmpA
    jne @F
    cmp vmTok2[0], 0
    je  vm_malloc_0
    mov esi, OFFSET vmTok2
    call ParseHexOrDec
    jc  vm_malloc_0
    mov ebx, eax
    mov al, OP_PUSH
    call EmitAndStepVM
vm_malloc_0:
    mov al, OP_MALLOC
    jmp vm_emit0_go

@@: mov esi, OFFSET vmTok1
    mov edi, OFFSET uFREE
    call StrCmpA
    jne @F
    cmp vmTok2[0], 0
    je  vm_free_0
    mov esi, OFFSET vmTok2
    call ParseHexOrDec
    jc  vm_free_0
    mov ebx, eax
    mov al, OP_PUSH
    call EmitAndStepVM
vm_free_0:
    mov al, OP_FREE
    jmp vm_emit0_go

    ; ENTER <n> / LEAVE / LEABP <off>
@@: mov esi, OFFSET vmTok1
    mov edi, OFFSET uENTER
    call StrCmpA
    jne @F
    mov esi, OFFSET vmTok2
    call ParseHexOrDec
    jnc vm_enter_go
    xor eax, eax
vm_enter_go:
    mov ebx, eax
    mov al, OP_ENTER
    call EmitAndStepVM
    call PrintBackendTrace
    jmp eov_ok

@@: mov esi, OFFSET vmTok1
    mov edi, OFFSET uLEAVE
    call StrCmpA
    jne @F
    mov al, OP_LEAVE
    jmp vm_emit0_go

@@: mov esi, OFFSET vmTok1
    mov edi, OFFSET uLEABP
    call StrCmpA
    jne @F
    mov esi, OFFSET vmTok2
    call ParseSignedImm
    jnc vm_leabp_go
    mov eax, -4
vm_leabp_go:
    mov ebx, eax
    mov al, OP_LEABP
    call EmitAndStepVM
    call PrintBackendTrace
    jmp eov_ok

    ; JMP / JZ / JNZ / JE / JNE / CALL / RET
@@: mov esi, OFFSET vmTok1
    mov edi, OFFSET uJMP
    call StrCmpA
    jne @F
    mov esi, OFFSET vmTok2
    call ParseHexOrDec
    mov ebx, eax
    mov al, OP_JMP
    call EmitAndStepVM
vm_jmp_run_loop:
    mov eax, vIP
    cmp eax, lastInsAddr
    ja  vm_jmp_done
    cmp vmResult, RES_RUNNING
    jne vm_jmp_done
    call StepVM
    jmp vm_jmp_run_loop
vm_jmp_done:
    call PrintBackendTrace
    cmp vmResult, RES_LIMIT
    jne eov_ok
    call ReportVMResult
    jmp eov_ok
@@: mov esi, OFFSET vmTok1
    mov edi, OFFSET uJZ
    call StrCmpA
    je  vm_do_jz
    mov esi, OFFSET vmTok1
    mov edi, OFFSET uJE
    call StrCmpA
    jne @F
vm_do_jz:
    mov esi, OFFSET vmTok2
    call ParseHexOrDec
    mov ebx, eax
    mov al, OP_JZ
    call EmitAndStepVM
    call PrintBackendTrace
    jmp eov_ok
@@: mov esi, OFFSET vmTok1
    mov edi, OFFSET uJNZ
    call StrCmpA
    je  vm_do_jnz
    mov esi, OFFSET vmTok1
    mov edi, OFFSET uJNE
    call StrCmpA
    jne @F
vm_do_jnz:
    mov esi, OFFSET vmTok2
    call ParseHexOrDec
    mov ebx, eax
    mov al, OP_JNZ
    call EmitAndStepVM
    call PrintBackendTrace
    jmp eov_ok
@@: mov esi, OFFSET vmTok1
    mov edi, OFFSET uCALL
    call StrCmpA
    jne @F
    mov esi, OFFSET vmTok2
    call ParseHexOrDec
    mov ebx, eax
    mov al, OP_CALL
    call EmitAndStepVM
    call PrintBackendTrace
    jmp eov_ok
@@: mov esi, OFFSET vmTok1
    mov edi, OFFSET uRET
    call StrCmpA
    jne @F
    mov al, OP_RET
    jmp vm_emit0_go

    ; PRINT / HALT / NOP
@@: mov esi, OFFSET vmTok1
    mov edi, OFFSET uPRINT
    call StrCmpA
    jne @F
    mov al, OP_PRINT
    jmp vm_emit0_go
@@: mov esi, OFFSET vmTok1
    mov edi, OFFSET uHALT
    call StrCmpA
    jne @F
    mov al, OP_HALT
    jmp vm_emit0_go
@@: mov esi, OFFSET vmTok1
    mov edi, OFFSET uNOP
    call StrCmpA
    jne @F
    mov al, OP_NOP
    jmp vm_emit0_go

    ; Extra x86 aliases & ./target loaders (./bof, ./bof-stub, ./heap, ./uaf, ./demo)
@@: mov esi, OFFSET vmTok1
    mov edi, OFFSET xHLT
    call StrCmpA
    jne @F
    mov al, OP_HALT
    jmp vm_emit0_go
@@: mov esi, OFFSET vmTok1
    mov edi, OFFSET xIDIV
    call StrCmpA
    jne @F
    mov al, OP_DIV
    jmp vm_emit0_go
@@: mov esi, OFFSET vmTok1
    mov edi, OFFSET xIMUL
    call StrCmpA
    jne @F
    mov al, OP_MUL
    jmp vm_emit0_go
@@: mov esi, OFFSET vmTok1
    mov edi, OFFSET xJE
    call StrCmpA
    jne @F
    mov esi, OFFSET vmTok2
    call ParseHexOrDec
    jc  eov_bad
    mov ebx, eax
    mov al, OP_JZ
    call EmitAndStepVM
    call PrintBackendTrace
    jmp eov_ok
@@: mov esi, OFFSET vmTok1
    mov edi, OFFSET xJNE
    call StrCmpA
    jne @F
    mov esi, OFFSET vmTok2
    call ParseHexOrDec
    jc  eov_bad
    mov ebx, eax
    mov al, OP_JNZ
    call EmitAndStepVM
    call PrintBackendTrace
    jmp eov_ok
@@: mov esi, OFFSET vmTok1
    mov edi, OFFSET xDotDemo
    call StrCmpA
    jne @F
    mov vmTok2[0], '1'
    mov vmTok2[1], 0
    jmp eov_vdb_ok
@@: mov esi, OFFSET vmTok1
    mov edi, OFFSET xDotBofStub
    call StrCmpA
    je  eov_dot_a1
    mov esi, OFFSET vmTok1
    mov edi, OFFSET xDotBofNx
    call StrCmpA
    jne @F
eov_dot_a1:
    mov vmTok2[0], '2'
    mov vmTok2[1], 0
    jmp eov_vdb_ok
@@: mov esi, OFFSET vmTok1
    mov edi, OFFSET xDotBof
    call StrCmpA
    jne @F
    mov vmTok2[0], '3'
    mov vmTok2[1], 0
    jmp eov_vdb_ok
@@: mov esi, OFFSET vmTok1
    mov edi, OFFSET xDotHeap
    call StrCmpA
    jne @F
    mov vmTok2[0], '4'
    mov vmTok2[1], 0
    jmp eov_vdb_ok
@@: mov esi, OFFSET vmTok1
    mov edi, OFFSET xDotUaf
    call StrCmpA
    jne @F
    mov vmTok2[0], '5'
    mov vmTok2[1], 0
    jmp eov_vdb_ok
@@: mov esi, OFFSET vmTok1
    mov edi, OFFSET xBITS
    call StrCmpA
    jne @F
    mov esi, OFFSET vmTok2
    call CmdShowBits
    jmp eov_ok
@@: mov esi, OFFSET vmTok1
    mov edi, OFFSET xSTATS
    call StrCmpA
    jne eov_bad
    call PrintVmStats
    jmp eov_ok

vm_emit0_go:
    xor ebx, ebx
    call EmitAndStepVM
    call PrintBackendTrace
    jmp eov_ok

eov_help:
    mov edx, OFFSET sVmHelp
    call VMOutStr
    jmp eov_ok

eov_reset:
    call InitInteractiveVM
    mov edx, OFFSET sVmResetMsg
    call VMOutStr
    jmp eov_ok

eov_re2:
    ; Accept "re2" (default 2) or "re2 <1..5>"; reject anything else
    mov al, vmTok2[0]
    test al, al
    jz  eov_vdb_ok
    cmp vmTok2[1], 0
    jne eov_vdb_use
    cmp al, '1'
    jb  eov_vdb_use
    cmp al, '5'
    jbe eov_vdb_ok
eov_vdb_use:
    mov edx, OFFSET sVdbUse
    call VMOutStr
    jmp eov_ok
eov_vdb_ok:
    mov edx, OFFSET sLaunchDbg
    call VMOutStr
    mov al, vmTok2[0]
    mov edx, OFFSET pathStack
    mov ebx, VEC_A_STUB
    cmp al, '1'
    jne @F
    mov edx, OFFSET pathDemo
    mov ebx, VEC_NONE
    jmp eov_vdb_go
@@: cmp al, '3'
    jne @F
    mov edx, OFFSET pathStack
    mov ebx, VEC_A_RET2FN
    jmp eov_vdb_go
@@: cmp al, '4'
    jne @F
    mov edx, OFFSET pathHeap
    mov ebx, VEC_B_HEAP
    jmp eov_vdb_go
@@: cmp al, '5'
    jne eov_vdb_go
    mov edx, OFFSET pathUAF
    mov ebx, VEC_C_UAF
eov_vdb_go:
    cmp apiMode, 1
    je  eov_vdb_api
    mov eax, ebx
    call LaunchTarget
    mov eax, 2
    ret
eov_vdb_api:
    push ebx
    call LoadSourceFile
    pop eax
    jc  eov_ok
    push eax
    call CompileSource
    pop eax
    jc  eov_ok
    call BuildTestVector
    call LoadIntoVM
    mov loadedOK, 1
    mov eax, 2
    ret

eov_bad:
    mov edx, OFFSET sVmBadIns
    call VMOutStr
    mov edx, OFFSET vmTok1
    call VMOutStr
    call VMOutCrlf
    mov edx, OFFSET sVmBadHint
    call VMOutStr
eov_ok:
    xor eax, eax
    ret
eov_quit:
    mov eax, 1
    ret
ExecOneVmSubCmd ENDP

;-----------------------------------------------------------------------------
ExecVmLineStr PROC USES ebx ecx esi edi
;-----------------------------------------------------------------------------
evls_loop:
    mov al, [esi]
    test al, al
    jz  evls_done
    mov edi, OFFSET vmSubBuf
    xor ecx, ecx
evls_copy:
    mov al, [esi]
    test al, al
    jz  evls_run_sub
    cmp al, ';'
    je  evls_semi
    cmp ecx, 120
    jae @F
    mov [edi+ecx], al
    inc ecx
@@: inc esi
    jmp evls_copy
evls_semi:
    inc esi
evls_run_sub:
    mov BYTE PTR [edi+ecx], 0
    push esi
    call ExecOneVmSubCmd
    pop esi
    cmp eax, 0
    jne evls_ret
    jmp evls_loop
evls_done:
    xor eax, eax
evls_ret:
    ret
ExecVmLineStr ENDP

;-----------------------------------------------------------------------------
RunVmCliShell PROC
;-----------------------------------------------------------------------------
    pushad
    call InitInteractiveVM
    call Clrscr
    mov eax, lightRed + (black * 16)
    call SetTextColor
    mov edx, OFFSET sVmBanner
    call WriteString
    mov eax, white + (black * 16)
    call SetTextColor

vms_loop:
    mov eax, lightRed + (black * 16)
    call SetTextColor
    mov edx, OFFSET sVmPrompt
    call WriteString
    mov eax, white + (black * 16)
    call SetTextColor

    mov edx, OFFSET vmLineBuf
    mov ecx, 250
    call ConsoleOrPipeReadLine
    jc  vms_exit
    cmp vmLineBuf[0], 0
    jne vms_run_line
    mov eax, gray + (black * 16)
    call SetTextColor
    mov edx, OFFSET sVmBlankTip
    call WriteString
    mov eax, white + (black * 16)
    call SetTextColor
    jmp vms_loop
vms_run_line:
    mov esi, OFFSET vmLineBuf
    call ExecVmLineStr
    cmp eax, 1
    je  vms_exit
    jmp vms_loop

vms_exit:
    popad
    ret
RunVmCliShell ENDP
