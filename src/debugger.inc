;=============================================================================
;  PWNWARE-ASM  |  src/dbg_pwndbg.inc
;  RE2 Interactive VM Debugger, Extra Analysis Features (Time-Travel
;  Reverse Step, Memory Corruption Diff, Watchpoints, Telescope, Heap Vis),
;  and 8-Configuration Protection Matrix Evaluator
;=============================================================================

.data
sPrompt     BYTE 0Dh,0Ah,"pwnware [re2]> ",0
sBarTop     BYTE "============================ PWNWARE-RE2 =============================",0Dh,0Ah,0
sBarRegs    BYTE "-----------------------------[ REGISTERS ]--------------------------------",0Dh,0Ah,0
sBarSrc     BYTE "-------------------------------[ SOURCE ]---------------------------------",0Dh,0Ah,0
sBarDis     BYTE "---------------------------[ DISASM (VM ASM) ]----------------------------",0Dh,0Ah,0
sBarStk     BYTE "--------------------------[ STACK (TELESCOPE) ]---------------------------",0Dh,0Ah,0
sBarHeap    BYTE "-------------------------[ HEAP (VIS_CHUNKS) ]----------------------------",0Dh,0Ah,0
sBarBT      BYTE "-----------------------------[ BACKTRACE ]--------------------------------",0Dh,0Ah,0
sBarEnd     BYTE "--------------------------------------------------------------------------",0Dh,0Ah,0

sTargetHdr  BYTE " Target: ",0
sVecHdr     BYTE "  |  Vector: ",0
sChkHdr     BYTE " CHECKSEC: NX:",0
sChkASLR    BYTE "  ASLR:",0
sChkCan     BYTE "  CANARY:",0
sChkBnd     BYTE "  BOUNDS:",0
sStepHdr    BYTE "  |  Step:",0
sHistHdr    BYTE "  Hist:",0
sLayoutLine BYTE " REGIONS : CODE=",0
sLayH       BYTE "  HEAP=",0
sLayS       BYTE "  STACK=",0
sLayTo      BYTE "..",0
sLayCan     BYTE "  CANARY=",0
sLegend     BYTE " LEGEND  : ",0
sLegCode    BYTE "CODE  ",0
sLegHeap    BYTE "HEAP  ",0
sLegStack   BYTE "STACK  ",0
sLegBad     BYTE "CORRUPTED/ALERT",0Dh,0Ah,0

sON         BYTE "ON ",0
sOFF        BYTE "OFF",0
sIntact     BYTE " [INTACT]",0
sSmashed    BYTE " [SMASHED!]",0

sRegVIP     BYTE " *vIP  0x",0
sRegVSP     BYTE "  vSP  0x",0
sRegVBP     BYTE "  vBP  0x",0
sRegVRV     BYTE "  vRV  0x",0
sRegCan     BYTE "  CAN  0x",0
sRegSteps   BYTE "  STEPS=",0
sRegFlags   BYTE "  ZF=",0
sRegFlagSF  BYTE " SF=",0
sRegGPR1    BYTE "  EAX  0x",0
sRegGPR2    BYTE "  EBX  0x",0
sRegGPR3    BYTE "  ECX  0x",0
sRegGPR4    BYTE "  EDX  0x",0
sPipeBar    BYTE "-----------------------------[ CPU PIPELINE ]-----------------------------",0Dh,0Ah,0
sPipeFetch  BYTE " FETCH @ 0x",0
sPipeDecode BYTE " -> DECODE [op=0x",0
sPipeArity  BYTE " arity=",0
sPipeExec   BYTE "] -> NEXT vIP=0x",0
sDbgGuide   BYTE " GUIDE : ",0
sGdStep0_0  BYTE "Loaded Scenario 1 (demo.c): safe C variables, loop, square(7), and malloc — type 'ni' to step line by line.",0Dh,0Ah,0
sGdStep0_1  BYTE "Loaded Scenario 2 (A1 Stack Stub): 24B input writes machine bytes into buf[16] & points RET into STACK — type 'ni' or 'c'.",0Dh,0Ah,0
sGdStep0_2  BYTE "Loaded Scenario 3 (A2 Ret2Func): 24B input spills past buf[16] to point RET at admin_shell() — type 'ni' or 'c'.",0Dh,0Ah,0
sGdStep0_3  BYTE "Loaded Scenario 4 (B Heap): 28B input in name[16] spills into adjacent heap chunk handler — type 'ni' or 'c'.",0Dh,0Ah,0
sGdStep0_4  BYTE "Loaded Scenario 5 (C UAF): frees fn_slot, reuses its heap address for note, then calls stale fn_slot — type 'ni' or 'c'.",0Dh,0Ah,0
sGdEnter    BYTE "Function prologue (ENTER): saved caller vBP on STACK and reserved space for local variables.",0Dh,0Ah,0
sGdLeave    BYTE "Function epilogue (LEAVE): checked any Stack Canary and restored caller stack frame pointers.",0Dh,0Ah,0
sGdCall     BYTE "Function call: pushed return address onto STACK and jumped vIP into the target function.",0Dh,0Ah,0
sGdRet      BYTE "Function return (RET): popped saved return address from STACK into vIP to jump back.",0Dh,0Ah,0
sGdGets     BYTE "Input copy (GETS): wrote input bytes into destination buffer — check STACK/HEAP for any out-of-bounds spill!",0Dh,0Ah,0
sGdMalloc   BYTE "Heap alloc (MALLOC): carved a new chunk in HEAP (0x6000+) and pushed its user pointer onto STACK.",0Dh,0Ah,0
sGdFree     BYTE "Heap free (FREE): marked the heap chunk header as FREED so the next malloc can reuse that slot.",0Dh,0Ah,0
sGdStore    BYTE "Memory write (STORE): popped address & value from STACK and updated that 32-bit slot in RAM.",0Dh,0Ah,0
sGdLoad     BYTE "Memory read (LOAD): read 32-bit value from RAM address and pushed it onto the STACK.",0Dh,0Ah,0
sGdPrint    BYTE "Console output: printed string/formatted values from VM memory and advanced vIP.",0Dh,0Ah,0
sGdGen      BYTE "Executed instruction and updated CPU pipeline/stack state — check highlighted values below.",0Dh,0Ah,0
sBinLoaded1 BYTE "  [LOADBIN] Loaded ",0
sBinLoaded2 BYTE " raw binary bytes from ",0
sBinOpenErr BYTE "  [ERROR] Could not open binary vector file: ",0
sPrivYes    BYTE "  [PRIV=1]",0

sPtrArrow   BYTE " -> ",0
sCurArrow   BYTE " > ",0
sNoArrow    BYTE "   ",0
sBpDot      BYTE "*",0
sBpSpc      BYTE " ",0

sLblSavedBP BYTE "  [saved BP]",0
sLblRetAddr BYTE "  [ret addr]",0
sLblCanary  BYTE "  [stack canary]",0
sLblMod     BYTE " [MODIFIED]",0
sLblBadPtr  BYTE " [UNMAPPED/CORRUPTED]",0
sLblStackX  BYTE " -> STACK!",0
sLblCodeX   BYTE " -> CODE",0

sBtFrame    BYTE " #",0
sBtIn       BYTE "  0x",0
sBtFunc     BYTE " in ",0
sBtAt       BYTE " () at ",0
sBtCorr     BYTE " in ?? [CORRUPTED FRAME / RETURN TARGET]",0

sHeapEmpty  BYTE "  (no heap chunks allocated)",0Dh,0Ah,0
sHeapChk    BYTE "  Chunk #",0
sHeapSz     BYTE " | size=",0
sHeapFlg    BYTE " | ",0
sHeapOk     BYTE "ALLOCATED",0
sHeapFreed  BYTE "FREED    ",0
sHeapBad    BYTE "CORRUPTED",0
sHeapData   BYTE " | data=",0

sMapHdr     BYTE "  Region   Base    End     Size   Perm  ASLR_Delta",0Dh,0Ah,0
sDiffNone   BYTE "  No GETS input copy has run yet.",0Dh,0Ah,0
sDiffHdr    BYTE 0Dh,0Ah,"  [CORRUPTION DIFF] Destination: ",0
sDiffCopied BYTE "  Bytes copied: ",0
sDiffBound  BYTE "  |  Static/Chunk bound: ",0
sDiffOver   BYTE "  |  OVERFLOW: +",0
sDiffBytes  BYTE " bytes (incl. NUL terminator)!",0Dh,0Ah,0
sDiffSafe   BYTE "  |  Within bounds (0 overflow).",0Dh,0Ah,0
sDiffSlot   BYTE "  Modified Stack/Heap Dwords:",0Dh,0Ah,0
sDiffWas    BYTE "  was 0x",0
sDiffNow    BYTE " -> now 0x",0

sRbEmpty    BYTE "  [rb] Already at earliest snapshot in ring buffer.",0Dh,0Ah,0
sRbOk       BYTE "  [rb] Reverted 1 step back in time.",0Dh,0Ah,0
sBpSet      BYTE "  Breakpoint #",0
sBpAt       BYTE " set at ",0
sBpLineTxt  BYTE "line ",0
sBpAddrTxt  BYTE "0x",0
sBpFull     BYTE "  Breakpoint table full (max 16).",0Dh,0Ah,0
sBpNotFound BYTE "  Could not resolve breakpoint target.",0Dh,0Ah,0
sBpNoLine   BYTE "  No executable code on that source line in this target (check the SOURCE pane line numbers).",0Dh,0Ah,0
sBpNoAddr   BYTE "  Address is outside the 64 KB VM space (valid range: 0x0000..0xFFFF).",0Dh,0Ah,0
sBpOffCode  BYTE "  (note: address is outside CODE; it only triggers if execution reaches it, e.g. a stack stub with NX off)",0Dh,0Ah,0
sBtEnd      BYTE " in <_start> (startup stub / end of call chain)",0
sBpHit      BYTE "  [BREAKPOINT HIT] at 0x",0
sWatchSet   BYTE "  Watchpoint set on 0x",0
sWatchOff   BYTE "  Watchpoint cleared.",0Dh,0Ah,0
sWatchHit   BYTE "  [WATCHPOINT HIT] Value at 0x",0
sWatchChg   BYTE " changed!",0Dh,0Ah,0
sInpSet     BYTE "  Custom input updated (",0
sInpSet2    BYTE " bytes). Restarting VM with new input...",0Dh,0Ah,0
sUnkCmd     BYTE "  Unknown command. Type 'help' for re2 commands.",0Dh,0Ah,0
sUseB       BYTE "  Usage: b <line|fn|0xaddr>  (e.g. 'b 10', 'b vuln', 'b 0x100E')",0Dh,0Ah,0
sUseDel     BYTE "  Usage: del <0..15>  (use 'info b' to list active breakpoints)",0Dh,0Ah,0
sBpDelOk1   BYTE "  Breakpoint #",0
sBpDelOk2   BYTE " deleted.",0Dh,0Ah,0
sNoBps      BYTE "  (no active breakpoints — set one with 'b <line|fn|0xaddr>')",0Dh,0Ah,0
sUseWatch   BYTE "  Usage: watch <ret|canary|0xaddr|off>",0Dh,0Ah,0
sUseX       BYTE "  Usage: x <0xaddr|sp|bp|heap|code> [count]",0Dh,0Ah,0
sUseSet     BYTE "  Usage: set <nx|aslr|canary|bounds> <on|off>",0Dh,0Ah,0
sSetTip     BYTE "  (Tip: run 'r' to reload the VM with updated protections)",0Dh,0Ah,0
sUseInput   BYTE "  Usage: input <text>  (supports \xHH escapes, e.g. 'input AAAA\x00\x10')",0Dh,0Ah,0
sUseTgt     BYTE "  Usage: target <1..5>  (1=demo, 2=A1 stack stub, 3=A2 ret2fn, 4=B heap, 5=C UAF)",0Dh,0Ah,0
sUseLdbin   BYTE "  Usage: loadbin <file.bin>  (e.g. 'loadbin vectors\stack_a2_ret2fn.bin')",0Dh,0Ah,0

sResPriv    BYTE "  [RESULT] *** COMPROMISED: privileged operation executed ***",0
sResHalt    BYTE "  [RESULT] Program exited normally (HALT).",0
sResNX      BYTE "  [RESULT] BLOCKED by NX: non-executable memory fetch at 0x",0
sResSEGV    BYTE "  [RESULT] BLOCKED / SEGV: unmapped memory access at 0x",0
sResCan     BYTE "  [RESULT] BLOCKED by CANARY: stack smashing at frame BP=0x",0
sResBounds  BYTE "  [RESULT] BLOCKED by BOUNDS CHECK: overflow prevented at 0x",0
sResBadOp   BYTE "  [RESULT] ILLEGAL OPCODE at 0x",0
sResPerm    BYTE "  [RESULT] PERMISSION FAULT: write to read-only memory at 0x",0
sResLim     BYTE "  [RESULT] Step limit reached.",0

sWhyNX      BYTE 0Dh,0Ah,"  Why: STACK/HEAP are mapped RW- (X bit clear). Injected bytes cannot execute.",0
sWhyASLR    BYTE 0Dh,0Ah,"  Why: ASLR randomized region bases; hardcoded address missed valid memory.",0
sWhyCan     BYTE 0Dh,0Ah,"  Why: Canary before saved BP changed during overflow; LEAVE caught it before RET.",0
sWhyBounds  BYTE 0Dh,0Ah,"  Why: Bounds check knew destination buffer size and stopped GETS before overflow.",0

sDbgHelp    BYTE 0Dh,0Ah
 BYTE "  RE2 Debugger Commands:",0Dh,0Ah
 BYTE "    si / <Enter>        Step 1 VM assembly instruction",0Dh,0Ah
 BYTE "    ni                  Step 1 C/C++ source line",0Dh,0Ah
 BYTE "    c                   Continue until breakpoint / watchpoint / fault / halt",0Dh,0Ah
 BYTE "    rb                  [EXTRA] Reverse step 1 instruction back in time",0Dh,0Ah
 BYTE "    b <line|fn|0xaddr>  Set breakpoint (e.g. 'b 12', 'b vuln', 'b 0x102E')",0Dh,0Ah
 BYTE "    info b / del <id>   List or delete breakpoints",0Dh,0Ah
 BYTE "    watch <ret|can|0xA> [EXTRA] Break when 32-bit word at address changes",0Dh,0Ah
 BYTE "    diff                [EXTRA] Show exact bytes/slots overwritten by last GETS",0Dh,0Ah
 BYTE "    tel [addr|sp|bp]    Telescope memory & dereference pointers",0Dh,0Ah
 BYTE "    x <addr|sp|bp|heap> Hex+ASCII memory dump (12 dwords)",0Dh,0Ah
 BYTE "    vis / heap          Visualize heap chunks & detect header corruption",0Dh,0Ah
 BYTE "    bt                  Walk call frames & detect overwritten return address",0Dh,0Ah
 BYTE "    vmmap / checksec    Show region permissions (R/W/X) & protection flags",0Dh,0Ah
 BYTE "    list / disasm       Show full C source file or current function VM ASM",0Dh,0Ah
 BYTE "    set <prot> <on|off> Toggle nx, aslr, canary, or bounds (then 'r' to reload)",0Dh,0Ah
 BYTE "    input <text>        Set GETS input (supports \xHH escapes) and restart",0Dh,0Ah
 BYTE "    loadbin <file.bin>  Load raw binary vector file (null bytes + addresses)",0Dh,0Ah
 BYTE "    target <1..5>       Switch C/C++ scenario (1=demo,2=A1,3=A2,4=B,5=C)",0Dh,0Ah
 BYTE "    matrix              Run 8-configuration Protection Matrix benchmark",0Dh,0Ah
 BYTE "    r / vm / q          Restart target / Return to PWNWARE-VM shell",0Dh,0Ah,0

; Matrix strings
sMxHdr   BYTE 0Dh,0Ah
         BYTE "  PROTECTION MATRIX (real .c/.cpp targets compiled by VM, ASLR randomized per run)",0Dh,0Ah
         BYTE "  +-----+------+--------+----------------+----------------+----------------+",0Dh,0Ah
         BYTE "  | NX  | ASLR | CANARY | A1: Stack Stub | A2: Ret2Func   | B: Heap FnPtr  |",0Dh,0Ah
         BYTE "  +-----+------+--------+----------------+----------------+----------------+",0Dh,0Ah,0
sMxLine  BYTE "  +-----+------+--------+----------------+----------------+----------------+",0Dh,0Ah,0
sMxBar   BYTE "  | ",0
sMxSep   BYTE " | ",0
sMxSep4  BYTE "  | ",0
sMxSep6  BYTE "    | ",0
sMxEnd   BYTE " |",0Dh,0Ah,0
sMxYes   BYTE "ON ",0
sMxNo    BYTE "-  ",0
moComp   BYTE "COMPROMISED   ",0
moNX     BYTE "blocked: NX   ",0
moSEGV   BYTE "blocked: ASLR ",0
moCan    BYTE "blocked: CAN  ",0
moBnd    BYTE "blocked: BND  ",0
moHalt   BYTE "normal exit   ",0
moOther  BYTE "other fault   ",0
sMxSum1  BYTE "  Compromised counts (out of 8 configs without Bounds Check):",0Dh,0Ah
         BYTE "    A1 (Stack Stub): ",0
sMxSum2  BYTE "/8   |   A2 (Ret2Func): ",0
sMxSum3  BYTE "/8   |   B (Heap FnPtr): ",0
sMxSum4  BYTE "/8",0Dh,0Ah,0
sMxBnd   BYTE "  With BOUNDS CHECK ON: A1 = blocked, A2 = blocked, B = blocked (0/3 compromised).",0Dh,0Ah
         BYTE "  Takeaway: NX stops stack stub execution, Canary stops stack return overwrites,",0Dh,0Ah
         BYTE "  and ASLR is required to stop code-reuse / heap function-pointer redirection.",0Dh,0Ah,0

; Command tokens
cmdSI    BYTE "si",0
cmdS     BYTE "s",0
cmdNI    BYTE "ni",0
cmdN     BYTE "n",0
cmdC     BYTE "c",0
cmdCont  BYTE "continue",0
cmdRB    BYTE "rb",0
cmdB     BYTE "b",0
cmdInfo  BYTE "info",0
cmdDel   BYTE "del",0
cmdWatch BYTE "watch",0
cmdDiff  BYTE "diff",0
cmdTel   BYTE "tel",0
cmdX     BYTE "x",0
cmdVis   BYTE "vis",0
cmdHeap  BYTE "heap",0
cmdBT    BYTE "bt",0
cmdMap   BYTE "vmmap",0
cmdChk   BYTE "checksec",0
cmdList  BYTE "list",0
cmdDis   BYTE "disasm",0
cmdSet   BYTE "set",0
cmdInp   BYTE "input",0
cmdR     BYTE "r",0
cmdRst   BYTE "restart",0
cmdH     BYTE "h",0
cmdHelp  BYTE "help",0
cmdQ     BYTE "q",0
cmdQuit  BYTE "quit",0
cmdVM    BYTE "vm",0
cmdMat   BYTE "matrix",0
cmdTgt   BYTE "target",0
cmdLdbin BYTE "loadbin",0
cmdCtx   BYTE "context",0
cmdCtxS  BYTE "ctx",0
cmdRegs  BYTE "regs",0
cmdNear  BYTE "nearpc",0
cmdCan   BYTE "canary",0
cmdDBof  BYTE "./bof",0
cmdDBofS BYTE "./bof-stub",0
cmdDBofN BYTE "./bof-nx",0
cmdDHeap BYTE "./heap",0
cmdDUaf  BYTE "./uaf",0
cmdDDemo BYTE "./demo",0
cmdTelL  BYTE "telescope",0
cmdVisL  BYTE "vis_heap_chunks",0
cmdBtL   BYTE "backtrace",0
cmdStepi BYTE "stepi",0
cmdNexti BYTE "nexti",0
cmdBits  BYTE "bits",0
cmdStats BYTE "stats",0
cmdFrame BYTE "frame",0

sFrmTop  BYTE "-----------------[ ACTIVE STACK FRAME ANATOMY (LOW -> HIGH) ]-----------------",0Dh,0Ah,0
sFrmLoc  BYTE "  Locals [vSP..vBP] : 0x",0
sFrmTo   BYTE " .. 0x",0
sFrmSz   BYTE "  (",0
sFrmByt  BYTE " bytes)",0Dh,0Ah,0
sFrmCan  BYTE "  Stack Canary      : [0x",0
sFrmBp   BYTE "  Saved EBP         : [0x",0
sFrmRet  BYTE "  Return Address    : [0x",0
sFrmEq   BYTE "] = 0x",0

kwSP     BYTE "sp",0
kwBP     BYTE "bp",0
kwHeap   BYTE "heap",0
kwCode   BYTE "code",0
kwRet    BYTE "ret",0
kwCanary BYTE "canary",0
kwNX     BYTE "nx",0
kwASLR   BYTE "aslr",0
kwBounds BYTE "bounds",0
kwOn     BYTE "on",0
kwOff    BYTE "off",0

mxSaveNX     DWORD 0
mxSaveASLR   DWORD 0
mxSaveCAN    DWORD 0
mxSaveBND    DWORD 0
mxSaveQ      DWORD 0
mxCombo      DWORD 0
mxCntA1      DWORD 0
mxCntA2      DWORD 0
mxCntB       DWORD 0

cmdTok1  BYTE 64 DUP(0)
cmdTok2  BYTE 64 DUP(0)
cmdTok3  BYTE 64 DUP(0)
runLastIP DWORD 0

.code

;-----------------------------------------------------------------------------
ColorForAddr PROC USES ebx
; Input: EAX = virtual address -> sets console color according to region
;-----------------------------------------------------------------------------
    mov ebx, regBase[0]
    cmp eax, ebx
    jb  cfa_chk_heap
    add ebx, regSize[0]
    cmp eax, ebx
    jae cfa_chk_heap
    mov eax, lightRed + (black * 16)
    call SetTextColor
    ret
cfa_chk_heap:
    mov ebx, regBase[4]
    cmp eax, ebx
    jb  cfa_chk_stk
    add ebx, regSize[4]
    cmp eax, ebx
    jae cfa_chk_stk
    mov eax, lightGreen + (black * 16)
    call SetTextColor
    ret
cfa_chk_stk:
    mov ebx, regBase[8]
    cmp eax, ebx
    jb  cfa_def
    add ebx, regSize[8]
    cmp eax, ebx
    jae cfa_def
    mov eax, lightCyan + (black * 16)
    call SetTextColor
    ret
cfa_def:
    mov eax, lightGray + (black * 16)
    call SetTextColor
    ret
ColorForAddr ENDP

;-----------------------------------------------------------------------------
PrintOnOffBadge PROC USES eax edx
; Input: EAX = 0 or 1
;-----------------------------------------------------------------------------
    cmp eax, 0
    je  poob_off
    mov eax, lightGreen + (black * 16)
    call SetTextColor
    mov edx, OFFSET sON
    call WriteString
    jmp poob_rst
poob_off:
    mov eax, lightRed + (black * 16)
    call SetTextColor
    mov edx, OFFSET sOFF
    call WriteString
poob_rst:
    mov eax, white + (black * 16)
    call SetTextColor
    ret
PrintOnOffBadge ENDP

;-----------------------------------------------------------------------------
PrintSymOffset PROC USES eax ebx edx esi
; Input: EAX = virtual code address -> prints " <func+0xXX>" if known
;-----------------------------------------------------------------------------
    mov ebx, eax
    call FindAddrFunc
    cmp eax, -1
    je  pso_done
    mov esi, eax
    mov al, ' '
    call WriteChar
    mov al, '<'
    call WriteChar
    mov edx, esi
    imul edx, NAME_STRIDE
    add edx, OFFSET fnNames
    call WriteString
    mov eax, ebx
    sub eax, codeBase
    sub eax, fnAddr[esi*4]
    jz  pso_close
    mov al, '+'
    call WriteChar
    mov al, '0'
    call WriteChar
    mov al, 'x'
    call WriteChar
    mov eax, ebx
    sub eax, codeBase
    sub eax, fnAddr[esi*4]
    call WriteHex2
pso_close:
    mov al, '>'
    call WriteChar
pso_done:
    ret
PrintSymOffset ENDP

;-----------------------------------------------------------------------------
GetCurCLine PROC USES ebx
; Output: EAX = 1-based C source line for vIP (or 0 if outside CODE)
;-----------------------------------------------------------------------------
    mov eax, vIP
    mov ebx, codeBase
    cmp eax, ebx
    jb  gccl_0
    sub eax, ebx
    cmp eax, codeLen
    jae gccl_0
    movzx eax, WORD PTR bcLine[eax*2]
    ret
gccl_0:
    xor eax, eax
    ret
GetCurCLine ENDP

;-----------------------------------------------------------------------------
HasBreakpointAtLine PROC USES ebx esi
; Input: EAX = line number -> CF=1 if active line breakpoint exists
;-----------------------------------------------------------------------------
    xor esi, esi
hbl_loop:
    cmp esi, MAX_BPOINTS
    jae hbl_no
    cmp bpActive[esi*4], 1
    jne hbl_next
    cmp bpKind[esi*4], 2
    jne hbl_next
    cmp bpVal[esi*4], eax
    je  hbl_yes
hbl_next:
    inc esi
    jmp hbl_loop
hbl_yes:
    stc
    ret
hbl_no:
    clc
    ret
HasBreakpointAtLine ENDP

;-----------------------------------------------------------------------------
HasBreakpointAtAddr PROC USES ebx esi
; Input: EAX = address -> CF=1 if active addr breakpoint matches
;-----------------------------------------------------------------------------
    xor esi, esi
hba_loop:
    cmp esi, MAX_BPOINTS
    jae hba_no
    cmp bpActive[esi*4], 1
    jne hba_next
    cmp bpKind[esi*4], 1
    jne hba_next
    cmp bpVal[esi*4], eax
    je  hba_yes
hba_next:
    inc esi
    jmp hba_loop
hba_yes:
    stc
    ret
hba_no:
    clc
    ret
HasBreakpointAtAddr ENDP

;-----------------------------------------------------------------------------
CheckBreakpointHit PROC
; Checks if current vIP or current C line hits an active breakpoint.
; Output: CF=1 if hit (also sets vmResult = RES_BREAK).
;-----------------------------------------------------------------------------
    mov eax, vIP
    call HasBreakpointAtAddr
    jc  cbh_hit
    call GetCurCLine
    cmp eax, 0
    je  cbh_no
    ; Only trigger line breakpoint at first byte of that line (curIP != prev line)
    call HasBreakpointAtLine
    jnc cbh_no
cbh_hit:
    mov vmResult, RES_BREAK
    stc
    ret
cbh_no:
    clc
    ret
CheckBreakpointHit ENDP

;-----------------------------------------------------------------------------
PrintSourceLine PROC USES eax ebx ecx edx esi
; Input: EAX = 1-based line number
;-----------------------------------------------------------------------------
    cmp eax, 1
    jb  psl_done
    cmp eax, lineCount
    ja  psl_done
    mov esi, lineOff[eax*4]
psl_loop:
    cmp esi, srcLen
    jae psl_done
    mov al, srcBuf[esi]
    cmp al, 0
    je  psl_done
    cmp al, 0Ah
    je  psl_done
    cmp al, 0Dh
    je  psl_next
    call WriteChar
psl_next:
    inc esi
    jmp psl_loop
psl_done:
    ret
PrintSourceLine ENDP

;-----------------------------------------------------------------------------
PrintAscii4At PROC USES eax ecx esi
; Input: ESI = pointer to 4 bytes in host memory
;-----------------------------------------------------------------------------
    mov al, '"'
    call WriteChar
    mov ecx, 4
paa_loop:
    mov al, [esi]
    cmp al, 20h
    jb  paa_dot
    cmp al, 7Eh
    jbe paa_put
paa_dot:
    mov al, '.'
paa_put:
    call WriteChar
    inc esi
    loop paa_loop
    mov al, '"'
    call WriteChar
    ret
PrintAscii4At ENDP

.data
annTarget DWORD 0
annFunc   DWORD 0
annBP     DWORD 0
.code

DescribeStackAddr PROC USES eax ebx ecx edx esi
; Input: EAX = stack virtual address
;-----------------------------------------------------------------------------
    mov annTarget, eax
    mov ebx, vBP
    mov eax, vIP
    call FindAddrFunc
    mov ecx, 4
dsa_floop:
    cmp ebx, regBase[8]
    jb  dsa_done
    cmp ebx, stackTop
    jae dsa_done

    ; Is annTarget == saved BP?
    mov edx, annTarget
    cmp edx, ebx
    jne @F
    mov edx, OFFSET sLblSavedBP
    call WriteString
    ret
@@: ; Is annTarget == saved RET (BP + 4)?
    mov edx, ebx
    add edx, 4
    cmp annTarget, edx
    jne @F
    mov edx, OFFSET sLblRetAddr
    call WriteString
    ret
@@: ; Is annTarget == canary (BP - 4 when canaryOn)?
    cmp canaryOn, 1
    jne dsa_vars
    mov edx, ebx
    sub edx, 4
    cmp annTarget, edx
    jne dsa_vars
    mov edx, OFFSET sLblCanary
    call WriteString
    ret

dsa_vars:
    cmp eax, -1
    je  dsa_next_frame
    xor esi, esi
dsa_vloop:
    cmp esi, symCount
    jae dsa_next_frame
    cmp symFunc[esi*4], eax
    jne dsa_vnext
    mov edx, symOff[esi*4]
    cmp edx, 0
    jge @F
    cmp canaryOn, 1
    jne @F
    sub edx, 4
@@: add edx, ebx                    ; varStart
    cmp annTarget, edx
    jb  dsa_vnext
    push edx
    add edx, symSize[esi*4]         ; varEnd
    cmp annTarget, edx
    pop edx
    jae dsa_vnext
    ; Match! Print [name+off]
    push eax
    mov al, ' '
    call WriteChar
    mov al, '['
    call WriteChar
    mov edx, esi
    imul edx, NAME_STRIDE
    add edx, OFFSET symNames
    call WriteString
    mov eax, annTarget
    sub eax, ebx
    mov ecx, symOff[esi*4]
    cmp ecx, 0
    jge @F
    cmp canaryOn, 1
    jne @F
    sub ecx, 4
@@: sub eax, ecx
    jz  dsa_vclose
    mov al, '+'
    call WriteChar
    mov eax, annTarget
    sub eax, ebx
    sub eax, ecx
    call WriteDec
dsa_vclose:
    mov al, ']'
    call WriteChar
    pop eax
    ret
dsa_vnext:
    inc esi
    jmp dsa_vloop

dsa_next_frame:
    cmp ebx, MEM_SIZE - 8
    ja  dsa_done
    mov eax, DWORD PTR vmMem[ebx + 4]
    call FindAddrFunc
    mov ebx, DWORD PTR vmMem[ebx]
    dec ecx
    jnz dsa_floop
dsa_done:
    ret
DescribeStackAddr ENDP

;-----------------------------------------------------------------------------
RenderRegisters PROC
;-----------------------------------------------------------------------------
    pushad
    mov eax, lightRed + (black * 16)
    call SetTextColor
    mov edx, OFFSET sBarRegs
    call WriteString
    mov eax, white + (black * 16)
    call SetTextColor

    ; vIP
    mov edx, OFFSET sRegVIP
    call WriteString
    mov eax, vIP
    push eax
    call ColorForAddr
    pop eax
    call WriteHex
    mov eax, vIP
    call PrintSymOffset
    mov eax, white + (black * 16)
    call SetTextColor
    mov edx, OFFSET sRegSteps
    call WriteString
    mov eax, stepCount
    call WriteDec
    cmp privFlag, 1
    jne @F
    mov eax, yellow + (red * 16)
    call SetTextColor
    mov edx, OFFSET sPrivYes
    call WriteString
    mov eax, white + (black * 16)
    call SetTextColor
@@: call Crlf

    ; vSP
    mov edx, OFFSET sRegVSP
    call WriteString
    mov eax, vSP
    push eax
    call ColorForAddr
    pop eax
    call WriteHex
    mov eax, white + (black * 16)
    call SetTextColor

    ; vBP
    mov edx, OFFSET sRegVBP
    call WriteString
    mov eax, vBP
    push eax
    call ColorForAddr
    pop eax
    call WriteHex
    mov eax, white + (black * 16)
    call SetTextColor

    ; vRV + Flags
    mov edx, OFFSET sRegVRV
    call WriteString
    mov eax, vRV
    call WriteHex
    mov edx, OFFSET sRegFlags
    call WriteString
    mov eax, vZF
    call WriteDec
    mov edx, OFFSET sRegFlagSF
    call WriteString
    mov eax, vSF
    call WriteDec
    call Crlf

    ; General Purpose Virtual Registers (EAX, EBX, ECX, EDX)
    mov edx, OFFSET sRegGPR1
    call WriteString
    mov eax, lightGreen + (black * 16)
    call SetTextColor
    mov eax, vRegs[0]
    call WriteHex
    mov eax, white + (black * 16)
    call SetTextColor
    mov edx, OFFSET sRegGPR2
    call WriteString
    mov eax, lightGreen + (black * 16)
    call SetTextColor
    mov eax, vRegs[4]
    call WriteHex
    mov eax, white + (black * 16)
    call SetTextColor
    mov edx, OFFSET sRegGPR3
    call WriteString
    mov eax, lightGreen + (black * 16)
    call SetTextColor
    mov eax, vRegs[8]
    call WriteHex
    mov eax, white + (black * 16)
    call SetTextColor
    mov edx, OFFSET sRegGPR4
    call WriteString
    mov eax, lightGreen + (black * 16)
    call SetTextColor
    mov eax, vRegs[12]
    call WriteHex
    mov eax, white + (black * 16)
    call SetTextColor
    call Crlf

    ; Canary status (if enabled)
    cmp canaryOn, 1
    jne rr_done
    mov edx, OFFSET sRegCan
    call WriteString
    mov eax, canaryVal
    call WriteHex
    mov ecx, stackTop
    sub ecx, STACK_GAP
    cmp vBP, ecx
    jae rr_can_done
    mov eax, vBP
    sub eax, 4
    cmp eax, regBase[8]
    jb  rr_can_done
    cmp eax, stackTop
    jae rr_can_done
    mov ebx, DWORD PTR vmMem[eax]
    cmp ebx, canaryVal
    jne rr_smashed
    mov eax, lightGreen + (black * 16)
    call SetTextColor
    mov edx, OFFSET sIntact
    call WriteString
    jmp rr_can_done
rr_smashed:
    mov eax, lightRed + (black * 16)
    call SetTextColor
    mov edx, OFFSET sSmashed
    call WriteString
rr_can_done:
    mov eax, white + (black * 16)
    call SetTextColor
    call Crlf
rr_done:
    popad
    ret
RenderRegisters ENDP

;-----------------------------------------------------------------------------
RenderSourcePane PROC
; Displays 5 lines of C/C++ source around current vIP line
;-----------------------------------------------------------------------------
    pushad
    mov eax, lightRed + (black * 16)
    call SetTextColor
    mov edx, OFFSET sBarSrc
    call WriteString
    mov eax, white + (black * 16)
    call SetTextColor

    call GetCurCLine
    mov ebx, eax                    ; curLine
    mov ecx, ebx
    cmp ecx, 3
    jbe @F
    sub ecx, 2
    jmp rsp_loop_init
@@: mov ecx, 1
rsp_loop_init:
    mov esi, 5
rsp_loop:
    cmp ecx, lineCount
    ja  rsp_done
    mov eax, ecx
    call HasBreakpointAtLine
    jc  @F
    mov al, ' '
    jmp rsp_bp_put
@@: mov eax, lightRed + (black * 16)
    call SetTextColor
    mov al, '*'
rsp_bp_put:
    call WriteChar
    mov eax, white + (black * 16)
    call SetTextColor

    cmp ecx, ebx
    jne rsp_normal
    mov eax, lightGreen + (black * 16)
    call SetTextColor
    mov edx, OFFSET sCurArrow
    call WriteString
    jmp rsp_num
rsp_normal:
    mov edx, OFFSET sNoArrow
    call WriteString
rsp_num:
    cmp ecx, 10
    jae @F
    mov al, ' '
    call WriteChar
@@: mov eax, ecx
    call WriteDec
    mov al, ' '
    call WriteChar
    mov al, '|'
    call WriteChar
    mov al, ' '
    call WriteChar
    mov eax, ecx
    call PrintSourceLine
    call Crlf
    mov eax, white + (black * 16)
    call SetTextColor
    inc ecx
    dec esi
    jnz rsp_loop
rsp_done:
    popad
    ret
RenderSourcePane ENDP

;-----------------------------------------------------------------------------
RenderDisasmPane PROC
; Disassembles up to 6 instructions starting from vIP (or 1 before vIP if in CODE)
;-----------------------------------------------------------------------------
    pushad
    mov eax, lightRed + (black * 16)
    call SetTextColor
    mov edx, OFFSET sBarDis
    call WriteString
    mov eax, white + (black * 16)
    call SetTextColor

    mov esi, vIP
    mov eax, esi
    call FindAddrFunc
    cmp eax, -1
    je  rdp_start
    ; Walk from function start to find 1 instruction immediately before vIP
    mov ebx, codeBase
    add ebx, fnAddr[eax*4]
    mov edx, ebx                    ; prev IP
rdp_find_prev:
    cmp ebx, esi
    jae rdp_got_prev
    mov edx, ebx
    mov eax, ebx
    call InstructionByteLen
    add ebx, eax
    jmp rdp_find_prev
rdp_got_prev:
    cmp edx, esi
    jae rdp_start
    mov esi, edx

rdp_start:
    mov ecx, 6
rdp_loop:
    ; Check bounds for printing
    mov eax, esi
    cmp eax, MEM_SIZE - 1
    ja  rdp_done
    ; Only continue inside compiled bytecode or current PC (e.g. stack stub)
    mov ebx, codeBase
    cmp eax, ebx
    jb  rdp_chk_stk
    add ebx, codeLen
    cmp eax, ebx
    jb  rdp_print
rdp_chk_stk:
    cmp eax, vIP
    je  rdp_print
    jmp rdp_done

rdp_print:
    mov eax, esi
    call HasBreakpointAtAddr
    jc  @F
    mov al, ' '
    jmp rdp_bp
@@: mov eax, lightRed + (black * 16)
    call SetTextColor
    mov al, '*'
rdp_bp:
    call WriteChar
    mov eax, white + (black * 16)
    call SetTextColor

    cmp esi, vIP
    jne rdp_norm
    mov eax, lightGreen + (black * 16)
    call SetTextColor
    mov edx, OFFSET sCurArrow
    call WriteString
    jmp rdp_addr
rdp_norm:
    mov edx, OFFSET sNoArrow
    call WriteString
rdp_addr:
    mov edx, OFFSET sBpAddrTxt
    call WriteString
    mov eax, esi
    call WriteHex4
    mov eax, esi
    call PrintSymOffset
    mov al, ' '
    call WriteChar
    mov al, ' '
    call WriteChar
    mov eax, esi
    call DisasmInstr
    mov esi, eax
    call Crlf
    mov eax, white + (black * 16)
    call SetTextColor
    dec ecx
    jnz rdp_loop
rdp_done:
    popad
    ret
RenderDisasmPane ENDP

;-----------------------------------------------------------------------------
ShowTelescope PROC
; Input: EAX = start addr, ECX = number of dwords
;-----------------------------------------------------------------------------
    pushad
    mov esi, eax
    xor ebx, ebx                    ; index
st_loop:
    cmp ebx, ecx
    jae st_done
    cmp esi, MEM_SIZE - 4
    ja  st_done

    ; Check if valid readable address
    push ecx
    mov eax, esi
    mov ecx, 4
    mov edx, PERM_R
    push vmResult
    push faultAddr
    call CheckAccess
    pop faultAddr
    pop vmResult
    pop ecx
    jc  st_done

    ; Slot index + vSP/vBP marker
    mov al, ' '
    call WriteChar
    mov eax, ebx
    cmp eax, 10
    jae @F
    push eax
    mov al, '0'
    call WriteChar
    pop eax
@@: call WriteDec
    mov al, ':'
    call WriteChar
    mov eax, ebx
    shl eax, 2
    call WriteHex2
    mov al, '|'
    call WriteChar

    cmp esi, vSP
    jne st_chk_bp
    mov eax, lightCyan + (black * 16)
    call SetTextColor
    mov edx, OFFSET sCurArrow
    call WriteString
    jmp st_addr
st_chk_bp:
    cmp esi, vBP
    jne st_nospbp
    mov eax, yellow + (black * 16)
    call SetTextColor
    mov edx, OFFSET sNoArrow
    call WriteString
    jmp st_addr
st_nospbp:
    mov edx, OFFSET sNoArrow
    call WriteString

st_addr:
    mov edx, OFFSET sBpAddrTxt
    call WriteString
    mov eax, esi
    call WriteHex4
    mov eax, white + (black * 16)
    call SetTextColor
    mov edx, OFFSET sPtrArrow
    call WriteString

    ; Print dword value colored by target region
    mov eax, DWORD PTR vmMem[esi]
    push eax
    call ColorForAddr
    pop eax
    push eax
    call WriteHex
    mov eax, white + (black * 16)
    call SetTextColor
    mov al, ' '
    call WriteChar
    push esi
    add esi, OFFSET vmMem
    call PrintAscii4At
    pop esi
    pop eax                         ; dword value

    ; Telescope pointer hint if value points into CODE or STACK
    mov edx, regBase[0]
    cmp eax, edx
    jb  st_chk_val_stk
    add edx, regSize[0]
    cmp eax, edx
    jae st_chk_val_stk
    push eax
    mov eax, lightRed + (black * 16)
    call SetTextColor
    pop eax
    call PrintSymOffset
    jmp st_ann
st_chk_val_stk:
    mov edx, regBase[8]
    cmp eax, edx
    jb  st_ann
    cmp eax, stackTop
    jae st_ann
    mov eax, lightCyan + (black * 16)
    call SetTextColor
    mov edx, OFFSET sLblStackX
    call WriteString

st_ann:
    mov eax, white + (black * 16)
    call SetTextColor
    mov eax, esi
    call DescribeStackAddr

    ; Highlight if modified during last GETS
    cmp diffValid, 1
    jne st_nl
    mov eax, esi
    sub eax, regBase[8]
    jb  st_nl
    cmp eax, REG_SIZE - 4
    ja  st_nl
    mov edx, DWORD PTR preStack[eax]
    cmp edx, DWORD PTR vmMem[esi]
    je  st_nl
    mov eax, lightRed + (black * 16)
    call SetTextColor
    mov edx, OFFSET sLblMod
    call WriteString
    mov eax, white + (black * 16)
    call SetTextColor

st_nl:
    call Crlf
    add esi, 4
    inc ebx
    jmp st_loop
st_done:
    popad
    ret
ShowTelescope ENDP

;-----------------------------------------------------------------------------
ShowHeapChunks PROC
; vis_heap_chunks visualizer
;-----------------------------------------------------------------------------
    pushad
    mov eax, lightRed + (black * 16)
    call SetTextColor
    mov edx, OFFSET sBarHeap
    call WriteString
    mov eax, white + (black * 16)
    call SetTextColor

    mov esi, heapBase
    cmp esi, heapNext
    jb  shc_start
    mov edx, OFFSET sHeapEmpty
    call WriteString
    popad
    ret

shc_start:
    xor ecx, ecx                    ; chunk index
shc_loop:
    cmp esi, heapNext
    jae shc_done
    mov eax, DWORD PTR vmMem[esi]   ; size
    mov ebx, DWORD PTR vmMem[esi+4] ; magic
    mov edx, OFFSET sHeapChk
    call WriteString
    push eax
    mov eax, ecx
    call WriteDec
    mov al, ' '
    call WriteChar
    mov al, '@'
    call WriteChar
    mov al, '0'
    call WriteChar
    mov al, 'x'
    call WriteChar
    mov eax, esi
    call WriteHex4
    mov edx, OFFSET sHeapSz
    call WriteString
    pop eax
    push eax
    call WriteDec
    mov edx, OFFSET sHeapFlg
    call WriteString

    cmp ebx, 4B4E4843h              ; "CHNK"
    jne shc_chk_free
    mov eax, lightGreen + (black * 16)
    call SetTextColor
    mov edx, OFFSET sHeapOk
    call WriteString
    jmp shc_data
shc_chk_free:
    cmp ebx, 45455246h              ; "FREE"
    jne shc_bad_hdr
    mov eax, yellow + (black * 16)
    call SetTextColor
    mov edx, OFFSET sHeapFreed
    call WriteString
    jmp shc_data
shc_bad_hdr:
    mov eax, lightRed + (black * 16)
    call SetTextColor
    mov edx, OFFSET sHeapBad
    call WriteString
shc_data:
    mov eax, white + (black * 16)
    call SetTextColor
    mov edx, OFFSET sHeapData
    call WriteString
    mov eax, DWORD PTR vmMem[esi+8]
    call ColorForAddr
    mov eax, DWORD PTR vmMem[esi+8]
    call WriteHex
    mov eax, white + (black * 16)
    call SetTextColor
    mov al, ' '
    call WriteChar
    push esi
    lea esi, vmMem[esi+8]
    call PrintAscii4At
    pop esi
    mov eax, DWORD PTR vmMem[esi+8]
    call PrintSymOffset
    call Crlf

    pop eax
    cmp eax, 4
    jb  shc_done
    cmp eax, REG_SIZE
    ja  shc_done
    add esi, 8
    add esi, eax
    inc ecx
    jmp shc_loop
shc_done:
    popad
    ret
ShowHeapChunks ENDP

;-----------------------------------------------------------------------------
ShowBacktrace PROC
; Walks saved BP frame chain and detects corrupted frames / return addresses.
;-----------------------------------------------------------------------------
    pushad
    mov eax, lightRed + (black * 16)
    call SetTextColor
    mov edx, OFFSET sBarBT
    call WriteString
    mov eax, white + (black * 16)
    call SetTextColor

    xor ecx, ecx                    ; frame #
    mov eax, vIP
    mov ebx, vBP
sbt_loop:
    mov edx, OFFSET sBtFrame
    call WriteString
    push eax
    mov eax, ecx
    call WriteDec
    mov edx, OFFSET sBtIn
    call WriteString
    pop eax
    push eax
    call ColorForAddr
    pop eax
    push eax
    call WriteHex
    mov eax, white + (black * 16)
    call SetTextColor

    pop eax
    push eax
    call FindAddrFunc
    cmp eax, -1
    je  sbt_corr

    mov esi, eax
    mov edx, OFFSET sBtFunc
    call WriteString
    mov edx, esi
    imul edx, NAME_STRIDE
    add edx, OFFSET fnNames
    call WriteString
    mov edx, OFFSET sBtAt
    call WriteString
    mov edx, OFFSET curTargetPath
    call WriteString
    mov al, ':'
    call WriteChar
    pop eax
    push eax
    sub eax, codeBase
    movzx eax, WORD PTR bcLine[eax*2]
    call WriteDec
    call Crlf
    pop eax

    ; Advance to caller frame via [ebx+4] = retAddr, [ebx] = nextBP
    cmp ebx, regBase[8]
    jb  sbt_done
    cmp ebx, stackTop
    jae sbt_done
    mov eax, DWORD PTR vmMem[ebx+4]
    mov ebx, DWORD PTR vmMem[ebx]
    inc ecx
    cmp ecx, 6
    jb  sbt_loop
    jmp sbt_done

sbt_corr:
    pop eax
    ; Not corruption: (a) a zero return address in an outer frame, or
    ; (b) an address inside CODE that belongs to no user function, i.e. the
    ; compiler's startup stub (CALL main; HALT) that called main.
    test eax, eax
    jnz sbt_chk_stub
    test ecx, ecx
    jz  sbt_corr_real
    jmp sbt_entry
sbt_chk_stub:
    mov edx, codeBase
    cmp eax, edx
    jb  sbt_corr_real
    add edx, codeLen
    cmp eax, edx
    jae sbt_corr_real
sbt_entry:
    mov edx, OFFSET sBtEnd
    call WriteString
    call Crlf
    jmp sbt_done
sbt_corr_real:
    mov eax, lightRed + (black * 16)
    call SetTextColor
    mov edx, OFFSET sBtCorr
    call WriteString
    mov eax, white + (black * 16)
    call SetTextColor
    call Crlf
sbt_done:
    popad
    ret
ShowBacktrace ENDP

;-----------------------------------------------------------------------------
ShowFrameAnatomy PROC
; Prints structured stack frame layout (Locals, Canary, Saved EBP, Return Addr)
;-----------------------------------------------------------------------------
    pushad
    mov eax, lightCyan + (black * 16)
    call SetTextColor
    mov edx, OFFSET sFrmTop
    call WriteString
    mov eax, white + (black * 16)
    call SetTextColor

    mov edx, OFFSET sFrmLoc
    call WriteString
    mov eax, vSP
    call WriteHex4
    mov edx, OFFSET sFrmTo
    call WriteString
    mov eax, vBP
    cmp canaryOn, 1
    jne @F
    sub eax, 4
@@: push eax
    call WriteHex4
    mov edx, OFFSET sFrmSz
    call WriteString
    pop eax
    sub eax, vSP
    jns @F
    xor eax, eax
@@: call WriteDec
    mov edx, OFFSET sFrmByt
    call WriteString

    cmp canaryOn, 1
    jne sfa_bp
    mov edx, OFFSET sFrmCan
    call WriteString
    mov eax, vBP
    sub eax, 4
    push eax
    call WriteHex4
    mov edx, OFFSET sFrmEq
    call WriteString
    pop ebx
    cmp ebx, MEM_SIZE - 4
    ja  sfa_can_nl
    mov eax, DWORD PTR vmMem[ebx]
    call WriteHex
sfa_can_nl:
    call Crlf

sfa_bp:
    mov edx, OFFSET sFrmBp
    call WriteString
    mov eax, vBP
    call WriteHex4
    mov edx, OFFSET sFrmEq
    call WriteString
    mov ebx, vBP
    cmp ebx, MEM_SIZE - 4
    ja  sfa_bp_nl
    mov eax, DWORD PTR vmMem[ebx]
    call WriteHex
sfa_bp_nl:
    call Crlf

    mov edx, OFFSET sFrmRet
    call WriteString
    mov eax, vBP
    add eax, 4
    push eax
    call WriteHex4
    mov edx, OFFSET sFrmEq
    call WriteString
    pop ebx
    cmp ebx, MEM_SIZE - 4
    ja  sfa_ret_nl
    mov eax, DWORD PTR vmMem[ebx]
    call WriteHex
sfa_ret_nl:
    call Crlf
    popad
    ret
ShowFrameAnatomy ENDP

;-----------------------------------------------------------------------------
RenderDbgStepGuide PROC
; Prints a 1-line easy-words explanation of what just happened in re2>
;-----------------------------------------------------------------------------
    pushad
    mov eax, lightGreen + (black * 16)
    call SetTextColor
    mov edx, OFFSET sDbgGuide
    call WriteString
    mov eax, white + (black * 16)
    call SetTextColor

    cmp stepCount, 0
    jne rdsg_stepped
    mov eax, curScenarioVec
    mov edx, OFFSET sGdStep0_0
    cmp eax, VEC_NONE
    je  rdsg_print
    mov edx, OFFSET sGdStep0_1
    cmp eax, VEC_A_STUB
    je  rdsg_print
    mov edx, OFFSET sGdStep0_2
    cmp eax, VEC_A_RET2FN
    je  rdsg_print
    mov edx, OFFSET sGdStep0_3
    cmp eax, VEC_B_HEAP
    je  rdsg_print
    mov edx, OFFSET sGdStep0_4
    jmp rdsg_print

rdsg_stepped:
    mov ebx, curIP
    xor ecx, ecx
    cmp ebx, MEM_SIZE
    jae rdsg_gen
    movzx ecx, BYTE PTR vmMem[ebx]
    mov edx, OFFSET sGdEnter
    cmp ecx, OP_ENTER
    je  rdsg_print
    mov edx, OFFSET sGdLeave
    cmp ecx, OP_LEAVE
    je  rdsg_print
    mov edx, OFFSET sGdCall
    cmp ecx, OP_CALL
    je  rdsg_print
    cmp ecx, OP_CALLI
    je  rdsg_print
    mov edx, OFFSET sGdRet
    cmp ecx, OP_RET
    je  rdsg_print
    mov edx, OFFSET sGdGets
    cmp ecx, OP_GETS
    je  rdsg_print
    mov edx, OFFSET sGdMalloc
    cmp ecx, OP_MALLOC
    je  rdsg_print
    mov edx, OFFSET sGdFree
    cmp ecx, OP_FREE
    je  rdsg_print
    mov edx, OFFSET sGdStore
    cmp ecx, OP_STORE
    je  rdsg_print
    mov edx, OFFSET sGdLoad
    cmp ecx, OP_LOAD
    je  rdsg_print
    mov edx, OFFSET sGdPrint
    cmp ecx, OP_PUTS
    je  rdsg_print
    cmp ecx, OP_PRINTF
    je  rdsg_print
rdsg_gen:
    mov edx, OFFSET sGdGen
rdsg_print:
    call WriteString
    popad
    ret
RenderDbgStepGuide ENDP

;-----------------------------------------------------------------------------
RenderContext PROC
; Draws the full RE2 multi-section dashboard in Red Colorway.
;-----------------------------------------------------------------------------
    pushad
    mov eax, lightRed + (black * 16)
    call SetTextColor
    mov edx, OFFSET sBarTop
    call WriteString
    mov eax, white + (black * 16)
    call SetTextColor

    mov edx, OFFSET sTargetHdr
    call WriteString
    mov edx, OFFSET curTargetPath
    call WriteString
    mov edx, OFFSET sVecHdr
    call WriteString
    mov edx, OFFSET inBufName
    call WriteString
    call Crlf

    mov edx, OFFSET sChkHdr
    call WriteString
    mov eax, nxOn
    call PrintOnOffBadge
    mov edx, OFFSET sChkASLR
    call WriteString
    mov eax, aslrOn
    call PrintOnOffBadge
    mov edx, OFFSET sChkCan
    call WriteString
    mov eax, canaryOn
    call PrintOnOffBadge
    mov edx, OFFSET sChkBnd
    call WriteString
    mov eax, boundsOn
    call PrintOnOffBadge
    mov edx, OFFSET sStepHdr
    call WriteString
    mov eax, stepCount
    call WriteDec
    mov edx, OFFSET sHistHdr
    call WriteString
    mov eax, histCount
    call WriteDec
    call Crlf

    mov edx, OFFSET sLayoutLine
    call WriteString
    mov eax, codeBase
    call WriteHex4
    mov edx, OFFSET sLayH
    call WriteString
    mov eax, heapBase
    call WriteHex4
    mov edx, OFFSET sLayS
    call WriteString
    mov eax, regBase[8]
    call WriteHex4
    mov edx, OFFSET sLayTo
    call WriteString
    mov eax, stackTop
    dec eax
    call WriteHex4
    cmp canaryOn, 1
    jne @F
    mov edx, OFFSET sLayCan
    call WriteString
    mov eax, canaryVal
    call WriteHex
@@: call Crlf

    ; Print legend in full color + CPU pipeline bar
    mov edx, OFFSET sLegend
    call WriteString
    mov eax, lightRed + (black * 16)
    call SetTextColor
    mov edx, OFFSET sLegCode
    call WriteString
    mov eax, lightGreen + (black * 16)
    call SetTextColor
    mov edx, OFFSET sLegHeap
    call WriteString
    mov eax, lightCyan + (black * 16)
    call SetTextColor
    mov edx, OFFSET sLegStack
    call WriteString
    mov eax, yellow + (red * 16)
    call SetTextColor
    mov edx, OFFSET sLegBad
    call WriteString
    mov eax, white + (black * 16)
    call SetTextColor

    ; CPU Fetch-Decode-Execute pipeline strip
    mov eax, lightRed + (black * 16)
    call SetTextColor
    mov edx, OFFSET sPipeBar
    call WriteString
    mov eax, white + (black * 16)
    call SetTextColor
    mov edx, OFFSET sPipeFetch
    call WriteString
    mov ebx, curIP
    cmp ebx, 0
    jne @F
    mov ebx, vIP
@@: mov eax, lightRed + (black * 16)
    call SetTextColor
    mov eax, ebx
    call WriteHex4
    mov eax, white + (black * 16)
    call SetTextColor
    mov edx, OFFSET sPipeDecode
    call WriteString
    xor ecx, ecx
    cmp ebx, MEM_SIZE
    jae @F
    movzx ecx, BYTE PTR vmMem[ebx]
@@: mov eax, lightMagenta + (black * 16)
    call SetTextColor
    mov eax, ecx
    call WriteHex2
    mov al, ' '
    call WriteChar
    cmp ecx, NUM_OPS
    jae @F
    mov edx, opName[ecx*4]
    call WriteString
@@: mov eax, white + (black * 16)
    call SetTextColor
    mov edx, OFFSET sPipeArity
    call WriteString
    xor eax, eax
    cmp ecx, NUM_OPS
    jae @F
    movzx eax, opArity[ecx]
@@: call WriteDec
    mov edx, OFFSET sPipeExec
    call WriteString
    mov eax, yellow + (black * 16)
    call SetTextColor
    mov eax, vIP
    call WriteHex4
    mov eax, white + (black * 16)
    call SetTextColor
    call Crlf
    call RenderDbgStepGuide

    call RenderRegisters
    call RenderSourcePane
    call RenderDisasmPane

    mov eax, lightRed + (black * 16)
    call SetTextColor
    mov edx, OFFSET sBarStk
    call WriteString
    mov eax, white + (black * 16)
    call SetTextColor
    mov eax, vSP
    mov ecx, 9
    call ShowTelescope

    cmp heapNext, 0
    je  rc_bt
    mov eax, heapNext
    cmp eax, heapBase
    jbe rc_bt
    call ShowHeapChunks

rc_bt:
    call ShowBacktrace
    mov eax, lightRed + (black * 16)
    call SetTextColor
    mov edx, OFFSET sBarEnd
    call WriteString
    mov eax, white + (black * 16)
    call SetTextColor
    popad
    ret
RenderContext ENDP

;-----------------------------------------------------------------------------
ShowMemMap PROC
;-----------------------------------------------------------------------------
    pushad
    call Crlf
    mov edx, OFFSET sMapHdr
    call WriteString
    xor esi, esi
smm2_loop:
    cmp esi, 12
    jae smm2_done
    mov al, ' '
    call WriteChar
    call WriteChar
    mov edx, regName[esi]
    call WriteString
    mov al, ' '
    call WriteChar
    call WriteChar
    mov eax, regBase[esi]
    call WriteHex4
    mov al, ' '
    call WriteChar
    call WriteChar
    mov eax, regBase[esi]
    add eax, regSize[esi]
    dec eax
    call WriteHex4
    mov al, ' '
    call WriteChar
    call WriteChar
    mov eax, regSize[esi]
    call WriteHex4
    mov al, ' '
    call WriteChar
    call WriteChar
    mov ebx, regPerm[esi]
    mov al, 'R'
    test ebx, PERM_R
    jnz @F
    mov al, '-'
@@: call WriteChar
    mov al, 'W'
    test ebx, PERM_W
    jnz @F
    mov al, '-'
@@: call WriteChar
    mov al, 'X'
    test ebx, PERM_X
    jnz @F
    mov al, '-'
@@: call WriteChar
    ; ASLR delta vs default
    mov al, ' '
    call WriteChar
    call WriteChar
    cmp esi, 0
    jne @F
    mov al, '+'
    call WriteChar
    mov eax, codeBase
    sub eax, CODE_DEFAULT
    jmp smm2_delta2
@@: cmp esi, 4
    jne @F
    mov al, '+'
    call WriteChar
    mov eax, heapBase
    sub eax, HEAP_DEFAULT
    jmp smm2_delta2
@@: mov al, '-'
    call WriteChar
    mov eax, STACK_DEFAULT
    sub eax, stackTop
smm2_delta2:
    call WriteHex4
    call Crlf
    add esi, 4
    jmp smm2_loop
smm2_done:
    popad
    ret
ShowMemMap ENDP

;-----------------------------------------------------------------------------
ShowCorruptionDiff PROC
; Extra Feature: compares preStack/postStack and preHeap/postHeap from last GETS
;-----------------------------------------------------------------------------
    pushad
    cmp diffValid, 1
    je  scd_go
    mov edx, OFFSET sDiffNone
    call WriteString
    popad
    ret

scd_go:
    mov eax, yellow + (black * 16)
    call SetTextColor
    mov edx, OFFSET sDiffHdr
    call WriteString
    mov edx, OFFSET diffTargetLabel
    call WriteString
    mov al, ' '
    call WriteChar
    mov al, '@'
    call WriteChar
    mov al, '0'
    call WriteChar
    mov al, 'x'
    call WriteChar
    mov eax, diffDstAddr
    call WriteHex4
    call Crlf
    mov eax, white + (black * 16)
    call SetTextColor

    mov edx, OFFSET sDiffCopied
    call WriteString
    mov eax, diffBytesCopied
    call WriteDec
    mov edx, OFFSET sDiffBound
    call WriteString
    mov eax, diffBufBound
    call WriteDec
    mov eax, diffBytesCopied
    inc eax
    cmp eax, diffBufBound
    jbe scd_safe
    push eax
    mov eax, lightRed + (black * 16)
    call SetTextColor
    mov edx, OFFSET sDiffOver
    call WriteString
    pop eax
    sub eax, diffBufBound
    call WriteDec
    mov edx, OFFSET sDiffBytes
    call WriteString
    mov eax, white + (black * 16)
    call SetTextColor
    jmp scd_slots
scd_safe:
    mov eax, lightGreen + (black * 16)
    call SetTextColor
    mov edx, OFFSET sDiffSafe
    call WriteString
    mov eax, white + (black * 16)
    call SetTextColor

scd_slots:
    mov edx, OFFSET sDiffSlot
    call WriteString
    ; Print changed STACK dwords
    xor esi, esi
scd_sloop:
    cmp esi, REG_SIZE
    jae scd_hloop_init
    mov eax, DWORD PTR preStack[esi]
    mov ebx, DWORD PTR postStack[esi]
    cmp eax, ebx
    je  scd_snext
    push eax
    push ebx
    mov edx, OFFSET sSpc4
    mov al, ' '
    call WriteChar
    call WriteChar
    mov eax, regBase[8]
    add eax, esi
    push eax
    mov al, '0'
    call WriteChar
    mov al, 'x'
    call WriteChar
    pop eax
    push eax
    call WriteHex4
    mov al, ':'
    call WriteChar
    mov edx, OFFSET sDiffWas
    call WriteString
    mov eax, [esp+8]
    call WriteHex
    mov eax, lightRed + (black * 16)
    call SetTextColor
    mov edx, OFFSET sDiffNow
    call WriteString
    mov eax, [esp+4]
    call WriteHex
    mov eax, white + (black * 16)
    call SetTextColor
    pop eax
    call DescribeStackAddr
    call Crlf
    pop ebx
    pop eax
scd_snext:
    add esi, 4
    jmp scd_sloop

scd_hloop_init:
    xor esi, esi
scd_hloop:
    cmp esi, REG_SIZE
    jae scd_done
    mov eax, DWORD PTR preHeap[esi]
    mov ebx, DWORD PTR postHeap[esi]
    cmp eax, ebx
    je  scd_hnext
    push eax
    push ebx
    mov al, ' '
    call WriteChar
    call WriteChar
    mov eax, heapBase
    add eax, esi
    push eax
    mov al, '0'
    call WriteChar
    mov al, 'x'
    call WriteChar
    pop eax
    call WriteHex4
    mov al, ':'
    call WriteChar
    mov edx, OFFSET sDiffWas
    call WriteString
    pop ebx
    pop eax
    push ebx
    call WriteHex
    mov eax, lightRed + (black * 16)
    call SetTextColor
    mov edx, OFFSET sDiffNow
    call WriteString
    pop eax
    call WriteHex
    mov eax, white + (black * 16)
    call SetTextColor
    call Crlf
scd_hnext:
    add esi, 4
    jmp scd_hloop

scd_done:
    popad
    ret
ShowCorruptionDiff ENDP

.data
sSpc4 BYTE "    ",0
.code

;-----------------------------------------------------------------------------
ReportVMResult PROC
;-----------------------------------------------------------------------------
    pushad
    call Crlf
    cmp privFlag, 1
    jne rvr_chk
    mov eax, yellow + (red * 16)
    call SetTextColor
    mov edx, OFFSET sResPriv
    call WriteString
    jmp rvr_done

rvr_chk:
    mov eax, vmResult
    cmp eax, RES_HALT
    jne rvr_nx
    mov eax, lightGreen + (black * 16)
    call SetTextColor
    mov edx, OFFSET sResHalt
    call WriteString
    jmp rvr_done

rvr_nx:
    cmp eax, RES_NX
    jne rvr_segv
    mov eax, lightGreen + (black * 16)
    call SetTextColor
    mov edx, OFFSET sResNX
    call WriteString
    mov eax, faultAddr
    call WriteHex
    mov edx, OFFSET sWhyNX
    call WriteString
    jmp rvr_done

rvr_segv:
    cmp eax, RES_SEGV
    jne rvr_can
    mov eax, lightRed + (black * 16)
    call SetTextColor
    cmp aslrOn, 1
    jne @F
    mov eax, lightGreen + (black * 16)
    call SetTextColor
@@: mov edx, OFFSET sResSEGV
    call WriteString
    mov eax, faultAddr
    call WriteHex
    cmp aslrOn, 1
    jne rvr_done
    mov edx, OFFSET sWhyASLR
    call WriteString
    jmp rvr_done

rvr_can:
    cmp eax, RES_CANARY
    jne rvr_bnd
    mov eax, lightGreen + (black * 16)
    call SetTextColor
    mov edx, OFFSET sResCan
    call WriteString
    mov eax, faultAddr
    call WriteHex
    mov edx, OFFSET sWhyCan
    call WriteString
    jmp rvr_done

rvr_bnd:
    cmp eax, RES_BOUNDS
    jne rvr_badop
    mov eax, lightGreen + (black * 16)
    call SetTextColor
    mov edx, OFFSET sResBounds
    call WriteString
    mov eax, faultAddr
    call WriteHex
    mov edx, OFFSET sWhyBounds
    call WriteString
    jmp rvr_done

rvr_badop:
    cmp eax, RES_BADOP
    jne rvr_perm
    mov eax, lightRed + (black * 16)
    call SetTextColor
    mov edx, OFFSET sResBadOp
    call WriteString
    mov eax, faultAddr
    call WriteHex
    jmp rvr_done

rvr_perm:
    cmp eax, RES_PERM
    jne rvr_lim
    mov eax, lightRed + (black * 16)
    call SetTextColor
    mov edx, OFFSET sResPerm
    call WriteString
    mov eax, faultAddr
    call WriteHex
    jmp rvr_done

rvr_lim:
    mov eax, lightRed + (black * 16)
    call SetTextColor
    mov edx, OFFSET sResLim
    call WriteString

rvr_done:
    mov eax, white + (black * 16)
    call SetTextColor
    call Crlf
    popad
    ret
ReportVMResult ENDP

;-----------------------------------------------------------------------------
ParseHexOrDec PROC USES ebx ecx edx esi
; Input: ESI = string ("0x..." or decimal) -> EAX = value, CF=1 if invalid
;-----------------------------------------------------------------------------
    mov al, [esi]
    test al, al
    jz  phod_bad
    cmp al, '0'
    jne phod_dec
    mov ah, [esi+1]
    cmp ah, 'x'
    je  phod_hex
    cmp ah, 'X'
    je  phod_hex
phod_dec:
    xor ebx, ebx
    xor ecx, ecx
phod_dl:
    movzx eax, BYTE PTR [esi]
    test al, al
    jz  phod_ok
    cmp al, '0'
    jb  phod_bad
    cmp al, '9'
    ja  phod_bad
    sub al, '0'
    imul ebx, 10
    add ebx, eax
    inc esi
    inc ecx
    jmp phod_dl
phod_hex:
    add esi, 2
    xor ebx, ebx
    xor ecx, ecx
phod_hl:
    movzx eax, BYTE PTR [esi]
    test al, al
    jz  phod_ok
    cmp al, '0'
    jb  phod_bad
    cmp al, '9'
    jbe phod_hd
    cmp al, 'A'
    jb  phod_bad
    cmp al, 'F'
    jbe phod_hu
    cmp al, 'a'
    jb  phod_bad
    cmp al, 'f'
    ja  phod_bad
    sub al, 'a' - 10
    jmp phod_ha
phod_hu:
    sub al, 'A' - 10
    jmp phod_ha
phod_hd:
    sub al, '0'
phod_ha:
    shl ebx, 4
    add ebx, eax
    inc esi
    inc ecx
    jmp phod_hl
phod_ok:
    cmp ecx, 0
    je  phod_bad
    mov eax, ebx
    clc
    ret
phod_bad:
    stc
    ret
ParseHexOrDec ENDP

;-----------------------------------------------------------------------------
SplitCmdTokens PROC
; Splits cmdBuf into cmdTok1, cmdTok2, cmdTok3 (whitespace-separated).
;-----------------------------------------------------------------------------
    pushad
    mov cmdTok1[0], 0
    mov cmdTok2[0], 0
    mov cmdTok3[0], 0
    mov esi, OFFSET cmdBuf

    ; token 1
sct_w1:
    mov al, [esi]
    cmp al, ' '
    je  sct_s1
    cmp al, 9
    je  sct_s1
    jmp sct_t1
sct_s1:
    inc esi
    jmp sct_w1
sct_t1:
    mov edi, OFFSET cmdTok1
    xor ecx, ecx
sct_l1:
    mov al, [esi]
    test al, al
    jz  sct_done
    cmp al, ' '
    je  sct_t2_ws
    cmp al, 9
    je  sct_t2_ws
    cmp ecx, 60
    jae sct_n1
    mov [edi+ecx], al
    inc ecx
sct_n1:
    inc esi
    jmp sct_l1
sct_t2_ws:
    mov BYTE PTR [edi+ecx], 0
sct_w2:
    mov al, [esi]
    cmp al, ' '
    je  sct_s2
    cmp al, 9
    je  sct_s2
    jmp sct_t2
sct_s2:
    inc esi
    jmp sct_w2
sct_t2:
    mov edi, OFFSET cmdTok2
    xor ecx, ecx
sct_l2:
    mov al, [esi]
    test al, al
    jz  sct_done2
    cmp al, ' '
    je  sct_t3_ws
    cmp al, 9
    je  sct_t3_ws
    cmp ecx, 60
    jae sct_n2
    mov [edi+ecx], al
    inc ecx
sct_n2:
    inc esi
    jmp sct_l2
sct_done2:
    mov BYTE PTR [edi+ecx], 0
    jmp sct_done
sct_t3_ws:
    mov BYTE PTR [edi+ecx], 0
sct_w3:
    mov al, [esi]
    cmp al, ' '
    je  sct_s3
    cmp al, 9
    je  sct_s3
    jmp sct_t3
sct_s3:
    inc esi
    jmp sct_w3
sct_t3:
    mov edi, OFFSET cmdTok3
    xor ecx, ecx
sct_l3:
    mov al, [esi]
    test al, al
    jz  sct_done3
    cmp al, ' '
    je  sct_done3
    cmp al, 9
    je  sct_done3
    cmp ecx, 60
    jae sct_n3
    mov [edi+ecx], al
    inc ecx
sct_n3:
    inc esi
    jmp sct_l3
sct_done3:
    mov BYTE PTR [edi+ecx], 0
sct_done:
    mov BYTE PTR [edi+ecx], 0
    mov esi, OFFSET cmdTok1
    call ToLowerInPlace
    popad
    ret
SplitCmdTokens ENDP

;-----------------------------------------------------------------------------
ToLowerInPlace PROC USES eax esi
; Converts ASCII 'A'..'Z' in NUL-terminated string [ESI] to lowercase.
;-----------------------------------------------------------------------------
tlip_loop:
    mov al, [esi]
    test al, al
    jz  tlip_done
    cmp al, 'A'
    jb  tlip_next
    cmp al, 'Z'
    ja  tlip_next
    add al, 20h
    mov [esi], al
tlip_next:
    inc esi
    jmp tlip_loop
tlip_done:
    ret
ToLowerInPlace ENDP

;-----------------------------------------------------------------------------
ResolveAddrArg PROC
; Input: ESI = token ("sp", "bp", "heap", "code", or hex/dec) -> EAX = addr
; Output: CF=1 if empty/invalid
;-----------------------------------------------------------------------------
    cmp BYTE PTR [esi], 0
    je  raa_bad
    call ToLowerInPlace
    push edi
    mov edi, OFFSET kwSP
    call StrCmpA
    pop edi
    jne @F
    mov eax, vSP
    clc
    ret
@@: push edi
    mov edi, OFFSET kwBP
    call StrCmpA
    pop edi
    jne @F
    mov eax, vBP
    clc
    ret
@@: push edi
    mov edi, OFFSET kwHeap
    call StrCmpA
    pop edi
    jne @F
    mov eax, heapBase
    clc
    ret
@@: push edi
    mov edi, OFFSET kwCode
    call StrCmpA
    pop edi
    jne @F
    mov eax, codeBase
    clc
    ret
@@: call ParseHexOrDec
    ret
raa_bad:
    stc
    ret
ResolveAddrArg ENDP

;-----------------------------------------------------------------------------
ParseEscapedInput PROC
; Parses cmdBuf starting after "input " into inBuf / inLen (supports \xHH).
;-----------------------------------------------------------------------------
    pushad
    mov esi, OFFSET cmdBuf
    ; skip leading spaces + "input" + space
@@: mov al, [esi]
    cmp al, ' '
    je  pei_s0
    jmp pei_skipcmd
pei_s0:
    inc esi
    jmp @B
pei_skipcmd:
    mov al, [esi]
    test al, al
    jz  pei_done
    cmp al, ' '
    je  pei_skipws
    inc esi
    jmp pei_skipcmd
pei_skipws:
    cmp BYTE PTR [esi], ' '
    jne pei_copy
    inc esi
    jmp pei_skipws

pei_copy:
    mov edi, OFFSET inBuf
    xor ecx, ecx
pei_loop:
    mov al, [esi]
    test al, al
    jz  pei_done
    cmp al, '\'
    jne pei_put
    cmp BYTE PTR [esi+1], 'x'
    jne pei_put
    ; parse 2 hex digits
    mov al, [esi+2]
    call HexNibVal
    jc  pei_put
    shl al, 4
    mov bl, al
    mov al, [esi+3]
    call HexNibVal
    jc  pei_put
    or  al, bl
    add esi, 4
    jmp pei_store
pei_put:
    inc esi
pei_store:
    cmp ecx, 240
    jae pei_loop
    mov [edi+ecx], al
    inc ecx
    jmp pei_loop
pei_done:
    mov inLen, ecx
    mov curScenarioVec, VEC_TYPED
    push esi
    push edi
    mov esi, OFFSET vecNameTyp
    mov edi, OFFSET inBufName
    call StrCopyA
    pop edi
    pop esi
    popad
    ret
ParseEscapedInput ENDP

HexNibVal PROC
    cmp al, '0'
    jb  hnv_bad
    cmp al, '9'
    jbe hnv_d
    cmp al, 'A'
    jb  hnv_bad
    cmp al, 'F'
    jbe hnv_u
    cmp al, 'a'
    jb  hnv_bad
    cmp al, 'f'
    ja  hnv_bad
    sub al, 'a' - 10
    clc
    ret
hnv_u:
    sub al, 'A' - 10
    clc
    ret
hnv_d:
    sub al, '0'
    clc
    ret
hnv_bad:
    stc
    ret
HexNibVal ENDP

;-----------------------------------------------------------------------------
LoadBinVectorFile PROC
; Input: EDX = binary file path (e.g. "vectors\stack_a1_stub.bin")
; Reads raw binary bytes (including \x00 and 32-bit addresses) into inBuf.
; Output: CF=0 on success, CF=1 on failure.
;-----------------------------------------------------------------------------
    pushad
    mov esi, edx
    mov ebx, 0
lbvf_try:
    mov edi, OFFSET pathTryBuf
    cmp ebx, 0
    jne @F
    mov ecx, OFFSET pfx0
    jmp lbvf_cat
@@: cmp ebx, 1
    jne @F
    mov ecx, OFFSET pfx1
    jmp lbvf_cat
@@: mov ecx, OFFSET pfx2
lbvf_cat:
    push esi
    mov esi, ecx
    cld
@@: lodsb
    test al, al
    jz  @F
    stosb
    jmp @B
@@: pop esi
    call StrCopyA

    mov edx, OFFSET pathTryBuf
    call OpenInputFile
    cmp eax, INVALID_HANDLE_VALUE
    jne lbvf_open_ok
    inc ebx
    cmp ebx, 3
    jb  lbvf_try

    mov eax, lightRed + (black * 16)
    call SetTextColor
    mov edx, OFFSET sBinOpenErr
    call WriteString
    mov edx, esi
    call WriteString
    call Crlf
    mov eax, white + (black * 16)
    call SetTextColor
    popad
    stc
    ret

lbvf_open_ok:
    push eax
    mov edx, OFFSET inBuf
    mov ecx, 240
    call ReadFromFile
    mov inLen, eax
    pop eax
    call CloseFile

    mov curScenarioVec, VEC_TYPED
    mov edi, OFFSET inBufName
    call StrCopyA

    mov eax, lightGreen + (black * 16)
    call SetTextColor
    mov edx, OFFSET sBinLoaded1
    call WriteString
    mov eax, inLen
    call WriteDec
    mov edx, OFFSET sBinLoaded2
    call WriteString
    mov edx, OFFSET inBufName
    call WriteString
    call Crlf
    mov eax, white + (black * 16)
    call SetTextColor
    popad
    clc
    ret
LoadBinVectorFile ENDP

;-----------------------------------------------------------------------------
RunDebuggerREPL PROC
; Interactive pwndbg-style debugging loop for the currently loaded VM state.
;-----------------------------------------------------------------------------
    pushad
    call RenderContext

dbg_loop:
    mov eax, lightRed + (black * 16)
    call SetTextColor
    mov edx, OFFSET sPrompt
    call WriteString
    mov eax, white + (black * 16)
    call SetTextColor

    mov edx, OFFSET cmdBuf
    mov ecx, 158
    call ConsoleOrPipeReadLine
    jc  dbg_exit
    call SplitCmdTokens

    ; Empty Enter or "si" or "s" -> step 1 instruction
    cmp cmdTok1[0], 0
    je  cmd_do_si
    mov esi, OFFSET cmdTok1
    mov edi, OFFSET cmdSI
    call StrCmpA
    je  cmd_do_si
    mov esi, OFFSET cmdTok1
    mov edi, OFFSET cmdS
    call StrCmpA
    je  cmd_do_si

    ; "ni" or "n" -> step 1 C source line
    mov esi, OFFSET cmdTok1
    mov edi, OFFSET cmdNI
    call StrCmpA
    je  cmd_do_ni
    mov esi, OFFSET cmdTok1
    mov edi, OFFSET cmdN
    call StrCmpA
    je  cmd_do_ni

    ; "c" or "continue" -> run until breakpoint / watchpoint / halt / fault
    mov esi, OFFSET cmdTok1
    mov edi, OFFSET cmdC
    call StrCmpA
    je  cmd_do_c
    mov esi, OFFSET cmdTok1
    mov edi, OFFSET cmdCont
    call StrCmpA
    je  cmd_do_c

    ; "rb" -> time-travel reverse step
    mov esi, OFFSET cmdTok1
    mov edi, OFFSET cmdRB
    call StrCmpA
    je  cmd_do_rb

    ; "b <target>" -> set breakpoint
    mov esi, OFFSET cmdTok1
    mov edi, OFFSET cmdB
    call StrCmpA
    je  cmd_do_b

    ; "info" -> info b
    mov esi, OFFSET cmdTok1
    mov edi, OFFSET cmdInfo
    call StrCmpA
    je  cmd_do_infob

    ; "del <id>"
    mov esi, OFFSET cmdTok1
    mov edi, OFFSET cmdDel
    call StrCmpA
    je  cmd_do_del

    ; "watch <addr|ret|canary|off>"
    mov esi, OFFSET cmdTok1
    mov edi, OFFSET cmdWatch
    call StrCmpA
    je  cmd_do_watch

    ; "diff"
    mov esi, OFFSET cmdTok1
    mov edi, OFFSET cmdDiff
    call StrCmpA
    je  cmd_do_diff

    ; "tel [addr]"
    mov esi, OFFSET cmdTok1
    mov edi, OFFSET cmdTel
    call StrCmpA
    je  cmd_do_tel

    ; "x <addr> [count]"
    mov esi, OFFSET cmdTok1
    mov edi, OFFSET cmdX
    call StrCmpA
    je  cmd_do_x

    ; "vis" / "heap"
    mov esi, OFFSET cmdTok1
    mov edi, OFFSET cmdVis
    call StrCmpA
    je  cmd_do_vis
    mov esi, OFFSET cmdTok1
    mov edi, OFFSET cmdHeap
    call StrCmpA
    je  cmd_do_vis

    ; "bt"
    mov esi, OFFSET cmdTok1
    mov edi, OFFSET cmdBT
    call StrCmpA
    je  cmd_do_bt

    ; "vmmap"
    mov esi, OFFSET cmdTok1
    mov edi, OFFSET cmdMap
    call StrCmpA
    je  cmd_do_map

    ; "checksec"
    mov esi, OFFSET cmdTok1
    mov edi, OFFSET cmdChk
    call StrCmpA
    je  cmd_do_chk

    ; "list"
    mov esi, OFFSET cmdTok1
    mov edi, OFFSET cmdList
    call StrCmpA
    je  cmd_do_list

    ; "disasm"
    mov esi, OFFSET cmdTok1
    mov edi, OFFSET cmdDis
    call StrCmpA
    je  cmd_do_dis

    ; "set <prot> <on|off>"
    mov esi, OFFSET cmdTok1
    mov edi, OFFSET cmdSet
    call StrCmpA
    je  cmd_do_set

    ; "input <text>"
    mov esi, OFFSET cmdTok1
    mov edi, OFFSET cmdInp
    call StrCmpA
    je  cmd_do_input

    ; "r" / "restart"
    mov esi, OFFSET cmdTok1
    mov edi, OFFSET cmdR
    call StrCmpA
    je  cmd_do_r
    mov esi, OFFSET cmdTok1
    mov edi, OFFSET cmdRst
    call StrCmpA
    je  cmd_do_r

    ; "h" / "help"
    mov esi, OFFSET cmdTok1
    mov edi, OFFSET cmdH
    call StrCmpA
    je  cmd_do_help
    mov esi, OFFSET cmdTok1
    mov edi, OFFSET cmdHelp
    call StrCmpA
    je  cmd_do_help

    ; "q" / "quit" / "vm"
    mov esi, OFFSET cmdTok1
    mov edi, OFFSET cmdQ
    call StrCmpA
    je  dbg_exit
    mov esi, OFFSET cmdTok1
    mov edi, OFFSET cmdQuit
    call StrCmpA
    je  dbg_exit
    mov esi, OFFSET cmdTok1
    mov edi, OFFSET cmdVM
    call StrCmpA
    je  dbg_exit

    ; "matrix"
    mov esi, OFFSET cmdTok1
    mov edi, OFFSET cmdMat
    call StrCmpA
    jne @F
    call RunMatrix
    jmp dbg_loop

    ; "target <1..5>"
@@: mov esi, OFFSET cmdTok1
    mov edi, OFFSET cmdTgt
    call StrCmpA
    jne @F
    mov al, cmdTok2[0]
    mov edx, OFFSET pathDemo
    mov ebx, VEC_NONE
    cmp al, '1'
    je  dbg_sw_tgt
    mov edx, OFFSET pathStack
    mov ebx, VEC_A_STUB
    cmp al, '2'
    je  dbg_sw_tgt
    mov ebx, VEC_A_RET2FN
    cmp al, '3'
    je  dbg_sw_tgt
    mov edx, OFFSET pathHeap
    mov ebx, VEC_B_HEAP
    cmp al, '4'
    je  dbg_sw_tgt
    mov edx, OFFSET pathUAF
    mov ebx, VEC_C_UAF
    cmp al, '5'
    je  dbg_sw_tgt
    mov edx, OFFSET sUseTgt
    call WriteString
    jmp dbg_loop
dbg_sw_tgt:
    push ebx
    call LoadSourceFile
    pop eax
    jc  dbg_loop
    push eax
    call CompileSource
    pop eax
    jc  dbg_loop
    call BuildTestVector
    call LoadIntoVM
    mov loadedOK, 1
    call RenderContext
    jmp dbg_loop
@@:
    ; "loadbin <file.bin>"
    mov esi, OFFSET cmdTok1
    mov edi, OFFSET cmdLdbin
    call StrCmpA
    jne @F
    cmp cmdTok2[0], 0
    jne dbg_ldbin_go
    mov edx, OFFSET sUseLdbin
    call WriteString
    jmp dbg_loop
dbg_ldbin_go:
    mov edx, OFFSET cmdTok2
    call LoadBinVectorFile
    jc  dbg_loop
    call LoadIntoVM
    call RenderContext
    jmp dbg_loop
@@:
    ; pwndbg convenience aliases: context / ctx / regs / nearpc / canary
    mov esi, OFFSET cmdTok1
    mov edi, OFFSET cmdCtx
    call StrCmpA
    jne @F
    call RenderContext
    jmp dbg_loop
@@: mov esi, OFFSET cmdTok1
    mov edi, OFFSET cmdCtxS
    call StrCmpA
    jne @F
    call RenderContext
    jmp dbg_loop
@@: mov esi, OFFSET cmdTok1
    mov edi, OFFSET cmdRegs
    call StrCmpA
    jne @F
    call RenderRegisters
    jmp dbg_loop
@@: mov esi, OFFSET cmdTok1
    mov edi, OFFSET cmdNear
    call StrCmpA
    jne @F
    call RenderDisasmPane
    jmp dbg_loop
@@: mov esi, OFFSET cmdTok1
    mov edi, OFFSET cmdCan
    call StrCmpA
    jne @F
    call RenderRegisters
    jmp dbg_loop
@@: mov esi, OFFSET cmdTok1
    mov edi, OFFSET cmdTelL
    call StrCmpA
    je  cmd_do_tel
    mov esi, OFFSET cmdTok1
    mov edi, OFFSET cmdVisL
    call StrCmpA
    je  cmd_do_vis
    mov esi, OFFSET cmdTok1
    mov edi, OFFSET cmdBtL
    call StrCmpA
    je  cmd_do_bt
    mov esi, OFFSET cmdTok1
    mov edi, OFFSET cmdStepi
    call StrCmpA
    je  cmd_do_si
    mov esi, OFFSET cmdTok1
    mov edi, OFFSET cmdNexti
    call StrCmpA
    je  cmd_do_ni
    mov esi, OFFSET cmdTok1
    mov edi, OFFSET cmdDDemo
    call StrCmpA
    jne @F
    mov edx, OFFSET pathDemo
    mov ebx, VEC_NONE
    jmp dbg_sw_tgt
@@: mov esi, OFFSET cmdTok1
    mov edi, OFFSET cmdDBofS
    call StrCmpA
    je  dbg_dot_a1
    mov esi, OFFSET cmdTok1
    mov edi, OFFSET cmdDBofN
    call StrCmpA
    jne @F
dbg_dot_a1:
    mov edx, OFFSET pathStack
    mov ebx, VEC_A_STUB
    jmp dbg_sw_tgt
@@: mov esi, OFFSET cmdTok1
    mov edi, OFFSET cmdDBof
    call StrCmpA
    jne @F
    mov edx, OFFSET pathStack
    mov ebx, VEC_A_RET2FN
    jmp dbg_sw_tgt
@@: mov esi, OFFSET cmdTok1
    mov edi, OFFSET cmdDHeap
    call StrCmpA
    jne @F
    mov edx, OFFSET pathHeap
    mov ebx, VEC_B_HEAP
    jmp dbg_sw_tgt
@@: mov esi, OFFSET cmdTok1
    mov edi, OFFSET cmdDUaf
    call StrCmpA
    jne @F
    mov edx, OFFSET pathUAF
    mov ebx, VEC_C_UAF
    jmp dbg_sw_tgt
@@: mov esi, OFFSET cmdTok1
    mov edi, OFFSET cmdBits
    call StrCmpA
    jne @F
    mov esi, OFFSET cmdTok2
    call CmdShowBits
    jmp dbg_loop
@@: mov esi, OFFSET cmdTok1
    mov edi, OFFSET cmdStats
    call StrCmpA
    jne @F
    call PrintVmStats
    jmp dbg_loop
@@: mov esi, OFFSET cmdTok1
    mov edi, OFFSET cmdFrame
    call StrCmpA
    jne @F
    call ShowFrameAnatomy
    jmp dbg_loop
@@:

    mov edx, OFFSET sUnkCmd
    call WriteString
    jmp dbg_loop

cmd_do_si:
    call StepVM
    call PostStepUI
    jmp dbg_loop

cmd_do_ni:
    call GetCurCLine
    mov ebx, eax
ni_loop:
    call StepVM
    cmp vmResult, RES_RUNNING
    jne ni_done
    call CheckBreakpointHit
    jc  ni_done
    call GetCurCLine
    cmp eax, 0
    je  ni_loop
    cmp eax, ebx
    je  ni_loop
ni_done:
    call PostStepUI
    jmp dbg_loop

cmd_do_c:
c_loop:
    call StepVM
    cmp vmResult, RES_RUNNING
    jne c_done
    ; Only check line breakpoints when C line changes
    mov eax, curIP
    sub eax, codeBase
    xor edx, edx
    cmp eax, codeLen
    jae @F
    movzx edx, WORD PTR bcLine[eax*2]
@@: call GetCurCLine
    cmp eax, edx
    je  c_chk_addr_only
    call CheckBreakpointHit
    jc  c_done
    jmp c_loop
c_chk_addr_only:
    mov eax, vIP
    call HasBreakpointAtAddr
    jnc c_loop
    mov vmResult, RES_BREAK
c_done:
    call PostStepUI
    jmp dbg_loop

cmd_do_rb:
    call RestoreHistSlot
    jc  rb_empty
    mov edx, OFFSET sRbOk
    call WriteString
    call RenderContext
    jmp dbg_loop
rb_empty:
    mov edx, OFFSET sRbEmpty
    call WriteString
    jmp dbg_loop

cmd_do_b:
    cmp cmdTok2[0], 0
    jne b_find_slot
    mov edx, OFFSET sUseB
    call WriteString
    jmp dbg_loop
b_find_slot:
    ; Find free breakpoint slot
    xor esi, esi
b_slot:
    cmp esi, MAX_BPOINTS
    jae b_full
    cmp bpActive[esi*4], 0
    je  b_have_slot
    inc esi
    jmp b_slot
b_full:
    mov edx, OFFSET sBpFull
    call WriteString
    jmp dbg_loop
b_have_slot:
    push esi
    ; If cmdTok2 starts with "0x", address breakpoint
    cmp cmdTok2[0], '0'
    jne b_try_num
    cmp cmdTok2[1], 'x'
    je  b_hex
    cmp cmdTok2[1], 'X'
    je  b_hex
b_try_num:
    cmp cmdTok2[0], '0'
    jb  b_try_fn
    cmp cmdTok2[0], '9'
    ja  b_try_fn
    mov esi, OFFSET cmdTok2
    call ParseHexOrDec
    jc  b_bad
    ; Validate: at least one bytecode byte must map to this source line
    test eax, eax
    jz  b_no_line
    xor ecx, ecx
b_ln_scan:
    cmp ecx, codeLen
    jae b_no_line
    movzx edx, WORD PTR bcLine[ecx*2]
    cmp edx, eax
    je  b_ln_ok
    inc ecx
    jmp b_ln_scan
b_no_line:
    pop esi
    mov edx, OFFSET sBpNoLine
    call WriteString
    jmp dbg_loop
b_ln_ok:
    pop esi
    mov bpActive[esi*4], 1
    mov bpKind[esi*4], 2
    mov bpVal[esi*4], eax
    mov edx, OFFSET sBpSet
    call WriteString
    mov eax, esi
    call WriteDec
    mov edx, OFFSET sBpAt
    call WriteString
    mov edx, OFFSET sBpLineTxt
    call WriteString
    mov eax, bpVal[esi*4]
    call WriteDec
    call Crlf
    jmp dbg_loop
b_hex:
    mov esi, OFFSET cmdTok2
    call ParseHexOrDec
    jc  b_bad
    cmp eax, MEM_SIZE
    jb  b_hex_ok
    pop esi
    mov edx, OFFSET sBpNoAddr
    call WriteString
    jmp dbg_loop
b_hex_ok:
    pop esi
    mov bpActive[esi*4], 1
    mov bpKind[esi*4], 1
    mov bpVal[esi*4], eax
    jmp b_pr_addr
b_try_fn:
    mov esi, OFFSET cmdTok2
    call FindFunc
    cmp eax, -1
    je  b_bad
    mov ebx, codeBase
    add ebx, fnAddr[eax*4]
    pop esi
    mov bpActive[esi*4], 1
    mov bpKind[esi*4], 1
    mov bpVal[esi*4], ebx
b_pr_addr:
    mov edx, OFFSET sBpSet
    call WriteString
    mov eax, esi
    call WriteDec
    mov edx, OFFSET sBpAt
    call WriteString
    mov edx, OFFSET sBpAddrTxt
    call WriteString
    mov eax, bpVal[esi*4]
    call WriteHex4
    call Crlf
    mov ecx, codeBase
    cmp eax, ecx
    jb  b_off_code
    add ecx, codeLen
    cmp eax, ecx
    jb  b_in_code
b_off_code:
    mov edx, OFFSET sBpOffCode
    call WriteString
b_in_code:
    jmp dbg_loop
b_bad:
    pop esi
    mov edx, OFFSET sBpNotFound
    call WriteString
    jmp dbg_loop

cmd_do_infob:
    xor esi, esi
    xor ebx, ebx
ib_loop:
    cmp esi, MAX_BPOINTS
    jae ib_end_chk
    cmp bpActive[esi*4], 1
    jne ib_next
    inc ebx
    mov edx, OFFSET sBpSet
    call WriteString
    mov eax, esi
    call WriteDec
    mov edx, OFFSET sBpAt
    call WriteString
    cmp bpKind[esi*4], 2
    jne @F
    mov edx, OFFSET sBpLineTxt
    call WriteString
    mov eax, bpVal[esi*4]
    call WriteDec
    call Crlf
    jmp ib_next
@@: mov edx, OFFSET sBpAddrTxt
    call WriteString
    mov eax, bpVal[esi*4]
    call WriteHex4
    call Crlf
ib_next:
    inc esi
    jmp ib_loop
ib_end_chk:
    cmp ebx, 0
    jne dbg_loop
    mov edx, OFFSET sNoBps
    call WriteString
    jmp dbg_loop

cmd_do_del:
    cmp cmdTok2[0], 0
    jne del_parse
del_usage:
    mov edx, OFFSET sUseDel
    call WriteString
    jmp dbg_loop
del_parse:
    mov esi, OFFSET cmdTok2
    call ParseHexOrDec
    jc  del_usage
    cmp eax, MAX_BPOINTS
    jae del_usage
    mov bpActive[eax*4], 0
    push eax
    mov edx, OFFSET sBpDelOk1
    call WriteString
    pop eax
    call WriteDec
    mov edx, OFFSET sBpDelOk2
    call WriteString
    jmp dbg_loop

cmd_do_watch:
    cmp cmdTok2[0], 0
    jne w_norm
w_usage:
    mov edx, OFFSET sUseWatch
    call WriteString
    jmp dbg_loop
w_norm:
    mov esi, OFFSET cmdTok2
    call ToLowerInPlace
    mov edi, OFFSET kwOff
    call StrCmpA
    jne @F
    mov watchActive, 0
    mov edx, OFFSET sWatchOff
    call WriteString
    jmp dbg_loop
@@: mov esi, OFFSET cmdTok2
    mov edi, OFFSET kwRet
    call StrCmpA
    jne @F
    mov eax, vBP
    add eax, 4
    jmp w_set
@@: mov esi, OFFSET cmdTok2
    mov edi, OFFSET kwCanary
    call StrCmpA
    jne @F
    mov eax, vBP
    sub eax, 4
    jmp w_set
@@: mov esi, OFFSET cmdTok2
    call ResolveAddrArg
    jc  w_usage
w_set:
    cmp eax, MEM_SIZE - 4
    ja  w_usage
    mov watchActive, 1
    mov watchAddr, eax
    mov ebx, DWORD PTR vmMem[eax]
    mov watchLastVal, ebx
    mov edx, OFFSET sWatchSet
    call WriteString
    call WriteHex4
    call Crlf
    jmp dbg_loop

cmd_do_diff:
    call ShowCorruptionDiff
    jmp dbg_loop

cmd_do_tel:
    mov eax, vSP
    cmp cmdTok2[0], 0
    je  @F
    mov esi, OFFSET cmdTok2
    call ResolveAddrArg
    jc  dbg_loop
@@: mov ecx, 12
    cmp cmdTok3[0], 0
    je  @F
    push eax
    mov esi, OFFSET cmdTok3
    call ParseHexOrDec
    jc  tel_defc
    mov ecx, eax
    jmp tel_go
tel_defc:
    mov ecx, 12
tel_go:
    pop eax
@@: call ShowTelescope
    jmp dbg_loop

cmd_do_x:
    mov esi, OFFSET cmdTok2
    call ResolveAddrArg
    jnc x_cnt_chk
    mov edx, OFFSET sUseX
    call WriteString
    jmp dbg_loop
x_cnt_chk:
    mov ecx, 12
    cmp cmdTok3[0], 0
    je  @F
    push eax
    mov esi, OFFSET cmdTok3
    call ParseHexOrDec
    jc  x_defc
    mov ecx, eax
    jmp x_go
x_defc:
    mov ecx, 12
x_go:
    pop eax
@@: call ShowTelescope
    jmp dbg_loop

cmd_do_vis:
    call ShowHeapChunks
    jmp dbg_loop

cmd_do_bt:
    call ShowBacktrace
    jmp dbg_loop

cmd_do_map:
    call ShowMemMap
    jmp dbg_loop

cmd_do_chk:
    mov edx, OFFSET sChkHdr
    call WriteString
    mov eax, nxOn
    call PrintOnOffBadge
    mov edx, OFFSET sChkASLR
    call WriteString
    mov eax, aslrOn
    call PrintOnOffBadge
    mov edx, OFFSET sChkCan
    call WriteString
    mov eax, canaryOn
    call PrintOnOffBadge
    mov edx, OFFSET sChkBnd
    call WriteString
    mov eax, boundsOn
    call PrintOnOffBadge
    call Crlf
    jmp dbg_loop

cmd_do_list:
    call GetCurCLine
    mov ebx, eax
    mov ecx, 1
lst_loop:
    cmp ecx, lineCount
    ja  dbg_loop
    cmp ecx, ebx
    jne @F
    mov eax, lightGreen + (black * 16)
    call SetTextColor
    mov edx, OFFSET sCurArrow
    call WriteString
    jmp lst_num
@@: mov edx, OFFSET sNoArrow
    call WriteString
lst_num:
    cmp ecx, 10
    jae @F
    mov al, ' '
    call WriteChar
@@: mov eax, ecx
    call WriteDec
    mov al, ' '
    call WriteChar
    mov al, '|'
    call WriteChar
    mov al, ' '
    call WriteChar
    mov eax, ecx
    call PrintSourceLine
    call Crlf
    mov eax, white + (black * 16)
    call SetTextColor
    inc ecx
    jmp lst_loop

cmd_do_dis:
    mov eax, vIP
    call FindAddrFunc
    cmp eax, -1
    jne @F
    mov esi, vIP
    mov ecx, 12
    jmp dis_go
@@: mov esi, codeBase
    add esi, fnAddr[eax*4]
    mov ecx, codeBase
    add ecx, fnEnd[eax*4]
dis_fn_loop:
    cmp esi, ecx
    jae dbg_loop
    cmp esi, vIP
    jne @F
    mov eax, lightGreen + (black * 16)
    call SetTextColor
    mov edx, OFFSET sCurArrow
    call WriteString
    jmp dis_p
@@: mov edx, OFFSET sNoArrow
    call WriteString
dis_p:
    mov edx, OFFSET sBpAddrTxt
    call WriteString
    mov eax, esi
    call WriteHex4
    mov eax, esi
    call PrintSymOffset
    mov al, ' '
    call WriteChar
    mov al, ' '
    call WriteChar
    mov eax, esi
    call DisasmInstr
    mov esi, eax
    call Crlf
    mov eax, white + (black * 16)
    call SetTextColor
    jmp dis_fn_loop
dis_go:
    mov eax, esi
    call DisasmInstr
    mov esi, eax
    call Crlf
    dec ecx
    jnz dis_go
    jmp dbg_loop

cmd_do_set:
    mov esi, OFFSET cmdTok2
    call ToLowerInPlace
    mov esi, OFFSET cmdTok3
    call ToLowerInPlace
    mov esi, OFFSET cmdTok3
    mov edi, OFFSET kwOn
    call StrCmpA
    jne set_chk_off
    mov ebx, 1
    jmp set_chk_key
set_chk_off:
    mov esi, OFFSET cmdTok3
    mov edi, OFFSET kwOff
    call StrCmpA
    jne set_usage
    xor ebx, ebx
set_chk_key:
    mov esi, OFFSET cmdTok2
    mov edi, OFFSET kwNX
    call StrCmpA
    jne @F
    mov nxOn, ebx
    jmp set_ok
@@: mov esi, OFFSET cmdTok2
    mov edi, OFFSET kwASLR
    call StrCmpA
    jne @F
    mov aslrOn, ebx
    jmp set_ok
@@: mov esi, OFFSET cmdTok2
    mov edi, OFFSET kwCanary
    call StrCmpA
    jne @F
    mov canaryOn, ebx
    jmp set_ok
@@: mov esi, OFFSET cmdTok2
    mov edi, OFFSET kwBounds
    call StrCmpA
    je  set_bnd_go
set_usage:
    mov edx, OFFSET sUseSet
    call WriteString
    jmp dbg_loop
set_bnd_go:
    mov boundsOn, ebx
set_ok:
    mov edx, OFFSET sSetTip
    call WriteString
    jmp cmd_do_chk

cmd_do_input:
    cmp cmdTok2[0], 0
    jne inp_go
    mov edx, OFFSET sUseInput
    call WriteString
    jmp dbg_loop
inp_go:
    call ParseEscapedInput
    mov edx, OFFSET sInpSet
    call WriteString
    mov eax, inLen
    call WriteDec
    mov edx, OFFSET sInpSet2
    call WriteString
cmd_do_r:
    call LoadIntoVM
    call RenderContext
    jmp dbg_loop

cmd_do_help:
    mov edx, OFFSET sDbgHelp
    call WriteString
    jmp dbg_loop

dbg_exit:
    popad
    ret
RunDebuggerREPL ENDP

;-----------------------------------------------------------------------------
PostStepUI PROC
;-----------------------------------------------------------------------------
    cmp vmResult, RES_BREAK
    jne @F
    mov eax, yellow + (black * 16)
    call SetTextColor
    mov edx, OFFSET sBpHit
    call WriteString
    mov eax, vIP
    call WriteHex4
    call Crlf
    mov eax, white + (black * 16)
    call SetTextColor
    call RenderContext
    ret
@@: cmp vmResult, RES_WATCH
    jne @F
    mov eax, yellow + (red * 16)
    call SetTextColor
    mov edx, OFFSET sWatchHit
    call WriteString
    mov eax, watchHitAddr
    call WriteHex4
    mov edx, OFFSET sWatchChg
    call WriteString
    mov eax, white + (black * 16)
    call SetTextColor
    call RenderContext
    ret
@@: cmp vmResult, RES_RUNNING
    jne psu_ended
    call RenderContext
    ret
psu_ended:
    call RenderContext
    cmp diffValid, 1
    jne @F
    call ShowCorruptionDiff
@@: call ReportVMResult
    ret
PostStepUI ENDP

;-----------------------------------------------------------------------------
RunDirect PROC
; Runs loaded VM from start to finish and displays memory diff + outcome.
;-----------------------------------------------------------------------------
    pushad
    ; Print legend in full color + CPU pipeline bar
    mov edx, OFFSET sLegend
    call WriteString
    mov eax, lightRed + (black * 16)
    call SetTextColor
    mov edx, OFFSET sLegCode
    call WriteString
    mov eax, lightGreen + (black * 16)
    call SetTextColor
    mov edx, OFFSET sLegHeap
    call WriteString
    mov eax, lightCyan + (black * 16)
    call SetTextColor
    mov edx, OFFSET sLegStack
    call WriteString
    mov eax, yellow + (red * 16)
    call SetTextColor
    mov edx, OFFSET sLegBad
    call WriteString
    mov eax, white + (black * 16)
    call SetTextColor

    ; CPU Fetch-Decode-Execute pipeline strip
    mov eax, lightRed + (black * 16)
    call SetTextColor
    mov edx, OFFSET sPipeBar
    call WriteString
    mov eax, white + (black * 16)
    call SetTextColor
    mov edx, OFFSET sPipeFetch
    call WriteString
    mov ebx, curIP
    cmp ebx, 0
    jne @F
    mov ebx, vIP
@@: mov eax, lightRed + (black * 16)
    call SetTextColor
    mov eax, ebx
    call WriteHex4
    mov eax, white + (black * 16)
    call SetTextColor
    mov edx, OFFSET sPipeDecode
    call WriteString
    xor ecx, ecx
    cmp ebx, MEM_SIZE
    jae @F
    movzx ecx, BYTE PTR vmMem[ebx]
@@: mov eax, lightMagenta + (black * 16)
    call SetTextColor
    mov eax, ecx
    call WriteHex2
    mov al, ' '
    call WriteChar
    cmp ecx, NUM_OPS
    jae @F
    mov edx, opName[ecx*4]
    call WriteString
@@: mov eax, white + (black * 16)
    call SetTextColor
    mov edx, OFFSET sPipeArity
    call WriteString
    xor eax, eax
    cmp ecx, NUM_OPS
    jae @F
    movzx eax, opArity[ecx]
@@: call WriteDec
    mov edx, OFFSET sPipeExec
    call WriteString
    mov eax, yellow + (black * 16)
    call SetTextColor
    mov eax, vIP
    call WriteHex4
    mov eax, white + (black * 16)
    call SetTextColor
    call Crlf
    call RenderDbgStepGuide

    call RenderRegisters
    call ShowMemMap
    call Crlf
rd_loop:
    call StepVM
    cmp vmResult, RES_RUNNING
    je  rd_loop
    cmp diffValid, 1
    jne @F
    call ShowCorruptionDiff
@@: call ReportVMResult
    mov eax, vSP
    mov ecx, 8
    call ShowTelescope
    cmp heapNext, 0
    je  rd_done
    mov eax, heapNext
    cmp eax, heapBase
    jbe rd_done
    call ShowHeapChunks
rd_done:
    popad
    ret
RunDirect ENDP

;-----------------------------------------------------------------------------
MatrixOutcome PROC
; Output: EDX = short outcome string, EAX = 1 if compromised else 0
;-----------------------------------------------------------------------------
    xor eax, eax
    mov edx, OFFSET moComp
    cmp privFlag, 1
    jne @F
    mov eax, 1
    ret
@@: mov edx, OFFSET moNX
    cmp vmResult, RES_NX
    je  mo_r
    mov edx, OFFSET moSEGV
    cmp vmResult, RES_SEGV
    je  mo_r
    mov edx, OFFSET moCan
    cmp vmResult, RES_CANARY
    je  mo_r
    mov edx, OFFSET moBnd
    cmp vmResult, RES_BOUNDS
    je  mo_r
    mov edx, OFFSET moHalt
    cmp vmResult, RES_HALT
    je  mo_r
    mov edx, OFFSET moOther
mo_r:
    ret
MatrixOutcome ENDP

MxPrintFlag PROC
    push edx
    mov edx, OFFSET sMxNo
    cmp eax, 0
    je  @F
    mov edx, OFFSET sMxYes
@@: call WriteString
    pop edx
    ret
MxPrintFlag ENDP

MxColorOut PROC
    push eax
    cmp eax, 1
    jne @F
    mov eax, lightRed + (black * 16)
    call SetTextColor
    pop eax
    ret
@@: mov eax, lightGreen + (black * 16)
    call SetTextColor
    pop eax
    ret
MxColorOut ENDP

;-----------------------------------------------------------------------------
RunOneMatrixCase PROC
; Input: EDX = file path, EAX = VEC_*
;-----------------------------------------------------------------------------
    push eax
    call LoadSourceFile
    jc  romc_fail
    call CompileSource
    jc  romc_fail
    pop eax
    call BuildTestVector
    call LoadIntoVM
    jc  romc_done
    push watchActive
    mov watchActive, 0
romc_run:
    call StepVM
    cmp vmResult, RES_RUNNING
    je  romc_run
    pop watchActive
romc_done:
    ret
romc_fail:
    pop eax
    ret
RunOneMatrixCase ENDP

;-----------------------------------------------------------------------------
RunMatrix PROC
; Evaluates A1 (Stack Stub), A2 (Stack Ret2Func), B (Heap FnPtr) across all 8
; combinations of NX/ASLR/Canary (with Bounds=0), plus prints Bounds=1 summary.
;-----------------------------------------------------------------------------
    pushad
    mov eax, nxOn
    mov mxSaveNX, eax
    mov eax, aslrOn
    mov mxSaveASLR, eax
    mov eax, canaryOn
    mov mxSaveCAN, eax
    mov eax, boundsOn
    mov mxSaveBND, eax
    mov eax, quietOn
    mov mxSaveQ, eax

    mov quietOn, 1
    mov boundsOn, 0
    mov mxCntA1, 0
    mov mxCntA2, 0
    mov mxCntB, 0

    mov edx, OFFSET sMxHdr
    call WriteString
    mov mxCombo, 0

rmx_loop:
    cmp mxCombo, 8
    jae rmx_end
    mov eax, mxCombo
    mov ebx, eax
    and ebx, 1
    mov nxOn, ebx
    mov ebx, eax
    shr ebx, 1
    and ebx, 1
    mov aslrOn, ebx
    mov ebx, eax
    shr ebx, 2
    and ebx, 1
    mov canaryOn, ebx

    mov edx, OFFSET sMxBar
    call WriteString
    mov eax, nxOn
    call MxPrintFlag
    mov edx, OFFSET sMxSep
    call WriteString
    mov eax, aslrOn
    call MxPrintFlag
    mov edx, OFFSET sMxSep4
    call WriteString
    mov eax, canaryOn
    call MxPrintFlag
    mov edx, OFFSET sMxSep6
    call WriteString

    ; Case A1: Stack Stub
    mov edx, OFFSET pathStack
    mov eax, VEC_A_STUB
    call RunOneMatrixCase
    call MatrixOutcome
    add mxCntA1, eax
    call MxColorOut
    call WriteString
    mov eax, white + (black * 16)
    call SetTextColor
    mov edx, OFFSET sMxSep
    call WriteString

    ; Case A2: Stack Ret2Func
    mov edx, OFFSET pathStack
    mov eax, VEC_A_RET2FN
    call RunOneMatrixCase
    call MatrixOutcome
    add mxCntA2, eax
    call MxColorOut
    call WriteString
    mov eax, white + (black * 16)
    call SetTextColor
    mov edx, OFFSET sMxSep
    call WriteString

    ; Case B: Heap Function Pointer
    mov edx, OFFSET pathHeap
    mov eax, VEC_B_HEAP
    call RunOneMatrixCase
    call MatrixOutcome
    add mxCntB, eax
    call MxColorOut
    call WriteString
    mov eax, white + (black * 16)
    call SetTextColor
    mov edx, OFFSET sMxEnd
    call WriteString

    inc mxCombo
    jmp rmx_loop

rmx_end:
    mov edx, OFFSET sMxLine
    call WriteString
    mov edx, OFFSET sMxSum1
    call WriteString
    mov eax, mxCntA1
    call WriteDec
    mov edx, OFFSET sMxSum2
    call WriteString
    mov eax, mxCntA2
    call WriteDec
    mov edx, OFFSET sMxSum3
    call WriteString
    mov eax, mxCntB
    call WriteDec
    mov edx, OFFSET sMxSum4
    call WriteString
    mov edx, OFFSET sMxBnd
    call WriteString

    mov eax, mxSaveNX
    mov nxOn, eax
    mov eax, mxSaveASLR
    mov aslrOn, eax
    mov eax, mxSaveCAN
    mov canaryOn, eax
    mov eax, mxSaveBND
    mov boundsOn, eax
    mov eax, mxSaveQ
    mov quietOn, eax
    popad
    ret
RunMatrix ENDP
