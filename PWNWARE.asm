;=============================================================================
;  PWNWARE-ASM : Stack-Based Virtual Machine & pwndbg-Style Debugger
;  Course       : Computer Organization & Assembly Language (COAL)
;  Student      : Raza Abbas Shah (2500674 - 3A) | Instructor: Sir Moeez Javed
;
;  Architecture (based on dev.to/jimsy stack-vm parts 1-7 + pwndbg):
;    - VM Engine, Mini-C Compiler, Memory Model & Debugger: 100% MASM + Irvine32
;    - Memory-Safety Targets: real C/C++ files in targets\ compiled into
;      VM stack-machine bytecode and debugged into assembly step-by-step
;=============================================================================

INCLUDE Irvine32.inc
INCLUDE src\constants_and_opcodes.inc
INCLUDE src\memory_mmu.inc
INCLUDE src\cpu_instructions.inc
INCLUDE src\c_compiler.inc
INCLUDE src\debugger.inc
INCLUDE src\vm_shell.inc
INCLUDE src\json_bridge.inc

.data
sBanner  BYTE "==========================================================================",0Dh,0Ah
         BYTE "   PWNWARE-ASM  |  Assembly Stack-VM + pwnware Multi-Pane x86 & C Debugger",0Dh,0Ah
         BYTE "   COAL Project  |  MASM + Irvine32       |  Raza Abbas Shah (2500674)",0Dh,0Ah
         BYTE "==========================================================================",0Dh,0Ah,0

sStatus1 BYTE "  Protections :  NX:",0
sStatus2 BYTE "  ASLR:",0
sStatus3 BYTE "  CANARY:",0
sStatus4 BYTE "  BOUNDS:",0
sStatus5 BYTE 0Dh,0Ah,"  Run Mode    :  ",0
sModeDbg BYTE "pwnware Interactive Debugger",0
sModeDir BYTE "Direct Run + Diff Report",0
sModeInp BYTE "   |   Input: ",0
sInpVec  BYTE "Crafted Vector",0
sInpTyp  BYTE "Type Your Own",0

sMenuTxt BYTE 0Dh,0Ah
         BYTE "  1. targets\demo.c            (Arithmetic, loops, CALL/RET, malloc)",0Dh,0Ah
         BYTE "  2. targets\stack_overflow.c  (Scenario A1: Stack overflow -> stack stub)",0Dh,0Ah
         BYTE "  3. targets\stack_overflow.c  (Scenario A2: Stack overflow -> Ret2Func)",0Dh,0Ah
         BYTE "  4. targets\heap_overflow.c   (Scenario B : Heap overflow  -> FnPtr)",0Dh,0Ah
         BYTE "  5. targets\uaf_demo.cpp      (Bonus C    : Heap UAF chunk reuse)",0Dh,0Ah
         BYTE "  6. Load & debug custom .c/.cpp file",0Dh,0Ah
         BYTE "  7. Toggle NX        (non-executable stack & heap)",0Dh,0Ah
         BYTE "  8. Toggle ASLR      (randomized CODE / HEAP / STACK bases)",0Dh,0Ah
         BYTE "  9. Toggle CANARY    (stack frame canary before saved BP)",0Dh,0Ah
         BYTE "  B. Toggle BOUNDS    (compiler-assisted buffer bounds check)",0Dh,0Ah
         BYTE "  D. Toggle Mode      (pwndbg interactive debugger / direct run)",0Dh,0Ah
         BYTE "  I. Toggle Input     (crafted test vector / type your own)",0Dh,0Ah
         BYTE "  M. Protection Matrix (all 8 NX/ASLR/Canary configs on A1, A2, B)",0Dh,0Ah
         BYTE "  V. Inspect last VM  (vmmap + stack + heap + diff)",0Dh,0Ah
         BYTE "  H. Architecture & theory overview",0Dh,0Ah
         BYTE "  0. Exit",0Dh,0Ah
         BYTE "  Choice> ",0

sAskCustom BYTE "  Enter path to C/C++ file (e.g. targets\demo.c): ",0
sAskTyped  BYTE "  Type input for GETS (supports \xHH hex escapes, max 200 chars): ",0
sCompiled1 BYTE "  [COMPILER] Compiled ",0
sCompiled2 BYTE " lines -> ",0
sCompiled3 BYTE " bytes bytecode + ",0
sCompiled4 BYTE " bytes strings (",0
sCompiled5 BYTE " functions).",0Dh,0Ah,0
sPressKey  BYTE 0Dh,0Ah,"  Press any key to return to the menu...",0
sNoLoadYet BYTE "  No target loaded yet. Run a scenario first.",0Dh,0Ah,0
sBatchUse  BYTE "  Usage: PWNWARE.exe --pipe <target.c> | --run <target.c> [vector.bin]",0Dh,0Ah,0
sPipeName  BYTE "stdin pipe (raw binary)",0
cliTarget  BYTE 128 DUP(0)
cliVecFile BYTE 128 DUP(0)
cliPipeTmp DWORD 0

sTheory    BYTE 0Dh,0Ah
 BYTE "  PWNWARE-ASM ARCHITECTURE (dev.to/jimsy Parts 1-7 + pwndbg)",0Dh,0Ah
 BYTE "  ------------------------------------------------------------",0Dh,0Ah
 BYTE "  1. Operand + Call Stack Unified in Byte-Addressable STACK:",0Dh,0Ah
 BYTE "     Following dev.to/jimsy, instructions pop/push on a stack. Like",0Dh,0Ah
 BYTE "     x86, local buffers and saved [BP | RET] share the same STACK",0Dh,0Ah
 BYTE "     region, allowing out-of-bounds writes to reach saved metadata.",0Dh,0Ah,0Dh,0Ah
 BYTE "  2. Built-In Mini-C Compiler & Debug Info:",0Dh,0Ah
 BYTE "     Target programs are real .c/.cpp files in targets\. The MASM",0Dh,0Ah
 BYTE "     compiler emits stack-VM bytecode plus source line numbers and",0Dh,0Ah
 BYTE "     local-variable frame offsets for pwndbg source/telescope views.",0Dh,0Ah,0Dh,0Ah
 BYTE "  3. Protections & Why Each Works:",0Dh,0Ah
 BYTE "     - NX     : Clears X permission on HEAP/STACK (stops A1 stack stub,",0Dh,0Ah
 BYTE "                but does NOT stop A2 Ret2Func or B Heap FnPtr).",0Dh,0Ah
 BYTE "     - CANARY : Random dword between locals & saved BP (stops A1 & A2,",0Dh,0Ah
 BYTE "                does NOT touch or stop B Heap overflow).",0Dh,0Ah
 BYTE "     - ASLR   : Randomizes CODE/HEAP/STACK bases each run (stops A1,",0Dh,0Ah
 BYTE "                A2, and B when addresses are not leaked).",0Dh,0Ah
 BYTE "     - BOUNDS : Checks static/heap buffer size before GETS copies.",0Dh,0Ah,0

.code

main PROC
    call Randomize
    call CheckApiCommandLine        ; "--api" -> JSON pipe backend mode
    cmp apiMode, 1
    jne start_cli_vm
    call InitInteractiveVM
    call RunApiServer
    exit
start_cli_vm:
    ; Check for "--pipe <target.c>" or "--run <target.c> [vector.bin]"
    call CheckBatchCommandLine
    cmp eax, 1
    je  opt_exit
    ; Start in the Interactive Stack-Based Virtual Machine CLI (PWNWARE-VM>)
    ; Type any instruction, or type 're2' to launch the RE2 debugger!
    call RunVmCliShell
    exit
main_menu:
    call DrawMainMenu
    call ReadChar
    call Crlf

    cmp al, '1'
    je  opt_demo
    cmp al, '2'
    je  opt_a1
    cmp al, '3'
    je  opt_a2
    cmp al, '4'
    je  opt_b
    cmp al, '5'
    je  opt_c
    cmp al, '6'
    je  opt_custom
    cmp al, '7'
    je  opt_nx
    cmp al, '8'
    je  opt_aslr
    cmp al, '9'
    je  opt_can
    cmp al, 'b'
    je  opt_bnd
    cmp al, 'B'
    je  opt_bnd
    cmp al, 'd'
    je  opt_dbg
    cmp al, 'D'
    je  opt_dbg
    cmp al, 'i'
    je  opt_inp
    cmp al, 'I'
    je  opt_inp
    cmp al, 'm'
    je  opt_mat
    cmp al, 'M'
    je  opt_mat
    cmp al, 'v'
    je  opt_view
    cmp al, 'V'
    je  opt_view
    cmp al, 'h'
    je  opt_help
    cmp al, 'H'
    je  opt_help
    cmp al, '0'
    je  opt_exit
    jmp main_menu

opt_demo:
    mov edx, OFFSET pathDemo
    mov eax, VEC_NONE
    call LaunchTarget
    jmp main_pause

opt_a1:
    mov edx, OFFSET pathStack
    mov eax, VEC_A_STUB
    call LaunchTarget
    jmp main_pause

opt_a2:
    mov edx, OFFSET pathStack
    mov eax, VEC_A_RET2FN
    call LaunchTarget
    jmp main_pause

opt_b:
    mov edx, OFFSET pathHeap
    mov eax, VEC_B_HEAP
    call LaunchTarget
    jmp main_pause

opt_c:
    mov edx, OFFSET pathUAF
    mov eax, VEC_C_UAF
    call LaunchTarget
    jmp main_pause

opt_custom:
    mov edx, OFFSET sAskCustom
    call WriteString
    mov edx, OFFSET customPathBuf
    mov ecx, 126
    call ReadString
    cmp eax, 0
    je  main_menu
    mov edx, OFFSET customPathBuf
    mov eax, VEC_NONE
    cmp typedInput, 1
    jne @F
    mov eax, VEC_TYPED
@@: call LaunchTarget
    jmp main_pause

opt_nx:
    xor nxOn, 1
    jmp main_menu
opt_aslr:
    xor aslrOn, 1
    jmp main_menu
opt_can:
    xor canaryOn, 1
    jmp main_menu
opt_bnd:
    xor boundsOn, 1
    jmp main_menu
opt_dbg:
    xor dbgMode, 1
    jmp main_menu
opt_inp:
    xor typedInput, 1
    jmp main_menu

opt_mat:
    call RunMatrix
    jmp main_pause

opt_view:
    cmp loadedOK, 1
    je  @F
    mov edx, OFFSET sNoLoadYet
    call WriteString
    jmp main_pause
@@: call ShowMemMap
    call ShowCorruptionDiff
    mov eax, vSP
    mov ecx, 10
    call ShowTelescope
    call ShowHeapChunks
    jmp main_pause

opt_help:
    mov edx, OFFSET sTheory
    call WriteString
main_pause:
    mov edx, OFFSET sPressKey
    call WriteString
    call ReadChar
    jmp main_menu

opt_exit:
    exit
main ENDP

;-----------------------------------------------------------------------------
DrawMainMenu PROC
;-----------------------------------------------------------------------------
    call Clrscr
    mov eax, lightCyan + (black * 16)
    call SetTextColor
    mov edx, OFFSET sBanner
    call WriteString
    mov eax, white + (black * 16)
    call SetTextColor

    mov edx, OFFSET sStatus1
    call WriteString
    mov eax, nxOn
    call PrintOnOffBadge
    mov edx, OFFSET sStatus2
    call WriteString
    mov eax, aslrOn
    call PrintOnOffBadge
    mov edx, OFFSET sStatus3
    call WriteString
    mov eax, canaryOn
    call PrintOnOffBadge
    mov edx, OFFSET sStatus4
    call WriteString
    mov eax, boundsOn
    call PrintOnOffBadge

    mov edx, OFFSET sStatus5
    call WriteString
    mov edx, OFFSET sModeDbg
    cmp dbgMode, 1
    je  @F
    mov edx, OFFSET sModeDir
@@: call WriteString
    mov edx, OFFSET sModeInp
    call WriteString
    mov edx, OFFSET sInpVec
    cmp typedInput, 0
    je  @F
    mov edx, OFFSET sInpTyp
@@: call WriteString
    call Crlf

    mov edx, OFFSET sMenuTxt
    call WriteString
    ret
DrawMainMenu ENDP

;-----------------------------------------------------------------------------
LaunchTarget PROC
; Input: EDX = C/C++ file path, EAX = default vector (VEC_*)
; Compiles target C/C++ file, prepares input, loads VM, runs debugger/direct.
;-----------------------------------------------------------------------------
    pushad
    push eax                        ; save default vector
    call LoadSourceFile
    jc  lt_fail_pop
    call CompileSource
    jc  lt_fail_pop

    ; Clear old breakpoints/watchpoints when loading a new file
    xor esi, esi
@@: cmp esi, MAX_BPOINTS
    jae @F
    mov bpActive[esi*4], 0
    inc esi
    jmp @B
@@: mov watchActive, 0

    ; Print compiler summary
    mov eax, lightGreen + (black * 16)
    call SetTextColor
    mov edx, OFFSET sCompiled1
    call WriteString
    mov eax, lineCount
    call WriteDec
    mov edx, OFFSET sCompiled2
    call WriteString
    mov eax, codeLen
    call WriteDec
    mov edx, OFFSET sCompiled3
    call WriteString
    mov eax, dataLen
    call WriteDec
    mov edx, OFFSET sCompiled4
    call WriteString
    mov eax, fnCount
    call WriteDec
    mov edx, OFFSET sCompiled5
    call WriteString
    mov eax, white + (black * 16)
    call SetTextColor

    pop eax                         ; default vector
    cmp typedInput, 1
    jne lt_vec
    cmp eax, VEC_NONE
    je  lt_vec
    mov edx, OFFSET sAskTyped
    call WriteString
    mov edx, OFFSET cmdBuf
    mov ecx, 158
    call ReadString
    ; Copy cmdBuf -> inBuf parsing \xHH escapes
    pushad
    mov esi, OFFSET cmdBuf
    mov edi, OFFSET inBuf
    xor ecx, ecx
lt_tloop:
    mov al, [esi]
    test al, al
    jz  lt_tdone
    cmp al, '\'
    jne lt_tput
    cmp BYTE PTR [esi+1], 'x'
    jne lt_tput
    mov al, [esi+2]
    call HexNibVal
    jc  lt_tput
    shl al, 4
    mov bl, al
    mov al, [esi+3]
    call HexNibVal
    jc  lt_tput
    or  al, bl
    add esi, 4
    jmp lt_tstore
lt_tput:
    inc esi
lt_tstore:
    cmp ecx, 240
    jae lt_tloop
    mov [edi+ecx], al
    inc ecx
    jmp lt_tloop
lt_tdone:
    mov inLen, ecx
    mov curScenarioVec, VEC_TYPED
    mov esi, OFFSET vecNameTyp
    mov edi, OFFSET inBufName
    call StrCopyA
    popad
    jmp lt_load

lt_vec:
    call BuildTestVector

lt_load:
    call LoadIntoVM
    jc  lt_done
    mov loadedOK, 1

    cmp dbgMode, 1
    jne lt_direct
    call RunDebuggerREPL
    jmp lt_done

lt_direct:
    call RunDirect
lt_done:
    popad
    ret

lt_fail_pop:
    pop eax
    popad
    ret
LaunchTarget ENDP

;-----------------------------------------------------------------------------
CheckBatchCommandLine PROC
; Supports:
;   PWNWARE.exe --pipe <target.c>               (reads raw binary bytes from stdin pipe)
;   PWNWARE.exe --run  <target.c> <vector.bin>  (reads raw binary bytes from file)
; Output: EAX = 1 if batch mode handled, 0 otherwise.
;-----------------------------------------------------------------------------
    push ebx
    push ecx
    push edx
    push esi
    push edi
    INVOKE GetCommandLine
    mov esi, eax
cbcl_scan:
    mov al, [esi]
    test al, al
    jz  cbcl_no
    cmp al, '-'
    jne cbcl_next
    cmp BYTE PTR [esi+1], '-'
    jne cbcl_next
    ; check "--pipe "
    cmp BYTE PTR [esi+2], 'p'
    jne cbcl_chk_run
    cmp BYTE PTR [esi+3], 'i'
    jne cbcl_chk_run
    cmp BYTE PTR [esi+4], 'p'
    jne cbcl_chk_run
    cmp BYTE PTR [esi+5], 'e'
    jne cbcl_chk_run
    add esi, 6
    mov ebx, 1                      ; mode 1 = --pipe
    jmp cbcl_parse_args

cbcl_chk_run:
    cmp BYTE PTR [esi+2], 'r'
    jne cbcl_next
    cmp BYTE PTR [esi+3], 'u'
    jne cbcl_next
    cmp BYTE PTR [esi+4], 'n'
    jne cbcl_next
    add esi, 5
    mov ebx, 2                      ; mode 2 = --run
    jmp cbcl_parse_args

cbcl_next:
    inc esi
    jmp cbcl_scan

cbcl_parse_args:
    ; skip spaces -> copy cliTarget
@@: cmp BYTE PTR [esi], ' '
    jne @F
    inc esi
    jmp @B
@@: mov edi, OFFSET cliTarget
    xor ecx, ecx
cbcl_tloop:
    mov al, [esi]
    test al, al
    jz  cbcl_tdone
    cmp al, ' '
    je  cbcl_tdone
    mov [edi+ecx], al
    inc ecx
    inc esi
    jmp cbcl_tloop
cbcl_tdone:
    mov BYTE PTR [edi+ecx], 0
    mov cliVecFile[0], 0
    cmp BYTE PTR [esi], 0
    je  cbcl_exec
@@: cmp BYTE PTR [esi], ' '
    jne @F
    inc esi
    jmp @B
@@: mov edi, OFFSET cliVecFile
    xor ecx, ecx
cbcl_vloop:
    mov al, [esi]
    test al, al
    jz  cbcl_vdone
    cmp al, ' '
    je  cbcl_vdone
    mov [edi+ecx], al
    inc ecx
    inc esi
    jmp cbcl_vloop
cbcl_vdone:
    mov BYTE PTR [edi+ecx], 0

cbcl_exec:
    cmp cliTarget[0], 0
    jne @F
    mov edx, OFFSET sBatchUse
    call WriteString
    jmp cbcl_handled
@@: mov edx, OFFSET cliTarget
    call LoadSourceFile
    jc  cbcl_handled
    call CompileSource
    jc  cbcl_handled

    cmp ebx, 1
    jne cbcl_mode_run
    ; Read raw binary bytes from stdin pipe
    INVOKE GetStdHandle, -10
    INVOKE ReadFile, eax, ADDR inBuf, 240, ADDR cliPipeTmp, 0
    mov eax, cliPipeTmp
    mov inLen, eax
    mov curScenarioVec, VEC_TYPED
    mov esi, OFFSET sPipeName
    mov edi, OFFSET inBufName
    call StrCopyA
    jmp cbcl_go_vm

cbcl_mode_run:
    mov nxOn, 1
    cmp cliVecFile[0], 0
    je  cbcl_def_vec
    mov edx, OFFSET cliVecFile
    call LoadBinVectorFile
    jc  cbcl_handled                ; missing/unreadable vector: stop, don't run a stale input
    jmp cbcl_go_vm
cbcl_def_vec:
    mov eax, VEC_A_STUB
    call BuildTestVector

cbcl_go_vm:
    call LoadIntoVM
    jc  cbcl_handled
    mov loadedOK, 1
    call RunDirect

cbcl_handled:
    pop edi
    pop esi
    pop edx
    pop ecx
    pop ebx
    mov eax, 1
    ret

cbcl_no:
    pop edi
    pop esi
    pop edx
    pop ecx
    pop ebx
    xor eax, eax
    ret
CheckBatchCommandLine ENDP

END main
