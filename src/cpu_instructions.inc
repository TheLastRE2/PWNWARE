;=============================================================================
;  PWNWARE-ASM  |  src/vm_isa.inc
;  Stack-VM Instruction Table (dev.to/jimsy Part 3), Fetch-Decode-Execute
;  Loop (Part 5), Time-Travel Snapshot Engine, and Disassembler
;=============================================================================

.data
;------------------- Instruction Metadata Tables (Part 3) --------------------
opName  DWORD n00,n01,n02,n03,n04,n05,n06,n07,n08,n09,n0A,n0B,n0C,n0D,n0E,n0F
        DWORD n10,n11,n12,n13,n14,n15,n16,n17,n18,n19,n1A,n1B,n1C,n1D,n1E,n1F
        DWORD n20,n21,n22,n23,n24,n25,n26,n27,n28,n29,n2A,n2B,n2C,n2D,n2E,n2F
        DWORD n30,n31,n32,n33,n34,n35,n36,n37,n38,n39,n3A,n3B,n3C,n3D,n3E,n3F
        DWORD n40,n41,n42,n43

opArity BYTE 0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0
        BYTE 1,1,1,1,0,0,0,0,0,0,1,0,1,1,0,0
        BYTE 0,0,1,0,0,0,1,0,1,1,1,1,1,1,1,0
        BYTE 1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1
        BYTE 1,1,1,1

opHandler DWORD h_NOP,h_PUSH,h_POP,h_DUP,h_SWAP,h_ADD,h_SUB,h_MUL
          DWORD h_DIV,h_NEG,h_EQ,h_NE,h_LT,h_GT,h_LE,h_GE
          DWORD h_JMP,h_JZ,h_JNZ,h_CALL,h_CALLI,h_RET,h_LOAD,h_STORE
          DWORD h_LOADB,h_STOREB,h_ENTER,h_LEAVE,h_LEABP,h_ADDR,h_MALLOC,h_FREE
          DWORD h_GETS,h_PUTS,h_PRINTF,h_PRIV,h_SETRV,h_GETRV,h_POPN,h_HALT
          DWORD h_MOV_EAX,h_MOV_EBX,h_MOV_ECX,h_MOV_EDX,h_PUSHR,h_POPR,h_ALU_RR,h_PRINT
          DWORD h_ADDI_EAX,h_ADDI_EBX,h_ADDI_ECX,h_ADDI_EDX
          DWORD h_SUBI_EAX,h_SUBI_EBX,h_SUBI_ECX,h_SUBI_EDX
          DWORD h_MULI_EAX,h_MULI_EBX,h_MULI_ECX,h_MULI_EDX
          DWORD h_CMPI_EAX,h_CMPI_EBX,h_CMPI_ECX,h_CMPI_EDX
          DWORD h_INC_R,h_DEC_R,h_XOR_RR,h_XCHG_RR

n00 BYTE "NOP   ",0
n01 BYTE "PUSH  ",0
n02 BYTE "POP   ",0
n03 BYTE "DUP   ",0
n04 BYTE "SWAP  ",0
n05 BYTE "ADD   ",0
n06 BYTE "SUB   ",0
n07 BYTE "MUL   ",0
n08 BYTE "DIV   ",0
n09 BYTE "NEG   ",0
n0A BYTE "EQ    ",0
n0B BYTE "NE    ",0
n0C BYTE "LT    ",0
n0D BYTE "GT    ",0
n0E BYTE "LE    ",0
n0F BYTE "GE    ",0
n10 BYTE "JMP   ",0
n11 BYTE "JZ    ",0
n12 BYTE "JNZ   ",0
n13 BYTE "CALL  ",0
n14 BYTE "CALLI ",0
n15 BYTE "RET   ",0
n16 BYTE "LOAD  ",0
n17 BYTE "STORE ",0
n18 BYTE "LOADB ",0
n19 BYTE "STOREB",0
n1A BYTE "ENTER ",0
n1B BYTE "LEAVE ",0
n1C BYTE "LEABP ",0
n1D BYTE "ADDR  ",0
n1E BYTE "MALLOC",0
n1F BYTE "FREE  ",0
n20 BYTE "GETS  ",0
n21 BYTE "PUTS  ",0
n22 BYTE "PRINTF",0
n23 BYTE "PRIV  ",0
n24 BYTE "SETRV ",0
n25 BYTE "GETRV ",0
n26 BYTE "POPN  ",0
n27 BYTE "HALT  ",0
n28 BYTE "MOVEAX",0
n29 BYTE "MOVEBX",0
n2A BYTE "MOVECX",0
n2B BYTE "MOVEDX",0
n2C BYTE "PUSHR ",0
n2D BYTE "POPR  ",0
n2E BYTE "ALURR ",0
n2F BYTE "PRINT ",0
n30 BYTE "ADDEAX",0
n31 BYTE "ADDEBX",0
n32 BYTE "ADDECX",0
n33 BYTE "ADDEDX",0
n34 BYTE "SUBEAX",0
n35 BYTE "SUBEBX",0
n36 BYTE "SUBECX",0
n37 BYTE "SUBEDX",0
n38 BYTE "MULEAX",0
n39 BYTE "MULEBX",0
n3A BYTE "MULECX",0
n3B BYTE "MULEDX",0
n3C BYTE "CMPEAX",0
n3D BYTE "CMPEBX",0
n3E BYTE "CMPECX",0
n3F BYTE "CMPEDX",0
n40 BYTE "INCR  ",0
n41 BYTE "DECR  ",0
n42 BYTE "XORRR ",0
n43 BYTE "XCHGRR",0

pfVals      DWORD 12 DUP(0)
pfArgIdx    DWORD 0
pfFmtPos    DWORD 0
pfTotal     DWORD 0

sPrivBanner BYTE 0Dh,0Ah,"  >>> [PRIV] privileged operation executed (target reached) <<<",0Dh,0Ah,0
sGetsMark1  BYTE "  [GETS] copied ",0
sGetsMark2  BYTE " bytes into ",0
sGetsMark3  BYTE " (0x",0
sGetsMark4  BYTE ")",0Dh,0Ah,0
sDisHexPre  BYTE "0x",0
sDisUnkOp   BYTE "DB    0x",0
sCommaSpc   BYTE ", ",0
sOpenPar    BYTE " (",0
sClosePar   BYTE ")",0

regStrTbl   DWORD rNameEAX, rNameEBX, rNameECX, rNameEDX
rNameEAX    BYTE "EAX",0
rNameEBX    BYTE "EBX",0
rNameECX    BYTE "ECX",0
rNameEDX    BYTE "EDX",0

aluOpStrTbl DWORD aNameMOV, aNameADD, aNameSUB, aNameMUL, aNameCMP
aNameMOV    BYTE "MOV   ",0
aNameADD    BYTE "ADD   ",0
aNameSUB    BYTE "SUB   ",0
aNameMUL    BYTE "MUL   ",0
aNameCMP    BYTE "CMP   ",0
aNameINC    BYTE "INC   ",0
aNameDEC    BYTE "DEC   ",0
aNameXOR    BYTE "XOR   ",0
aNameXCHG   BYTE "XCHG  ",0

.code

;-----------------------------------------------------------------------------
SaveHistSlot PROC
; Snapshots CPU regs + HEAP + STACK into ring buffer before executing a step.
;-----------------------------------------------------------------------------
    pushad
    mov eax, histHead
    imul eax, HIST_SLOT_SZ
    lea edi, histBuf[eax]

    mov eax, vIP
    stosd
    mov eax, vSP
    stosd
    mov eax, vBP
    stosd
    mov eax, vRV
    stosd
    mov eax, heapNext
    stosd
    mov eax, stepCount
    stosd
    mov eax, privFlag
    stosd
    mov eax, vmResult
    stosd

    ; Copy HEAP
    mov esi, OFFSET vmMem
    add esi, heapBase
    mov ecx, REG_SIZE / 4
    cld
    rep movsd

    ; Copy STACK
    mov esi, OFFSET vmMem
    add esi, regBase[8]
    mov ecx, REG_SIZE / 4
    rep movsd

    mov eax, histHead
    inc eax
    cmp eax, HIST_MAX
    jb  @F
    xor eax, eax
@@: mov histHead, eax

    cmp histCount, HIST_MAX
    jae @F
    inc histCount
@@: popad
    ret
SaveHistSlot ENDP

;-----------------------------------------------------------------------------
RestoreHistSlot PROC
; Restores previous CPU regs + HEAP + STACK. Returns CF=1 if empty.
;-----------------------------------------------------------------------------
    pushad
    cmp histCount, 0
    jne @F
    popad
    stc
    ret
@@:
    mov eax, histHead
    dec eax
    jns @F
    mov eax, HIST_MAX - 1
@@: mov histHead, eax
    dec histCount

    imul eax, HIST_SLOT_SZ
    lea esi, histBuf[eax]
    cld
    lodsd
    mov vIP, eax
    lodsd
    mov vSP, eax
    lodsd
    mov vBP, eax
    lodsd
    mov vRV, eax
    lodsd
    mov heapNext, eax
    lodsd
    mov stepCount, eax
    lodsd
    mov privFlag, eax
    lodsd
    mov vmResult, eax

    ; Restore HEAP
    mov edi, OFFSET vmMem
    add edi, heapBase
    mov ecx, REG_SIZE / 4
    rep movsd

    ; Restore STACK
    mov edi, OFFSET vmMem
    add edi, regBase[8]
    mov ecx, REG_SIZE / 4
    rep movsd

    mov curIP, 0
    popad
    clc
    ret
RestoreHistSlot ENDP

;-----------------------------------------------------------------------------
PrintSignedDec PROC
; Input: EAX = signed 32-bit int. Prints decimal without leading '+'
;-----------------------------------------------------------------------------
    push eax
    test eax, eax
    jns psd_pos
    push eax
    mov al, '-'
    call WriteChar
    pop eax
    neg eax
psd_pos:
    call WriteDec
    pop eax
    ret
PrintSignedDec ENDP

;-----------------------------------------------------------------------------
Pop2VM PROC
; Pops b then a. Returns EAX = a, EBX = b (CF on fault).
;-----------------------------------------------------------------------------
    call VPop
    jc  p2v_f
    mov ebx, eax
    call VPop
p2v_f:
    ret
Pop2VM ENDP

;-----------------------------------------------------------------------------
StepVM PROC
; Executes ONE fetch-decode-execute cycle.
; Updates vmResult (RES_RUNNING on normal step, or fault/halt/watch).
;-----------------------------------------------------------------------------
    pushad
    cmp vmResult, RES_RUNNING
    je  svm_go
    cmp vmResult, RES_BREAK
    je  svm_resume
    cmp vmResult, RES_WATCH
    je  svm_resume
    jmp svm_done

svm_resume:
    mov vmResult, RES_RUNNING

svm_go:
    cmp stepCount, MAX_STEPS
    jb  @F
    mov vmResult, RES_LIMIT
    jmp svm_done
@@:
    ; Save previous register values so TUI highlights changed registers with '*'
    mov eax, vIP
    mov prevIP, eax
    mov eax, vSP
    mov prevSP, eax
    mov eax, vBP
    mov prevBP, eax
    mov eax, vRV
    mov prevRV, eax
    mov eax, vRegs[0]
    mov prevRegs[0], eax
    mov eax, vRegs[4]
    mov prevRegs[4], eax
    mov eax, vRegs[8]
    mov prevRegs[8], eax
    mov eax, vRegs[12]
    mov prevRegs[12], eax

    call SaveHistSlot
    inc stepCount

    ; ---------- FETCH (check execute permission on IP) ----------
    mov eax, vIP
    mov curIP, eax
    mov ecx, 1
    mov edx, PERM_X
    call CheckAccess
    jc  svm_done
    movzx eax, BYTE PTR vmMem[eax]
    mov curOp, eax

    ; ---------- DECODE ----------
    cmp eax, NUM_OPS
    jb  @F
    mov eax, vIP
    mov faultAddr, eax
    mov vmResult, RES_BADOP
    jmp svm_done
@@:
    mov curArg, 0
    inc vIP
    movzx ebx, opArity[eax]
    cmp ebx, 0
    je  svm_exec

    mov eax, vIP
    mov ecx, 4
    mov edx, PERM_X
    call CheckAccess
    jc  svm_done
    mov eax, DWORD PTR vmMem[eax]
    mov curArg, eax
    add vIP, 4

svm_exec:
    mov eax, curOp
    mov ebx, curArg
    jmp opHandler[eax*4]

;------------------- Opcode Handlers (Part 3 / Part 5) -----------------------

h_NOP::
    jmp step_ok

h_HALT::
    mov eax, curIP
    mov vIP, eax
    mov vmResult, RES_HALT
    jmp svm_done

h_PUSH::
    mov eax, ebx
    call VPush
    jc  svm_done
    jmp step_ok

h_POP::
    call VPop
    jc  svm_done
    jmp step_ok

h_DUP::
    call VPop
    jc  svm_done
    call VPush
    jc  svm_done
    call VPush
    jc  svm_done
    jmp step_ok

h_SWAP::
    call VPop
    jc  svm_done
    mov ebx, eax
    call VPop
    jc  svm_done
    mov ecx, eax
    mov eax, ebx
    call VPush
    jc  svm_done
    mov eax, ecx
    call VPush
    jc  svm_done
    jmp step_ok

h_ADD::
    call Pop2VM
    jc  svm_done
    add eax, ebx
    jmp push_alu
h_SUB::
    call Pop2VM
    jc  svm_done
    sub eax, ebx
    jmp push_alu
h_MUL::
    call Pop2VM
    jc  svm_done
    imul eax, ebx
    jmp push_alu
h_DIV::
    call Pop2VM
    jc  svm_done
    cmp ebx, 0
    jne @F
    xor eax, eax
    jmp push_alu
@@: cdq
    idiv ebx
    jmp push_alu
h_NEG::
    call VPop
    jc  svm_done
    neg eax
    jmp push_alu
h_EQ::
    call Pop2VM
    jc  svm_done
    cmp eax, ebx
    mov eax, 0
    sete al
    jmp push_alu
h_NE::
    call Pop2VM
    jc  svm_done
    cmp eax, ebx
    mov eax, 0
    setne al
    jmp push_alu
h_LT::
    call Pop2VM
    jc  svm_done
    cmp eax, ebx
    mov eax, 0
    setl al
    jmp push_alu
h_GT::
    call Pop2VM
    jc  svm_done
    cmp eax, ebx
    mov eax, 0
    setg al
    jmp push_alu
h_LE::
    call Pop2VM
    jc  svm_done
    cmp eax, ebx
    mov eax, 0
    setle al
    jmp push_alu
h_GE::
    call Pop2VM
    jc  svm_done
    cmp eax, ebx
    mov eax, 0
    setge al
push_alu:
    ; Update virtual ALU flags (ZF, SF)
    mov vZF, 0
    mov vSF, 0
    test eax, eax
    jnz @F
    mov vZF, 1
@@: js  @F
    jmp pa_do_push
@@: mov vSF, 1
pa_do_push:
    call VPush
    jc  svm_done
    jmp step_ok

h_JMP::
    mov eax, codeBase
    add eax, ebx
    mov vIP, eax
    jmp step_ok

h_JZ::
    call VPop
    jc  svm_done
    cmp eax, 0
    jne step_ok
    jmp h_JMP

h_JNZ::
    call VPop
    jc  svm_done
    cmp eax, 0
    je  step_ok
    jmp h_JMP

h_CALL::
    mov eax, vIP
    call VPush
    jc  svm_done
    jmp h_JMP

h_CALLI::
    call VPop
    jc  svm_done
    mov ecx, eax                    ; target absolute address
    mov eax, vIP
    call VPush
    jc  svm_done
    mov vIP, ecx
    jmp step_ok

h_RET::
    call VPop
    jc  svm_done
    mov vIP, eax
    jmp step_ok

h_LOAD::
    call VPop
    jc  svm_done
    call MemRead32
    jc  svm_done
    jmp push_alu

h_STORE::
    call VPop                       ; addr
    jc  svm_done
    mov ecx, eax
    call VPop                       ; val
    jc  svm_done
    mov ebx, eax
    mov eax, ecx
    call MemWrite32
    jc  svm_done
    jmp step_ok

h_LOADB::
    call VPop
    jc  svm_done
    call MemRead8
    jc  svm_done
    jmp push_alu

h_STOREB::
    call VPop                       ; addr
    jc  svm_done
    mov ecx, eax
    call VPop                       ; val
    jc  svm_done
    mov ebx, eax
    mov eax, ecx
    call MemWrite8
    jc  svm_done
    jmp step_ok

h_ENTER::
    mov eax, vBP
    call VPush
    jc  svm_done
    mov eax, vSP
    mov vBP, eax
    cmp canaryOn, 1
    jne @F
    mov eax, canaryVal
    call VPush
    jc  svm_done
@@: sub vSP, ebx
    jmp step_ok

h_LEAVE::
    cmp canaryOn, 1
    jne lv_do
    mov eax, vBP
    sub eax, 4
    call MemRead32
    jc  svm_done
    cmp eax, canaryVal
    je  lv_do
    mov eax, vBP
    mov faultAddr, eax
    mov vmResult, RES_CANARY
    jmp svm_done
lv_do:
    mov eax, vBP
    mov vSP, eax
    call VPop
    jc  svm_done
    mov vBP, eax
    jmp step_ok

h_LEABP::
    mov eax, vBP
    add eax, ebx
    cmp ebx, 0
    jge @F
    cmp canaryOn, 1
    jne @F
    sub eax, 4
@@: jmp push_alu

h_ADDR::
    mov eax, codeBase
    add eax, ebx
    jmp push_alu

h_MALLOC::
    call VPop
    jc  svm_done
    call VMHeapAlloc
    jc  svm_done
    jmp push_alu

h_FREE::
    call VPop
    jc  svm_done
    call VMHeapFree
    jc  svm_done
    jmp step_ok

h_GETS::
    call VPop
    jc  svm_done
    mov edi, eax                    ; dst virtual addr
    mov diffDstAddr, eax

    ; Resolve destination bound & label for diff / bounds protection
    call ResolveBufferBound         ; EAX = maxBytes, EDX = label ptr
    mov diffBufBound, eax
    ; Copy label into diffTargetLabel
    push esi
    push edi
    mov esi, edx
    mov edi, OFFSET diffTargetLabel
    mov ecx, 31
@@: lodsb
    stosb
    test al, al
    jz  @F
    loop @B
    mov BYTE PTR [edi], 0
@@: pop edi
    pop esi

    ; Snapshot HEAP + STACK before copy
    push esi
    push edi
    mov esi, OFFSET vmMem
    add esi, heapBase
    mov edi, OFFSET preHeap
    mov ecx, REG_SIZE / 4
    cld
    rep movsd
    mov esi, OFFSET vmMem
    add esi, regBase[8]
    mov edi, OFFSET preStack
    mov ecx, REG_SIZE / 4
    rep movsd
    pop edi
    pop esi

    ; Check bounds if boundsOn == 1
    cmp boundsOn, 1
    jne gs_copy_start
    mov eax, inLen
    inc eax                         ; include NUL terminator
    cmp eax, diffBufBound
    jbe gs_copy_start
    mov faultAddr, edi
    mov vmResult, RES_BOUNDS
    jmp svm_done

gs_copy_start:
    mov esi, OFFSET inBuf
    mov ecx, inLen
    jecxz gs_term
gs_cloop:
    mov bl, [esi]
    mov eax, edi
    call MemWrite8
    jc  svm_done
    inc esi
    inc edi
    loop gs_cloop
gs_term:
    mov bl, 0
    mov eax, edi
    call MemWrite8
    jc  svm_done

    ; Snapshot HEAP + STACK after copy for Corruption Diff
    push esi
    push edi
    mov esi, OFFSET vmMem
    add esi, heapBase
    mov edi, OFFSET postHeap
    mov ecx, REG_SIZE / 4
    cld
    rep movsd
    mov esi, OFFSET vmMem
    add esi, regBase[8]
    mov edi, OFFSET postStack
    mov ecx, REG_SIZE / 4
    rep movsd
    pop edi
    pop esi
    mov eax, inLen
    mov diffBytesCopied, eax
    mov diffValid, 1

    cmp quietOn, 1
    je  step_ok
    mov eax, cyan + (black * 16)
    call SetTextColor
    mov edx, OFFSET sGetsMark1
    call VMOutStr
    mov eax, inLen
    call VMOutDec
    mov edx, OFFSET sGetsMark2
    call VMOutStr
    mov edx, OFFSET diffTargetLabel
    call VMOutStr
    mov edx, OFFSET sGetsMark3
    call VMOutStr
    mov eax, diffDstAddr
    call VMOutHex4
    mov edx, OFFSET sGetsMark4
    call VMOutStr
    mov eax, white + (black * 16)
    call SetTextColor
    jmp step_ok

h_PUTS::
    call VPop
    jc  svm_done
    mov esi, eax
hp_loop:
    mov eax, esi
    call MemRead8
    jc  svm_done
    cmp al, 0
    je  hp_nl
    cmp quietOn, 1
    je  hp_next
    cmp al, 0Ah
    je  hp_put
    cmp al, 0Dh
    je  hp_put
    cmp al, 20h
    jb  hp_dot
    cmp al, 7Eh
    jbe hp_put
hp_dot:
    mov al, '.'
hp_put:
    call VMOutChar
hp_next:
    inc esi
    jmp hp_loop
hp_nl:
    cmp quietOn, 1
    je  step_ok
    call VMOutCrlf
    jmp step_ok

h_PRINTF::
    ; EBX = totalArgs (1..8)
    cmp ebx, 1
    jb  step_ok
    cmp ebx, 10
    jbe @F
    mov ebx, 10
@@: mov pfTotal, ebx
    mov ecx, ebx
pf_pop:
    call VPop
    jc  svm_done
    mov edx, ecx
    dec edx
    mov pfVals[edx*4], eax
    loop pf_pop

    mov pfArgIdx, 1
    mov esi, pfVals[0]              ; format string addr
pf_loop:
    mov eax, esi
    call MemRead8
    jc  svm_done
    cmp al, 0
    je  step_ok
    cmp al, '%'
    je  pf_spec
    cmp quietOn, 1
    je  pf_next1
    cmp al, 0Ah
    jne @F
    call VMOutCrlf
    jmp pf_next1
@@: call VMOutChar
pf_next1:
    inc esi
    jmp pf_loop

pf_spec:
    inc esi
    mov eax, esi
    call MemRead8
    jc  svm_done
    cmp al, 0
    je  step_ok
    cmp al, '%'
    jne pf_not_pct
    cmp quietOn, 1
    je  pf_next1
    call VMOutChar
    jmp pf_next1
pf_not_pct:
    mov edx, pfArgIdx
    cmp edx, pfTotal
    jae pf_next1
    mov ecx, pfVals[edx*4]
    inc pfArgIdx
    cmp al, 'd'
    jne pf_chk_x
    cmp quietOn, 1
    je  pf_next1
    mov eax, ecx
    call VMOutSignedDec
    jmp pf_next1
pf_chk_x:
    cmp al, 'x'
    je  pf_do_x
    cmp al, 'p'
    jne pf_chk_c
pf_do_x:
    cmp quietOn, 1
    je  pf_next1
    mov eax, ecx
    call VMOutHex
    jmp pf_next1
pf_chk_c:
    cmp al, 'c'
    jne pf_chk_s
    cmp quietOn, 1
    je  pf_next1
    mov al, cl
    call VMOutChar
    jmp pf_next1
pf_chk_s:
    cmp al, 's'
    jne pf_next1
    push esi
    mov esi, ecx
pfs_loop:
    mov eax, esi
    call MemRead8
    jc  pfs_fault
    cmp al, 0
    je  pfs_done
    cmp quietOn, 1
    je  pfs_next
    cmp al, 20h
    jb  pfs_dot
    cmp al, 7Eh
    jbe pfs_put
pfs_dot:
    mov al, '.'
pfs_put:
    call VMOutChar
pfs_next:
    inc esi
    jmp pfs_loop
pfs_done:
    pop esi
    jmp pf_next1
pfs_fault:
    pop esi
    jmp svm_done

h_PRIV::
    mov privFlag, 1
    cmp quietOn, 1
    je  step_ok
    mov eax, yellow + (red * 16)
    call SetTextColor
    mov edx, OFFSET sPrivBanner
    call VMOutStr
    mov eax, white + (black * 16)
    call SetTextColor
    jmp step_ok

h_SETRV::
    call VPop
    jc  svm_done
    mov vRV, eax
    jmp step_ok

h_GETRV::
    mov eax, vRV
    jmp push_alu

h_POPN::
    test ebx, ebx
    jz  step_ok
pn_loop:
    call VPop
    jc  svm_done
    dec ebx
    jnz pn_loop
    jmp step_ok

h_MOV_EAX::
    mov vRegs[0], ebx
    jmp step_ok
h_MOV_EBX::
    mov vRegs[4], ebx
    jmp step_ok
h_MOV_ECX::
    mov vRegs[8], ebx
    jmp step_ok
h_MOV_EDX::
    mov vRegs[12], ebx
    jmp step_ok

h_PUSHR::
    and ebx, 3
    mov eax, vRegs[ebx*4]
    call VPush
    jc  svm_done
    jmp step_ok

h_POPR::
    and ebx, 3
    call VPop
    jc  svm_done
    mov vRegs[ebx*4], eax
    jmp step_ok

h_ALU_RR::
    ; EBX = (aluOp<<16) | (dstReg<<8) | srcReg
    mov ecx, ebx
    and ecx, 3                      ; srcReg
    mov edx, ebx
    shr edx, 8
    and edx, 3                      ; dstReg
    shr ebx, 16                     ; aluOp: 0=MOV, 1=ADD, 2=SUB, 3=MUL, 4=CMP
    mov eax, vRegs[edx*4]
    mov esi, vRegs[ecx*4]
    cmp ebx, 0
    jne @F
    mov vRegs[edx*4], esi
    jmp step_ok
@@: cmp ebx, 1
    jne @F
    add eax, esi
    mov vRegs[edx*4], eax
    jmp alurr_flags
@@: cmp ebx, 2
    jne @F
    sub eax, esi
    mov vRegs[edx*4], eax
    jmp alurr_flags
@@: cmp ebx, 3
    jne @F
    imul eax, esi
    mov vRegs[edx*4], eax
    jmp alurr_flags
@@: sub eax, esi                    ; CMP: compute flags without storing
alurr_flags:
    mov vZF, 0
    mov vSF, 0
    test eax, eax
    jnz @F
    mov vZF, 1
@@: jns step_ok
    mov vSF, 1
    jmp step_ok

h_PRINT::
    call VPop
    jc  svm_done
    cmp quietOn, 1
    je  step_ok
    call VMOutSignedDec
    call VMOutCrlf
    jmp step_ok

h_ADDI_EAX::
    add vRegs[0], ebx
    mov eax, vRegs[0]
    jmp alurr_flags
h_ADDI_EBX::
    add vRegs[4], ebx
    mov eax, vRegs[4]
    jmp alurr_flags
h_ADDI_ECX::
    add vRegs[8], ebx
    mov eax, vRegs[8]
    jmp alurr_flags
h_ADDI_EDX::
    add vRegs[12], ebx
    mov eax, vRegs[12]
    jmp alurr_flags

h_SUBI_EAX::
    sub vRegs[0], ebx
    mov eax, vRegs[0]
    jmp alurr_flags
h_SUBI_EBX::
    sub vRegs[4], ebx
    mov eax, vRegs[4]
    jmp alurr_flags
h_SUBI_ECX::
    sub vRegs[8], ebx
    mov eax, vRegs[8]
    jmp alurr_flags
h_SUBI_EDX::
    sub vRegs[12], ebx
    mov eax, vRegs[12]
    jmp alurr_flags

h_MULI_EAX::
    mov eax, vRegs[0]
    imul eax, ebx
    mov vRegs[0], eax
    jmp alurr_flags
h_MULI_EBX::
    mov eax, vRegs[4]
    imul eax, ebx
    mov vRegs[4], eax
    jmp alurr_flags
h_MULI_ECX::
    mov eax, vRegs[8]
    imul eax, ebx
    mov vRegs[8], eax
    jmp alurr_flags
h_MULI_EDX::
    mov eax, vRegs[12]
    imul eax, ebx
    mov vRegs[12], eax
    jmp alurr_flags

h_CMPI_EAX::
    mov eax, vRegs[0]
    sub eax, ebx
    jmp alurr_flags
h_CMPI_EBX::
    mov eax, vRegs[4]
    sub eax, ebx
    jmp alurr_flags
h_CMPI_ECX::
    mov eax, vRegs[8]
    sub eax, ebx
    jmp alurr_flags
h_CMPI_EDX::
    mov eax, vRegs[12]
    sub eax, ebx
    jmp alurr_flags

h_INC_R::
    and ebx, 3
    inc vRegs[ebx*4]
    mov eax, vRegs[ebx*4]
    jmp alurr_flags

h_DEC_R::
    and ebx, 3
    dec vRegs[ebx*4]
    mov eax, vRegs[ebx*4]
    jmp alurr_flags

h_XOR_RR::
    mov ecx, ebx
    and ecx, 3
    mov edx, ebx
    shr edx, 8
    and edx, 3
    mov eax, vRegs[edx*4]
    xor eax, vRegs[ecx*4]
    mov vRegs[edx*4], eax
    jmp alurr_flags

h_XCHG_RR::
    mov ecx, ebx
    and ecx, 3
    mov edx, ebx
    shr edx, 8
    and edx, 3
    mov eax, vRegs[edx*4]
    mov esi, vRegs[ecx*4]
    mov vRegs[edx*4], esi
    mov vRegs[ecx*4], eax
    jmp step_ok

step_ok:
    ; Check Watchpoint after completing instruction
    cmp watchActive, 1
    jne svm_done
    mov eax, watchAddr
    cmp eax, MEM_SIZE - 4
    ja  svm_done
    mov eax, DWORD PTR vmMem[eax]
    cmp eax, watchLastVal
    je  svm_done
    mov watchLastVal, eax
    mov eax, watchAddr
    mov watchHitAddr, eax
    mov vmResult, RES_WATCH

svm_done:
    popad
    ret
StepVM ENDP

;-----------------------------------------------------------------------------
InstructionByteLen PROC
; Input : EAX = virtual address
; Output: EAX = 1 or 5 (instruction size in bytes)
;-----------------------------------------------------------------------------
    push ebx
    cmp eax, MEM_SIZE
    jae ibl_1
    movzx ebx, BYTE PTR vmMem[eax]
    cmp ebx, NUM_OPS
    jae ibl_1
    movzx eax, opArity[ebx]
    cmp eax, 0
    je  ibl_1
    mov eax, 5
    pop ebx
    ret
ibl_1:
    mov eax, 1
    pop ebx
    ret
InstructionByteLen ENDP

;-----------------------------------------------------------------------------
DisasmInstr PROC
; Input : EAX = virtual address of instruction
; Prints: color-coded "<mnemonic> <operands>" (does not print newline)
; Output: EAX = next instruction address
;-----------------------------------------------------------------------------
    push ebx
    push ecx
    push edx
    push esi
    mov ecx, eax
    cmp ecx, MEM_SIZE
    jae di_bad
    movzx ebx, BYTE PTR vmMem[ecx]
    cmp ebx, NUM_OPS
    jae di_bad

    ; Check register-formatted opcodes (28h..43h)
    cmp ebx, OP_MOV_EAX
    jb  di_std
    cmp ebx, OP_PRINT
    je  di_std

    mov esi, DWORD PTR vmMem[ecx+1] ; imm32 / packed reg arg
    mov eax, lightMagenta + (black * 16)
    call SetTextColor

    ; 28h..2Bh : MOV reg, imm
    cmp ebx, OP_MOV_EDX
    ja  di_chk_pushr
    mov edx, OFFSET aNameMOV
    call WriteString
    mov eax, ebx
    sub eax, OP_MOV_EAX
    jmp di_reg_imm

di_chk_pushr:
    cmp ebx, OP_PUSHR
    jne di_chk_popr
    mov edx, OFFSET n01             ; "PUSH  "
    call WriteString
    mov eax, esi
    and eax, 3
    jmp di_one_reg

di_chk_popr:
    cmp ebx, OP_POPR
    jne di_chk_alurr
    mov edx, OFFSET n02             ; "POP   "
    call WriteString
    mov eax, esi
    and eax, 3
    jmp di_one_reg

di_chk_alurr:
    cmp ebx, OP_ALU_RR
    jne di_chk_addi
    mov eax, esi
    shr eax, 16
    cmp eax, 4
    jbe @F
    xor eax, eax
@@: mov edx, aluOpStrTbl[eax*4]
    call WriteString
    jmp di_two_regs

di_chk_addi:
    cmp ebx, OP_ADDI_EDX
    ja  di_chk_subi
    mov edx, OFFSET aNameADD
    call WriteString
    mov eax, ebx
    sub eax, OP_ADDI_EAX
    jmp di_reg_imm

di_chk_subi:
    cmp ebx, OP_SUBI_EDX
    ja  di_chk_muli
    mov edx, OFFSET aNameSUB
    call WriteString
    mov eax, ebx
    sub eax, OP_SUBI_EAX
    jmp di_reg_imm

di_chk_muli:
    cmp ebx, OP_MULI_EDX
    ja  di_chk_cmpi
    mov edx, OFFSET aNameMUL
    call WriteString
    mov eax, ebx
    sub eax, OP_MULI_EAX
    jmp di_reg_imm

di_chk_cmpi:
    cmp ebx, OP_CMPI_EDX
    ja  di_chk_incr
    mov edx, OFFSET aNameCMP
    call WriteString
    mov eax, ebx
    sub eax, OP_CMPI_EAX
    jmp di_reg_imm

di_chk_incr:
    cmp ebx, OP_INC_R
    jne di_chk_decr
    mov edx, OFFSET aNameINC
    call WriteString
    mov eax, esi
    and eax, 3
    jmp di_one_reg

di_chk_decr:
    cmp ebx, OP_DEC_R
    jne di_chk_xor
    mov edx, OFFSET aNameDEC
    call WriteString
    mov eax, esi
    and eax, 3
    jmp di_one_reg

di_chk_xor:
    cmp ebx, OP_XOR_RR
    jne di_chk_xchg
    mov edx, OFFSET aNameXOR
    call WriteString
    jmp di_two_regs

di_chk_xchg:
    mov edx, OFFSET aNameXCHG
    call WriteString

di_two_regs:
    mov eax, lightCyan + (black * 16)
    call SetTextColor
    mov eax, esi
    shr eax, 8
    and eax, 3
    mov edx, regStrTbl[eax*4]
    call WriteString
    mov eax, white + (black * 16)
    call SetTextColor
    mov edx, OFFSET sCommaSpc
    call WriteString
    mov eax, lightCyan + (black * 16)
    call SetTextColor
    mov eax, esi
    and eax, 3
    mov edx, regStrTbl[eax*4]
    call WriteString
    mov eax, white + (black * 16)
    call SetTextColor
    jmp di_ret5

di_one_reg:
    push eax
    mov eax, lightCyan + (black * 16)
    call SetTextColor
    pop eax
    mov edx, regStrTbl[eax*4]
    call WriteString
    mov eax, white + (black * 16)
    call SetTextColor
    jmp di_ret5

di_reg_imm:
    push eax
    mov eax, lightCyan + (black * 16)
    call SetTextColor
    pop eax
    and eax, 3
    mov edx, regStrTbl[eax*4]
    call WriteString
    mov eax, white + (black * 16)
    call SetTextColor
    mov edx, OFFSET sCommaSpc
    call WriteString
    mov eax, yellow + (black * 16)
    call SetTextColor
    mov eax, esi
    call PrintSignedDec
    mov edx, OFFSET sOpenPar
    call WriteString
    mov edx, OFFSET sDisHexPre
    call WriteString
    mov eax, esi
    call WriteHex
    mov edx, OFFSET sClosePar
    call WriteString
    mov eax, white + (black * 16)
    call SetTextColor
    jmp di_ret5

di_std:
    mov eax, lightMagenta + (black * 16)
    call SetTextColor
    mov edx, opName[ebx*4]
    call WriteString
    mov eax, white + (black * 16)
    call SetTextColor
    movzx eax, opArity[ebx]
    cmp eax, 0
    je  di_noarg
    mov al, ' '
    call WriteChar
    mov eax, yellow + (black * 16)
    call SetTextColor
    mov edx, OFFSET sDisHexPre
    call WriteString
    mov eax, ecx
    inc eax
    cmp eax, MEM_SIZE - 4
    ja  di_ret5_col
    mov eax, DWORD PTR vmMem[eax]
    call WriteHex
di_ret5_col:
    mov eax, white + (black * 16)
    call SetTextColor
di_ret5:
    mov eax, ecx
    add eax, 5
    pop esi
    pop edx
    pop ecx
    pop ebx
    ret
di_noarg:
    mov eax, ecx
    inc eax
    pop esi
    pop edx
    pop ecx
    pop ebx
    ret
di_bad:
    mov eax, lightRed + (black * 16)
    call SetTextColor
    mov edx, OFFSET sDisUnkOp
    call WriteString
    movzx eax, BYTE PTR vmMem[ecx]
    call WriteHex2
    mov eax, white + (black * 16)
    call SetTextColor
    mov eax, ecx
    inc eax
    pop esi
    pop edx
    pop ecx
    pop ebx
    ret
DisasmInstr ENDP

;-----------------------------------------------------------------------------
WriteHex2 PROC
; Prints low 8 bits of AL as 2 hex digits.
;-----------------------------------------------------------------------------
    push eax
    push ebx
    push ecx
    mov bl, al
    shr al, 4
    and al, 0Fh
    cmp al, 10
    jb  @F
    add al, 'A' - 10
    jmp wh2_1
@@: add al, '0'
wh2_1:
    call WriteChar
    mov al, bl
    and al, 0Fh
    cmp al, 10
    jb  @F
    add al, 'A' - 10
    jmp wh2_2
@@: add al, '0'
wh2_2:
    call WriteChar
    pop ecx
    pop ebx
    pop eax
    ret
WriteHex2 ENDP

;-----------------------------------------------------------------------------
WriteHex4 PROC
; Prints low 16 bits of EAX as 4 hex digits.
;-----------------------------------------------------------------------------
    push eax
    shr eax, 8
    call WriteHex2
    pop eax
    call WriteHex2
    ret
WriteHex4 ENDP
