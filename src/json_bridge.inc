;=============================================================================
;  PWNWARE-ASM  |  src/api_json.inc
;  Machine-Readable JSON Pipe Server (--api) for Web / Desktop Frontends
;  Uses pure Win32 GetStdHandle / ReadFile / WriteFile so the real Irvine32
;  build works seamlessly over stdin/stdout pipes without console handles.
;=============================================================================

API_OUT_MAX     = 4096
API_JSON_MAX    = 32768

.data
apiFlagStr      BYTE "--api",0
hApiIn          DWORD 0
hApiOut         DWORD 0
apiTmpN         DWORD 0
apiCh           BYTE 0
apiOutLen       DWORD 0
apiErrFlag      DWORD 0
apiJsonLen      DWORD 0

jCmdLoad        BYTE "LOAD",0
jCmdStep        BYTE "STEP",0
jCmdNext        BYTE "NEXT",0
jCmdCont        BYTE "CONT",0
jCmdBack        BYTE "BACK",0
jCmdRestart     BYTE "RESTART",0
jCmdSet         BYTE "SET",0
jCmdVec         BYTE "VEC",0
jCmdInput       BYTE "INPUT",0
jCmdBpAdd       BYTE "BP_ADD",0
jCmdBpDel       BYTE "BP_DEL",0
jCmdBpClr       BYTE "BP_CLEAR",0
jCmdWatch       BYTE "WATCH",0
jCmdState       BYTE "STATE",0
jCmdMatrix      BYTE "MATRIX",0
jCmdVmInit      BYTE "VM_INIT",0
jCmdVmExec      BYTE "VM_EXEC",0
jEvVulndb       BYTE "RE2",0
jCmdQuit        BYTE "QUIT",0

jTrue           BYTE "true",0
jFalse          BYTE "false",0
jHexDigits      BYTE "0123456789ABCDEF",0
jStackLabel     BYTE "STACK",0
jCodeLabel      BYTE "CODE",0
jHeapLabel      BYTE "HEAP",0
jNoneLabel      BYTE "NONE",0
jAllocStr       BYTE "ALLOCATED",0
jFreedStr       BYTE "FREED",0
jCorrStr        BYTE "CORRUPTED",0
jCanLbl         BYTE "stack canary",0
jBpLbl          BYTE "saved BP",0
jRetLbl         BYTE "ret addr",0

jErrBadCmd      BYTE "Unknown API command",0
jErrLoadFail    BYTE "Failed to load or compile C/C++ target",0
jPrivLine       BYTE "  >>> [PRIV] privileged operation executed (target reached) <<<",0Ah,0

.data?
apiOutBuf       BYTE API_OUT_MAX DUP(?)
apiErrBuf       BYTE 256 DUP(?)
apiJsonBuf      BYTE API_JSON_MAX DUP(?)
apiLineBuf      BYTE 512 DUP(?)
apiTok1         BYTE 64 DUP(?)
apiTok2         BYTE 64 DUP(?)
apiTok3         BYTE 256 DUP(?)

.code

;-----------------------------------------------------------------------------
CheckApiCommandLine PROC
; Scans Win32 GetCommandLineA for "--api". Sets apiMode=1 if found.
;-----------------------------------------------------------------------------
    pushad
    INVOKE GetCommandLine
    mov esi, eax
cac_scan:
    mov al, [esi]
    test al, al
    jz  cac_done
    cmp al, '-'
    jne cac_next
    ; compare 5 chars "--api"
    cmp BYTE PTR [esi+1], '-'
    jne cac_next
    cmp BYTE PTR [esi+2], 'a'
    jne cac_next
    cmp BYTE PTR [esi+3], 'p'
    jne cac_next
    cmp BYTE PTR [esi+4], 'i'
    jne cac_next
    mov al, [esi+5]
    cmp al, 0
    je  cac_yes
    cmp al, ' '
    je  cac_yes
    cmp al, 9
    je  cac_yes
cac_next:
    inc esi
    jmp cac_scan
cac_yes:
    mov apiMode, 1
    INVOKE GetStdHandle, -10
    mov hApiIn, eax
    INVOKE GetStdHandle, -11
    mov hApiOut, eax
cac_done:
    popad
    ret
CheckApiCommandLine ENDP

;-----------------------------------------------------------------------------
; VM Output Capture & Dual-Mode Helpers
;-----------------------------------------------------------------------------
ApiOutClear PROC
    mov apiOutLen, 0
    mov apiOutBuf[0], 0
    mov apiErrFlag, 0
    mov apiErrBuf[0], 0
    ret
ApiOutClear ENDP

ApiAppendChar PROC USES ebx
; Input: AL = char
;-----------------------------------------------------------------------------
    mov ebx, apiOutLen
    cmp ebx, API_OUT_MAX - 2
    jae aac_done
    mov apiOutBuf[ebx], al
    inc ebx
    mov apiOutLen, ebx
    mov apiOutBuf[ebx], 0
aac_done:
    ret
ApiAppendChar ENDP

ApiAppendStr PROC USES eax esi
; Input: ESI = NUL-terminated string
;-----------------------------------------------------------------------------
aas_loop:
    lodsb
    test al, al
    jz  aas_done
    call ApiAppendChar
    jmp aas_loop
aas_done:
    ret
ApiAppendStr ENDP

VMOutChar PROC
; Sends AL either to apiOutBuf (when apiMode==1) or Irvine32 WriteChar.
;-----------------------------------------------------------------------------
    cmp apiMode, 1
    jne @F
    call ApiAppendChar
    ret
@@: call WriteChar
    ret
VMOutChar ENDP

VMOutCrlf PROC USES eax
    cmp apiMode, 1
    jne @F
    mov al, 0Ah
    call ApiAppendChar
    ret
@@: call Crlf
    ret
VMOutCrlf ENDP

VMOutStr PROC USES eax esi
; Sends EDX NUL-terminated string either to apiOutBuf or Irvine32 WriteString.
;-----------------------------------------------------------------------------
    cmp apiMode, 1
    jne @F
    mov esi, edx
    call ApiAppendStr
    ret
@@: call WriteString
    ret
VMOutStr ENDP

VMOutSignedDec PROC USES eax ebx ecx edx
    cmp apiMode, 1
    jne @F
    test eax, eax
    jns vm_psd_pos
    push eax
    mov al, '-'
    call ApiAppendChar
    pop eax
    neg eax
vm_psd_pos:
    call VMOutDec
    ret
@@: call PrintSignedDec
    ret
VMOutSignedDec ENDP

VMOutDec PROC USES eax ebx ecx edx
    cmp apiMode, 1
    jne @F
    ; format unsigned EAX into apiOutBuf
    sub esp, 16
    mov ecx, esp
    add ecx, 15
    mov BYTE PTR [ecx], 0
    mov ebx, 10
vod_loop:
    xor edx, edx
    div ebx
    add dl, '0'
    dec ecx
    mov [ecx], dl
    test eax, eax
    jnz vod_loop
    mov edx, ecx
    call VMOutStr
    add esp, 16
    ret
@@: call WriteDec
    ret
VMOutDec ENDP

VMOutHex PROC USES eax ebx ecx edx
    cmp apiMode, 1
    jne @F
    mov ecx, 8
    mov edx, eax
voh_loop:
    rol edx, 4
    mov ebx, edx
    and ebx, 0Fh
    mov al, jHexDigits[ebx]
    call ApiAppendChar
    loop voh_loop
    ret
@@: call WriteHex
    ret
VMOutHex ENDP

VMOutHex4 PROC USES eax ebx ecx edx
    cmp apiMode, 1
    jne @F
    mov ecx, 4
    mov edx, eax
    shl edx, 16
voh4_loop:
    rol edx, 4
    mov ebx, edx
    and ebx, 0Fh
    mov al, jHexDigits[ebx]
    call ApiAppendChar
    loop voh4_loop
    ret
@@: call WriteHex4
    ret
VMOutHex4 ENDP

;-----------------------------------------------------------------------------
; JSON Buffer Builders
;-----------------------------------------------------------------------------
JReset PROC
    mov apiJsonLen, 0
    mov apiJsonBuf[0], 0
    ret
JReset ENDP

JCh PROC USES ebx
; Appends AL to apiJsonBuf
;-----------------------------------------------------------------------------
    mov ebx, apiJsonLen
    cmp ebx, API_JSON_MAX - 4
    jae jc_done
    mov apiJsonBuf[ebx], al
    inc ebx
    mov apiJsonLen, ebx
    mov apiJsonBuf[ebx], 0
jc_done:
    ret
JCh ENDP

JRaw PROC USES eax esi
; Appends NUL-terminated string ESI literally to apiJsonBuf
;-----------------------------------------------------------------------------
jr_loop:
    lodsb
    test al, al
    jz  jr_done
    call JCh
    jmp jr_loop
jr_done:
    ret
JRaw ENDP

JLit MACRO txt
    LOCAL lbl
    .data
    lbl BYTE txt,0
    .code
    push esi
    mov esi, OFFSET lbl
    call JRaw
    pop esi
ENDM

JStr PROC USES eax ebx ecx esi
; Appends ESI as JSON-escaped quoted string "..."
;-----------------------------------------------------------------------------
    mov al, '"'
    call JCh
js_loop:
    lodsb
    test al, al
    jz  js_end
    cmp al, '"'
    je  js_esc_q
    cmp al, '\'
    je  js_esc_b
    cmp al, 0Ah
    je  js_esc_n
    cmp al, 0Dh
    je  js_loop
    cmp al, 09h
    je  js_esc_t
    cmp al, 20h
    jb  js_dot
    cmp al, 7Eh
    ja  js_dot
    call JCh
    jmp js_loop
js_dot:
    mov al, '.'
    call JCh
    jmp js_loop
js_esc_q:
    mov al, '\'
    call JCh
    mov al, '"'
    call JCh
    jmp js_loop
js_esc_b:
    mov al, '\'
    call JCh
    mov al, '\'
    call JCh
    jmp js_loop
js_esc_n:
    mov al, '\'
    call JCh
    mov al, 'n'
    call JCh
    jmp js_loop
js_esc_t:
    mov al, '\'
    call JCh
    mov al, 't'
    call JCh
    jmp js_loop
js_end:
    mov al, '"'
    call JCh
    ret
JStr ENDP

JDec PROC USES eax ebx ecx edx esi
; Appends unsigned EAX in decimal
;-----------------------------------------------------------------------------
    sub esp, 16
    mov esi, esp
    add esi, 15
    mov BYTE PTR [esi], 0
    mov ebx, 10
jd_loop:
    xor edx, edx
    div ebx
    add dl, '0'
    dec esi
    mov [esi], dl
    test eax, eax
    jnz jd_loop
    call JRaw
    add esp, 16
    ret
JDec ENDP

JSignedDec PROC USES eax
    test eax, eax
    jns @F
    push eax
    mov al, '-'
    call JCh
    pop eax
    neg eax
@@: call JDec
    ret
JSignedDec ENDP

JHex4Str PROC USES eax ebx ecx edx
; Appends "0xXXXX"
;-----------------------------------------------------------------------------
    push eax
    mov al, '"'
    call JCh
    mov al, '0'
    call JCh
    mov al, 'x'
    call JCh
    pop edx
    shl edx, 16
    mov ecx, 4
jh4_loop:
    rol edx, 4
    mov ebx, edx
    and ebx, 0Fh
    mov al, jHexDigits[ebx]
    call JCh
    loop jh4_loop
    mov al, '"'
    call JCh
    ret
JHex4Str ENDP

JHex8Str PROC USES eax ebx ecx edx
; Appends "0xXXXXXXXX"
;-----------------------------------------------------------------------------
    push eax
    mov al, '"'
    call JCh
    mov al, '0'
    call JCh
    mov al, 'x'
    call JCh
    pop edx
    mov ecx, 8
jh8_loop:
    rol edx, 4
    mov ebx, edx
    and ebx, 0Fh
    mov al, jHexDigits[ebx]
    call JCh
    loop jh8_loop
    mov al, '"'
    call JCh
    ret
JHex8Str ENDP

;-----------------------------------------------------------------------------
JWriteStackLabel PROC USES eax ebx ecx edx esi
; Writes JSON string label for stack slot EAX (saved BP / ret addr / canary / local var)
;-----------------------------------------------------------------------------
    mov annTarget, eax
    mov ebx, vBP
    mov eax, vIP
    call FindAddrFunc
    mov ecx, 4
jsl_floop:
    cmp ebx, regBase[8]
    jb  jsl_empty
    cmp ebx, stackTop
    jae jsl_empty

    cmp annTarget, ebx
    jne @F
    mov esi, OFFSET jBpLbl
    call JStr
    ret
@@: mov edx, ebx
    add edx, 4
    cmp annTarget, edx
    jne @F
    mov esi, OFFSET jRetLbl
    call JStr
    ret
@@: cmp canaryOn, 1
    jne jsl_vars
    mov edx, ebx
    sub edx, 4
    cmp annTarget, edx
    jne jsl_vars
    mov esi, OFFSET jCanLbl
    call JStr
    ret

jsl_vars:
    cmp eax, -1
    je  jsl_fnext
    xor esi, esi
jsl_vloop:
    cmp esi, symCount
    jae jsl_fnext
    cmp symFunc[esi*4], eax
    jne jsl_vnext
    mov edx, symOff[esi*4]
    cmp edx, 0
    jge @F
    cmp canaryOn, 1
    jne @F
    sub edx, 4
@@: add edx, ebx
    cmp annTarget, edx
    jb  jsl_vnext
    push edx
    add edx, symSize[esi*4]
    cmp annTarget, edx
    pop edx
    jae jsl_vnext
    ; Build "name+off" in tmpStrBuf
    push eax
    push esi
    mov eax, esi
    imul eax, NAME_STRIDE
    lea esi, symNames[eax]
    mov edi, OFFSET tmpStrBuf
    call StrCopyA
    mov eax, annTarget
    sub eax, edx
    jz  jsl_vdone
    ; append "+N"
    mov edi, OFFSET tmpStrBuf
@@: cmp BYTE PTR [edi], 0
    je  @F
    inc edi
    jmp @B
@@: mov BYTE PTR [edi], '+'
    inc edi
    ; small decimal 0..99
    xor edx, edx
    mov ecx, 10
    div ecx
    test al, al
    jz  @F
    add al, '0'
    mov [edi], al
    inc edi
@@: add dl, '0'
    mov [edi], dl
    inc edi
    mov BYTE PTR [edi], 0
jsl_vdone:
    mov esi, OFFSET tmpStrBuf
    call JStr
    pop esi
    pop eax
    ret
jsl_vnext:
    inc esi
    jmp jsl_vloop

jsl_fnext:
    cmp ebx, MEM_SIZE - 8
    ja  jsl_empty
    mov eax, DWORD PTR vmMem[ebx + 4]
    call FindAddrFunc
    mov ebx, DWORD PTR vmMem[ebx]
    dec ecx
    jnz jsl_floop
jsl_empty:
    JLit '""'
    ret
JWriteStackLabel ENDP

;-----------------------------------------------------------------------------
JWritePtrInfo PROC USES eax ebx esi
; Input: EAX = 32-bit value -> emits {"region":"...","sym":"..."} fields suffix
;-----------------------------------------------------------------------------
    mov ebx, regBase[0]
    cmp eax, ebx
    jb  jpi_heap
    add ebx, regSize[0]
    cmp eax, ebx
    jae jpi_heap
    JLit ',"ptrRegion":"CODE","ptrSym":'
    call FindAddrFunc
    cmp eax, -1
    jne @F
    JLit '""'
    ret
@@: imul eax, NAME_STRIDE
    lea esi, fnNames[eax]
    call JStr
    ret
jpi_heap:
    mov ebx, regBase[4]
    cmp eax, ebx
    jb  jpi_stk
    add ebx, regSize[4]
    cmp eax, ebx
    jae jpi_stk
    JLit ',"ptrRegion":"HEAP","ptrSym":""'
    ret
jpi_stk:
    mov ebx, regBase[8]
    cmp eax, ebx
    jb  jpi_none
    add ebx, regSize[8]
    cmp eax, ebx
    jae jpi_none
    JLit ',"ptrRegion":"STACK","ptrSym":""'
    ret
jpi_none:
    JLit ',"ptrRegion":"NONE","ptrSym":""'
    ret
JWritePtrInfo ENDP

;-----------------------------------------------------------------------------
EmitJsonState PROC
; Builds full VM snapshot JSON in apiJsonBuf and writes 1 line to hApiOut.
; Input: ESI = event name ptr
;-----------------------------------------------------------------------------
    pushad
    call JReset
    JLit '{"ok":'
    cmp apiErrFlag, 1
    jne @F
    JLit 'false'
    jmp ejs_ev
@@: JLit 'true'
ejs_ev:
    JLit ',"event":'
    call JStr
    JLit ',"error":'
    push esi
    mov esi, OFFSET apiErrBuf
    call JStr
    pop esi
    JLit ',"target":'
    mov esi, OFFSET curTargetPath
    call JStr
    JLit ',"vectorId":'
    mov eax, curScenarioVec
    call JDec
    JLit ',"vectorName":'
    mov esi, OFFSET inBufName
    call JStr

    ; compiled info
    JLit ',"compiled":{"lines":'
    mov eax, lineCount
    call JDec
    JLit ',"codeLen":'
    mov eax, codeLen
    call JDec
    JLit ',"dataLen":'
    mov eax, dataLen
    call JDec
    JLit ',"fnCount":'
    mov eax, fnCount
    call JDec
    JLit '}'

    ; protections
    JLit ',"protections":{"nx":'
    mov eax, nxOn
    call JDec
    JLit ',"aslr":'
    mov eax, aslrOn
    call JDec
    JLit ',"canary":'
    mov eax, canaryOn
    call JDec
    JLit ',"bounds":'
    mov eax, boundsOn
    call JDec
    JLit '}'

    ; vm regs
    JLit ',"vm":{"ip":'
    mov eax, vIP
    call JDec
    JLit ',"ipHex":'
    mov eax, vIP
    call JHex4Str
    JLit ',"sp":'
    mov eax, vSP
    call JDec
    JLit ',"spHex":'
    mov eax, vSP
    call JHex4Str
    JLit ',"bp":'
    mov eax, vBP
    call JDec
    JLit ',"bpHex":'
    mov eax, vBP
    call JHex4Str
    JLit ',"rv":'
    mov eax, vRV
    call JSignedDec
    JLit ',"rvHex":'
    mov eax, vRV
    call JHex8Str
    JLit ',"steps":'
    mov eax, stepCount
    call JDec
    JLit ',"hist":'
    mov eax, histCount
    call JDec
    JLit ',"priv":'
    mov eax, privFlag
    call JDec
    JLit ',"result":'
    mov eax, vmResult
    call JDec
    JLit ',"faultAddr":'
    mov eax, faultAddr
    call JHex8Str
    JLit ',"canaryVal":'
    mov eax, canaryVal
    call JHex8Str
    JLit ',"canaryIntact":'
    mov eax, 1
    cmp canaryOn, 1
    jne ejs_ci_out
    mov ebx, vBP
    sub ebx, 4
    cmp ebx, regBase[8]
    jb  ejs_ci_out
    cmp ebx, stackTop
    jae ejs_ci_out
    mov ecx, DWORD PTR vmMem[ebx]
    cmp ecx, canaryVal
    je  ejs_ci_out
    xor eax, eax
ejs_ci_out:
    call JDec
    JLit ',"curLine":'
    call GetCurCLine
    call JDec
    JLit ',"curFunc":'
    mov eax, vIP
    call FindAddrFunc
    cmp eax, -1
    jne @F
    JLit '""'
    JLit ',"curFuncOff":0'
    jmp ejs_wp
@@: push eax
    imul eax, NAME_STRIDE
    lea esi, fnNames[eax]
    call JStr
    pop eax
    JLit ',"curFuncOff":'
    mov ebx, vIP
    sub ebx, codeBase
    sub ebx, fnAddr[eax*4]
    mov eax, ebx
    call JDec
ejs_wp:
    JLit ',"watchActive":'
    mov eax, watchActive
    call JDec
    JLit ',"watchAddr":'
    mov eax, watchAddr
    call JHex4Str
    JLit ',"watchHitAddr":'
    mov eax, watchHitAddr
    call JHex4Str
    JLit ',"eax":'
    mov eax, vRegs[0]
    call JSignedDec
    JLit ',"eaxHex":'
    mov eax, vRegs[0]
    call JHex8Str
    JLit ',"ebx":'
    mov eax, vRegs[4]
    call JSignedDec
    JLit ',"ebxHex":'
    mov eax, vRegs[4]
    call JHex8Str
    JLit ',"ecx":'
    mov eax, vRegs[8]
    call JSignedDec
    JLit ',"ecxHex":'
    mov eax, vRegs[8]
    call JHex8Str
    JLit ',"edx":'
    mov eax, vRegs[12]
    call JSignedDec
    JLit ',"edxHex":'
    mov eax, vRegs[12]
    call JHex8Str
    JLit ',"zf":'
    mov eax, vZF
    call JDec
    JLit ',"sf":'
    mov eax, vSF
    call JDec
    JLit ',"lastInsAddr":'
    mov eax, lastInsAddr
    call JHex4Str
    JLit ',"lastInsLen":'
    mov eax, lastInsLen
    call JDec
    JLit ',"codeHex":"'
    mov esi, codeBase
    mov ecx, codeLen
    cmp ecx, 48
    jbe @F
    mov ecx, 48
@@: cmp ecx, 0
    je  ejs_ch_done
ejs_ch_loop:
    movzx ebx, BYTE PTR vmMem[esi]
    mov edx, ebx
    shr edx, 4
    and edx, 0Fh
    mov al, jHexDigits[edx]
    call JCh
    and ebx, 0Fh
    mov al, jHexDigits[ebx]
    call JCh
    mov al, ' '
    call JCh
    inc esi
    loop ejs_ch_loop
ejs_ch_done:
    JLit '"}'

    ; regions
    JLit ',"regions":['
    xor esi, esi
ejs_reg_loop:
    cmp esi, 12
    jae ejs_reg_end
    cmp esi, 0
    je  @F
    mov al, ','
    call JCh
@@: JLit '{"name":'
    push esi
    mov esi, regName[esi]
    call JStr
    pop esi
    JLit ',"base":'
    mov eax, regBase[esi]
    call JDec
    JLit ',"end":'
    mov eax, regBase[esi]
    add eax, regSize[esi]
    dec eax
    call JDec
    JLit ',"size":'
    mov eax, regSize[esi]
    call JDec
    JLit ',"perm":"'
    mov ebx, regPerm[esi]
    mov al, 'R'
    test ebx, PERM_R
    jnz @F
    mov al, '-'
@@: call JCh
    mov al, 'W'
    test ebx, PERM_W
    jnz @F
    mov al, '-'
@@: call JCh
    mov al, 'X'
    test ebx, PERM_X
    jnz @F
    mov al, '-'
@@: call JCh
    JLit '","delta":'
    cmp esi, 0
    jne @F
    mov eax, codeBase
    sub eax, CODE_DEFAULT
    jmp ejs_rdelta
@@: cmp esi, 4
    jne @F
    mov eax, heapBase
    sub eax, HEAP_DEFAULT
    jmp ejs_rdelta
@@: mov eax, stackTop
    sub eax, STACK_DEFAULT
ejs_rdelta:
    call JSignedDec
    JLit '}'
    add esi, 4
    jmp ejs_reg_loop
ejs_reg_end:
    JLit ']'

    ; compiled disassembly
    JLit ',"disasm":['
    cmp loadedOK, 1
    jne ejs_dis_end
    xor esi, esi                    ; offset into CODE
    xor ecx, ecx                    ; item counter
ejs_dis_loop:
    cmp esi, codeLen
    jae ejs_dis_end
    cmp ecx, 0
    je  @F
    mov al, ','
    call JCh
@@: JLit '{"addr":'
    mov eax, codeBase
    add eax, esi
    call JDec
    JLit ',"addrHex":'
    call JHex4Str
    JLit ',"off":'
    mov eax, esi
    call JDec
    JLit ',"line":'
    movzx eax, WORD PTR bcLine[esi*2]
    call JDec
    JLit ',"func":'
    mov eax, codeBase
    add eax, esi
    call FindAddrFunc
    cmp eax, -1
    jne @F
    JLit '""'
    JLit ',"funcOff":0'
    jmp ejs_dis_op
@@: push eax
    push esi
    imul eax, NAME_STRIDE
    lea esi, fnNames[eax]
    call JStr
    pop esi
    pop eax
    JLit ',"funcOff":'
    mov ebx, esi
    sub ebx, fnAddr[eax*4]
    mov eax, ebx
    call JDec
ejs_dis_op:
    mov eax, codeBase
    add eax, esi
    movzx ebx, BYTE PTR vmMem[eax]
    JLit ',"op":'
    cmp ebx, NUM_OPS
    jae ejs_dis_unk
    push esi
    mov esi, opName[ebx*4]
    call JStr
    pop esi
    movzx edx, opArity[ebx]
    JLit ',"hasArg":'
    mov eax, edx
    call JDec
    cmp edx, 0
    je  ejs_dis_noarg
    JLit ',"arg":'
    mov eax, codeBase
    add eax, esi
    inc eax
    mov eax, DWORD PTR vmMem[eax]
    call JHex8Str
    JLit '}'
    add esi, 5
    inc ecx
    jmp ejs_dis_loop
ejs_dis_noarg:
    JLit ',"arg":""}'
    inc esi
    inc ecx
    jmp ejs_dis_loop
ejs_dis_unk:
    JLit '"DB","hasArg":1,"arg":'
    movzx eax, BYTE PTR vmMem[eax]
    call JHex8Str
    JLit '}'
    inc esi
    inc ecx
    jmp ejs_dis_loop
ejs_dis_end:
    JLit ']'

    ; stack telescope (up to 16 dwords from vSP)
    JLit ',"stack":['
    cmp loadedOK, 1
    jne ejs_stk_end
    mov esi, vSP
    xor ecx, ecx
ejs_stk_loop:
    cmp ecx, 16
    jae ejs_stk_end
    cmp esi, regBase[8]
    jb  ejs_stk_end
    cmp esi, stackTop
    jae ejs_stk_end
    cmp ecx, 0
    je  @F
    mov al, ','
    call JCh
@@: JLit '{"addr":'
    mov eax, esi
    call JDec
    JLit ',"addrHex":'
    call JHex4Str
    JLit ',"val":'
    mov eax, DWORD PTR vmMem[esi]
    call JHex8Str
    JLit ',"ascii":'
    push esi
    lea ebx, vmMem[esi]
    ; copy 4 printable chars into tmpStrBuf
    mov al, [ebx]
    call ApiPrintChar
    mov tmpStrBuf[0], al
    mov al, [ebx+1]
    call ApiPrintChar
    mov tmpStrBuf[1], al
    mov al, [ebx+2]
    call ApiPrintChar
    mov tmpStrBuf[2], al
    mov al, [ebx+3]
    call ApiPrintChar
    mov tmpStrBuf[3], al
    mov tmpStrBuf[4], 0
    mov esi, OFFSET tmpStrBuf
    call JStr
    pop esi
    JLit ',"label":'
    mov eax, esi
    call JWriteStackLabel
    mov eax, DWORD PTR vmMem[esi]
    call JWritePtrInfo
    JLit ',"modified":'
    xor eax, eax
    cmp diffValid, 1
    jne ejs_stk_mod
    mov ebx, esi
    sub ebx, regBase[8]
    cmp ebx, REG_SIZE - 4
    ja  ejs_stk_mod
    mov edx, DWORD PTR preStack[ebx]
    cmp edx, DWORD PTR vmMem[esi]
    je  ejs_stk_mod
    mov eax, 1
ejs_stk_mod:
    call JDec
    JLit '}'
    add esi, 4
    inc ecx
    jmp ejs_stk_loop
ejs_stk_end:
    JLit ']'

    ; heap chunks
    JLit ',"heap":['
    cmp loadedOK, 1
    jne ejs_hp_end
    mov esi, heapBase
    xor ecx, ecx
ejs_hp_loop:
    cmp esi, heapNext
    jae ejs_hp_end
    mov eax, DWORD PTR vmMem[esi]
    mov ebx, DWORD PTR vmMem[esi+4]
    cmp ecx, 0
    je  @F
    mov al, ','
    call JCh
    mov eax, DWORD PTR vmMem[esi]
@@: JLit '{"idx":'
    push eax
    mov eax, ecx
    call JDec
    JLit ',"addr":'
    mov eax, esi
    call JHex4Str
    JLit ',"size":'
    pop eax
    push eax
    call JDec
    JLit ',"status":'
    cmp ebx, 4B4E4843h
    jne @F
    push esi
    mov esi, OFFSET jAllocStr
    call JStr
    pop esi
    jmp ejs_hp_st_done
@@: cmp ebx, 45455246h
    jne @F
    push esi
    mov esi, OFFSET jFreedStr
    call JStr
    pop esi
    jmp ejs_hp_st_done
@@: push esi
    mov esi, OFFSET jCorrStr
    call JStr
    pop esi
ejs_hp_st_done:
    JLit ',"dataHex":'
    mov eax, DWORD PTR vmMem[esi+8]
    call JHex8Str
    JLit ',"ascii":'
    push esi
    lea ebx, vmMem[esi+8]
    mov al, [ebx]
    call ApiPrintChar
    mov tmpStrBuf[0], al
    mov al, [ebx+1]
    call ApiPrintChar
    mov tmpStrBuf[1], al
    mov al, [ebx+2]
    call ApiPrintChar
    mov tmpStrBuf[2], al
    mov al, [ebx+3]
    call ApiPrintChar
    mov tmpStrBuf[3], al
    mov tmpStrBuf[4], 0
    mov esi, OFFSET tmpStrBuf
    call JStr
    pop esi
    mov eax, DWORD PTR vmMem[esi+8]
    call JWritePtrInfo
    JLit '}'
    pop eax
    cmp eax, 4
    jb  ejs_hp_end
    cmp eax, REG_SIZE
    ja  ejs_hp_end
    add esi, 8
    add esi, eax
    inc ecx
    jmp ejs_hp_loop
ejs_hp_end:
    JLit ']'

    ; backtrace
    JLit ',"backtrace":['
    cmp loadedOK, 1
    jne ejs_bt_end
    xor ecx, ecx
    mov eax, vIP
    mov ebx, vBP
ejs_bt_loop:
    cmp ecx, 0
    je  @F
    push eax
    mov al, ','
    call JCh
    pop eax
@@: JLit '{"frame":'
    push eax
    mov eax, ecx
    call JDec
    JLit ',"addr":'
    pop eax
    push eax
    call JHex4Str
    call FindAddrFunc
    cmp eax, -1
    je  ejs_bt_corr
    mov esi, eax
    JLit ',"func":'
    push esi
    imul esi, NAME_STRIDE
    lea esi, fnNames[esi]
    call JStr
    pop esi
    JLit ',"line":'
    pop eax
    push eax
    sub eax, codeBase
    movzx eax, WORD PTR bcLine[eax*2]
    call JDec
    JLit ',"corrupted":0}'
    pop eax
    cmp ebx, regBase[8]
    jb  ejs_bt_end
    cmp ebx, stackTop
    jae ejs_bt_end
    mov eax, DWORD PTR vmMem[ebx+4]
    mov ebx, DWORD PTR vmMem[ebx]
    inc ecx
    cmp ecx, 6
    jb  ejs_bt_loop
    jmp ejs_bt_end
ejs_bt_corr:
    pop eax
    JLit ',"func":"??","line":0,"corrupted":1}'
ejs_bt_end:
    JLit ']'

    ; diff
    JLit ',"diff":{"valid":'
    mov eax, diffValid
    call JDec
    JLit ',"dst":'
    mov eax, diffDstAddr
    call JHex4Str
    JLit ',"label":'
    mov esi, OFFSET diffTargetLabel
    call JStr
    JLit ',"copied":'
    mov eax, diffBytesCopied
    call JDec
    JLit ',"bound":'
    mov eax, diffBufBound
    call JDec
    JLit ',"overflow":'
    xor eax, eax
    cmp diffValid, 1
    jne ejs_df_ov
    mov ebx, diffBytesCopied
    inc ebx
    cmp ebx, diffBufBound
    jbe ejs_df_ov
    sub ebx, diffBufBound
    mov eax, ebx
ejs_df_ov:
    call JDec
    JLit ',"changes":['
    cmp diffValid, 1
    jne ejs_df_end
    xor ecx, ecx                    ; emitted changes count
    ; Stack changes
    xor esi, esi
ejs_df_sloop:
    cmp esi, REG_SIZE
    jae ejs_df_hinit
    mov eax, DWORD PTR preStack[esi]
    mov ebx, DWORD PTR postStack[esi]
    cmp eax, ebx
    je  ejs_df_snext
    cmp ecx, 0
    je  @F
    push eax
    mov al, ','
    call JCh
    pop eax
@@: push eax
    push ebx
    JLit '{"region":"STACK","addr":'
    mov eax, regBase[8]
    add eax, esi
    call JHex4Str
    JLit ',"was":'
    mov eax, [esp+4]
    call JHex8Str
    JLit ',"now":'
    mov eax, [esp]
    call JHex8Str
    JLit ',"label":'
    mov eax, regBase[8]
    add eax, esi
    call JWriteStackLabel
    JLit '}'
    pop ebx
    pop eax
    inc ecx
ejs_df_snext:
    add esi, 4
    jmp ejs_df_sloop
ejs_df_hinit:
    xor esi, esi
ejs_df_hloop:
    cmp esi, REG_SIZE
    jae ejs_df_end
    mov eax, DWORD PTR preHeap[esi]
    mov ebx, DWORD PTR postHeap[esi]
    cmp eax, ebx
    je  ejs_df_hnext
    cmp ecx, 0
    je  @F
    push eax
    mov al, ','
    call JCh
    pop eax
@@: push eax
    push ebx
    JLit '{"region":"HEAP","addr":'
    mov eax, heapBase
    add eax, esi
    call JHex4Str
    JLit ',"was":'
    mov eax, [esp+4]
    call JHex8Str
    JLit ',"now":'
    mov eax, [esp]
    call JHex8Str
    JLit ',"label":"heap"}'
    pop ebx
    pop eax
    inc ecx
ejs_df_hnext:
    add esi, 4
    jmp ejs_df_hloop
ejs_df_end:
    JLit ']}'

    ; breakpoints
    JLit ',"breakpoints":['
    xor esi, esi
    xor ecx, ecx
ejs_bp_loop:
    cmp esi, MAX_BPOINTS
    jae ejs_bp_end
    cmp bpActive[esi*4], 1
    jne ejs_bp_next
    cmp ecx, 0
    je  @F
    mov al, ','
    call JCh
@@: JLit '{"id":'
    mov eax, esi
    call JDec
    JLit ',"kind":'
    cmp bpKind[esi*4], 2
    jne @F
    JLit '"line","val":'
    mov eax, bpVal[esi*4]
    call JDec
    jmp ejs_bp_cl
@@: JLit '"addr","val":'
    mov eax, bpVal[esi*4]
    call JHex4Str
ejs_bp_cl:
    JLit '}'
    inc ecx
ejs_bp_next:
    inc esi
    jmp ejs_bp_loop
ejs_bp_end:
    JLit ']'

    ; console output
    JLit ',"consoleOut":'
    mov esi, OFFSET apiOutBuf
    call JStr

    JLit '}'
    mov al, 0Ah
    call JCh

    ; Write json line to stdout pipe
    INVOKE WriteFile, hApiOut, ADDR apiJsonBuf, apiJsonLen, ADDR apiTmpN, 0
    popad
    ret
EmitJsonState ENDP

ApiPrintChar PROC
    cmp al, 20h
    jb  @F
    cmp al, 7Eh
    jbe apc_ok
@@: mov al, '.'
apc_ok:
    ret
ApiPrintChar ENDP

;-----------------------------------------------------------------------------
EmitMatrixJson PROC
; Evaluates all 8 (NX, ASLR, CANARY) combinations + BOUNDS=1 check, emits JSON.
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

    call JReset
    JLit '{"ok":true,"event":"matrix","rows":['
    mov mxCombo, 0

emj_loop:
    cmp mxCombo, 8
    jae emj_bounds_row
    cmp mxCombo, 0
    je  @F
    mov al, ','
    call JCh
@@: mov eax, mxCombo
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

    JLit '{"nx":'
    mov eax, nxOn
    call JDec
    JLit ',"aslr":'
    mov eax, aslrOn
    call JDec
    JLit ',"canary":'
    mov eax, canaryOn
    call JDec
    JLit ',"bounds":0'

    ; A1
    mov edx, OFFSET pathStack
    mov eax, VEC_A_STUB
    call RunOneMatrixCase
    call MatrixOutcome
    JLit ',"a1Comp":'
    call JDec
    JLit ',"a1Steps":'
    push edx
    mov eax, stepCount
    call JDec
    pop esi
    JLit ',"a1Msg":'
    call JStr

    ; A2
    mov edx, OFFSET pathStack
    mov eax, VEC_A_RET2FN
    call RunOneMatrixCase
    call MatrixOutcome
    JLit ',"a2Comp":'
    call JDec
    JLit ',"a2Steps":'
    push edx
    mov eax, stepCount
    call JDec
    pop esi
    JLit ',"a2Msg":'
    call JStr

    ; B
    mov edx, OFFSET pathHeap
    mov eax, VEC_B_HEAP
    call RunOneMatrixCase
    call MatrixOutcome
    JLit ',"bComp":'
    call JDec
    JLit ',"bSteps":'
    push edx
    mov eax, stepCount
    call JDec
    pop esi
    JLit ',"bMsg":'
    call JStr

    JLit '}'
    inc mxCombo
    jmp emj_loop

emj_bounds_row:
    ; 9th row showing BOUNDS=1
    mov nxOn, 0
    mov aslrOn, 0
    mov canaryOn, 0
    mov boundsOn, 1
    JLit ',{"nx":0,"aslr":0,"canary":0,"bounds":1'
    mov edx, OFFSET pathStack
    mov eax, VEC_A_STUB
    call RunOneMatrixCase
    call MatrixOutcome
    JLit ',"a1Comp":'
    call JDec
    JLit ',"a1Steps":'
    push edx
    mov eax, stepCount
    call JDec
    pop esi
    JLit ',"a1Msg":'
    call JStr

    mov edx, OFFSET pathStack
    mov eax, VEC_A_RET2FN
    call RunOneMatrixCase
    call MatrixOutcome
    JLit ',"a2Comp":'
    call JDec
    JLit ',"a2Steps":'
    push edx
    mov eax, stepCount
    call JDec
    pop esi
    JLit ',"a2Msg":'
    call JStr

    mov edx, OFFSET pathHeap
    mov eax, VEC_B_HEAP
    call RunOneMatrixCase
    call MatrixOutcome
    JLit ',"bComp":'
    call JDec
    JLit ',"bSteps":'
    push edx
    mov eax, stepCount
    call JDec
    pop esi
    JLit ',"bMsg":'
    call JStr
    JLit '}'

    JLit ']}'
    mov al, 0Ah
    call JCh
    INVOKE WriteFile, hApiOut, ADDR apiJsonBuf, apiJsonLen, ADDR apiTmpN, 0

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
EmitMatrixJson ENDP

;-----------------------------------------------------------------------------
ApiReadLine PROC
; Reads 1 line from hApiIn into apiLineBuf. Output: CF=1 on EOF.
;-----------------------------------------------------------------------------
    push ebx
    push ecx
    push edx
    xor ebx, ebx
arl_loop:
    INVOKE ReadFile, hApiIn, ADDR apiCh, 1, ADDR apiTmpN, 0
    test eax, eax
    jz  arl_eof
    cmp apiTmpN, 0
    je  arl_eof
    mov al, apiCh
    cmp al, 0Dh
    je  arl_loop
    cmp al, 0Ah
    je  arl_done
    cmp ebx, 500
    jae arl_loop
    mov apiLineBuf[ebx], al
    inc ebx
    jmp arl_loop
arl_eof:
    cmp ebx, 0
    je  arl_fail
arl_done:
    mov apiLineBuf[ebx], 0
    pop edx
    pop ecx
    pop ebx
    clc
    ret
arl_fail:
    pop edx
    pop ecx
    pop ebx
    stc
    ret
ApiReadLine ENDP

;-----------------------------------------------------------------------------
ConsoleOrPipeReadLine PROC
; Reads 1 line from STD_INPUT_HANDLE (-10) into [EDX] (up to ECX bytes).
; Works on both interactive Win32 consoles and redirected stdin pipes.
; Output: EAX = length, CF=1 on EOF.
;-----------------------------------------------------------------------------
    push ebx
    push ecx
    push edx
    push esi
    push edi
    mov edi, edx
    mov esi, ecx
    dec esi
    INVOKE GetStdHandle, -10
    mov ecx, eax
    xor ebx, ebx
cprl_loop:
    push ecx
    INVOKE ReadFile, ecx, ADDR apiCh, 1, ADDR apiTmpN, 0
    pop ecx
    test eax, eax
    jz  cprl_eof
    cmp apiTmpN, 0
    je  cprl_eof
    mov al, apiCh
    cmp al, 0Dh
    je  cprl_loop
    cmp al, 0Ah
    je  cprl_done
    cmp ebx, esi
    jae cprl_loop
    mov [edi+ebx], al
    inc ebx
    jmp cprl_loop
cprl_eof:
    cmp ebx, 0
    je  cprl_fail
cprl_done:
    mov BYTE PTR [edi+ebx], 0
    mov eax, ebx
    pop edi
    pop esi
    pop edx
    pop ecx
    pop ebx
    clc
    ret
cprl_fail:
    mov BYTE PTR [edi], 0
    xor eax, eax
    pop edi
    pop esi
    pop edx
    pop ecx
    pop ebx
    stc
    ret
ConsoleOrPipeReadLine ENDP

ApiSplitLine PROC
; Splits apiLineBuf into apiTok1, apiTok2, apiTok3 (apiTok3 = rest of line)
;-----------------------------------------------------------------------------
    pushad
    mov apiTok1[0], 0
    mov apiTok2[0], 0
    mov apiTok3[0], 0
    mov esi, OFFSET apiLineBuf
asl_w1:
    mov al, [esi]
    cmp al, ' '
    jne asl_t1
    inc esi
    jmp asl_w1
asl_t1:
    mov edi, OFFSET apiTok1
    xor ecx, ecx
asl_l1:
    mov al, [esi]
    test al, al
    jz  asl_done
    cmp al, ' '
    je  asl_w2_s
    cmp ecx, 60
    jae asl_n1
    mov [edi+ecx], al
    inc ecx
asl_n1:
    inc esi
    jmp asl_l1
asl_w2_s:
    mov BYTE PTR [edi+ecx], 0
asl_w2:
    cmp BYTE PTR [esi], ' '
    jne asl_t2
    inc esi
    jmp asl_w2
asl_t2:
    mov edi, OFFSET apiTok2
    xor ecx, ecx
asl_l2:
    mov al, [esi]
    test al, al
    jz  asl_done2
    cmp al, ' '
    je  asl_w3_s
    cmp ecx, 60
    jae asl_n2
    mov [edi+ecx], al
    inc ecx
asl_n2:
    inc esi
    jmp asl_l2
asl_done2:
    mov BYTE PTR [edi+ecx], 0
    jmp asl_ret
asl_w3_s:
    mov BYTE PTR [edi+ecx], 0
asl_w3:
    cmp BYTE PTR [esi], ' '
    jne asl_t3
    inc esi
    jmp asl_w3
asl_t3:
    mov edi, OFFSET apiTok3
    xor ecx, ecx
asl_l3:
    mov al, [esi]
    test al, al
    jz  asl_done3
    cmp ecx, 250
    jae asl_n3
    mov [edi+ecx], al
    inc ecx
asl_n3:
    inc esi
    jmp asl_l3
asl_done3:
    mov BYTE PTR [edi+ecx], 0
    jmp asl_ret
asl_done:
    mov BYTE PTR [edi+ecx], 0
asl_ret:
    popad
    ret
ApiSplitLine ENDP

;-----------------------------------------------------------------------------
RunApiServer PROC
; Stdin/Stdout JSON RPC loop driving the genuine MASM Assembly VM.
;-----------------------------------------------------------------------------
    pushad
ras_loop:
    call ApiReadLine
    jc  ras_exit
    call ApiSplitLine
    cmp apiTok1[0], 0
    je  ras_loop

    ; QUIT
    mov esi, OFFSET apiTok1
    mov edi, OFFSET jCmdQuit
    call StrCmpA
    je  ras_exit

    ; STATE
    mov esi, OFFSET apiTok1
    mov edi, OFFSET jCmdState
    call StrCmpA
    jne @F
    mov esi, OFFSET jCmdState
    call EmitJsonState
    jmp ras_loop

    ; VM_INIT (initialize interactive Stack-VM shell state)
@@: mov esi, OFFSET apiTok1
    mov edi, OFFSET jCmdVmInit
    call StrCmpA
    jne @F
    call ApiOutClear
    call InitInteractiveVM
    mov esi, OFFSET jCmdVmInit
    call EmitJsonState
    jmp ras_loop

    ; VM_EXEC <instructions or command>
@@: mov esi, OFFSET apiTok1
    mov edi, OFFSET jCmdVmExec
    call StrCmpA
    jne @F
    call ApiOutClear
    mov apiErrFlag, 0
    mov esi, OFFSET apiLineBuf
    add esi, 7
    cmp BYTE PTR [esi], ' '
    jne ras_vme_go
    inc esi
ras_vme_go:
    call ExecVmLineStr
    cmp eax, 2
    jne ras_vme_norm
    mov esi, OFFSET jEvVulndb
    call EmitJsonState
    jmp ras_loop
ras_vme_norm:
    mov esi, OFFSET jCmdVmExec
    call EmitJsonState
    jmp ras_loop

    ; LOAD <vecId> <path>
@@: mov esi, OFFSET apiTok1
    mov edi, OFFSET jCmdLoad
    call StrCmpA
    jne @F
    call ApiOutClear
    mov esi, OFFSET apiTok2
    call ParseHexOrDec
    jnc ras_load_vec_ok
    xor eax, eax
ras_load_vec_ok:
    push eax
    mov edx, OFFSET apiTok3
    call LoadSourceFile
    jc  ras_load_err
    call CompileSource
    jc  ras_load_err
    xor esi, esi
ras_clrbp:
    cmp esi, MAX_BPOINTS
    jae ras_clrbp_done
    mov bpActive[esi*4], 0
    inc esi
    jmp ras_clrbp
ras_clrbp_done:
    mov watchActive, 0
    pop eax
    cmp eax, VEC_TYPED
    je  ras_load_go
    call BuildTestVector
ras_load_go:
    call LoadIntoVM
    jc  ras_load_err_nopop
    mov loadedOK, 1
    mov esi, OFFSET jCmdLoad
    call EmitJsonState
    jmp ras_loop
ras_load_err:
    pop eax
ras_load_err_nopop:
    mov apiErrFlag, 1
    cmp apiErrBuf[0], 0
    jne ras_load_emit_err
    mov esi, OFFSET jErrLoadFail
    mov edi, OFFSET apiErrBuf
    call StrCopyA
ras_load_emit_err:
    mov esi, OFFSET jCmdLoad
    call EmitJsonState
    jmp ras_loop

    ; STEP
@@: mov esi, OFFSET apiTok1
    mov edi, OFFSET jCmdStep
    call StrCmpA
    jne @F
    mov apiErrFlag, 0
    call StepVM
    mov esi, OFFSET jCmdStep
    call EmitJsonState
    jmp ras_loop

    ; NEXT (1 C line)
@@: mov esi, OFFSET apiTok1
    mov edi, OFFSET jCmdNext
    call StrCmpA
    jne @F
    mov apiErrFlag, 0
    call GetCurCLine
    mov ebx, eax
ras_ni:
    call StepVM
    cmp vmResult, RES_RUNNING
    jne ras_ni_done
    call CheckBreakpointHit
    jc  ras_ni_done
    call GetCurCLine
    cmp eax, 0
    je  ras_ni
    cmp eax, ebx
    je  ras_ni
ras_ni_done:
    mov esi, OFFSET jCmdNext
    call EmitJsonState
    jmp ras_loop

    ; CONT
@@: mov esi, OFFSET apiTok1
    mov edi, OFFSET jCmdCont
    call StrCmpA
    jne @F
    mov apiErrFlag, 0
ras_c:
    call StepVM
    cmp vmResult, RES_RUNNING
    jne ras_c_done
    mov eax, curIP
    sub eax, codeBase
    xor edx, edx
    cmp eax, codeLen
    jae ras_c_chk_addr
    movzx edx, WORD PTR bcLine[eax*2]
ras_c_chk_addr:
    call GetCurCLine
    cmp eax, edx
    je  ras_c_addr
    call CheckBreakpointHit
    jc  ras_c_done
    jmp ras_c
ras_c_addr:
    mov eax, vIP
    call HasBreakpointAtAddr
    jnc ras_c
    mov vmResult, RES_BREAK
ras_c_done:
    mov esi, OFFSET jCmdCont
    call EmitJsonState
    jmp ras_loop

    ; BACK (rb)
@@: mov esi, OFFSET apiTok1
    mov edi, OFFSET jCmdBack
    call StrCmpA
    jne @F
    mov apiErrFlag, 0
    call RestoreHistSlot
    mov esi, OFFSET jCmdBack
    call EmitJsonState
    jmp ras_loop

    ; RESTART
@@: mov esi, OFFSET apiTok1
    mov edi, OFFSET jCmdRestart
    call StrCmpA
    jne @F
    call ApiOutClear
    call LoadIntoVM
    mov esi, OFFSET jCmdRestart
    call EmitJsonState
    jmp ras_loop

    ; SET <nx|aslr|canary|bounds> <0|1>
@@: mov esi, OFFSET apiTok1
    mov edi, OFFSET jCmdSet
    call StrCmpA
    jne @F
    mov apiErrFlag, 0
    mov esi, OFFSET apiTok3
    call ParseHexOrDec
    jnc ras_set_val_ok
    xor eax, eax
ras_set_val_ok:
    mov ebx, eax
    mov esi, OFFSET apiTok2
    mov edi, OFFSET kwNX
    call StrCmpA
    jne ras_set_aslr
    mov nxOn, ebx
    jmp ras_set_done
ras_set_aslr:
    mov esi, OFFSET apiTok2
    mov edi, OFFSET kwASLR
    call StrCmpA
    jne ras_set_can
    mov aslrOn, ebx
    jmp ras_set_done
ras_set_can:
    mov esi, OFFSET apiTok2
    mov edi, OFFSET kwCanary
    call StrCmpA
    jne ras_set_bnd
    mov canaryOn, ebx
    jmp ras_set_done
ras_set_bnd:
    mov esi, OFFSET apiTok2
    mov edi, OFFSET kwBounds
    call StrCmpA
    jne ras_set_done
    mov boundsOn, ebx
ras_set_done:
    mov esi, OFFSET jCmdSet
    call EmitJsonState
    jmp ras_loop

    ; VEC <0..4>
@@: mov esi, OFFSET apiTok1
    mov edi, OFFSET jCmdVec
    call StrCmpA
    jne @F
    call ApiOutClear
    mov esi, OFFSET apiTok2
    call ParseHexOrDec
    jnc ras_vec_ok
    xor eax, eax
ras_vec_ok:
    call BuildTestVector
    call LoadIntoVM
    mov esi, OFFSET jCmdVec
    call EmitJsonState
    jmp ras_loop

    ; INPUT <escaped_text> (rest of line after "INPUT ")
@@: mov esi, OFFSET apiTok1
    mov edi, OFFSET jCmdInput
    call StrCmpA
    jne @F
    call ApiOutClear
    mov esi, OFFSET apiLineBuf
    add esi, 5
    cmp BYTE PTR [esi], ' '
    jne ras_inp_parse
    inc esi
ras_inp_parse:
    mov edi, OFFSET inBuf
    xor ecx, ecx
ras_inp_loop:
    mov al, [esi]
    test al, al
    jz  ras_inp_done
    cmp al, '\'
    jne ras_inp_put
    cmp BYTE PTR [esi+1], 'x'
    jne ras_inp_put
    mov al, [esi+2]
    call HexNibVal
    jc  ras_inp_put
    shl al, 4
    mov bl, al
    mov al, [esi+3]
    call HexNibVal
    jc  ras_inp_put
    or  al, bl
    add esi, 4
    jmp ras_inp_store
ras_inp_put:
    inc esi
ras_inp_store:
    cmp ecx, 240
    jae ras_inp_loop
    mov [edi+ecx], al
    inc ecx
    jmp ras_inp_loop
ras_inp_done:
    mov inLen, ecx
    mov curScenarioVec, VEC_TYPED
    mov esi, OFFSET vecNameTyp
    mov edi, OFFSET inBufName
    call StrCopyA
    call LoadIntoVM
    mov esi, OFFSET jCmdInput
    call EmitJsonState
    jmp ras_loop

    ; BP_ADD <line|func|0xaddr>
@@: mov esi, OFFSET apiTok1
    mov edi, OFFSET jCmdBpAdd
    call StrCmpA
    jne @F
    mov apiErrFlag, 0
    xor esi, esi
ras_bps:
    cmp esi, MAX_BPOINTS
    jae ras_bp_done
    cmp bpActive[esi*4], 0
    je  ras_bp_have
    inc esi
    jmp ras_bps
ras_bp_have:
    push esi
    cmp apiTok2[0], '0'
    jne ras_bp_num
    cmp apiTok2[1], 'x'
    je  ras_bp_hex
    cmp apiTok2[1], 'X'
    je  ras_bp_hex
ras_bp_num:
    cmp apiTok2[0], '0'
    jb  ras_bp_fn
    cmp apiTok2[0], '9'
    ja  ras_bp_fn
    mov esi, OFFSET apiTok2
    call ParseHexOrDec
    jc  ras_bp_popfail
    pop esi
    mov bpActive[esi*4], 1
    mov bpKind[esi*4], 2
    mov bpVal[esi*4], eax
    jmp ras_bp_done
ras_bp_hex:
    mov esi, OFFSET apiTok2
    call ParseHexOrDec
    jc  ras_bp_popfail
    pop esi
    mov bpActive[esi*4], 1
    mov bpKind[esi*4], 1
    mov bpVal[esi*4], eax
    jmp ras_bp_done
ras_bp_fn:
    mov esi, OFFSET apiTok2
    call FindFunc
    cmp eax, -1
    je  ras_bp_popfail
    mov ebx, codeBase
    add ebx, fnAddr[eax*4]
    pop esi
    mov bpActive[esi*4], 1
    mov bpKind[esi*4], 1
    mov bpVal[esi*4], ebx
    jmp ras_bp_done
ras_bp_popfail:
    pop esi
ras_bp_done:
    mov esi, OFFSET jCmdBpAdd
    call EmitJsonState
    jmp ras_loop

    ; BP_DEL <idx>
@@: mov esi, OFFSET apiTok1
    mov edi, OFFSET jCmdBpDel
    call StrCmpA
    jne @F
    mov apiErrFlag, 0
    mov esi, OFFSET apiTok2
    call ParseHexOrDec
    jc  ras_bpd_done
    cmp eax, MAX_BPOINTS
    jae ras_bpd_done
    mov bpActive[eax*4], 0
ras_bpd_done:
    mov esi, OFFSET jCmdBpDel
    call EmitJsonState
    jmp ras_loop

    ; BP_CLEAR
@@: mov esi, OFFSET apiTok1
    mov edi, OFFSET jCmdBpClr
    call StrCmpA
    jne @F
    mov apiErrFlag, 0
    xor esi, esi
ras_bpc:
    cmp esi, MAX_BPOINTS
    jae ras_bpc_done
    mov bpActive[esi*4], 0
    inc esi
    jmp ras_bpc
ras_bpc_done:
    mov esi, OFFSET jCmdBpClr
    call EmitJsonState
    jmp ras_loop

    ; WATCH <ret|canary|0xaddr|off>
@@: mov esi, OFFSET apiTok1
    mov edi, OFFSET jCmdWatch
    call StrCmpA
    jne @F
    mov apiErrFlag, 0
    mov esi, OFFSET apiTok2
    mov edi, OFFSET kwOff
    call StrCmpA
    jne ras_w_ret
    mov watchActive, 0
    jmp ras_w_done
ras_w_ret:
    mov esi, OFFSET apiTok2
    mov edi, OFFSET kwRet
    call StrCmpA
    jne ras_w_can
    mov eax, vBP
    add eax, 4
    jmp ras_w_set
ras_w_can:
    mov esi, OFFSET apiTok2
    mov edi, OFFSET kwCanary
    call StrCmpA
    jne ras_w_addr
    mov eax, vBP
    sub eax, 4
    jmp ras_w_set
ras_w_addr:
    mov esi, OFFSET apiTok2
    call ResolveAddrArg
    jc  ras_w_done
ras_w_set:
    cmp eax, MEM_SIZE - 4
    ja  ras_w_done
    mov watchActive, 1
    mov watchAddr, eax
    mov ebx, DWORD PTR vmMem[eax]
    mov watchLastVal, ebx
ras_w_done:
    mov esi, OFFSET jCmdWatch
    call EmitJsonState
    jmp ras_loop

    ; MATRIX
@@: mov esi, OFFSET apiTok1
    mov edi, OFFSET jCmdMatrix
    call StrCmpA
    jne @F
    call EmitMatrixJson
    jmp ras_loop

    ; Unknown command
@@: mov apiErrFlag, 1
    mov esi, OFFSET jErrBadCmd
    mov edi, OFFSET apiErrBuf
    call StrCopyA
    mov esi, OFFSET apiTok1
    call EmitJsonState
    jmp ras_loop

ras_exit:
    popad
    ret
RunApiServer ENDP

;=============================================================================
;  Dual Console + Pipe Safe Irvine32 Runtime Layer
;  Ensures bin\PWNWARE.exe works identically in interactive Win32 consoles
;  (with full SetConsoleTextAttribute colors) and redirected stdin/stdout pipes
;=============================================================================
.data
ioOutHandle DWORD 0
ioInHandle  DWORD 0
ioBytesDone DWORD 0
ioRfBytes   DWORD 0
ioCharBuf   BYTE 0
ioNumBuf    BYTE 16 DUP(0)
ioRngSeed   DWORD 12345678h

.code
IoEnsureHandles PROC
    pushad
    cmp ioOutHandle, 0
    jne ioeh_done
    INVOKE GetStdHandle, -11
    mov ioOutHandle, eax
    INVOKE GetStdHandle, -10
    mov ioInHandle, eax
ioeh_done:
    popad
    ret
IoEnsureHandles ENDP

IoWriteBuf PROC
    pushad
    call IoEnsureHandles
    INVOKE WriteFile, ioOutHandle, edx, ecx, ADDR ioBytesDone, 0
    popad
    ret
IoWriteBuf ENDP

WriteString PROC
    pushad
    mov esi, edx
    xor ecx, ecx
ws_len_loop:
    cmp BYTE PTR [esi+ecx], 0
    je  ws_len_done
    inc ecx
    jmp ws_len_loop
ws_len_done:
    call IoWriteBuf
    popad
    ret
WriteString ENDP

WriteChar PROC
    pushad
    mov ioCharBuf, al
    mov edx, OFFSET ioCharBuf
    mov ecx, 1
    call IoWriteBuf
    popad
    ret
WriteChar ENDP

Crlf PROC
    push eax
    mov al, 13
    call WriteChar
    mov al, 10
    call WriteChar
    pop eax
    ret
Crlf ENDP

WriteDec PROC
    pushad
    mov edi, OFFSET ioNumBuf + 15
    mov BYTE PTR [edi], 0
    mov ebx, 10
wd_div_loop:
    xor edx, edx
    div ebx
    add dl, '0'
    dec edi
    mov [edi], dl
    test eax, eax
    jnz wd_div_loop
    mov edx, edi
    call WriteString
    popad
    ret
WriteDec ENDP

WriteInt PROC
    pushad
    test eax, eax
    jns wi_pos
    push eax
    mov al, '-'
    call WriteChar
    pop eax
    neg eax
    call WriteDec
    popad
    ret
wi_pos:
    push eax
    mov al, '+'
    call WriteChar
    pop eax
    call WriteDec
    popad
    ret
WriteInt ENDP

WriteHex PROC
    pushad
    mov ecx, 8
    mov edx, eax
wh_loop:
    rol edx, 4
    mov ebx, edx
    and ebx, 0Fh
    mov al, jHexDigits[ebx]
    call WriteChar
    loop wh_loop
    popad
    ret
WriteHex ENDP

ReadChar PROC
    push ecx
    push edx
    call IoEnsureHandles
rc_read_loop:
    INVOKE ReadFile, ioInHandle, ADDR ioCharBuf, 1, ADDR ioBytesDone, 0
    cmp ioBytesDone, 0
    jne rc_chk_cr
    INVOKE ExitProcess, 0
rc_chk_cr:
    mov al, ioCharBuf
    cmp al, 13
    je  rc_read_loop
    cmp al, 10
    je  rc_read_loop
    movzx eax, al
    pop edx
    pop ecx
    ret
ReadChar ENDP

ReadString PROC
    push ebx
    push esi
    push edi
    mov edi, edx
    mov esi, ecx
    dec esi
    xor ebx, ebx
    call IoEnsureHandles
rs_read_loop:
    push edx
    INVOKE ReadFile, ioInHandle, ADDR ioCharBuf, 1, ADDR ioBytesDone, 0
    pop edx
    cmp ioBytesDone, 0
    je  rs_read_done
    mov al, ioCharBuf
    cmp al, 13
    je  rs_read_loop
    cmp al, 10
    je  rs_read_done
    cmp ebx, esi
    jae rs_read_loop
    mov [edi+ebx], al
    inc ebx
    jmp rs_read_loop
rs_read_done:
    mov BYTE PTR [edi+ebx], 0
    mov eax, ebx
    pop edi
    pop esi
    pop ebx
    ret
ReadString ENDP

Randomize PROC
    pushad
    INVOKE GetTickCount
    mov ioRngSeed, eax
    popad
    ret
Randomize ENDP

Random32 PROC
    push edx
    mov eax, 343FDh
    imul ioRngSeed
    add eax, 269EC3h
    mov ioRngSeed, eax
    pop edx
    ret
Random32 ENDP

RandomRange PROC
    push ebx
    push edx
    mov ebx, eax
    call Random32
    shr eax, 8
    xor edx, edx
    div ebx
    mov eax, edx
    pop edx
    pop ebx
    ret
RandomRange ENDP

SetTextColor PROC
    pushad
    call IoEnsureHandles
    movzx eax, ax
    INVOKE SetConsoleTextAttribute, ioOutHandle, ax
    popad
    ret
SetTextColor ENDP

Clrscr PROC
    ret
Clrscr ENDP

OpenInputFile PROC
    INVOKE CreateFile, edx, 80000000h, 1, 0, 3, 80h, 0
    ret
OpenInputFile ENDP

ReadFromFile PROC
    INVOKE ReadFile, eax, edx, ecx, ADDR ioRfBytes, 0
    test eax, eax
    jz  rff_err
    mov eax, ioRfBytes
    ret
rff_err:
    xor eax, eax
    ret
ReadFromFile ENDP

CloseFile PROC
    INVOKE CloseHandle, eax
    ret
CloseFile ENDP

WaitMsg PROC
    ret
WaitMsg ENDP
