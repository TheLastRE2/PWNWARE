;=============================================================================
;  PWNWARE-ASM  |  src/c_compiler.inc
;  Mini-C Lexer, Recursive-Descent Compiler & Test-Vector Builder in MASM
;  Compiles real targets\*.c / *.cpp files into VM bytecode + debug tables
;=============================================================================

TOK_EOF     = 0
TOK_IDENT   = 1
TOK_NUM     = 2
TOK_STR     = 3
TOK_EQ      = 128               ; ==
TOK_NE      = 129               ; !=
TOK_LE      = 130               ; <=
TOK_GE      = 131               ; >=

FIX_FUNC    = 1
FIX_DATA    = 2

.data
lexPos      DWORD 0
lexLine     DWORD 1
tokType     DWORD 0
tokVal      SDWORD 0
tokLine     DWORD 1
tokStr      BYTE 160 DUP(0)

curFuncIdx  DWORD -1
curLocalB   DWORD 0
compErrFlag DWORD 0
compErrLine DWORD 0
compErrMsg  BYTE 96 DUP(0)

symPtrDepth BYTE MAX_SYMS DUP(0)

; String literals for keywords & built-ins
kwInt       BYTE "int",0
kwChar      BYTE "char",0
kwVoid      BYTE "void",0
kwIf        BYTE "if",0
kwElse      BYTE "else",0
kwWhile     BYTE "while",0
kwReturn    BYTE "return",0
kwMain      BYTE "main",0
biPuts      BYTE "puts",0
biPrintf    BYTE "printf",0
biGets      BYTE "gets",0
biMalloc    BYTE "malloc",0
biFree      BYTE "free",0
biPriv      BYTE "priv_op",0

; Default fallback prefix search paths for VS / bin\Debug launches
pfx0        BYTE 0
pfx1        BYTE "..\",0
pfx2        BYTE "..\..\",0
pathTryBuf  BYTE 192 DUP(0)

; Preferred target symbols for dynamic vector calculation
fnAdminShell BYTE "admin_shell",0
fnAdminPanel BYTE "admin_panel",0
fnVuln       BYTE "vuln",0
symBufName   BYTE "buf",0

sOpenFail   BYTE "  [ERROR] Cannot open target C/C++ file: ",0
sCompErr1   BYTE "  [COMPILE ERROR] line ",0
sCompErr2   BYTE ": ",0
sErrSyntax  BYTE "syntax error near token",0
sErrCodeFull BYTE "compiled program exceeds CODE buffer",0
sErrUnkSym  BYTE "undeclared identifier",0
sErrTop     BYTE "unexpected top-level token",0

vecNameA1   BYTE "Stack Overflow -> Stack Machine-Code Stub",0
vecNameA2   BYTE "Stack Overflow -> Ret2Func (admin_shell)",0
vecNameB    BYTE "Heap Overflow  -> Adjacent FuncPtr (admin_panel)",0
vecNameC    BYTE "Heap UAF       -> Freed Chunk Reuse (admin_panel)",0
vecNameNone BYTE "None",0
vecNameTyp  BYTE "User-Typed Input",0

.code

;-----------------------------------------------------------------------------
StrCmpA PROC USES esi edi
; Compare NUL-terminated strings ESI and EDI. Returns ZF=1 if equal.
;-----------------------------------------------------------------------------
sc_loop:
    mov al, [esi]
    mov ah, [edi]
    cmp al, ah
    jne sc_diff
    test al, al
    jz  sc_eq
    inc esi
    inc edi
    jmp sc_loop
sc_eq:
    xor eax, eax
    ret
sc_diff:
    or  eax, 1
    ret
StrCmpA ENDP

;-----------------------------------------------------------------------------
StrCopyA PROC USES eax esi edi
; Copies NUL-terminated ESI -> EDI
;-----------------------------------------------------------------------------
    cld
scpy_loop:
    lodsb
    stosb
    test al, al
    jnz scpy_loop
    ret
StrCopyA ENDP

;-----------------------------------------------------------------------------
IsIdentStart PROC
; Input: AL. Output: CF=1 if [A-Za-z_]
;-----------------------------------------------------------------------------
    cmp al, '_'
    je  iis_yes
    cmp al, 'A'
    jb  iis_no
    cmp al, 'Z'
    jbe iis_yes
    cmp al, 'a'
    jb  iis_no
    cmp al, 'z'
    jbe iis_yes
iis_no:
    clc
    ret
iis_yes:
    stc
    ret
IsIdentStart ENDP

;-----------------------------------------------------------------------------
IsIdentCont PROC
; Input: AL. Output: CF=1 if [A-Za-z0-9_]
;-----------------------------------------------------------------------------
    call IsIdentStart
    jc  iic_yes
    cmp al, '0'
    jb  iic_no
    cmp al, '9'
    jbe iic_yes
iic_no:
    clc
    ret
iic_yes:
    stc
    ret
IsIdentCont ENDP

;-----------------------------------------------------------------------------
IsTypeToken PROC
; Returns ZF=1 if tokType==TOK_IDENT and tokStr is int/char/void.
;-----------------------------------------------------------------------------
    cmp tokType, TOK_IDENT
    jne itt_no
    push esi
    push edi
    mov esi, OFFSET tokStr
    mov edi, OFFSET kwInt
    call StrCmpA
    je  itt_yes
    mov esi, OFFSET tokStr
    mov edi, OFFSET kwChar
    call StrCmpA
    je  itt_yes
    mov esi, OFFSET tokStr
    mov edi, OFFSET kwVoid
    call StrCmpA
    je  itt_yes
    pop edi
    pop esi
itt_no:
    or  eax, 1
    ret
itt_yes:
    pop edi
    pop esi
    xor eax, eax
    ret
IsTypeToken ENDP

;-----------------------------------------------------------------------------
SetCompError PROC
; Input: EDX = error string
;-----------------------------------------------------------------------------
    cmp compErrFlag, 1
    je  sce_done
    mov compErrFlag, 1
    mov eax, tokLine
    mov compErrLine, eax
    push esi
    push edi
    mov esi, edx
    mov edi, OFFSET compErrMsg
    call StrCopyA
    pop edi
    pop esi
sce_done:
    ret
SetCompError ENDP

;-----------------------------------------------------------------------------
LoadSourceFile PROC
; Input: EDX = relative file path (e.g. "targets\stack_overflow.c")
; Output: CF=0 on success, CF=1 on failure. Builds lineOff[] & lineCount.
;-----------------------------------------------------------------------------
    pushad
    mov esi, edx
    mov edi, OFFSET curTargetPath
    call StrCopyA

    ; Try 3 prefixes: "", "..\", "..\..\"
    mov ebx, 0
lsf_try:
    mov edi, OFFSET pathTryBuf
    cmp ebx, 0
    jne @F
    mov esi, OFFSET pfx0
    jmp lsf_cat
@@: cmp ebx, 1
    jne @F
    mov esi, OFFSET pfx1
    jmp lsf_cat
@@: mov esi, OFFSET pfx2
lsf_cat:
    cld
@@: lodsb
    test al, al
    jz  @F
    stosb
    jmp @B
@@: mov esi, OFFSET curTargetPath
    call StrCopyA

    mov edx, OFFSET pathTryBuf
    call OpenInputFile
    cmp eax, INVALID_HANDLE_VALUE
    jne lsf_opened
    inc ebx
    cmp ebx, 3
    jb  lsf_try

    mov edx, OFFSET sOpenFail
    call VMOutStr
    mov edx, OFFSET curTargetPath
    call VMOutStr
    call VMOutCrlf
    popad
    stc
    ret

lsf_opened:
    push eax                        ; file handle
    mov edx, OFFSET srcBuf
    mov ecx, SRC_BUF_MAX - 1
    call ReadFromFile
    mov srcLen, eax
    mov srcBuf[eax], 0
    pop eax
    call CloseFile

    ; Build line table (1-based)
    mov lineCount, 1
    mov lineOff[4], 0
    xor esi, esi
    mov ecx, srcLen
lsf_lines:
    cmp esi, ecx
    jae lsf_done
    cmp srcBuf[esi], 0Ah
    jne lsf_nextc
    mov eax, lineCount
    cmp eax, MAX_LINES - 1
    jae lsf_nextc
    inc eax
    mov lineCount, eax
    mov edx, esi
    inc edx
    mov lineOff[eax*4], edx
lsf_nextc:
    inc esi
    jmp lsf_lines
lsf_done:
    popad
    clc
    ret
LoadSourceFile ENDP

;-----------------------------------------------------------------------------
NextTok PROC
; Scans next token from srcBuf[lexPos] into tokType, tokVal, tokStr, tokLine.
;-----------------------------------------------------------------------------
    pushad
nt_skip:
    mov esi, lexPos
    cmp esi, srcLen
    jae nt_eof
    mov al, srcBuf[esi]
    ; Whitespace
    cmp al, ' '
    je  nt_ws
    cmp al, 9
    je  nt_ws
    cmp al, 0Dh
    je  nt_ws
    cmp al, 0Ah
    jne nt_chk_pp
    inc lexLine
nt_ws:
    inc lexPos
    jmp nt_skip

nt_chk_pp:
    ; Preprocessor '#' line -> skip until '\n'
    cmp al, '#'
    jne nt_chk_sl
nt_pp_loop:
    inc lexPos
    mov esi, lexPos
    cmp esi, srcLen
    jae nt_eof
    cmp srcBuf[esi], 0Ah
    jne nt_pp_loop
    jmp nt_skip

nt_chk_sl:
    ; Comments: '//' or '/*'
    cmp al, '/'
    jne nt_token
    mov edx, esi
    inc edx
    cmp edx, srcLen
    jae nt_token
    mov ah, srcBuf[edx]
    cmp ah, '/'
    jne nt_chk_blk
nt_sl_loop:
    inc lexPos
    mov esi, lexPos
    cmp esi, srcLen
    jae nt_eof
    cmp srcBuf[esi], 0Ah
    jne nt_sl_loop
    jmp nt_skip

nt_chk_blk:
    cmp ah, '*'
    jne nt_token
    add lexPos, 2
nt_blk_loop:
    mov esi, lexPos
    cmp esi, srcLen
    jae nt_eof
    mov al, srcBuf[esi]
    cmp al, 0Ah
    jne @F
    inc lexLine
@@: cmp al, '*'
    jne nt_blk_next
    mov edx, esi
    inc edx
    cmp edx, srcLen
    jae nt_eof
    cmp srcBuf[edx], '/'
    jne nt_blk_next
    add lexPos, 2
    jmp nt_skip
nt_blk_next:
    inc lexPos
    jmp nt_blk_loop

nt_eof:
    mov eax, lexLine
    mov tokLine, eax
    mov tokType, TOK_EOF
    mov tokStr[0], 0
    popad
    ret

nt_token:
    mov edx, lexLine
    mov tokLine, edx
    mov tokVal, 0
    mov tokStr[0], 0

    ; Identifier
    call IsIdentStart
    jnc nt_chk_num
    mov edi, OFFSET tokStr
    xor ecx, ecx
nt_id_loop:
    mov esi, lexPos
    cmp esi, srcLen
    jae nt_id_done
    mov al, srcBuf[esi]
    call IsIdentCont
    jnc nt_id_done
    cmp ecx, NAME_STRIDE - 2
    jae @F
    mov [edi+ecx], al
    inc ecx
@@: inc lexPos
    jmp nt_id_loop
nt_id_done:
    mov BYTE PTR [edi+ecx], 0
    mov tokType, TOK_IDENT
    popad
    ret

nt_chk_num:
    cmp al, '0'
    jb  nt_chk_str
    cmp al, '9'
    ja  nt_chk_str
    ; Hex 0x...?
    cmp al, '0'
    jne nt_dec
    mov edx, esi
    inc edx
    cmp edx, srcLen
    jae nt_dec
    mov ah, srcBuf[edx]
    cmp ah, 'x'
    je  nt_hex
    cmp ah, 'X'
    je  nt_hex
nt_dec:
    xor ebx, ebx
nt_dec_loop:
    mov esi, lexPos
    cmp esi, srcLen
    jae nt_num_done
    movzx eax, BYTE PTR srcBuf[esi]
    cmp al, '0'
    jb  nt_num_done
    cmp al, '9'
    ja  nt_num_done
    sub al, '0'
    imul ebx, 10
    add ebx, eax
    inc lexPos
    jmp nt_dec_loop
nt_hex:
    add lexPos, 2
    xor ebx, ebx
nt_hex_loop:
    mov esi, lexPos
    cmp esi, srcLen
    jae nt_num_done
    movzx eax, BYTE PTR srcBuf[esi]
    cmp al, '0'
    jb  nt_num_done
    cmp al, '9'
    jbe nt_hd
    cmp al, 'A'
    jb  nt_num_done
    cmp al, 'F'
    jbe nt_hu
    cmp al, 'a'
    jb  nt_num_done
    cmp al, 'f'
    ja  nt_num_done
    sub al, 'a' - 10
    jmp nt_hadd
nt_hu:
    sub al, 'A' - 10
    jmp nt_hadd
nt_hd:
    sub al, '0'
nt_hadd:
    shl ebx, 4
    add ebx, eax
    inc lexPos
    jmp nt_hex_loop
nt_num_done:
    mov tokVal, ebx
    mov tokType, TOK_NUM
    popad
    ret

nt_chk_str:
    cmp al, '"'
    jne nt_chk_chr
    inc lexPos
    mov edi, OFFSET tokStr
    xor ecx, ecx
nt_str_loop:
    mov esi, lexPos
    cmp esi, srcLen
    jae nt_str_done
    mov al, srcBuf[esi]
    inc lexPos
    cmp al, '"'
    je  nt_str_done
    cmp al, '\'
    jne nt_str_put
    mov esi, lexPos
    cmp esi, srcLen
    jae nt_str_done
    mov al, srcBuf[esi]
    inc lexPos
    cmp al, 'n'
    jne @F
    mov al, 0Ah
    jmp nt_str_put
@@: cmp al, 'r'
    jne @F
    mov al, 0Dh
    jmp nt_str_put
@@: cmp al, 't'
    jne @F
    mov al, 09h
    jmp nt_str_put
@@: cmp al, '0'
    jne nt_str_put
    xor al, al
nt_str_put:
    cmp ecx, 150
    jae nt_str_loop
    mov [edi+ecx], al
    inc ecx
    jmp nt_str_loop
nt_str_done:
    mov BYTE PTR [edi+ecx], 0
    mov tokType, TOK_STR
    popad
    ret

nt_chk_chr:
    cmp al, 27h                     ; single quote '
    jne nt_punct
    inc lexPos
    mov esi, lexPos
    xor ebx, ebx
    cmp esi, srcLen
    jae nt_chr_done
    movzx ebx, BYTE PTR srcBuf[esi]
    inc lexPos
    cmp bl, '\'
    jne nt_chr_end
    mov esi, lexPos
    cmp esi, srcLen
    jae nt_chr_done
    mov bl, srcBuf[esi]
    inc lexPos
    cmp bl, 'n'
    jne @F
    mov bl, 0Ah
    jmp nt_chr_end
@@: cmp bl, '0'
    jne nt_chr_end
    xor bl, bl
nt_chr_end:
    mov esi, lexPos
    cmp esi, srcLen
    jae nt_chr_done
    cmp srcBuf[esi], 27h
    jne nt_chr_done
    inc lexPos
nt_chr_done:
    mov tokVal, ebx
    mov tokType, TOK_NUM
    popad
    ret

nt_punct:
    movzx eax, BYTE PTR srcBuf[esi]
    inc lexPos
    mov edx, lexPos
    cmp edx, srcLen
    jae nt_one_p
    mov ah, srcBuf[edx]
    ; Check ==, !=, <=, >= explicitly
    cmp al, '='
    jne @F
    cmp ah, '='
    jne nt_one_p
    inc lexPos
    mov tokType, TOK_EQ
    popad
    ret
@@: cmp al, '!'
    jne @F
    cmp ah, '='
    jne nt_one_p
    inc lexPos
    mov tokType, TOK_NE
    popad
    ret
@@: cmp al, '<'
    jne @F
    cmp ah, '='
    jne nt_one_p
    inc lexPos
    mov tokType, TOK_LE
    popad
    ret
@@: cmp al, '>'
    jne nt_one_p
    cmp ah, '='
    jne nt_one_p
    inc lexPos
    mov tokType, TOK_GE
    popad
    ret
nt_p1:
nt_one_p:
    movzx eax, al
    mov tokType, eax
    popad
    ret
NextTok ENDP

;-----------------------------------------------------------------------------
ExpectTok PROC
; Input: EAX = expected tokType. Consumes if match, else records error.
;-----------------------------------------------------------------------------
    cmp tokType, eax
    je  et_ok
    mov edx, OFFSET sErrSyntax
    call SetCompError
    ret
et_ok:
    call NextTok
    ret
ExpectTok ENDP

;-----------------------------------------------------------------------------
; Emitter Helpers
;-----------------------------------------------------------------------------
EmitByte PROC USES eax ebx
    mov ebx, codeLen
    cmp ebx, CODE_BUF_MAX - 1
    jb  @F
    mov edx, OFFSET sErrCodeFull
    call SetCompError
    ret
@@: mov emitCode[ebx], al
    mov ax, WORD PTR tokLine
    mov bcLine[ebx*2], ax
    inc codeLen
    ret
EmitByte ENDP

EmitDword PROC USES ecx
    mov ecx, 4
ed_loop:
    call EmitByte
    shr eax, 8
    loop ed_loop
    ret
EmitDword ENDP

EmitOp0 PROC
    call EmitByte
    ret
EmitOp0 ENDP

EmitOp1 PROC USES eax
; AL = opcode, EBX = imm32
    call EmitByte
    mov eax, ebx
    call EmitDword
    ret
EmitOp1 ENDP

EmitStringLit PROC USES ebx ecx esi edi
; Copies tokStr into emitData[dataLen]. Returns EAX = data offset.
;-----------------------------------------------------------------------------
    mov eax, dataLen
    push eax
    mov esi, OFFSET tokStr
    mov edi, OFFSET emitData
    add edi, eax
esl_loop:
    mov ecx, dataLen
    cmp ecx, DATA_BUF_MAX - 2
    jae esl_done
    lodsb
    stosb
    inc dataLen
    test al, al
    jnz esl_loop
    pop eax
    ret
esl_done:
    mov BYTE PTR [edi], 0
    inc dataLen
    pop eax
    ret
EmitStringLit ENDP

AddFixup PROC USES ebx edx
; EAX = codeOffset of 4-byte arg, BL = kind, ECX = target
;-----------------------------------------------------------------------------
    mov edx, fixCount
    cmp edx, MAX_FIXUPS
    jae af_done
    mov fixCodeOff[edx*4], eax
    movzx eax, bl
    mov fixKind[edx*4], eax
    mov fixTarget[edx*4], ecx
    inc fixCount
af_done:
    ret
AddFixup ENDP

;-----------------------------------------------------------------------------
; Symbol & Function Tables
;-----------------------------------------------------------------------------
FindFunc PROC USES ebx ecx esi edi
; Input: ESI = name ptr -> EAX = funcIdx or -1
;-----------------------------------------------------------------------------
    xor ebx, ebx
ff_loop:
    cmp ebx, fnCount
    jae ff_none
    mov edi, ebx
    imul edi, NAME_STRIDE
    add edi, OFFSET fnNames
    call StrCmpA
    je  ff_found
    inc ebx
    jmp ff_loop
ff_found:
    mov eax, ebx
    ret
ff_none:
    mov eax, -1
    ret
FindFunc ENDP

FindOrAddFunc PROC USES ebx esi edi
; Input: ESI = name ptr -> EAX = funcIdx
;-----------------------------------------------------------------------------
    call FindFunc
    cmp eax, -1
    jne faf_ret
    mov eax, fnCount
    cmp eax, MAX_FUNCS
    jae faf_ret
    mov edi, eax
    imul edi, NAME_STRIDE
    add edi, OFFSET fnNames
    call StrCopyA
    mov fnAddr[eax*4], 0
    mov fnEnd[eax*4], 0
    mov fnParams[eax*4], 0
    mov fnDefined[eax*4], 0
    mov fnLocalBytes[eax*4], 0
    inc fnCount
faf_ret:
    ret
FindOrAddFunc ENDP

FindLocalSym PROC USES ebx esi edi
; Input: ESI = name ptr, EAX = funcIdx -> EAX = symIdx or -1
;-----------------------------------------------------------------------------
    mov ecx, eax
    xor ebx, ebx
fls_loop:
    cmp ebx, symCount
    jae fls_none
    cmp symFunc[ebx*4], ecx
    jne fls_next
    mov edi, ebx
    imul edi, NAME_STRIDE
    add edi, OFFSET symNames
    call StrCmpA
    je  fls_found
fls_next:
    inc ebx
    jmp fls_loop
fls_found:
    mov eax, ebx
    ret
fls_none:
    mov eax, -1
    ret
FindLocalSym ENDP

AddLocalSym PROC USES ebx ecx edx esi edi
; Input: ESI = name, EAX = funcIdx, EBX = bpOff, ECX = size, EDX = kind
; Output: EAX = symIdx
;-----------------------------------------------------------------------------
    mov edi, symCount
    cmp edi, MAX_SYMS
    jae als_done
    mov symFunc[edi*4], eax
    mov symOff[edi*4], ebx
    mov symSize[edi*4], ecx
    mov symKind[edi*4], edx
    mov symPtrDepth[edi], 0
    push edi
    imul edi, NAME_STRIDE
    add edi, OFFSET symNames
    call StrCopyA
    pop edi
    inc symCount
als_done:
    mov eax, edi
    ret
AddLocalSym ENDP

;-----------------------------------------------------------------------------
; Expression Parser (leaves 1 value on VM operand stack)
;-----------------------------------------------------------------------------
ParseExpr PROC
    call ParseCmp
    ret
ParseExpr ENDP

ParseCmp PROC
    call ParseAdd
pc_loop:
    mov eax, tokType
    cmp eax, TOK_EQ
    je  pc_eq
    cmp eax, TOK_NE
    je  pc_ne
    cmp eax, '<'
    je  pc_lt
    cmp eax, '>'
    je  pc_gt
    cmp eax, TOK_LE
    je  pc_le
    cmp eax, TOK_GE
    je  pc_ge
    ret
pc_eq:
    call NextTok
    call ParseAdd
    mov al, OP_EQ
    call EmitOp0
    jmp pc_loop
pc_ne:
    call NextTok
    call ParseAdd
    mov al, OP_NE
    call EmitOp0
    jmp pc_loop
pc_lt:
    call NextTok
    call ParseAdd
    mov al, OP_LT
    call EmitOp0
    jmp pc_loop
pc_gt:
    call NextTok
    call ParseAdd
    mov al, OP_GT
    call EmitOp0
    jmp pc_loop
pc_le:
    call NextTok
    call ParseAdd
    mov al, OP_LE
    call EmitOp0
    jmp pc_loop
pc_ge:
    call NextTok
    call ParseAdd
    mov al, OP_GE
    call EmitOp0
    jmp pc_loop
ParseCmp ENDP

ParseAdd PROC
    call ParseMul
pa_loop:
    mov eax, tokType
    cmp eax, '+'
    je  pa_plus
    cmp eax, '-'
    je  pa_minus
    ret
pa_plus:
    call NextTok
    call ParseMul
    mov al, OP_ADD
    call EmitOp0
    jmp pa_loop
pa_minus:
    call NextTok
    call ParseMul
    mov al, OP_SUB
    call EmitOp0
    jmp pa_loop
ParseAdd ENDP

ParseMul PROC
    call ParseUnary
pm_loop:
    mov eax, tokType
    cmp eax, '*'
    je  pm_star
    cmp eax, '/'
    je  pm_slash
    ret
pm_star:
    call NextTok
    call ParseUnary
    mov al, OP_MUL
    call EmitOp0
    jmp pm_loop
pm_slash:
    call NextTok
    call ParseUnary
    mov al, OP_DIV
    call EmitOp0
    jmp pm_loop
ParseMul ENDP

ParseUnary PROC
    cmp tokType, '-'
    jne pu_amp
    call NextTok
    call ParseUnary
    mov al, OP_NEG
    call EmitOp0
    ret
pu_amp:
    cmp tokType, '&'
    jne pu_star
    call NextTok
    cmp tokType, TOK_IDENT
    je  @F
    mov edx, OFFSET sErrSyntax
    call SetCompError
    ret
@@: mov esi, OFFSET tokStr
    mov eax, curFuncIdx
    call FindLocalSym
    cmp eax, -1
    je  pu_amp_fn
    mov ebx, symOff[eax*4]
    mov al, OP_LEABP
    call EmitOp1
    call NextTok
    ret
pu_amp_fn:
    mov esi, OFFSET tokStr
    call FindOrAddFunc
    mov ecx, eax
    mov eax, codeLen
    inc eax
    mov bl, FIX_FUNC
    call AddFixup
    mov al, OP_ADDR
    xor ebx, ebx
    call EmitOp1
    call NextTok
    ret
pu_star:
    cmp tokType, '*'
    jne pu_primary
    call NextTok
    call ParseUnary
    mov al, OP_LOAD
    call EmitOp0
    ret
pu_primary:
    call ParsePrimary
    ret
ParseUnary ENDP

;-----------------------------------------------------------------------------
SkipBalancedParens PROC
; Assumes '(' was just consumed; skips tokens until matching ')'.
;-----------------------------------------------------------------------------
    push ebx
    mov ebx, 1
sbp_loop:
    cmp tokType, TOK_EOF
    je  sbp_done
    cmp tokType, '('
    jne @F
    inc ebx
    jmp sbp_next
@@: cmp tokType, ')'
    jne sbp_next
    dec ebx
    jz  sbp_end
sbp_next:
    call NextTok
    jmp sbp_loop
sbp_end:
    call NextTok
sbp_done:
    pop ebx
    ret
SkipBalancedParens ENDP

;-----------------------------------------------------------------------------
ParsePrimary PROC
    cmp tokType, TOK_NUM
    jne pp_str
    mov ebx, tokVal
    mov al, OP_PUSH
    call EmitOp1
    call NextTok
    ret

pp_str:
    cmp tokType, TOK_STR
    jne pp_paren
    call EmitStringLit              ; EAX = dataOff
    mov ecx, eax
    mov eax, codeLen
    inc eax
    mov bl, FIX_DATA
    call AddFixup
    mov al, OP_ADDR
    xor ebx, ebx
    call EmitOp1
    call NextTok
    ret

pp_paren:
    cmp tokType, '('
    jne pp_ident
    call NextTok
    ; Check for C cast e.g. (int *) or (void (**)())
    call IsTypeToken
    jne pp_grouped
    call SkipBalancedParens
    call ParseUnary
    ret
pp_grouped:
    call ParseExpr
    mov eax, ')'
    call ExpectTok
    ret

pp_ident:
    cmp tokType, TOK_IDENT
    je  pp_id_ok
    mov edx, OFFSET sErrSyntax
    call SetCompError
    call NextTok
    ret

pp_id_ok:
    sub esp, NAME_STRIDE
    mov edi, esp
    mov esi, OFFSET tokStr
    call StrCopyA
    call NextTok

    cmp tokType, '('
    jne pp_chk_idx
    ; Function call in expression (pushReturn = 1)
    mov esi, esp
    mov al, 1
    call ParseCallArgs
    add esp, NAME_STRIDE
    ret

pp_chk_idx:
    cmp tokType, '['
    jne pp_var
    mov esi, esp
    mov eax, curFuncIdx
    call FindLocalSym
    cmp eax, -1
    jne @F
    mov edx, OFFSET sErrUnkSym
    call SetCompError
    add esp, NAME_STRIDE
    ret
@@: push eax                        ; symIdx
    mov ebx, symOff[eax*4]
    mov edx, symKind[eax*4]
    push edx
    mov al, OP_LEABP
    call EmitOp1
    call NextTok                    ; skip '['
    call ParseExpr                  ; index
    mov eax, ']'
    call ExpectTok
    pop edx
    pop eax
    cmp edx, SYM_CHAR_ARR
    je  pp_idx_byte
    mov al, OP_PUSH
    mov ebx, 4
    call EmitOp1
    mov al, OP_MUL
    call EmitOp0
    mov al, OP_ADD
    call EmitOp0
    mov al, OP_LOAD
    call EmitOp0
    add esp, NAME_STRIDE
    ret
pp_idx_byte:
    mov al, OP_ADD
    call EmitOp0
    mov al, OP_LOADB
    call EmitOp0
    add esp, NAME_STRIDE
    ret

pp_var:
    mov esi, esp
    mov eax, curFuncIdx
    call FindLocalSym
    cmp eax, -1
    je  pp_chk_fn
    mov ebx, symOff[eax*4]
    mov edx, symKind[eax*4]
    push edx
    mov al, OP_LEABP
    call EmitOp1
    pop edx
    cmp edx, SYM_CHAR_ARR
    je  pp_var_done
    cmp edx, SYM_INT_ARR
    je  pp_var_done
    mov al, OP_LOAD
    call EmitOp0
pp_var_done:
    add esp, NAME_STRIDE
    ret

pp_chk_fn:
    mov esi, esp
    call FindFunc
    cmp eax, -1
    jne @F
    ; allow implicit forward function reference in expressions
    mov esi, esp
    call FindOrAddFunc
@@: mov ecx, eax
    mov eax, codeLen
    inc eax
    mov bl, FIX_FUNC
    call AddFixup
    mov al, OP_ADDR
    xor ebx, ebx
    call EmitOp1
    add esp, NAME_STRIDE
    ret
ParsePrimary ENDP

;-----------------------------------------------------------------------------
ParseCallArgs PROC
; Input: ESI = callee name, AL = needsRetVal (0 or 1). Assumes '(' is next.
;-----------------------------------------------------------------------------
    push ebx
    push ecx
    push edx
    push esi
    movzx edx, al                   ; EDX = needsRetVal
    mov eax, '('
    call ExpectTok

    ; Check built-in functions first
    push edi
    mov edi, OFFSET biPuts
    call StrCmpA
    pop edi
    je  pca_puts

    push edi
    mov edi, OFFSET biGets
    call StrCmpA
    pop edi
    je  pca_gets

    push edi
    mov edi, OFFSET biMalloc
    call StrCmpA
    pop edi
    je  pca_malloc

    push edi
    mov edi, OFFSET biFree
    call StrCmpA
    pop edi
    je  pca_free

    push edi
    mov edi, OFFSET biPriv
    call StrCmpA
    pop edi
    je  pca_priv

    push edi
    mov edi, OFFSET biPrintf
    call StrCmpA
    pop edi
    je  pca_printf

    ; Regular C user function
    call FindOrAddFunc
    mov ebx, eax                    ; callee funcIdx
    xor ecx, ecx                    ; arg count
    cmp tokType, ')'
    je  pca_do_call
pca_arg_loop:
    push ebx
    push ecx
    push edx
    call ParseExpr
    pop edx
    pop ecx
    pop ebx
    inc ecx
    cmp tokType, ','
    jne pca_do_call
    push ebx
    push ecx
    push edx
    call NextTok
    pop edx
    pop ecx
    pop ebx
    jmp pca_arg_loop
pca_do_call:
    push ebx
    push ecx
    push edx
    mov eax, ')'
    call ExpectTok
    pop edx
    pop ecx
    pop ebx
    ; Emit OP_CALL + fixup
    mov eax, codeLen
    inc eax
    push ebx
    push ecx
    mov ecx, ebx
    mov bl, FIX_FUNC
    call AddFixup
    pop ecx
    pop ebx
    mov al, OP_CALL
    xor ebx, ebx
    call EmitOp1
    cmp ecx, 0
    je  @F
    mov al, OP_POPN
    mov ebx, ecx
    call EmitOp1
@@: cmp edx, 1
    jne pca_ret
    mov al, OP_GETRV
    call EmitOp0
    jmp pca_ret

pca_puts:
    push edx
    call ParseExpr
    mov eax, ')'
    call ExpectTok
    mov al, OP_PUTS
    call EmitOp0
    pop edx
    jmp pca_push0_if_needed

pca_gets:
    push edx
    call ParseExpr
    mov eax, ')'
    call ExpectTok
    mov al, OP_GETS
    call EmitOp0
    pop edx
    jmp pca_push0_if_needed

pca_malloc:
    push edx
    call ParseExpr
    mov eax, ')'
    call ExpectTok
    mov al, OP_MALLOC
    call EmitOp0
    pop edx
    cmp edx, 0
    jne pca_ret
    mov al, OP_POP
    call EmitOp0
    jmp pca_ret

pca_free:
    push edx
    call ParseExpr
    mov eax, ')'
    call ExpectTok
    mov al, OP_FREE
    call EmitOp0
    pop edx
    jmp pca_push0_if_needed

pca_priv:
    push edx
    mov eax, ')'
    call ExpectTok
    mov al, OP_PRIV
    call EmitOp0
    pop edx
    jmp pca_push0_if_needed

pca_printf:
    xor ecx, ecx
    cmp tokType, ')'
    je  pca_pf_end
pca_pf_loop:
    push ecx
    push edx
    call ParseExpr
    pop edx
    pop ecx
    inc ecx
    cmp tokType, ','
    jne pca_pf_end
    push ecx
    push edx
    call NextTok
    pop edx
    pop ecx
    jmp pca_pf_loop
pca_pf_end:
    push ecx
    push edx
    mov eax, ')'
    call ExpectTok
    pop edx
    pop ecx
    mov al, OP_PRINTF
    mov ebx, ecx
    call EmitOp1

pca_push0_if_needed:
    cmp edx, 1
    jne pca_ret
    mov al, OP_PUSH
    xor ebx, ebx
    call EmitOp1
pca_ret:
    pop esi
    pop edx
    pop ecx
    pop ebx
    ret
ParseCallArgs ENDP

;-----------------------------------------------------------------------------
ParseLocalDecl PROC
; Parses: int/char/void [*] [(*name)()] ident [[N]] [= expr] ;
;-----------------------------------------------------------------------------
    LOCAL baseIsChar:DWORD
    LOCAL ptrD:DWORD
    LOCAL symK:DWORD
    LOCAL rawSz:DWORD
    LOCAL alignSz:DWORD
    LOCAL locName[NAME_STRIDE]:BYTE

    mov baseIsChar, 0
    mov esi, OFFSET tokStr
    mov edi, OFFSET kwChar
    call StrCmpA
    jne @F
    mov baseIsChar, 1
@@: call NextTok                    ; eat base type

    mov ptrD, 0
    ; Function pointer syntax: (*name)() or (**name)()
    cmp tokType, '('
    jne pld_stars
    call NextTok
@@: cmp tokType, '*'
    jne @F
    inc ptrD
    call NextTok
    jmp @B
@@: cmp tokType, TOK_IDENT
    je  @F
    mov edx, OFFSET sErrSyntax
    call SetCompError
    ret
@@: mov esi, OFFSET tokStr
    lea edi, locName
    call StrCopyA
    call NextTok
    mov eax, ')'
    call ExpectTok
    cmp tokType, '('
    jne pld_after_name
    call NextTok
    call SkipBalancedParens
    jmp pld_after_name

pld_stars:
    cmp tokType, '*'
    jne pld_name
    inc ptrD
    call NextTok
    jmp pld_stars

pld_name:
    cmp tokType, TOK_IDENT
    je  @F
    mov edx, OFFSET sErrSyntax
    call SetCompError
    ret
@@: mov esi, OFFSET tokStr
    lea edi, locName
    call StrCopyA
    call NextTok

pld_after_name:
    mov rawSz, 4
    mov alignSz, 4
    mov eax, SYM_SCALAR
    cmp ptrD, 0
    je  @F
    mov eax, SYM_PTR
@@: mov symK, eax

    cmp tokType, '['
    jne pld_alloc
    call NextTok
    cmp tokType, TOK_NUM
    je  @F
    mov edx, OFFSET sErrSyntax
    call SetCompError
    ret
@@: mov ecx, tokVal
    call NextTok
    mov eax, ']'
    call ExpectTok
    cmp baseIsChar, 1
    jne pld_intarr
    cmp ptrD, 0
    jne pld_intarr
    mov symK, SYM_CHAR_ARR
    mov rawSz, ecx
    mov eax, ecx
    add eax, 3
    and eax, NOT 3
    cmp eax, 4
    jae @F
    mov eax, 4
@@: mov alignSz, eax
    jmp pld_alloc
pld_intarr:
    mov symK, SYM_INT_ARR
    shl ecx, 2
    mov rawSz, ecx
    mov alignSz, ecx

pld_alloc:
    mov eax, curLocalB
    add eax, alignSz
    mov curLocalB, eax
    neg eax
    mov ebx, eax                    ; bpOffset = -curLocalB

    lea esi, locName
    mov eax, curFuncIdx
    mov ecx, rawSz
    mov edx, symK
    call AddLocalSym
    mov edx, ptrD
    mov symPtrDepth[eax], dl

    cmp tokType, '='
    jne pld_semi
    push ebx
    call NextTok
    call ParseExpr
    pop ebx
    mov al, OP_LEABP
    call EmitOp1
    mov al, OP_STORE
    call EmitOp0

pld_semi:
    mov eax, ';'
    call ExpectTok
    ret
ParseLocalDecl ENDP

;-----------------------------------------------------------------------------
ParseStmt PROC
    LOCAL tmpName[NAME_STRIDE]:BYTE
    LOCAL off1:DWORD
    LOCAL off2:DWORD

    cmp compErrFlag, 1
    je  ps_abort

    ; Compound block { ... }
    cmp tokType, '{'
    jne ps_semi
    call NextTok
ps_blk:
    cmp tokType, '}'
    je  ps_blk_end
    cmp tokType, TOK_EOF
    je  ps_blk_end
    cmp compErrFlag, 1
    je  ps_abort
    call ParseStmt
    jmp ps_blk
ps_blk_end:
    mov eax, '}'
    call ExpectTok
    ret

ps_semi:
    cmp tokType, ';'
    jne ps_type
    call NextTok
    ret

ps_type:
    call IsTypeToken
    jne ps_if
    call ParseLocalDecl
    ret

ps_if:
    cmp tokType, TOK_IDENT
    jne ps_indcall
    mov esi, OFFSET tokStr
    mov edi, OFFSET kwIf
    call StrCmpA
    jne ps_while
    call NextTok
    mov eax, '('
    call ExpectTok
    call ParseExpr
    mov eax, ')'
    call ExpectTok
    mov eax, codeLen
    inc eax
    mov off1, eax
    mov al, OP_JZ
    xor ebx, ebx
    call EmitOp1
    call ParseStmt
    cmp tokType, TOK_IDENT
    jne ps_if_noelse
    mov esi, OFFSET tokStr
    mov edi, OFFSET kwElse
    call StrCmpA
    jne ps_if_noelse
    mov eax, codeLen
    inc eax
    mov off2, eax
    mov al, OP_JMP
    xor ebx, ebx
    call EmitOp1
    mov ebx, off1
    mov eax, codeLen
    mov DWORD PTR emitCode[ebx], eax
    call NextTok
    call ParseStmt
    mov ebx, off2
    mov eax, codeLen
    mov DWORD PTR emitCode[ebx], eax
    ret
ps_if_noelse:
    mov ebx, off1
    mov eax, codeLen
    mov DWORD PTR emitCode[ebx], eax
    ret

ps_while:
    mov esi, OFFSET tokStr
    mov edi, OFFSET kwWhile
    call StrCmpA
    jne ps_ret
    call NextTok
    mov eax, codeLen
    mov off1, eax                   ; loop top
    mov eax, '('
    call ExpectTok
    call ParseExpr
    mov eax, ')'
    call ExpectTok
    mov eax, codeLen
    inc eax
    mov off2, eax                   ; jz exit patch
    mov al, OP_JZ
    xor ebx, ebx
    call EmitOp1
    call ParseStmt
    mov al, OP_JMP
    mov ebx, off1
    call EmitOp1
    mov ebx, off2
    mov eax, codeLen
    mov DWORD PTR emitCode[ebx], eax
    ret

ps_ret:
    mov esi, OFFSET tokStr
    mov edi, OFFSET kwReturn
    call StrCmpA
    jne ps_ident
    call NextTok
    cmp tokType, ';'
    je  @F
    call ParseExpr
    mov al, OP_SETRV
    call EmitOp0
@@: mov eax, ';'
    call ExpectTok
    mov al, OP_LEAVE
    call EmitOp0
    mov al, OP_RET
    call EmitOp0
    ret

ps_indcall:
    ; (*fn)(args);
    cmp tokType, '('
    jne ps_deref
    call NextTok
    mov eax, '*'
    call ExpectTok
    cmp tokType, TOK_IDENT
    je  @F
    mov edx, OFFSET sErrSyntax
    call SetCompError
    ret
@@: mov esi, OFFSET tokStr
    lea edi, tmpName
    call StrCopyA
    call NextTok
    mov eax, ')'
    call ExpectTok
    mov eax, '('
    call ExpectTok
    xor ecx, ecx
    cmp tokType, ')'
    je  ps_ic_go
ps_ic_args:
    push ecx
    call ParseExpr
    pop ecx
    inc ecx
    cmp tokType, ','
    jne ps_ic_go
    push ecx
    call NextTok
    pop ecx
    jmp ps_ic_args
ps_ic_go:
    push ecx
    mov eax, ')'
    call ExpectTok
    mov eax, ';'
    call ExpectTok
    lea esi, tmpName
    mov eax, curFuncIdx
    call FindLocalSym
    cmp eax, -1
    jne @F
    pop ecx
    mov edx, OFFSET sErrUnkSym
    call SetCompError
    ret
@@: mov ebx, symOff[eax*4]
    movzx edx, symPtrDepth[eax]
    mov al, OP_LEABP
    call EmitOp1
    mov al, OP_LOAD
    call EmitOp0
    cmp edx, 2
    jb  @F
    mov al, OP_LOAD
    call EmitOp0
@@: mov al, OP_CALLI
    call EmitOp0
    pop ecx
    cmp ecx, 0
    je  ps_abort
    mov al, OP_POPN
    mov ebx, ecx
    call EmitOp1
    ret

ps_deref:
    ; *ptr = expr;
    cmp tokType, '*'
    jne ps_bad
    call NextTok
    cmp tokType, TOK_IDENT
    je  @F
    mov edx, OFFSET sErrSyntax
    call SetCompError
    ret
@@: mov esi, OFFSET tokStr
    mov eax, curFuncIdx
    call FindLocalSym
    cmp eax, -1
    jne @F
    mov edx, OFFSET sErrUnkSym
    call SetCompError
    ret
@@: push eax
    call NextTok
    mov eax, '='
    call ExpectTok
    call ParseExpr
    mov eax, ';'
    call ExpectTok
    pop eax
    mov ebx, symOff[eax*4]
    mov al, OP_LEABP
    call EmitOp1
    mov al, OP_LOAD
    call EmitOp0
    mov al, OP_STORE
    call EmitOp0
    ret

ps_ident:
    lea edi, tmpName
    mov esi, OFFSET tokStr
    call StrCopyA
    call NextTok

    cmp tokType, '('
    jne ps_assign
    lea esi, tmpName
    mov al, 0
    call ParseCallArgs
    mov eax, ';'
    call ExpectTok
    ret

ps_assign:
    lea esi, tmpName
    mov eax, curFuncIdx
    call FindLocalSym
    cmp eax, -1
    jne @F
    mov edx, OFFSET sErrUnkSym
    call SetCompError
    ret
@@: push eax                        ; symIdx
    cmp tokType, '['
    je  ps_arr_set
    mov eax, '='
    call ExpectTok
    call ParseExpr
    mov eax, ';'
    call ExpectTok
    pop eax
    mov ebx, symOff[eax*4]
    mov al, OP_LEABP
    call EmitOp1
    mov al, OP_STORE
    call EmitOp0
    ret

ps_arr_set:
    call NextTok                    ; skip '['
    pop eax
    push eax
    mov ebx, symOff[eax*4]
    mov al, OP_LEABP
    call EmitOp1
    call ParseExpr                  ; index
    mov eax, ']'
    call ExpectTok
    pop eax
    push eax
    mov edx, symKind[eax*4]
    cmp edx, SYM_CHAR_ARR
    je  @F
    mov al, OP_PUSH
    mov ebx, 4
    call EmitOp1
    mov al, OP_MUL
    call EmitOp0
@@: mov al, OP_ADD
    call EmitOp0
    mov eax, '='
    call ExpectTok
    call ParseExpr
    mov eax, ';'
    call ExpectTok
    mov al, OP_SWAP
    call EmitOp0
    pop eax
    cmp symKind[eax*4], SYM_CHAR_ARR
    je  @F
    mov al, OP_STORE
    call EmitOp0
    ret
@@: mov al, OP_STOREB
    call EmitOp0
    ret

ps_bad:
    mov edx, OFFSET sErrSyntax
    call SetCompError
    call NextTok
ps_abort:
    ret
ParseStmt ENDP

;-----------------------------------------------------------------------------
ParseTopLevel PROC
    LOCAL fnIdx:DWORD
    LOCAL paramC:DWORD
    LOCAL enterOff:DWORD
    LOCAL paramNames[8 * NAME_STRIDE]:BYTE

    call IsTypeToken
    je  @F
    mov edx, OFFSET sErrTop
    call SetCompError
    call NextTok
    ret
@@: call NextTok
pt_stars:
    cmp tokType, '*'
    jne @F
    call NextTok
    jmp pt_stars
@@: cmp tokType, TOK_IDENT
    je  @F
    mov edx, OFFSET sErrTop
    call SetCompError
    ret
@@: mov esi, OFFSET tokStr
    call FindOrAddFunc
    mov fnIdx, eax
    mov curFuncIdx, eax
    call NextTok

    mov eax, '('
    call ExpectTok
    mov paramC, 0
    cmp tokType, ')'
    je  pt_params_done
    ; Support void fn(void)
    mov esi, OFFSET tokStr
    mov edi, OFFSET kwVoid
    call StrCmpA
    jne pt_p_loop
    call NextTok
    cmp tokType, ')'
    je  pt_params_done
    jmp pt_p_ident

pt_p_loop:
    call IsTypeToken
    jne pt_p_done_chk
    call NextTok
@@: cmp tokType, '*'
    jne pt_p_ident
    call NextTok
    jmp @B
pt_p_ident:
    cmp tokType, TOK_IDENT
    jne pt_p_done_chk
    mov eax, paramC
    cmp eax, 8
    jae @F
    imul eax, NAME_STRIDE
    lea edi, paramNames
    add edi, eax
    mov esi, OFFSET tokStr
    call StrCopyA
    inc paramC
@@: call NextTok
    cmp tokType, ','
    jne pt_params_done
    call NextTok
    jmp pt_p_loop
pt_p_done_chk:
pt_params_done:
    mov eax, ')'
    call ExpectTok
    cmp tokType, ';'
    jne pt_body
    call NextTok
    ret

pt_body:
    ; Register parameters with cdecl-like BP offsets: arg(i) = BP + 8 + (P-1-i)*4
    mov eax, fnIdx
    mov ecx, paramC
    mov fnParams[eax*4], ecx
    mov fnDefined[eax*4], 1
    xor ebx, ebx
pt_reg_params:
    cmp ebx, paramC
    jae pt_start_fn
    mov eax, paramC
    dec eax
    sub eax, ebx
    shl eax, 2
    add eax, 8                      ; bpOffset
    mov esi, ebx
    imul esi, NAME_STRIDE
    lea esi, paramNames[esi]
    push ebx
    mov ebx, eax
    mov eax, fnIdx
    mov ecx, 4
    mov edx, SYM_SCALAR
    call AddLocalSym
    pop ebx
    inc ebx
    jmp pt_reg_params

pt_start_fn:
    mov eax, fnIdx
    mov ebx, codeLen
    mov fnAddr[eax*4], ebx
    mov curLocalB, 0

    ; Emit OP_ENTER 0 and remember its imm32 offset to patch later
    mov eax, codeLen
    inc eax
    mov enterOff, eax
    mov al, OP_ENTER
    xor ebx, ebx
    call EmitOp1

    call ParseStmt

    ; Patch ENTER localBytes and emit fallback LEAVE/RET
    mov eax, enterOff
    mov ebx, curLocalB
    mov DWORD PTR emitCode[eax], ebx
    mov eax, fnIdx
    mov fnLocalBytes[eax*4], ebx
    mov al, OP_LEAVE
    call EmitOp0
    mov al, OP_RET
    call EmitOp0
    mov eax, fnIdx
    mov ebx, codeLen
    mov fnEnd[eax*4], ebx
    ret
ParseTopLevel ENDP

;-----------------------------------------------------------------------------
CompileSource PROC
; Compiles loaded srcBuf[] into emitCode[] + emitData[] + debug tables.
; Output: CF=0 on success, CF=1 on compile error.
;-----------------------------------------------------------------------------
    pushad
    mov codeLen, 0
    mov dataLen, 0
    mov fnCount, 0
    mov symCount, 0
    mov fixCount, 0
    mov mainFuncIdx, -1
    mov compErrFlag, 0
    mov lexPos, 0
    mov lexLine, 1

    call NextTok
cs_loop:
    cmp compErrFlag, 1
    je  cs_err
    cmp tokType, TOK_EOF
    je  cs_finish
    call ParseTopLevel
    jmp cs_loop

cs_finish:
    ; Append _start OP_HALT return sentinel
    mov eax, codeLen
    mov haltStubOff, eax
    mov al, OP_HALT
    call EmitOp0

    ; Apply fixups
    xor esi, esi
cs_fix:
    cmp esi, fixCount
    jae cs_find_main
    mov eax, fixCodeOff[esi*4]
    mov ecx, fixTarget[esi*4]
    cmp fixKind[esi*4], FIX_FUNC
    jne cs_fix_data
    mov edx, fnAddr[ecx*4]
    mov DWORD PTR emitCode[eax], edx
    jmp cs_fix_next
cs_fix_data:
    mov edx, codeLen
    add edx, ecx
    mov DWORD PTR emitCode[eax], edx
cs_fix_next:
    inc esi
    jmp cs_fix

cs_find_main:
    mov esi, OFFSET kwMain
    call FindFunc
    mov mainFuncIdx, eax
    mov eax, codeLen
    add eax, dataLen
    mov totalProgLen, eax

    cmp compErrFlag, 1
    je  cs_err
    popad
    clc
    ret

cs_err:
    mov edx, OFFSET sCompErr1
    call VMOutStr
    mov eax, compErrLine
    call VMOutDec
    mov edx, OFFSET sCompErr2
    call VMOutStr
    mov edx, OFFSET compErrMsg
    call VMOutStr
    call VMOutCrlf
    popad
    stc
    ret
CompileSource ENDP

;-----------------------------------------------------------------------------
BuildTestVector PROC
; Builds inBuf/inLen dynamically from the compiled C symbol & function tables
; using DEFAULT (non-ASLR) base addresses so ASLR failure is realistic.
; Input : EAX = scenario vector id (VEC_*)
;-----------------------------------------------------------------------------
    pushad
    mov curScenarioVec, eax
    cmp eax, VEC_NONE
    jne btv_chk_typ
    mov inLen, 0
    mov esi, OFFSET vecNameNone
    mov edi, OFFSET inBufName
    call StrCopyA
    jmp btv_done

btv_chk_typ:
    cmp eax, VEC_TYPED
    jne btv_chk_a1
    mov esi, OFFSET vecNameTyp
    mov edi, OFFSET inBufName
    call StrCopyA
    jmp btv_done

btv_chk_a1:
    cmp eax, VEC_A_STUB
    jne btv_chk_a2
    ; Compute default address of buf inside vuln():
    ; STACK_DEFAULT - STACK_GAP - 4(_start ret) - 4(main BP) - mainLocals - 4(call vuln ret) - 4(vuln BP) + bufOff
    call ComputeDefaultVulnBuf      ; EAX = default addr of buf, ECX = buf size
    mov edx, eax
    mov edi, OFFSET inBuf
    mov BYTE PTR [edi], OP_PRIV
    mov BYTE PTR [edi+1], OP_HALT
    add edi, 2
    mov ebx, ecx
    sub ebx, 2
@@: mov BYTE PTR [edi], 'A'
    inc edi
    dec ebx
    jnz @B
    ; overwrite saved BP (4 bytes)
    mov DWORD PTR [edi], 42424242h
    add edi, 4
    ; overwrite saved RET with default &buf
    mov DWORD PTR [edi], edx
    add edi, 4
    sub edi, OFFSET inBuf
    mov inLen, edi
    mov esi, OFFSET vecNameA1
    mov edi, OFFSET inBufName
    call StrCopyA
    jmp btv_done

btv_chk_a2:
    cmp eax, VEC_A_RET2FN
    jne btv_chk_b
    call ComputeDefaultVulnBuf      ; ECX = buf size
    mov edi, OFFSET inBuf
@@: mov BYTE PTR [edi], 'A'
    inc edi
    dec ecx
    jnz @B
    mov DWORD PTR [edi], 42424242h
    add edi, 4
    mov esi, OFFSET fnAdminShell
    call FindFunc
    mov edx, CODE_DEFAULT
    cmp eax, -1
    je  @F
    add edx, fnAddr[eax*4]
@@: mov DWORD PTR [edi], edx
    add edi, 4
    sub edi, OFFSET inBuf
    mov inLen, edi
    mov esi, OFFSET vecNameA2
    mov edi, OFFSET inBufName
    call StrCopyA
    jmp btv_done

btv_chk_b:
    cmp eax, VEC_B_HEAP
    jne btv_chk_c
    ; 16B name + 8B next chunk header + 4B &admin_panel (default CODE_DEFAULT)
    mov edi, OFFSET inBuf
    mov ecx, 16
    mov al, 'N'
    cld
    rep stosb
    mov ecx, 8
    mov al, 'H'
    rep stosb
    mov esi, OFFSET fnAdminPanel
    call FindFunc
    mov edx, CODE_DEFAULT
    cmp eax, -1
    je  @F
    add edx, fnAddr[eax*4]
@@: mov DWORD PTR [edi], edx
    add edi, 4
    sub edi, OFFSET inBuf
    mov inLen, edi
    mov esi, OFFSET vecNameB
    mov edi, OFFSET inBufName
    call StrCopyA
    jmp btv_done

btv_chk_c:
    ; VEC_C_UAF: 4-byte function pointer overwritten into reallocated chunk
    mov edi, OFFSET inBuf
    mov esi, OFFSET fnAdminPanel
    call FindFunc
    mov edx, CODE_DEFAULT
    cmp eax, -1
    je  @F
    add edx, fnAddr[eax*4]
@@: mov DWORD PTR [edi], edx
    mov inLen, 4
    mov esi, OFFSET vecNameC
    mov edi, OFFSET inBufName
    call StrCopyA

btv_done:
    popad
    ret
BuildTestVector ENDP

;-----------------------------------------------------------------------------
ComputeDefaultVulnBuf PROC USES ebx edx esi
; Computes default (ASLR-off, Canary-off) address & size of buf in vuln()
; Output: EAX = default virtual address, ECX = byte size
;-----------------------------------------------------------------------------
    mov edx, STACK_DEFAULT - STACK_GAP - 8
    mov esi, mainFuncIdx
    cmp esi, -1
    je  @F
    sub edx, fnLocalBytes[esi*4]
@@: sub edx, 8                      ; call vuln ret + vuln saved BP
    mov esi, OFFSET fnVuln
    call FindFunc
    mov ecx, 16
    cmp eax, -1
    je  cdvb_ret_fb
    mov esi, OFFSET symBufName
    call FindLocalSym
    cmp eax, -1
    je  cdvb_ret_fb
    mov ecx, symSize[eax*4]
    add edx, symOff[eax*4]
    mov eax, edx
    ret
cdvb_ret_fb:
    lea eax, [edx - 16]
    ret
ComputeDefaultVulnBuf ENDP
