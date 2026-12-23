;=============================================================================
;  PWNWARE-ASM  |  src/mmu.inc
;  Memory Management Unit, Region Loader (ASLR/NX/Canary), Heap Allocator,
;  and Stack/Heap Bounds Resolver
;=============================================================================

.data
sHeapLbl    BYTE "heap_chunk",0
sUnkBuf     BYTE "buffer",0
sErrNoMain  BYTE "  [ERROR] C target has no main() function.",0Dh,0Ah,0

.code

;-----------------------------------------------------------------------------
RandSlot PROC
; Returns EAX = (1..ASLR_SLOTS) * ASLR_STEP
;-----------------------------------------------------------------------------
    mov eax, ASLR_SLOTS
    call RandomRange
    inc eax
    imul eax, ASLR_STEP
    ret
RandSlot ENDP

;-----------------------------------------------------------------------------
FindAddrFunc PROC
; Input : EAX = code address (or offset from codeBase)
; Output: EAX = funcIdx (0..fnCount-1), or -1 if outside CODE
;-----------------------------------------------------------------------------
    push ebx
    push ecx
    push esi
    mov ebx, codeBase
    cmp eax, ebx
    jb  faf_none
    mov ecx, ebx
    add ecx, codeLen
    cmp eax, ecx
    jae faf_none
    sub eax, ebx                    ; offset inside CODE
    xor esi, esi
faf_loop:
    cmp esi, fnCount
    jae faf_none
    cmp fnDefined[esi*4], 1
    jne faf_next
    cmp eax, fnAddr[esi*4]
    jb  faf_next
    cmp eax, fnEnd[esi*4]
    jb  faf_found
faf_next:
    inc esi
    jmp faf_loop
faf_found:
    mov eax, esi
    pop esi
    pop ecx
    pop ebx
    ret
faf_none:
    mov eax, -1
    pop esi
    pop ecx
    pop ebx
    ret
FindAddrFunc ENDP

;-----------------------------------------------------------------------------
LoadIntoVM PROC
; Clears vmMem, applies ASLR / NX / Canary settings, copies compiled bytecode
; + rodata into CODE, sets up _start frame calling main().
; Output: CF=0 on success, CF=1 if no main()
;-----------------------------------------------------------------------------
    pushad
    cmp mainFuncIdx, -1
    jne lvm_have_main
    mov edx, OFFSET sErrNoMain
    call VMOutStr
    popad
    stc
    ret

lvm_have_main:
    mov edi, OFFSET vmMem
    mov ecx, MEM_SIZE / 4
    xor eax, eax
    cld
    rep stosd

    mov codeBase, CODE_DEFAULT
    mov heapBase, HEAP_DEFAULT
    mov stackTop, STACK_DEFAULT
    cmp aslrOn, 0
    je  lvm_perms
    call RandSlot
    add codeBase, eax
    call RandSlot
    add heapBase, eax
    call RandSlot
    sub stackTop, eax

lvm_perms:
    mov eax, codeBase
    mov regBase[0], eax
    mov eax, heapBase
    mov regBase[4], eax
    mov eax, stackTop
    sub eax, REG_SIZE
    mov regBase[8], eax

    mov regPerm[0], PERM_R + PERM_X
    mov eax, PERM_R + PERM_W
    cmp nxOn, 1
    je  @F
    or  eax, PERM_X
@@: mov regPerm[4], eax
    mov regPerm[8], eax

    ; Copy compiled code + string literals into CODE region
    mov esi, OFFSET emitCode
    mov edi, OFFSET vmMem
    add edi, codeBase
    mov ecx, codeLen
    rep movsb

    cmp dataLen, 0
    je  lvm_regs
    mov esi, OFFSET emitData
    mov ecx, dataLen
    rep movsb

lvm_regs:
    mov eax, stackTop
    sub eax, STACK_GAP
    mov vSP, eax
    mov vBP, eax
    mov eax, heapBase
    mov heapNext, eax
    mov vRV, 0
    mov vRegs[0], 0
    mov vRegs[4], 0
    mov vRegs[8], 0
    mov vRegs[12], 0
    mov vZF, 0
    mov vSF, 0
    mov privFlag, 0
    mov stepCount, 0
    mov faultAddr, 0
    mov vmResult, RES_RUNNING
    mov diffValid, 0
    mov histHead, 0
    mov histCount, 0
    mov watchHitAddr, 0

    ; Generate random 32-bit canary with NUL low byte (like glibc)
    call Random32
    and eax, 0FFFFFF00h
    or  eax, 00000100h
    mov canaryVal, eax

    ; Push return address pointing to _start's OP_HALT stub, then enter main()
    mov eax, codeBase
    add eax, haltStubOff
    call VPush
    mov esi, mainFuncIdx
    mov eax, codeBase
    add eax, fnAddr[esi*4]
    mov vIP, eax

    ; Refresh watchpoint initial value if active
    cmp watchActive, 1
    jne lvm_ok
    mov eax, watchAddr
    cmp eax, MEM_SIZE - 4
    ja  lvm_ok
    mov eax, DWORD PTR vmMem[eax]
    mov watchLastVal, eax

lvm_ok:
    popad
    clc
    ret
LoadIntoVM ENDP

;-----------------------------------------------------------------------------
CheckAccess PROC USES ebx ecx esi edi
; Input : EAX = virtual address, ECX = byte count, EDX = required PERM_*
; Output: CF=0 if valid; CF=1 with vmResult & faultAddr set on fault
;-----------------------------------------------------------------------------
    cmp eax, MEM_SIZE
    jae ca_unmapped
    cmp ecx, MEM_SIZE
    ja  ca_unmapped
    mov ebx, eax
    add ebx, ecx
    jc  ca_unmapped
    cmp ebx, MEM_SIZE
    ja  ca_unmapped

    xor esi, esi
ca_loop:
    cmp esi, 12
    jae ca_unmapped
    mov ebx, regBase[esi]
    cmp eax, ebx
    jb  ca_next
    mov edi, ebx
    add edi, regSize[esi]
    mov ebx, eax
    add ebx, ecx
    cmp ebx, edi
    ja  ca_next
    test regPerm[esi], edx
    jz  ca_noperm
    clc
    ret
ca_next:
    add esi, 4
    jmp ca_loop
ca_noperm:
    mov faultAddr, eax
    mov vmResult, RES_PERM
    cmp edx, PERM_X
    jne @F
    mov vmResult, RES_NX
@@: stc
    ret
ca_unmapped:
    mov faultAddr, eax
    mov vmResult, RES_SEGV
    stc
    ret
CheckAccess ENDP

;-----------------------------------------------------------------------------
MemRead32 PROC USES ecx edx
; EAX = addr -> EAX = dword (CF on fault)
;-----------------------------------------------------------------------------
    mov ecx, 4
    mov edx, PERM_R
    call CheckAccess
    jc  mr32_f
    mov eax, DWORD PTR vmMem[eax]
    clc
mr32_f:
    ret
MemRead32 ENDP

;-----------------------------------------------------------------------------
MemWrite32 PROC USES ecx edx
; EAX = addr, EBX = value (CF on fault)
;-----------------------------------------------------------------------------
    mov ecx, 4
    mov edx, PERM_W
    call CheckAccess
    jc  mw32_f
    mov DWORD PTR vmMem[eax], ebx
    clc
mw32_f:
    ret
MemWrite32 ENDP

;-----------------------------------------------------------------------------
MemRead8 PROC USES ecx edx
; EAX = addr -> EAX = zero-extended byte (CF on fault)
;-----------------------------------------------------------------------------
    mov ecx, 1
    mov edx, PERM_R
    call CheckAccess
    jc  mr8_f
    movzx eax, BYTE PTR vmMem[eax]
    clc
mr8_f:
    ret
MemRead8 ENDP

;-----------------------------------------------------------------------------
MemWrite8 PROC USES ecx edx
; EAX = addr, BL = byte (CF on fault)
;-----------------------------------------------------------------------------
    mov ecx, 1
    mov edx, PERM_W
    call CheckAccess
    jc  mw8_f
    mov BYTE PTR vmMem[eax], bl
    clc
mw8_f:
    ret
MemWrite8 ENDP

;-----------------------------------------------------------------------------
VPush PROC USES eax ebx
; Push EAX onto VM stack (grows down). CF on fault.
;-----------------------------------------------------------------------------
    mov ebx, eax
    mov eax, vSP
    sub eax, 4
    call MemWrite32
    jc  vp_f
    mov vSP, eax
vp_f:
    ret
VPush ENDP

;-----------------------------------------------------------------------------
VPop PROC
; Pop top of VM stack into EAX. CF on fault.
;-----------------------------------------------------------------------------
    mov eax, vSP
    call MemRead32
    jc  vpo_f
    add vSP, 4
vpo_f:
    ret
VPop ENDP

;-----------------------------------------------------------------------------
VMHeapAlloc PROC USES ebx ecx edx esi
; Input : EAX = requested size in bytes
; Output: EAX = user data pointer, CF=1 on OOM/fault
; Chunk layout: [size:4][magic:4 ("CHNK" or "FREE")][data:size]
;-----------------------------------------------------------------------------
    cmp eax, 1
    jae @F
    mov eax, 4
@@: add eax, 3
    and eax, NOT 3
    mov ecx, eax                    ; aligned request size

    ; First-fit scan across freed chunks (enables UAF chunk reuse)
    mov esi, heapBase
ha_scan:
    cmp esi, heapNext
    jae ha_fresh
    mov eax, esi
    call MemRead32
    jc  ha_fresh
    mov edx, eax                    ; chunk size
    cmp edx, 4
    jb  ha_fresh
    cmp edx, REG_SIZE
    ja  ha_fresh
    mov eax, esi
    add eax, 4
    call MemRead32
    jc  ha_fresh
    cmp eax, 45455246h              ; "FREE"
    jne ha_next
    cmp edx, ecx
    jb  ha_next
    ; Reuse freed chunk!
    mov eax, esi
    add eax, 4
    mov ebx, 4B4E4843h              ; "CHNK"
    call MemWrite32
    jc  ha_fail
    mov eax, esi
    add eax, 8
    clc
    ret
ha_next:
    add esi, 8
    add esi, edx
    jmp ha_scan

ha_fresh:
    mov esi, heapNext
    mov eax, esi
    add eax, 8
    add eax, ecx
    mov ebx, heapBase
    add ebx, REG_SIZE
    cmp eax, ebx
    jbe @F
    mov faultAddr, eax
    mov vmResult, RES_SEGV
    stc
    ret
@@: mov eax, esi
    mov ebx, ecx
    call MemWrite32
    jc  ha_fail
    mov eax, esi
    add eax, 4
    mov ebx, 4B4E4843h              ; "CHNK"
    call MemWrite32
    jc  ha_fail
    mov eax, esi
    add eax, 8
    mov edx, eax
    add edx, ecx
    mov heapNext, edx
    clc
    ret
ha_fail:
    stc
    ret
VMHeapAlloc ENDP

;-----------------------------------------------------------------------------
VMHeapFree PROC USES eax ebx edx esi
; Input : EAX = user data pointer
; Output: CF=1 on invalid/double-free (when boundsOn)
;-----------------------------------------------------------------------------
    mov esi, eax
    sub esi, 8
    cmp esi, heapBase
    jb  hf_bad
    cmp esi, heapNext
    jae hf_bad
    mov eax, esi
    add eax, 4
    call MemRead32
    jc  hf_fail
    cmp eax, 45455246h              ; already "FREE"?
    jne hf_check
    cmp boundsOn, 1
    jne hf_ok
    mov faultAddr, esi
    mov vmResult, RES_BOUNDS
    stc
    ret
hf_check:
    cmp eax, 4B4E4843h              ; "CHNK"
    jne hf_bad
    mov eax, esi
    add eax, 4
    mov ebx, 45455246h              ; "FREE"
    call MemWrite32
    jc  hf_fail
hf_ok:
    clc
    ret
hf_bad:
    mov faultAddr, esi
    mov vmResult, RES_SEGV
hf_fail:
    stc
    ret
VMHeapFree ENDP

;-----------------------------------------------------------------------------
ResolveBufferBound PROC USES ebx ecx esi edi
; Input : EAX = destination virtual address
; Output: CF=0 -> EAX = max valid bytes from dstAddr, EDX = label ptr
;         CF=1 -> unknown buffer (returns EAX=0)
;-----------------------------------------------------------------------------
    mov edi, eax                    ; target addr
    ; 1) Check HEAP chunks
    mov esi, heapBase
    cmp edi, esi
    jb  rbb_stack
    mov eax, esi
    add eax, REG_SIZE
    cmp edi, eax
    jae rbb_stack

rbb_hloop:
    cmp esi, heapNext
    jae rbb_unk
    mov eax, esi
    call MemRead32
    jc  rbb_unk
    mov ecx, eax                    ; chunk size
    cmp ecx, 4
    jb  rbb_unk
    cmp ecx, REG_SIZE
    ja  rbb_unk
    mov eax, esi
    add eax, 4
    call MemRead32
    jc  rbb_unk
    mov ebx, esi
    add ebx, 8                      ; dataStart
    mov edx, ebx
    add edx, ecx                    ; dataEnd
    cmp edi, ebx
    jb  rbb_hnext
    cmp edi, edx
    jae rbb_hnext
    cmp eax, 45455246h              ; "FREE" -> UAF write (0 allowed bytes!)
    jne @F
    xor eax, eax
    mov edx, OFFSET sHeapLbl
    clc
    ret
@@: mov eax, edx
    sub eax, edi
    mov edx, OFFSET sHeapLbl
    clc
    ret
rbb_hnext:
    add esi, 8
    add esi, ecx
    jmp rbb_hloop

rbb_stack:
    ; 2) Check STACK symbols in active frame (and up to 4 caller frames)
    mov ebx, vBP
    mov eax, curIP
    call FindAddrFunc               ; EAX = active funcIdx
    mov ecx, 4
rbb_floop:
    cmp eax, -1
    je  rbb_unk
    cmp ebx, regBase[8]
    jb  rbb_unk
    cmp ebx, stackTop
    jae rbb_unk

    xor esi, esi
rbb_sloop:
    cmp esi, symCount
    jae rbb_fnext
    cmp symFunc[esi*4], eax
    jne rbb_snext
    mov edx, symOff[esi*4]
    cmp edx, 0
    jge @F
    cmp canaryOn, 1
    jne @F
    sub edx, 4
@@: add edx, ebx                    ; varStart
    cmp edi, edx
    jb  rbb_snext
    add edx, symSize[esi*4]         ; varEnd
    cmp edi, edx
    jae rbb_snext
    mov eax, edx
    sub eax, edi                    ; remaining bytes in this variable
    mov edx, esi
    imul edx, NAME_STRIDE
    add edx, OFFSET symNames
    clc
    ret
rbb_snext:
    inc esi
    jmp rbb_sloop

rbb_fnext:
    ; step to caller frame: [ebx] = saved BP, [ebx+4] = saved RET
    push ecx
    mov eax, ebx
    add eax, 4
    call MemRead32
    mov edx, eax                    ; saved RET
    jc  rbb_pop_fail
    mov eax, ebx
    call MemRead32                  ; saved BP
    jc  rbb_pop_fail
    mov ebx, eax
    mov eax, edx
    call FindAddrFunc
    pop ecx
    dec ecx
    jnz rbb_floop
    jmp rbb_unk
rbb_pop_fail:
    pop ecx
rbb_unk:
    xor eax, eax
    mov edx, OFFSET sUnkBuf
    stc
    ret
ResolveBufferBound ENDP
