option casemap:none

.code

read_thread_fs_base proc
    rdfsbase rax
    ret
read_thread_fs_base endp

; int swap_thread_fs_base(uint64_t new_base, uint64_t out[3])
; Win64: RCX = new FS base, RDX = out.
;   out[0] = rdfsbase after the write
;   out[1] = qword ptr fs:[0] read through the new base
;   out[2] = original base, restored before returning
; The caller must pass a mapped, canonical address: between the write and the
; restore nothing may fault, and no call may happen.
swap_thread_fs_base proc
    rdfsbase rax
    mov      r8, rax
    wrfsbase rcx
    rdfsbase rax
    mov      qword ptr [rdx], rax
    mov      rax, qword ptr fs:[0]
    mov      qword ptr [rdx+8], rax
    wrfsbase r8
    mov      qword ptr [rdx+16], r8
    xor      eax, eax
    ret
swap_thread_fs_base endp

; Win64: RCX = input block, RDX = 11 aligned encryption round keys, R8 = output.
encrypt_block proc
    movdqu     xmm0, xmmword ptr [rcx]
    pxor       xmm0, xmmword ptr [rdx]
    mov        eax, 16
enc_round:
    aesenc     xmm0, xmmword ptr [rdx+rax]
    add        eax, 16
    cmp        eax, 160
    jb         enc_round
    aesenclast xmm0, xmmword ptr [rdx+160]
    movdqu     xmmword ptr [r8], xmm0
    ret
encrypt_block endp

decrypt_block proc
    movdqu     xmm0, xmmword ptr [rcx]
    pxor       xmm0, xmmword ptr [rdx+160]
    mov        eax, 144
dec_round:
    ; AESDEC takes inverse-MixColumns keys for the nine middle rounds only.
    aesimc     xmm1, xmmword ptr [rdx+rax]
    aesdec     xmm0, xmm1
    sub        eax, 16
    jnz        dec_round
    aesdeclast xmm0, xmmword ptr [rdx]
    movdqu     xmmword ptr [r8], xmm0
    ret
decrypt_block endp

end
