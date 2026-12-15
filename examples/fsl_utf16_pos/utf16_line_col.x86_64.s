# SPDX-License-Identifier: MIT OR Apache-2.0
# Hyper-accelerated x86-64 SysV routine for `fsl.lsp.utf16_line_col`:
#   Input:  rdi = UTF-8 byte pointer, rsi = byte length
#   Output: rax = (utf16_column << 32) | line_count
#
# Uses only SSE2 (`movdqu`, `pcmpeqb`, `pcmpgtb`, `pmaxub`, `pmovmskb`, `pshufd`)
# + GPR `popcnt` / `bsr` / BMI2 `shrx`, all verified on both `mukoz-emu-icicle`
# and native Linux x86-64 silicon without `.rodata` dependencies.

.intel_syntax noprefix
.text
.globl utf16_line_col
utf16_line_col:
    xor eax, eax
    test rsi, rsi
    jz .Ldone

    # xmm5 = [0x0a; 16] ('\n')
    mov edx, 0x0a0a0a0a
    movd xmm5, edx
    pshufd xmm5, xmm5, 0

    # xmm6 = [0xbf; 16] (-65 signed: pcmpgtb > -65 selects all non-continuation bytes)
    mov edx, 0xbfbfbfbf
    movd xmm6, edx
    pshufd xmm6, xmm6, 0

    # xmm7 = [0xef; 16] (pmaxub(b, 0xef) == 0xef selects b <= 0xef; inverted selects b >= 0xf0)
    mov edx, 0xefefefef
    movd xmm7, edx
    pshufd xmm7, xmm7, 0

    xor r8d, r8d          # r8d = UTF-16 code units after final '\n'
    xor r9d, r9d          # r9d = total '\n' count

    # Phase 1: Backward 16-byte SSE2 scan until the final '\n' is found.
.Lback16:
    cmp rsi, 16
    jb .Lback_scalar_init
    sub rsi, 16
    movdqu xmm0, xmmword ptr [rdi + rsi]
    movdqa xmm1, xmm0
    pcmpeqb xmm1, xmm5
    pmovmskb ecx, xmm1

    movdqa xmm2, xmm0
    pcmpgtb xmm2, xmm6
    pmovmskb edx, xmm2

    pmaxub xmm0, xmm7
    pcmpeqb xmm0, xmm7
    pmovmskb eax, xmm0
    xor eax, 0xffff

    test ecx, ecx
    jnz .Lfound_nl16

    popcnt edx, edx
    popcnt eax, eax
    add r8d, edx
    add r8d, eax
    jmp .Lback16

.Lfound_nl16:
    bsr r10d, ecx
    popcnt ecx, ecx
    add r9d, ecx
    inc r10d
    shrx edx, edx, r10d
    shrx eax, eax, r10d
    popcnt edx, edx
    popcnt eax, eax
    add r8d, edx
    add r8d, eax
    jmp .Lcount_nl64

.Lback_scalar_init:
    test rsi, rsi
    jz .Lpack
.Lback_scalar:
    dec rsi
    movzx ecx, byte ptr [rdi + rsi]
    cmp cl, 0x0a
    je .Lfound_nl_scalar
    mov edx, ecx
    and edx, 0xc0
    cmp dl, 0x80
    setne dl
    movzx edx, dl
    add r8d, edx
    cmp cl, 0xf0
    setae dl
    movzx edx, dl
    add r8d, edx
    test rsi, rsi
    jnz .Lback_scalar
    jmp .Lpack

.Lfound_nl_scalar:
    inc r9d
    test rsi, rsi
    jz .Lpack
.Lrem_scalar:
    dec rsi
    cmp byte ptr [rdi + rsi], 0x0a
    sete cl
    movzx ecx, cl
    add r9d, ecx
    test rsi, rsi
    jnz .Lrem_scalar
    jmp .Lpack

    # Phase 2: 64-byte unrolled SSE2 + pmovmskb + popcnt newline counter on [rdi .. rdi + rsi).
.Lcount_nl64:
    cmp rsi, 64
    jb .Lcount_nl16
    sub rsi, 64
    movdqu xmm0, xmmword ptr [rdi + rsi]
    movdqu xmm1, xmmword ptr [rdi + rsi + 16]
    movdqu xmm2, xmmword ptr [rdi + rsi + 32]
    movdqu xmm3, xmmword ptr [rdi + rsi + 48]
    pcmpeqb xmm0, xmm5
    pcmpeqb xmm1, xmm5
    pcmpeqb xmm2, xmm5
    pcmpeqb xmm3, xmm5
    pmovmskb eax, xmm0
    pmovmskb ecx, xmm1
    pmovmskb edx, xmm2
    pmovmskb r10d, xmm3
    shl ecx, 16
    or eax, ecx
    shl r10d, 16
    or edx, r10d
    shl rdx, 32
    or rax, rdx
    popcnt rax, rax
    add r9d, eax
    jmp .Lcount_nl64

.Lcount_nl16:
    cmp rsi, 16
    jb .Lcount_nl_tail
    sub rsi, 16
    movdqu xmm0, xmmword ptr [rdi + rsi]
    pcmpeqb xmm0, xmm5
    pmovmskb eax, xmm0
    popcnt eax, eax
    add r9d, eax
    jmp .Lcount_nl16

.Lcount_nl_tail:
    test rsi, rsi
    jz .Lpack
    jmp .Lrem_scalar

.Lpack:
    shl r8, 32
    mov eax, r9d
    or rax, r8
.Ldone:
    ret
