.text
.globl _find_byte
.p2align 2
// M2 tail_aligned (pure tail): n < 16 uses strict scalar; only tail after vec16 does aligned 16B load
_find_byte:
    and w2, w2, #0xff
    mov x3, x0
    cmp x1, #16
    b.lo .Lscalar_small
    dup v1.16b, w2
.Lvec:
    cmp x1, #16
    b.lo .Ltail_aligned
    ldr q0, [x0]
    cmeq v0.16b, v0.16b, v1.16b
    umaxv b2, v0.16b
    fmov w4, s2
    cbnz w4, .Lfound_vec
    add x0, x0, #16
    sub x1, x1, #16
    b .Lvec
.Lscalar_small:
    cbz x1, .Lret_nf
    ldrb w4, [x0]
    cmp w4, w2
    b.eq .Lret_nf
    add x0, x0, #1
    sub x1, x1, #1
    b .Lscalar_small
.Ltail_aligned:
    cbz x1, .Lret_nf
    // Entered strictly after >= 16 bytes scanned (x0 >= buf + 16), so (x0 & -16) >= buf + 1 ALWAYS!
    and x5, x0, #-16
    and x6, x0, #15
    mov x7, #16
    sub x7, x7, x6
    cmp x7, x1
    csel x7, x1, x7, hi
    ldr q0, [x5]                // Pure tail over-read past buf+n within covering 16B aligned block
    cmeq v0.16b, v0.16b, v1.16b
    shrn v0.8b, v0.8h, #4
    fmov x4, d0
    lsl x6, x6, #2
    lsr x4, x4, x6
    cbz x4, .Lnext_tail
    rbit x4, x4
    clz x4, x4
    lsr x4, x4, #2
    cmp x4, x7
    b.hs .Lnext_tail
    sub x0, x0, x3
    add x0, x0, x4
    ret
.Lnext_tail:
    add x0, x0, x7
    sub x1, x1, x7
    cbnz x1, .Ltail_aligned
.Lret_nf:
    sub x0, x0, x3
    ret
.Lfound_vec:
    shrn v0.8b, v0.8h, #4
    fmov x4, d0
    rbit x4, x4
    clz x4, x4
    lsr x4, x4, #2
    sub x0, x0, x3
    add x0, x0, x4
    ret
