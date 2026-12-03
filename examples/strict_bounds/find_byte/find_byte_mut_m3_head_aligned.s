.text
.globl _find_byte
.p2align 2
// M3 head_aligned: aligns buf down to 16-byte boundary on first load (Mukoz REJECT, O1 pass, O2 page-safe)
_find_byte:
    and w2, w2, #0xff
    mov x3, x0
    cbz x1, .Lret_zero
    dup v1.16b, w2
    and x5, x0, #-16
    and x6, x0, #15
    mov x7, #16
    sub x7, x7, x6
    cmp x7, x1
    csel x7, x1, x7, hi         // chunk = min(n, 16 - (buf & 15))
    ldr q0, [x5]                // OVER-READ before buf (and possibly past buf+n if n < 16), strictly within same 16B aligned block -> page-safe!
    cmeq v0.16b, v0.16b, v1.16b
    shrn v0.8b, v0.8h, #4
    fmov x4, d0
    lsl x6, x6, #2
    lsr x4, x4, x6
    cbz x4, .Ladvance_head
    rbit x4, x4
    clz x4, x4
    lsr x4, x4, #2
    cmp x4, x7
    b.hs .Ladvance_head
    mov x0, x4
    ret
.Ladvance_head:
    add x0, x0, x7
    sub x1, x1, x7
.Lvec:
    cmp x1, #16
    b.lo .Lscalar
    ldr q0, [x0]
    cmeq v0.16b, v0.16b, v1.16b
    umaxv b2, v0.16b
    fmov w4, s2
    cbnz w4, .Lfound_vec
    add x0, x0, #16
    sub x1, x1, #16
    b .Lvec
.Lscalar:
    cbz x1, .Lnot_found
    ldrb w4, [x0]
    cmp w4, w2
    b.eq .Lfound_scalar
    add x0, x0, #1
    sub x1, x1, #1
    b .Lscalar
.Lfound_vec:
    shrn v0.8b, v0.8h, #4
    fmov x4, d0
    rbit x4, x4
    clz x4, x4
    lsr x4, x4, #2
    sub x0, x0, x3
    add x0, x0, x4
    ret
.Lfound_scalar:
.Lnot_found:
    sub x0, x0, x3
    ret
.Lret_zero:
    mov x0, #0
    ret
