.text
.globl _find_byte
.p2align 2
// uint64_t find_byte(const uint8_t *buf, uint64_t n, uint8_t c)
_find_byte:
    and w2, w2, #0xff
    mov x3, x0                  // save base
    cmp x1, #16
    b.lo .Lscalar
    dup v1.16b, w2
.Lvec:
    ldr q0, [x0]
    cmeq v0.16b, v0.16b, v1.16b
    umaxv b2, v0.16b
    fmov w4, s2
    cbnz w4, .Lfound_vec
    add x0, x0, #16
    sub x1, x1, #16
    cmp x1, #16
    b.hs .Lvec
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
