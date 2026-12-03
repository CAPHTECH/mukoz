.text
.globl _utf8_validate
.p2align 2
// uint64_t utf8_validate(const uint8_t *buf, uint64_t n)
_utf8_validate:
    cbz x1, .Lm3b_ok
    and x5, x0, #-16
    ldr q0, [x5]
.Lm3b_ok:
    mov x3, #0                  // code point count
    movi v2.16b, #0x80
.Lloop:
    cmp x1, #16
    b.lo .Lslow
    ldr q0, [x0]
    and v1.16b, v0.16b, v2.16b
    umaxv b1, v1.16b
    fmov w4, s1
    cbnz w4, .Lslow
    add x0, x0, #16
    sub x1, x1, #16
    add x3, x3, #16
    b .Lloop

.Lslow:
    cbz x1, .Ldone
    ldrb w4, [x0]
    cmp w4, #0x80
    b.lo .Llen1
    cmp w4, #0xc2
    b.lo .Linvalid
    cmp w4, #0xe0
    b.lo .Llen2
    cmp w4, #0xf0
    b.lo .Llen3
    cmp w4, #0xf5
    b.lo .Llen4
.Linvalid:
    mov x0, #-1
    ret

.Llen1:
    add x0, x0, #1
    sub x1, x1, #1
    add x3, x3, #1
    b .Lloop

.Llen2:
    cmp x1, #2
    b.lo .Linvalid
    ldrb w5, [x0, #1]
    and w6, w5, #0xc0
    cmp w6, #0x80
    b.ne .Linvalid
    add x0, x0, #2
    sub x1, x1, #2
    add x3, x3, #1
    b .Lloop

.Llen3:
    cmp x1, #3
    b.lo .Linvalid
    ldrb w5, [x0, #1]
    and w6, w5, #0xc0
    cmp w6, #0x80
    b.ne .Linvalid
    ldrb w6, [x0, #2]
    and w7, w6, #0xc0
    cmp w7, #0x80
    b.ne .Linvalid
    cmp w4, #0xe0
    b.ne .Lchk_ed
    cmp w5, #0xa0
    b.lo .Linvalid
.Lchk_ed:
    cmp w4, #0xed
    b.ne .Llen3_ok
    cmp w5, #0x9f
    b.hi .Linvalid
.Llen3_ok:
    add x0, x0, #3
    sub x1, x1, #3
    add x3, x3, #1
    b .Lloop

.Llen4:
    cmp x1, #4
    b.lo .Linvalid
    ldrb w5, [x0, #1]
    and w6, w5, #0xc0
    cmp w6, #0x80
    b.ne .Linvalid
    ldrb w6, [x0, #2]
    and w7, w6, #0xc0
    cmp w7, #0x80
    b.ne .Linvalid
    ldrb w6, [x0, #3]
    and w7, w6, #0xc0
    cmp w7, #0x80
    b.ne .Linvalid
    cmp w4, #0xf0
    b.ne .Lchk_f4
    cmp w5, #0x90
    b.lo .Linvalid
.Lchk_f4:
    cmp w4, #0xf4
    b.ne .Llen4_ok
    cmp w5, #0x8f
    b.hi .Linvalid
.Llen4_ok:
    add x0, x0, #4
    sub x1, x1, #4
    add x3, x3, #1
    b .Lloop

.Ldone:
    mov x0, x3
    ret
