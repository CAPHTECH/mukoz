// Mutant of fma32.s: fma32 with operand bit 63 set (not in the emulated subset).
// (exp6/PHASE6_DESIGN.md §6.2). x0 = out (2048 bytes), x1 = x (128), x2 = y (128), x3 = z (1024).
// out[j][i] (rows 0..16)  = fma(x[8 + 4i], y[36 + 4j], z[j][i])   (Z rows 4j+1, X/Y offsets 8 / 484)
// out[16 + j][i]          = x[4i] * y[4j]                         (Z rows 4j+2, skip-Z bit 27)
// AMX word = 0x00201000 | op << 5 | operand register. build.sh assembles every *.s into *.bin.
.word 0x00201220            // set
orr x5, x1, #0x4000000000000000
.word 0x00201005            // ldx pair x5: X0, X1 <- [x1, +128)
movz x6, #0x4700, lsl #48
orr x6, x6, x2
.word 0x00201026            // ldy pair x6 (register 7): Y7, Y0 <- [x2, +128)
mov x7, #0
1:
lsl x8, x7, #58             // Z row 4j + 1 in bits 56..61
orr x8, x8, #0x0100000000000000
add x9, x3, x7, lsl #6
orr x8, x8, x9
.word 0x00201088            // ldz x8
add x7, x7, #1
cmp x7, #16
b.ne 1b
mov x10, #0x21e4            // Y offset 484 (Y7 + 36, wraps into Y0), X offset 8 (bits 10..18)
movk x10, #0x10, lsl #16
orr x10, x10, #0x8000000000000000  // mutant: bit 63 (vector mode) is not modelled
.word 0x0020118a            // fma32 x10
mov x11, #0x1c0             // Y offset 448 (Y7), X offset 0
movk x11, #0x0820, lsl #16  // Z row 2, bit 27: skip Z
.word 0x0020118b            // fma32 x11
mov x7, #0
2:
lsl x8, x7, #58
add x9, x0, x7, lsl #6
orr x12, x8, #0x0100000000000000
orr x12, x12, x9
.word 0x002010ac            // stz x12: row 4j + 1 -> out + 64 j
orr x13, x8, #0x0200000000000000
add x9, x9, #1024
orr x13, x13, x9
.word 0x002010ad            // stz x13: row 4j + 2 -> out + 1024 + 64 j
add x7, x7, #1
cmp x7, #16
b.ne 2b
.word 0x00201221            // clr
ret
