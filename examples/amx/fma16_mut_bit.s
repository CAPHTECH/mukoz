// Mutant of fma16.s: Part A also sets operand bit 36, which this AMX subset does not model.
// Apple AMX fma16 (op 15, matrix mode, f16 X / Y lanes), measured on an M4 Max (exp7_amx16/probes).
// x0 = out (8192 bytes), x1 = x (128), x2 = y (128), x3 = z (4096). X0, X1 <- x and Y7, Y0 <- y (pair loads).
// Part A, f32 Z (bit 62), Z <- z:  out[(2j + (i & 1)) * 16 + (i >> 1)] = fma(f32(x[6 + 2i]), f32(y[4 + 2j]), z[same])
//   (X offset 6, Y offset 452: Y7 + 4, wrapping into Y0, so y index 4 + 2j; the Z row operand is ignored)
// Part B, f16 Z, Z <- z again: Z row 1 accumulate (X offset 70, Y offset 2: rows 2j + 1), then Z row 2 skip-Z
//   (bit 27, X offset 0, Y offset 480: rows 2j); all 64 rows -> out + 4096.
// AMX word = 0x00201000 | op << 5 | operand register. build.sh assembles every *.s into *.bin.
.word 0x00201220            // set
orr x5, x1, #0x4000000000000000
.word 0x00201005            // ldx pair x5: X0, X1 <- [x1, +128)
movz x6, #0x4700, lsl #48
orr x6, x6, x2
.word 0x00201026            // ldy pair x6 (register 7): Y7, Y0 <- [x2, +128)
mov x7, #0
1:
lsl x8, x7, #56
add x9, x3, x7, lsl #6
orr x8, x8, x9
.word 0x00201088            // ldz x8: row r <- z + 64 r
add x7, x7, #1
cmp x7, #64
b.ne 1b
mov x10, #0x19c4            // X offset 6 (bits 10..18), Y offset 452
movk x10, #0x4000, lsl #48  // bit 62: f32 Z
movk x10, #0x0010, lsl #32  // bit 36 (mutant: an unmodelled operand bit)
.word 0x002011ea            // fma16 x10
mov x7, #0
2:
lsl x8, x7, #56
add x9, x0, x7, lsl #6
orr x8, x8, x9
.word 0x002010a8            // stz x8: row r -> out + 64 r
add x7, x7, #1
cmp x7, #64
b.ne 2b
mov x7, #0
3:
lsl x8, x7, #56
add x9, x3, x7, lsl #6
orr x8, x8, x9
.word 0x00201088            // ldz x8
add x7, x7, #1
cmp x7, #64
b.ne 3b
mov x11, #0x1802            // X offset 70, Y offset 2
movk x11, #0x11, lsl #16    // Z row 1
.word 0x002011eb            // fma16 x11
mov x12, #0x1e0             // X offset 0, Y offset 480
movk x12, #0x0820, lsl #16  // Z row 2, bit 27: skip Z
.word 0x002011ec            // fma16 x12
mov x7, #0
4:
lsl x8, x7, #56
add x9, x0, x7, lsl #6
add x9, x9, #1, lsl #12
orr x8, x8, x9
.word 0x002010a8            // stz x8: row r -> out + 4096 + 64 r
add x7, x7, #1
cmp x7, #64
b.ne 4b
.word 0x00201221            // clr
ret
