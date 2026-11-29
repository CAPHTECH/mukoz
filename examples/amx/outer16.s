// Apple AMX: the 32 x 32 outer product of two vectors of 16-bit lanes, wrapping.
// x0 = out (2048 bytes, row j = x[i] * y[j] for i in 0..32), x1 = x (64 bytes), x2 = y (64 bytes).
// AMX word = 0x00201000 | op << 5 | operand register. build.sh assembles every *.s into *.bin.
.word 0x00201220            // set
.word 0x00201001            // ldx  x1: X0 <- [x1]
.word 0x00201022            // ldy  x2: Y0 <- [x2]
mov x3, #0
.word 0x002011c3            // mac16 x3 (matrix mode, offsets 0, Z row 0): Z[2j][i] += X[i] * Y[j]
mov x4, #0
1:
lsl x5, x4, #57             // Z row 2j in bits 56..61
add x6, x0, x4, lsl #6      // out + 64 j
orr x6, x6, x5
.word 0x002010a6            // stz  x6
add x4, x4, #1
cmp x4, #32
b.ne 1b
.word 0x00201221            // clr
ret
