// Mutant of outer16.s: loads X from x + 8, which reads 8 bytes past the end of the x region.
.word 0x00201220            // set
add x7, x1, #8
.word 0x00201007            // ldx  x7
.word 0x00201022            // ldy  x2
mov x3, #0
.word 0x002011c3            // mac16 x3
mov x4, #0
1:
lsl x5, x4, #57
add x6, x0, x4, lsl #6
orr x6, x6, x5
.word 0x002010a6            // stz  x6
add x4, x4, #1
cmp x4, #32
b.ne 1b
.word 0x00201221            // clr
ret
