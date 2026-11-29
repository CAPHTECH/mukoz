// ARMv8.6-A I8MM: SMMLA, USMMLA and UMMLA from the same accumulator, and SMMLA with Vd == Vn.
// x0 = out (64 bytes), x1 = acc (16), x2 = n (16), x3 = m (16). build.sh assembles every *.s.
.arch armv8.6-a+i8mm
ldr q0, [x1]
ldr q1, [x2]
ldr q2, [x3]
mov v3.16b, v0.16b
mov v4.16b, v0.16b
mov v5.16b, v1.16b
smmla v0.4s, v1.16b, v2.16b
usmmla v3.4s, v1.16b, v2.16b
ummla v4.4s, v1.16b, v2.16b
smmla v5.4s, v5.16b, v2.16b
str q0, [x0]
str q3, [x0, #16]
str q4, [x0, #32]
str q5, [x0, #48]
ret
