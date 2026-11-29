// Mutant: only the low 64 bits of the accumulator are zeroed (v0.d[1] keeps its value at entry).
.globl _acc
_acc:
    mov v0.d[0], xzr
    ldr q1, [x1]
    ldr q2, [x2]
    add v0.4s, v0.4s, v1.4s
    add v0.4s, v0.4s, v2.4s
    str q0, [x0]
    ret
