// Mutant: the accumulator is never zeroed (v0 keeps its value at entry).
.globl _acc
_acc:
    ldr q1, [x1]
    ldr q2, [x2]
    add v0.4s, v0.4s, v1.4s
    add v0.4s, v0.4s, v2.4s
    str q0, [x0]
    ret
