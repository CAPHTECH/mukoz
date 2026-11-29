// out = a + b (4 x u32 lanes), summed into an accumulator zeroed first. x0 = out, x1 = a, x2 = b.
.globl _acc
_acc:
    movi v0.2d, #0
    ldr q1, [x1]
    ldr q2, [x2]
    add v0.4s, v0.4s, v1.4s
    add v0.4s, v0.4s, v2.4s
    str q0, [x0]
    ret
