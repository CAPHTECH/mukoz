// Seed for `mukoz optimize examples/add64/suite.aarch64.toml --artifact examples/optimize/add64_padded.aarch64.bin`:
// add64 padded with words that do not change the result. Deleting them leaves add x0, x0, x1 ; ret.
nop                 // d503201f
add x0, x0, #0      // 91000000
add x0, x0, x1      // 8b010000
nop                 // d503201f
add x0, x0, #0      // 91000000
ret                 // d65f03c0
