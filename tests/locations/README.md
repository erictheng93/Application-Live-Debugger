# Phase 1 DWARF location checks

Run `tests/locations/run.sh` with Clang, the pinned Rust toolchains and Docker. The script links a Rust fixture against x86-64 assembly functions with explicit DWARF 4 descriptions, then uses the agent and unprivileged CLI in the Linux 6.6 runner. The fixture checks independently on every call that each assembly function returns the value it saved on its stack.

At source line 20, the x86-64 CFA is `rsp + 32` and the fixture has saved its input at `rsp + 8`.

| Variable | DWARF description | Expected capture |
| --- | --- | --- |
| `frame_home` | Frame base is CFA, `fbreg -24` | Signed input from stack |
| `stack_plus` | `breg7 -8; plus_uconst 16` | Same stack slot |
| `constant` | `constu 34; plus_uconst 8; stack_value` | 42 |
| `signed_constant` | `DW_AT_const_value` signed data | −17 |
| `offset_value` | `breg5 -4; plus_uconst 9; stack_value` | Input plus 5 |
| `slot_i8` … `slot_u64` | `breg7 8` with 1–8 byte signed and unsigned types | Low bytes of the input, computed by the test |
| `i8_min` … `u64_max`, `flag_true`, `flag_false` | `DW_AT_const_value` at each width boundary | The boundary value or boolean |
| `shadowed` | Stack slot in the outer block, constant 7 in a nested block | 7 (innermost binding) |
| `fp_home` (line 43) | Frame base `DW_OP_reg6` after `mov %rsp, %rbp`, `fbreg -8` | Input |
| `sp_home` (line 52) | Frame base `DW_OP_reg7` after the allocation, `fbreg 8` | Input |
| `later` (line 93, `location_c`) | `breg7 16`, declared on line 92 in a C-language unit | Input |

The first five variables use six known inputs; the others add four inputs that reach the sign and width boundaries. The test also requires these explicit rejections: `DW_OP_piece`, `DW_OP_entry_value` and an out-of-range constant (`unsupported_location`); an empty expression (`optimized_out`); float, big-endian, bit-size and bit-offset types (`unsupported_type`); two bindings in one scope (`ambiguous_symbol`); a line outside the lexical scope (`unavailable`); a line on undecodable bytes (`invalid_pc`); an RBP frame base before the frame pointer is set, an RSP frame base after deallocation and an unwind table that disagrees with the code (`unsupported_location`); and a function with a second DWARF entry or an untyped symbol alias at its address (`ambiguous_symbol`). The first unit is marked `DW_LANG_Rust`, whose nested blocks decide shadowing (`shadowed`). A second unit marked `DW_LANG_C99` describes `location_c`, where a C block scope covers line 91 before its inner `value` is declared on line 92: two same-named variables in scope there are `ambiguous_symbol`, and `later` requested on or before its declaration line is `unavailable`.
