# Phase 1 DWARF location checks

Run `tests/locations/run.sh` with Clang, the pinned Rust toolchains and Docker. The script links a Rust fixture against an x86-64 assembly function with explicit DWARF 4 descriptions, then uses the agent and unprivileged CLI in the Linux 6.6 runner. The fixture returns the value it saved on its stack and checks that value independently on every call.

At source line 20, the x86-64 CFA is `rsp + 32` and the fixture has saved its input at `rsp + 8`.

| Variable | DWARF description | Expected capture |
| --- | --- | --- |
| `frame_home` | Frame base is CFA, `fbreg -24` | Signed input from stack |
| `stack_plus` | `breg7 -8; plus_uconst 16` | Same stack slot |
| `constant` | `constu 34; plus_uconst 8; stack_value` | 42 |
| `signed_constant` | `DW_AT_const_value` signed data | −17 |
| `offset_value` | `breg5 -4; plus_uconst 9; stack_value` | Input plus 5 |

Each request exercises six known inputs. The test also requires an explicit rejection for a split value (`DW_OP_piece`) and for the stack variable outside its lexical scope.
