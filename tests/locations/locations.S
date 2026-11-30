// This fixture fixes the frame layout and DWARF expressions independently of
// rustc's register allocator. Line 20 is the load after saving the input.
.file 1 "locations.S"
.text
.globl location_fixture
.type location_fixture,@function
location_fixture:
    .cfi_startproc
    .loc 1 10 1
    subq $24, %rsp
    .cfi_def_cfa_offset 32
    movq %rdi, 8(%rsp)
.Lsaved:
    .loc 1 20 1
    movq 8(%rsp), %rax
.Lrestored:
    .loc 1 21 1
    addq $24, %rsp
    .cfi_def_cfa_offset 8
    ret
    // Unreachable bytes inside the function that do not decode in 64-bit mode.
    .loc 1 30 1
    .byte 0x06
    .cfi_endproc
.Lend:
.size location_fixture, .Lend-location_fixture

// Frame base DW_OP_reg6: RBP is the frame base only after `mov %rsp, %rbp`.
.globl location_frame
.type location_frame,@function
location_frame:
    .cfi_startproc
    .loc 1 40 1
    pushq %rbp
    .cfi_def_cfa_offset 16
    .cfi_offset %rbp, -16
    .loc 1 41 1
    movq %rsp, %rbp
    .cfi_def_cfa_register %rbp
    .loc 1 42 1
    movq %rdi, -8(%rbp)
    .loc 1 43 1
    movq -8(%rbp), %rax
    .loc 1 44 1
    popq %rbp
    .cfi_def_cfa %rsp, 8
    ret
    .cfi_endproc
.Lframe_end:
.size location_frame, .Lframe_end-location_frame

// Frame base DW_OP_reg7: RSP addresses the frame only after the full allocation.
.globl location_rsp
.type location_rsp,@function
location_rsp:
    .cfi_startproc
    .loc 1 50 1
    subq $24, %rsp
    .cfi_def_cfa_offset 32
    .loc 1 51 1
    movq %rdi, 8(%rsp)
    .loc 1 52 1
    movq 8(%rsp), %rax
    .loc 1 53 1
    addq $24, %rsp
    .cfi_def_cfa_offset 8
    .loc 1 54 1
    ret
    .cfi_endproc
.Lrsp_end:
.size location_rsp, .Lrsp_end-location_rsp

// Unwind table that, like synchronous tables, omits the stack adjustment: CFA
// is wrongly rsp+8 after the allocation.
.globl location_sync
.type location_sync,@function
location_sync:
    .cfi_startproc
    .loc 1 60 1
    subq $24, %rsp
    movq %rdi, 8(%rsp)
    .loc 1 61 1
    movq 8(%rsp), %rax
    .loc 1 62 1
    addq $24, %rsp
    ret
    .cfi_endproc
.Lsync_end:
.size location_sync, .Lsync_end-location_sync

// Code described by two subprogram DIEs but only one ELF symbol.
.globl location_twin
.type location_twin,@function
location_twin:
    .cfi_startproc
    .loc 1 70 1
    movq %rdi, %rax
    ret
    .cfi_endproc
.Ltwin_end:
.size location_twin, .Ltwin_end-location_twin

// A typed symbol and an untyped (STT_NOTYPE) global label for the same code.
.globl location_labelled
.type location_labelled,@function
.globl location_untyped
location_labelled:
location_untyped:
    .cfi_startproc
    .loc 1 80 1
    movq %rdi, %rax
    ret
    .cfi_endproc
.Llabelled_end:
.size location_labelled, .Llabelled_end-location_labelled
.Lcode_end:

// Described by a second, C-language compile unit. C block scopes start before a
// block-scoped declaration, so the inner `value` covers line 91 although it is
// only written on line 92.
.globl location_c
.type location_c,@function
location_c:
    .cfi_startproc
    .loc 1 90 1
    subq $24, %rsp
    .cfi_def_cfa_offset 32
    movq %rdi, 8(%rsp)
.Lc_block:
    .loc 1 91 1
    movq 8(%rsp), %rax
    .loc 1 92 1
    movq %rax, 16(%rsp)
.Lc_block_end:
    .loc 1 93 1
    addq $24, %rsp
    .cfi_def_cfa_offset 8
    ret
    .cfi_endproc
.Lc_end:
.size location_c, .Lc_end-location_c

// DWARF 4 abbreviations. All reference attributes use unit-relative ref4.
.section .debug_abbrev,"",@progbits
.Labbrev:
.byte 1, 0x11, 1                 // compile_unit with children
.byte 0x03, 0x08                 // name: string
.byte 0x13, 0x0b                 // language: data1
.byte 0x10, 0x17                 // stmt_list: sec_offset
.byte 0x11, 0x01, 0x12, 0x06     // low_pc: addr, high_pc: data4
.byte 0, 0
.byte 2, 0x24, 0                 // base_type
.byte 0x03, 0x08, 0x3e, 0x0b, 0x0b, 0x0b // name, encoding, byte_size
.byte 0, 0
.byte 3, 0x2e, 1                 // subprogram
.byte 0x03, 0x08, 0x11, 0x01, 0x12, 0x06
.byte 0x3a, 0x0b, 0x40, 0x18     // decl_file: data1, frame_base: exprloc
.byte 0, 0
.byte 4, 0x0b, 1                 // lexical_block
.byte 0x11, 0x01, 0x12, 0x06
.byte 0, 0
.byte 5, 0x34, 0                 // variable
.byte 0x03, 0x08, 0x49, 0x13, 0x02, 0x18 // name, type: ref4, location: exprloc
.byte 0, 0
.byte 6, 0x34, 0                  // variable with DW_AT_const_value (sdata)
.byte 0x03, 0x08, 0x49, 0x13, 0x1c, 0x0d
.byte 0, 0
.byte 7, 0x24, 0                  // base_type with endianity: data1
.byte 0x03, 0x08, 0x3e, 0x0b, 0x0b, 0x0b, 0x65, 0x0b
.byte 0, 0
.byte 8, 0x24, 0                  // base_type with bit_size: data1
.byte 0x03, 0x08, 0x3e, 0x0b, 0x0b, 0x0b, 0x0d, 0x0b
.byte 0, 0
.byte 9, 0x24, 0                  // base_type with data_bit_offset: data1
.byte 0x03, 0x08, 0x3e, 0x0b, 0x0b, 0x0b, 0x6b, 0x0b
.byte 0, 0
.byte 10, 0x34, 0                 // variable with DW_AT_const_value (udata)
.byte 0x03, 0x08, 0x49, 0x13, 0x1c, 0x0f
.byte 0, 0
.byte 11, 0x05, 0                 // formal_parameter
.byte 0x03, 0x08, 0x49, 0x13, 0x02, 0x18
.byte 0, 0
.byte 12, 0x2e, 0                 // subprogram without children
.byte 0x03, 0x08, 0x11, 0x01, 0x12, 0x06
.byte 0x3a, 0x0b, 0x40, 0x18
.byte 0, 0
.byte 13, 0x34, 0                 // variable with decl_file and decl_line: data1
.byte 0x03, 0x08, 0x49, 0x13, 0x02, 0x18, 0x3a, 0x0b, 0x3b, 0x0b
.byte 0, 0, 0

.section .debug_line,"",@progbits
.Llines:

.section .debug_info,"",@progbits
.Lcu:
.long .Lcu_end-.Lversion
.Lversion:
.short 4
.long .Labbrev
.byte 8
.byte 1
.asciz "locations.S"
.byte 0x1c                        // DW_LANG_Rust: nested blocks decide shadowing
.long .Llines
.quad location_fixture
.long .Lcode_end-location_fixture
.Li64:
.byte 2
.asciz "i64"
.byte 5, 8                        // DW_ATE_signed, eight bytes
.Li8:
.byte 2
.asciz "i8"
.byte 5, 1
.Lu8:
.byte 2
.asciz "u8"
.byte 7, 1                        // DW_ATE_unsigned
.Li16:
.byte 2
.asciz "i16"
.byte 5, 2
.Lu16:
.byte 2
.asciz "u16"
.byte 7, 2
.Li32:
.byte 2
.asciz "i32"
.byte 5, 4
.Lu32:
.byte 2
.asciz "u32"
.byte 7, 4
.Lu64:
.byte 2
.asciz "u64"
.byte 7, 8
.Lbool:
.byte 2
.asciz "bool"
.byte 2, 1                        // DW_ATE_boolean
.Lf64:
.byte 2
.asciz "f64"
.byte 4, 8                        // DW_ATE_float
.Lbig:
.byte 7
.asciz "i64"
.byte 5, 8, 1                     // DW_END_big
.Lbits:
.byte 8
.asciz "i7"
.byte 5, 1, 7                     // seven-bit integer in one byte
.Lshifted:
.byte 9
.asciz "i8"
.byte 5, 1, 1                     // value starts at bit 1
.byte 3
.asciz "location_fixture"
.quad location_fixture
.long .Lend-location_fixture
.byte 1, 1, 0x9c                  // File 1, frame base is DW_OP_call_frame_cfa
.byte 4
.quad .Lsaved
.long .Lrestored-.Lsaved

.byte 5
.asciz "frame_home"
.long .Li64-.Lcu
.byte 2, 0x91, 0x68               // fbreg -24 = (rsp+32) -24
.byte 5
.asciz "stack_plus"
.long .Li64-.Lcu
.byte 4, 0x77, 0x78, 0x23, 16    // breg7 -8; plus_uconst 16 = rsp+8
.byte 5
.asciz "constant"
.long .Li64-.Lcu
.byte 5, 0x10, 34, 0x23, 8, 0x9f // constu 34; plus_uconst 8; stack_value
.byte 5
.asciz "offset_value"
.long .Li64-.Lcu
.byte 5, 0x75, 0x7c, 0x23, 9, 0x9f // breg5 -4; plus_uconst 9; stack_value
.byte 5
.asciz "split_value"
.long .Li64-.Lcu
.byte 3, 0x55, 0x93, 8            // reg5; piece 8 (unsupported)
.byte 6
.asciz "signed_constant"
.long .Li64-.Lcu
.sleb128 -17
// Each width read from the low bytes of the saved i64 at rsp+8.
.byte 5
.asciz "slot_i8"
.long .Li8-.Lcu
.byte 2, 0x77, 8
.byte 5
.asciz "slot_u8"
.long .Lu8-.Lcu
.byte 2, 0x77, 8
.byte 5
.asciz "slot_i16"
.long .Li16-.Lcu
.byte 2, 0x77, 8
.byte 5
.asciz "slot_u16"
.long .Lu16-.Lcu
.byte 2, 0x77, 8
.byte 5
.asciz "slot_i32"
.long .Li32-.Lcu
.byte 2, 0x77, 8
.byte 5
.asciz "slot_u32"
.long .Lu32-.Lcu
.byte 2, 0x77, 8
.byte 5
.asciz "slot_u64"
.long .Lu64-.Lcu
.byte 2, 0x77, 8
// Width-boundary and boolean constants.
.byte 6
.asciz "i8_min"
.long .Li8-.Lcu
.sleb128 -128
.byte 10
.asciz "u8_max"
.long .Lu8-.Lcu
.uleb128 255
.byte 6
.asciz "i16_min"
.long .Li16-.Lcu
.sleb128 -32768
.byte 10
.asciz "u16_max"
.long .Lu16-.Lcu
.uleb128 65535
.byte 6
.asciz "i32_max"
.long .Li32-.Lcu
.sleb128 2147483647
.byte 10
.asciz "u32_max"
.long .Lu32-.Lcu
.uleb128 4294967295
.byte 6
.asciz "i64_min"
.long .Li64-.Lcu
.sleb128 -9223372036854775808
.byte 10
.asciz "u64_max"
.long .Lu64-.Lcu
.uleb128 18446744073709551615
.byte 10
.asciz "flag_true"
.long .Lbool-.Lcu
.uleb128 1
.byte 10
.asciz "flag_false"
.long .Lbool-.Lcu
.uleb128 0
.byte 10
.asciz "u8_overflow"
.long .Lu8-.Lcu
.uleb128 256
// Unsupported types and locations at the same stack slot.
.byte 5
.asciz "float_value"
.long .Lf64-.Lcu
.byte 2, 0x77, 8
.byte 5
.asciz "big_endian"
.long .Lbig-.Lcu
.byte 2, 0x77, 8
.byte 5
.asciz "bit_field"
.long .Lbits-.Lcu
.byte 2, 0x77, 8
.byte 5
.asciz "bit_offset"
.long .Lshifted-.Lcu
.byte 2, 0x77, 8
.byte 5
.asciz "empty_location"
.long .Li64-.Lcu
.byte 0                           // empty expression: optimized out
.byte 5
.asciz "entry_value"
.long .Li64-.Lcu
.byte 4, 0xa3, 1, 0x55, 0x9f      // entry_value(reg5); stack_value
// Shadowing: the inner block's binding is visible; `twin` is declared twice here.
.byte 5
.asciz "shadowed"
.long .Li64-.Lcu
.byte 2, 0x77, 8
.byte 5
.asciz "twin"
.long .Li64-.Lcu
.byte 2, 0x77, 8
.byte 6
.asciz "twin"
.long .Li64-.Lcu
.sleb128 5
.byte 4
.quad .Lsaved
.long .Lrestored-.Lsaved
.byte 6
.asciz "shadowed"
.long .Li64-.Lcu
.sleb128 7
.byte 0                           // end inner block
.byte 0                           // end outer block
.byte 0                           // end location_fixture

.byte 3
.asciz "location_frame"
.quad location_frame
.long .Lframe_end-location_frame
.byte 1, 1, 0x56                  // frame base is DW_OP_reg6
.byte 5
.asciz "fp_home"
.long .Li64-.Lcu
.byte 2, 0x91, 0x78               // fbreg -8
.byte 0

.byte 3
.asciz "location_rsp"
.quad location_rsp
.long .Lrsp_end-location_rsp
.byte 1, 1, 0x57                  // frame base is DW_OP_reg7
.byte 5
.asciz "sp_home"
.long .Li64-.Lcu
.byte 2, 0x91, 0x08               // fbreg 8
.byte 0

.byte 3
.asciz "location_sync"
.quad location_sync
.long .Lsync_end-location_sync
.byte 1, 1, 0x9c
.byte 5
.asciz "cfa_home"
.long .Li64-.Lcu
.byte 2, 0x91, 0x68               // fbreg -24, correct only for CFA = rsp+32
.byte 0

.byte 3
.asciz "location_twin"
.quad location_twin
.long .Ltwin_end-location_twin
.byte 1, 1, 0x57
.byte 11
.asciz "argument"
.long .Li64-.Lcu
.byte 1, 0x55
.byte 0
.byte 12
.asciz "location_twin_alias"
.quad location_twin
.long .Ltwin_end-location_twin
.byte 1, 1, 0x57

.byte 3
.asciz "location_labelled"
.quad location_labelled
.long .Llabelled_end-location_labelled
.byte 1, 1, 0x57
.byte 11
.asciz "argument"
.long .Li64-.Lcu
.byte 1, 0x55
.byte 0
.byte 0
.Lcu_end:

.Lc_cu:
.long .Lc_cu_end-.Lc_version
.Lc_version:
.short 4
.long .Labbrev
.byte 8
.byte 1
.asciz "locations.c"
.byte 0x0c                        // DW_LANG_C99
.long .Llines
.quad location_c
.long .Lc_end-location_c
.Lc_i64:
.byte 2
.asciz "long"
.byte 5, 8
.byte 3
.asciz "location_c"
.quad location_c
.long .Lc_end-location_c
.byte 1, 1, 0x9c                  // File 1, frame base is DW_OP_call_frame_cfa
.byte 13
.asciz "value"
.long .Lc_i64-.Lc_cu
.byte 2, 0x77, 8                  // breg7 8, written on line 90
.byte 1, 90
.byte 13
.asciz "later"
.long .Lc_i64-.Lc_cu
.byte 2, 0x77, 16                 // breg7 16, declared and written on line 92
.byte 1, 92
.byte 4
.quad .Lc_block
.long .Lc_block_end-.Lc_block
.byte 13
.asciz "value"
.long .Lc_i64-.Lc_cu
.byte 2, 0x77, 16                 // inner `value`, declared on line 92
.byte 1, 92
.byte 0                           // end block
.byte 0                           // end location_c
.byte 0
.Lc_cu_end:
.section .note.GNU-stack,"",@progbits
