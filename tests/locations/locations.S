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
    .cfi_endproc
.Lend:
.size location_fixture, .Lend-location_fixture

// DWARF 4 abbreviations. All reference attributes use unit-relative ref4.
.section .debug_abbrev,"",@progbits
.Labbrev:
.byte 1, 0x11, 1                 // compile_unit with children
.byte 0x03, 0x08                 // name: string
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
.long .Llines
.quad location_fixture
.long .Lend-location_fixture
.Li64:
.byte 2
.asciz "i64"
.byte 5, 8                        // DW_ATE_signed, eight bytes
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
.byte 0, 0, 0
.Lcu_end:
.section .note.GNU-stack,"",@progbits
