//! Resolve a named scalar to a PC-specific location in an approved ELF.
use crate::{
    artifact::{Artifact, BuildEvidence},
    request::Location,
};
use gimli::{self as g, AttributeValue as A, EndianSlice, LittleEndian, Operation};
use iced_x86::{
    Code, Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind, Register as X,
};
use object::{Object, ObjectSection, ObjectSymbol, SectionKind, SymbolKind};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap},
    ops::Range,
};

type Reader<'a> = EndianSlice<'a, LittleEndian>;
type Die<'a> = g::DebuggingInformationEntry<Reader<'a>>;
type Result<T> = std::result::Result<T, &'static str>;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Operand {
    Register(u16),
    RegisterBit(u16),
    RegisterAddress { register: u16, displacement: i64 },
    RegisterValue { register: u16, displacement: i64 },
    Constant(u64),
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum ValueType {
    Signed,
    Unsigned,
    Bool,
    CString,
    RustString,
    SignedVec,
    UnsignedVec,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Resolution {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub members: Option<MemberPlan>,
    pub value_type: ValueType,
    pub pc: u64,
    pub file_offset: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub return_offsets: Vec<u64>,
    pub type_name: String,
    pub byte_width: u8,
    pub operand: Operand,
}

/// Offsets are relative to the current object. Each link reads one target pointer.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MemberPlan {
    pub links: Vec<u16>,
    pub offset: u16,
    pub data_offset: u16,
    pub length_offset: u16,
    pub capacity_offset: Option<u16>,
}
mod members;

fn dwarf_err(_: g::Error) -> &'static str {
    "malformed_dwarf"
}

fn named(
    dwarf: &g::Dwarf<Reader>,
    unit: &g::Unit<Reader>,
    die: &Die,
    expected: &str,
) -> Result<bool> {
    let Some(value) = die.attr_value(g::DW_AT_name) else {
        return Ok(false);
    };
    Ok(dwarf.attr_string(unit, value).map_err(dwarf_err)?.slice() == expected.as_bytes())
}

fn function_named(
    dwarf: &g::Dwarf<Reader>,
    unit: &g::Unit<Reader>,
    die: &Die,
    expected: &str,
) -> Result<bool> {
    if !expected.contains("::") {
        return named(dwarf, unit, die, expected);
    }
    let Some(attr) = die.attr_value(g::DW_AT_linkage_name) else {
        return Ok(false);
    };
    let raw = dwarf.attr_string(unit, attr).map_err(dwarf_err)?;
    if raw.slice().len() > 4096 {
        return Ok(false);
    }
    let Some(name) = std::str::from_utf8(raw.slice())
        .ok()
        .and_then(|s| rustc_demangle::try_demangle(s).ok())
    else {
        return Ok(false);
    };
    Ok(format!("{name:#}") == expected)
}

fn scalar_type<'a>(
    dwarf: &g::Dwarf<Reader<'a>>,
    unit: &g::Unit<Reader<'a>>,
    die: &Die<'a>,
    allow_string: bool,
) -> Result<(String, u8, ValueType)> {
    let Some(A::UnitRef(ty)) = die.attr_value(g::DW_AT_type) else {
        return Err("unsupported_type");
    };
    let ty = unit.entry(ty).map_err(dwarf_err)?;
    // Only whole little-endian storage units are read as plain integers.
    for entry in [die, &ty] {
        let foreign = entry
            .attr_value(g::DW_AT_endianity)
            .is_some_and(|v| !matches!(v, A::Endianity(g::DW_END_default | g::DW_END_little)));
        if foreign
            || [
                g::DW_AT_bit_size,
                g::DW_AT_data_bit_offset,
                g::DW_AT_bit_offset,
            ]
            .iter()
            .any(|a| entry.attr_value(*a).is_some())
        {
            return Err("unsupported_type");
        }
    }
    if ty.tag() == g::DW_TAG_pointer_type && allow_string && unit.encoding().address_size == 8 {
        let Some(A::UnitRef(inner)) = ty.attr_value(g::DW_AT_type) else {
            return Err("unsupported_type");
        };
        let inner = unit.entry(inner).map_err(dwarf_err)?;
        if inner.tag() == g::DW_TAG_base_type
            && inner
                .attr_value(g::DW_AT_byte_size)
                .and_then(|v| v.udata_value())
                == Some(1)
            && (named(dwarf, unit, &inner, "i8")?
                || named(dwarf, unit, &inner, "u8")?
                || named(dwarf, unit, &inner, "char")?)
        {
            return Ok(("c_string".into(), 8, ValueType::CString));
        }
        return Err("unsupported_type");
    }
    let width = ty
        .attr_value(g::DW_AT_byte_size)
        .and_then(|s| s.udata_value())
        .ok_or("unsupported_type")?;
    let Some(A::Encoding(enc)) = ty.attr_value(g::DW_AT_encoding) else {
        return Err("unsupported_type");
    };
    if ty.tag() != g::DW_TAG_base_type
        || !matches!(width, 1 | 2 | 4 | 8)
        || !(matches!(
            enc,
            g::DW_ATE_signed | g::DW_ATE_unsigned | g::DW_ATE_signed_char | g::DW_ATE_unsigned_char
        ) || enc == g::DW_ATE_boolean && width == 1)
    {
        return Err("unsupported_type");
    }
    let kind = match enc {
        g::DW_ATE_boolean => ValueType::Bool,
        g::DW_ATE_signed | g::DW_ATE_signed_char => ValueType::Signed,
        _ => ValueType::Unsigned,
    };
    let type_name = match kind {
        ValueType::Bool => "bool".to_owned(),
        ValueType::Signed if width == 8 && named(dwarf, unit, &ty, "isize")? => "isize".to_owned(),
        ValueType::Unsigned if width == 8 && named(dwarf, unit, &ty, "usize")? => {
            "usize".to_owned()
        }
        ValueType::Signed => format!("i{}", width * 8),
        ValueType::Unsigned => format!("u{}", width * 8),
        _ => unreachable!(),
    };
    Ok((type_name, width as u8, kind))
}

fn scalar_constant(value: A<Reader>, kind: ValueType, width: u8) -> Result<u64> {
    let bits = u32::from(width) * 8;
    let invalid = "unsupported_location";
    if kind == ValueType::Signed {
        let n = value.sdata_value().ok_or(invalid)?;
        let min = -(1i128 << (bits - 1));
        let max = -min - 1;
        if !(min..=max).contains(&i128::from(n)) {
            return Err(invalid);
        }
        Ok(n as u64)
    } else {
        let n = value.udata_value().ok_or(invalid)?;
        if kind == ValueType::CString
            || kind == ValueType::Bool && n > 1
            || bits < 64 && n >= (1u64 << bits)
        {
            return Err(invalid);
        }
        Ok(n)
    }
}

fn boolean_bit(expr: g::Expression<Reader>, encoding: g::Encoding) -> Result<Option<u16>> {
    let mut ops = expr.operations(encoding);
    let Some(Operation::RegisterOffset {
        register,
        offset: 0,
        base_type,
    }) = ops.next().map_err(dwarf_err)?
    else {
        return Ok(None);
    };
    if register.0 >= 16 || base_type.0 != 0 {
        return Ok(None);
    }
    let mut mask = u64::MAX;
    for _ in 0..=2 {
        match ops.next().map_err(dwarf_err)? {
            Some(Operation::StackValue)
                if mask == 1 && ops.next().map_err(dwarf_err)?.is_none() =>
            {
                return Ok(Some(register.0));
            }
            Some(Operation::UnsignedConstant { value })
                if matches!(ops.next().map_err(dwarf_err)?, Some(Operation::And)) =>
            {
                mask &= value
            }
            _ => return Ok(None),
        }
    }
    Ok(None)
}

fn operand(
    expr: g::Expression<Reader>,
    encoding: g::Encoding,
    resolve_base: impl FnOnce(bool) -> Result<(u16, i64)>,
) -> Result<Operand> {
    let mut ops = expr.operations(encoding);
    // DWARF describes a value with no storage by an empty expression.
    let Some(first) = ops.next().map_err(dwarf_err)? else {
        return Err("optimized_out");
    };
    let first = Some(first);
    let mut next = ops.next().map_err(dwarf_err)?;
    let addition = if let Some(Operation::PlusConstant { value }) = next {
        next = ops.next().map_err(dwarf_err)?;
        Some(value)
    } else {
        None
    };
    let stack_value = matches!(next, Some(Operation::StackValue));
    if (next.is_some() && !stack_value) || ops.next().map_err(dwarf_err)?.is_some() {
        return Err("unsupported_location");
    }
    match first {
        Some(Operation::Register { register })
            if register.0 < 16 && addition.is_none() && !stack_value =>
        {
            Ok(Operand::Register(register.0))
        }
        Some(
            op @ (Operation::RegisterOffset { .. }
            | Operation::FrameOffset { .. }
            | Operation::CallFrameCFA),
        ) => {
            let (register, offset) = match op {
                Operation::RegisterOffset {
                    register,
                    offset,
                    base_type,
                } if register.0 < 16 && base_type.0 == 0 => (register.0, offset),
                Operation::FrameOffset { offset } => {
                    let (reg, base) = resolve_base(true)?;
                    (reg, base.checked_add(offset).ok_or("unsupported_location")?)
                }
                Operation::CallFrameCFA => resolve_base(false)?,
                _ => return Err("unsupported_location"),
            };
            let displacement = offset
                .checked_add_unsigned(addition.unwrap_or(0))
                .ok_or("unsupported_location")?;
            if stack_value {
                Ok(Operand::RegisterValue {
                    register,
                    displacement,
                })
            } else {
                Ok(Operand::RegisterAddress {
                    register,
                    displacement,
                })
            }
        }
        Some(Operation::UnsignedConstant { value }) if stack_value => Ok(Operand::Constant(
            value
                .checked_add(addition.unwrap_or(0))
                .ok_or("unsupported_location")?,
        )),
        Some(Operation::SignedConstant { value }) if stack_value => Ok(Operand::Constant(
            value
                .checked_add_unsigned(addition.unwrap_or(0))
                .ok_or("unsupported_location")? as u64,
        )),
        _ => Err("unsupported_location"),
    }
}

fn spend(budget: &mut usize) -> Result<()> {
    *budget = budget.checked_sub(1).ok_or("resolver_limit")?;
    Ok(())
}

fn ranges<'a>(
    dwarf: &g::Dwarf<Reader<'a>>,
    unit: &g::Unit<Reader<'a>>,
    die: &Die<'a>,
) -> Result<Vec<Range<u64>>> {
    let mut it = dwarf.die_ranges(unit, die).map_err(dwarf_err)?;
    let mut out = Vec::new();
    while let Some(r) = it.next().map_err(dwarf_err)? {
        if out.len() == 64 {
            return Err("resolver_limit");
        }
        if r.begin < r.end {
            out.push(r.begin..r.end);
        }
    }
    Ok(out)
}

/// Contiguous PC span of `line` in the function's own code. Rows inside inlined
/// subroutines describe the callee's source, so they neither match nor split the line.
fn line_span(
    unit: &g::Unit<Reader>,
    function: &Die,
    body: &Range<u64>,
    inlined: &[Range<u64>],
    line: u32,
    budget: &mut usize,
) -> Result<Range<u64>> {
    let Some(A::FileIndex(file)) = function.attr_value(g::DW_AT_decl_file) else {
        return Err("unavailable");
    };
    let decl = function
        .attr_value(g::DW_AT_decl_line)
        .and_then(|v| v.udata_value());
    if decl.is_some_and(|d| u64::from(line) < d) {
        return Err("unavailable");
    }
    let mut rows = unit.line_program.clone().ok_or("no_debug_info")?.rows();
    let mut start = None;
    let mut found: Option<Range<u64>> = None;
    while let Some((_, row)) = rows.next_row().map_err(dwarf_err)? {
        spend(budget)?;
        if !row.end_sequence() && inlined.iter().any(|r| r.contains(&row.address())) {
            continue;
        }
        let matches = !row.end_sequence()
            && row.file_index() == file
            && row.line().is_some_and(|n| n.get() == u64::from(line));
        if let Some(prev) = start {
            let span = body.start.max(prev)..body.end.min(row.address());
            if !span.is_empty() {
                match &mut found {
                    None => found = Some(span),
                    Some(existing) if existing.end == span.start => existing.end = span.end,
                    _ => return Err("ambiguous_location"),
                }
            }
        }
        start = matches.then_some(row.address());
    }
    found.ok_or("unavailable")
}

fn prologue_end(
    unit: &g::Unit<Reader>,
    body: &Range<u64>,
    budget: &mut usize,
) -> Result<Option<u64>> {
    let mut rows = unit.line_program.clone().ok_or("no_debug_info")?.rows();
    while let Some((_, row)) = rows.next_row().map_err(dwarf_err)? {
        spend(budget)?;
        if !row.end_sequence() && row.prologue_end() && body.contains(&row.address()) {
            return Ok(Some(row.address()));
        }
    }
    Ok(None)
}

/// CFA minus RSP and CFA minus RBP before an instruction, derived from the code
/// alone (the caller's `call` leaves CFA = RSP + 8 at entry).
#[derive(Clone, Copy, Debug, PartialEq)]
struct Frame {
    sp: Option<i64>,
    bp: Option<i64>,
}

fn is_sp(r: X) -> bool {
    matches!(r, X::RSP | X::ESP | X::SP | X::SPL)
}

fn is_bp(r: X) -> bool {
    matches!(r, X::RBP | X::EBP | X::BP | X::BPL)
}

fn reg(i: &Instruction, k: u32) -> X {
    if k < i.op_count() && i.op_kind(k) == OpKind::Register {
        i.op_register(k)
    } else {
        X::None
    }
}

/// Stack effect of one instruction. Anything not recognized forgets the register.
fn step(i: &Instruction, f: Frame) -> Frame {
    let add = |v: Option<i64>, d: Option<i64>| v.zip(d).and_then(|(v, d)| v.checked_add(d));
    let imm = || Some(i.immediate(1) as i64);
    let mut n = f;
    match i.code() {
        Code::Push_r64 | Code::Pushq_imm32 | Code::Pushq_imm8 | Code::Push_rm64 | Code::Pushfq => {
            n.sp = add(f.sp, Some(8))
        }
        Code::Pop_r64 | Code::Pop_rm64 | Code::Popfq => {
            n.sp = add(f.sp, Some(-8));
            if is_bp(reg(i, 0)) {
                n.bp = None;
            }
            if is_sp(reg(i, 0)) {
                n.sp = None;
            }
        }
        Code::Sub_rm64_imm8 | Code::Sub_rm64_imm32 if reg(i, 0) == X::RSP => {
            n.sp = add(f.sp, imm())
        }
        Code::Add_rm64_imm8 | Code::Add_rm64_imm32 if reg(i, 0) == X::RSP => {
            n.sp = add(f.sp, imm().and_then(i64::checked_neg))
        }
        Code::Mov_r64_rm64 | Code::Mov_rm64_r64 if reg(i, 0) == X::RBP && reg(i, 1) == X::RSP => {
            n.bp = f.sp
        }
        Code::Mov_r64_rm64 | Code::Mov_rm64_r64 if reg(i, 0) == X::RSP && reg(i, 1) == X::RBP => {
            n.sp = f.bp
        }
        Code::Lea_r64_m
            if matches!(reg(i, 0), X::RSP | X::RBP)
                && i.memory_index() == X::None
                && matches!(i.memory_base(), X::RSP | X::RBP) =>
        {
            let base = if i.memory_base() == X::RSP {
                f.sp
            } else {
                f.bp
            };
            let value = add(base, (i.memory_displacement64() as i64).checked_neg());
            if reg(i, 0) == X::RSP {
                n.sp = value;
            } else {
                n.bp = value;
            }
        }
        Code::Leaveq => {
            n.sp = add(f.bp, Some(-8));
            n.bp = None;
        }
        _ => {
            let both = matches!(
                i.mnemonic(),
                Mnemonic::Xchg | Mnemonic::Xadd | Mnemonic::Cmpxchg
            );
            let reads_only = matches!(
                i.mnemonic(),
                Mnemonic::Cmp | Mnemonic::Test | Mnemonic::Bt | Mnemonic::Push | Mnemonic::Call
            );
            for k in [0, 1] {
                if (k == 0 && !reads_only) || (k == 1 && both) {
                    n.sp = n.sp.filter(|_| !is_sp(reg(i, k)));
                    n.bp = n.bp.filter(|_| !is_bp(reg(i, k)));
                }
            }
            if matches!(
                i.mnemonic(),
                Mnemonic::Push
                    | Mnemonic::Pop
                    | Mnemonic::Pushf
                    | Mnemonic::Popf
                    | Mnemonic::Pushfq
                    | Mnemonic::Popfq
                    | Mnemonic::Enter
                    | Mnemonic::Leave
            ) {
                n = Frame { sp: None, bp: None };
            }
        }
    }
    n
}

fn successors(i: &Instruction) -> [Option<u64>; 2] {
    let target =
        (i.op_count() > 0 && i.op0_kind() == OpKind::NearBranch64).then(|| i.near_branch_target());
    match i.mnemonic() {
        Mnemonic::Ret
        | Mnemonic::Retf
        | Mnemonic::Ud0
        | Mnemonic::Ud1
        | Mnemonic::Ud2
        | Mnemonic::Hlt
        | Mnemonic::Int3
        | Mnemonic::Iret
        | Mnemonic::Iretd
        | Mnemonic::Iretq => [None, None],
        Mnemonic::Jmp => [target, None],
        Mnemonic::Call => [Some(i.next_ip()), None],
        _ => [Some(i.next_ip()), target],
    }
}

/// Frame state at every instruction reachable from the entry by direct control flow.
fn frames(
    insns: &BTreeMap<u64, Instruction>,
    entry: u64,
    budget: &mut usize,
) -> Result<HashMap<u64, Frame>> {
    let mut states = HashMap::new();
    let mut work = vec![(
        entry,
        Frame {
            sp: Some(8),
            bp: None,
        },
    )];
    while let Some((ip, incoming)) = work.pop() {
        spend(budget)?;
        let Some(insn) = insns.get(&ip) else {
            continue;
        };
        let state = states.get(&ip).map_or(incoming, |old: &Frame| Frame {
            sp: old.sp.filter(|v| incoming.sp == Some(*v)),
            bp: old.bp.filter(|v| incoming.bp == Some(*v)),
        });
        if states.insert(ip, state) == Some(state) {
            continue;
        }
        let after = step(insn, state);
        work.extend(successors(insn).into_iter().flatten().map(|s| (s, after)));
    }
    Ok(states)
}

/// CFA minus the address `register + displacement` at `pc`.
fn home(states: &HashMap<u64, Frame>, pc: u64, register: X, displacement: i64) -> Option<i64> {
    let f = states.get(&pc)?;
    match register {
        X::RSP => f.sp,
        X::RBP => f.bp,
        _ => None,
    }?
    .checked_sub(displacement)
}

/// Whether an instruction before `pc` stored `width` bytes to the stack home.
fn home_written(
    insns: &BTreeMap<u64, Instruction>,
    states: &HashMap<u64, Frame>,
    body: &Range<u64>,
    pc: u64,
    operand: &Operand,
    width: u8,
) -> bool {
    let &Operand::RegisterAddress {
        register,
        displacement,
    } = operand
    else {
        return true;
    };
    let register = match register {
        6 => X::RBP,
        7 => X::RSP,
        _ => return false,
    };
    let Some(target) = home(states, pc, register, displacement) else {
        return false;
    };
    insns.range(body.start..pc).any(|(&ip, i)| {
        let size = match i.code() {
            Code::Mov_rm64_r64 => 8,
            Code::Mov_rm32_r32 => 4,
            Code::Mov_rm16_r16 => 2,
            Code::Mov_rm8_r8 => 1,
            _ => 0,
        };
        size == width
            && i.op0_kind() == OpKind::Memory
            && i.memory_index() == X::None
            && home(
                states,
                ip,
                i.memory_base(),
                i.memory_displacement64() as i64,
            ) == Some(target)
    })
}

pub const MAX_RETURN_SITES: usize = 64;
const MAX_RETURN_BODY_BYTES: u64 = 65_536;

/// Validate every instruction boundary and ordinary exit. Check even unreachable
/// instructions: exception landing pads can have no incoming ordinary CFG edge.
fn decode_return_offsets(
    code: &[u8],
    entry: u64,
    file_offset: u64,
    trap_after_body: bool,
) -> Result<Vec<u64>> {
    let end = entry.checked_add(code.len() as u64).ok_or("invalid_pc")?;
    let mut insns = BTreeMap::new();
    for i in Decoder::with_ip(64, code, entry, DecoderOptions::NONE) {
        if i.is_invalid() {
            return Err("unsupported_return_flow");
        }
        insns.insert(i.ip(), i);
    }
    let mut budget = 2_000_000;
    let states = frames(&insns, entry, &mut budget)?;
    let mut exits = Vec::new();
    for (ip, i) in &insns {
        match i.flow_control() {
            FlowControl::Return if matches!(i.code(), Code::Retnq | Code::Retnq_imm16) => {
                if *ip == entry || states.get(ip).and_then(|f| f.sp) != Some(8) {
                    return Err("unsupported_return_flow");
                }
                if exits.len() == MAX_RETURN_SITES {
                    return Err("resolver_limit");
                }
                exits.push(file_offset.checked_add(ip - entry).ok_or("invalid_pc")?);
                continue;
            }
            FlowControl::ConditionalBranch | FlowControl::UnconditionalBranch => {
                let target = i.near_branch_target();
                if i.op0_kind() != OpKind::NearBranch64 {
                    return Err("unsupported_return_flow");
                }
                if !(entry..end).contains(&target) {
                    return Err("unsupported_tail_call");
                }
                if target == entry || !insns.contains_key(&target) {
                    return Err("unsupported_return_flow");
                }
                if i.flow_control() == FlowControl::UnconditionalBranch {
                    continue;
                }
            }
            FlowControl::IndirectBranch => return Err("unsupported_return_flow"),
            FlowControl::Next => {}
            FlowControl::Call | FlowControl::IndirectCall
                if matches!(i.code(), Code::Call_rel32_64 | Code::Call_rm64) =>
            {
                if i.op0_kind() == OpKind::NearBranch64
                    && (entry + 1..end).contains(&i.near_branch_target())
                {
                    return Err("unsupported_return_flow");
                }
                // rustc may end a panic path with a call to a diverging
                // function. Its fall-through lands directly in linker trap padding.
                if i.next_ip() == end && trap_after_body {
                    continue;
                }
            }
            _ if matches!(i.mnemonic(), Mnemonic::Ud2 | Mnemonic::Int3) => continue,
            _ => return Err("unsupported_return_flow"),
        }
        if i.next_ip() == end {
            return Err("unsupported_return_flow");
        }
    }
    if exits.is_empty() {
        return Err("unsupported_return_flow");
    }
    Ok(exits)
}

impl<'a> Artifact<'a> {
    fn dwarf(&self) -> Result<g::Dwarf<Reader<'a>>> {
        g::Dwarf::load(|id: g::SectionId| {
            let data = match self
                .debug
                .as_ref()
                .unwrap_or(&self.file)
                .section_by_name(id.name())
            {
                Some(section) => section.data().map_err(|_| "malformed_elf")?,
                None => &[],
            };
            Ok::<_, &'static str>(Reader::new(data, LittleEndian))
        })
    }
    #[cfg(target_os = "linux")]
    pub(crate) fn check_debug_units(&self) -> Result<()> {
        let dwarf = self.dwarf()?;
        let mut units = dwarf.units();
        while let Some(header) = units.next().map_err(dwarf_err)? {
            if matches!(
                header.type_(),
                g::UnitType::Skeleton(_)
                    | g::UnitType::SplitCompilation(_)
                    | g::UnitType::SplitType { .. }
            ) {
                return Err("unsupported_debug_format");
            }
            let unit = dwarf.unit(header).map_err(dwarf_err)?;
            if unit.dwo_id.is_some() || unit.dwo_name().map_err(dwarf_err)?.is_some() {
                return Err("unsupported_debug_format");
            }
        }
        Ok(())
    }

    pub(crate) fn symbol_size(&self, entry: u64) -> Result<Option<u64>> {
        let mut extent = None;
        let mut budget = 2_000_000;
        for symbol in self.file.symbols().chain(self.file.dynamic_symbols()) {
            spend(&mut budget)?;
            if symbol.kind() == SymbolKind::Text
                && symbol.is_definition()
                && symbol.size() != 0
                && symbol.address() == entry
            {
                let site = (
                    symbol.name_bytes().map_err(|_| "malformed_elf")?,
                    symbol.size(),
                );
                if extent.replace(site).is_some_and(|old| old != site) {
                    return Err("ambiguous_symbol");
                }
            }
        }
        Ok(extent.map(|(_, size)| size))
    }

    /// Independently derive return offsets from the approved ELF symbol extent.
    /// The sandbox worker also cross-checks that extent against its DWARF range.
    pub(crate) fn return_offsets(
        &self,
        entry: u64,
        dwarf_end: Option<u64>,
        approved_size: Option<u64>,
    ) -> Result<Vec<u64>> {
        let size = self
            .symbol_size(entry)?
            .or(approved_size)
            .ok_or("unsupported_return_flow")?;
        if approved_size.is_some_and(|s| s != size) {
            return Err("unsupported_return_flow");
        }
        if size == 0 || size > MAX_RETURN_BODY_BYTES {
            return Err("resolver_limit");
        }
        let end = entry.checked_add(size).ok_or("invalid_pc")?;
        if dwarf_end.is_some_and(|d| d != end) {
            return Err("unsupported_return_flow");
        }
        let (offset, code) = self.executable_bytes(entry, size)?;
        let trap_after_body = self
            .executable_bytes(end, 1)
            .is_ok_and(|(_, b)| b == [0xcc]);
        decode_return_offsets(code, entry, offset, trap_after_body)
    }

    fn cfa(&self, pc: u64) -> Result<(u16, i64)> {
        use g::UnwindSection;
        let section = self
            .file
            .section_by_name(".eh_frame")
            .ok_or("unsupported_location")?;
        let frame = g::EhFrame::new(section.data().map_err(|_| "malformed_elf")?, LittleEndian);
        let mut bases = g::BaseAddresses::default().set_eh_frame(section.address());
        if let Some(text) = self.file.section_by_name(".text") {
            bases = bases.set_text(text.address());
        }
        if let Some(got) = self.file.section_by_name(".got") {
            bases = bases.set_got(got.address());
        }
        let mut ctx = g::UnwindContext::new();
        let row = frame
            .unwind_info_for_address(&bases, &mut ctx, pc, g::EhFrame::cie_from_offset)
            .map_err(|_| "unsupported_location")?;
        match row.cfa() {
            g::CfaRule::RegisterAndOffset { register, offset } if matches!(register.0, 6 | 7) => {
                Ok((register.0, *offset))
            }
            _ => Err("unsupported_location"),
        }
    }

    /// Base register and offset for DW_OP_fbreg (`frame_base`) or DW_OP_call_frame_cfa.
    /// Only accepted where the instructions show the frame is established at `pc`, and
    /// the unwind table agrees with them (it may be exact only at call sites).
    fn frame_base(
        &self,
        function: &Die,
        encoding: g::Encoding,
        states: &HashMap<u64, Frame>,
        pc: u64,
        frame_base: bool,
    ) -> Result<(u16, i64)> {
        let unproven = "frame_unestablished";
        let state = states.get(&pc).ok_or(unproven)?;
        let cfa = self.cfa(pc)?;
        if Some(cfa.1) != if cfa.0 == 7 { state.sp } else { state.bp } {
            return Err(unproven);
        }
        if !frame_base {
            return Ok(cfa);
        }
        let Some(A::Exprloc(frame)) = function.attr_value(g::DW_AT_frame_base) else {
            return Err("unsupported_location");
        };
        let mut ops = frame.operations(encoding);
        let base = ops.next().map_err(dwarf_err)?;
        if ops.next().map_err(dwarf_err)?.is_some() {
            return Err("unsupported_location");
        }
        match base {
            // The x86-64 frame pointer holds CFA - 16 once `push rbp; mov rbp, rsp` ran.
            Some(Operation::Register { register }) if register.0 == 6 && state.bp == Some(16) => {
                Ok((6, 0))
            }
            // Producers address an RSP frame base after the full stack allocation.
            Some(Operation::Register { register }) if register.0 == 7 => {
                let deepest = states
                    .values()
                    .map(|f| f.sp)
                    .collect::<Option<Vec<_>>>()
                    .and_then(|v| v.into_iter().max());
                if state.sp.is_some() && state.sp == deepest {
                    Ok((7, 0))
                } else {
                    Err(unproven)
                }
            }
            Some(Operation::Register { register }) if register.0 == 6 => Err(unproven),
            Some(Operation::CallFrameCFA) => Ok(cfa),
            _ => Err("unsupported_location"),
        }
    }

    pub fn resolve_scalar(
        &self,
        function_name: &str,
        variable: &str,
        source_line: Option<u32>,
        evidence: Option<&BuildEvidence>,
    ) -> Result<Resolution> {
        let location = match source_line {
            Some(line) => Location::SourceLine { line },
            None if variable == "$return" => Location::FunctionReturn {},
            None => Location::FunctionEntry {},
        };
        self.resolve(function_name, variable, &location, false, evidence)
    }

    pub fn resolve(
        &self,
        function_name: &str,
        variable: &str,
        location: &Location,
        allow_string: bool,
        evidence: Option<&BuildEvidence>,
    ) -> Result<Resolution> {
        let path: Vec<_> = variable.split('.').collect();
        if path.len() > 4 {
            return Err("path_too_deep");
        }
        if path.iter().any(|s| s.is_empty()) {
            return Err("unsupported_location");
        }
        let (canonical, approved_pc) = BuildEvidence::site(evidence, &self.id, function_name)?;
        let dwarf = self.dwarf()?;
        let mut budget = 2_000_000;
        let mut units = dwarf.units();
        let mut target = None;
        while let Some(header) = units.next().map_err(dwarf_err)? {
            let unit = dwarf.unit(header).map_err(dwarf_err)?;
            let mut entries = unit.entries();
            while let Some(die) = entries.next_dfs().map_err(dwarf_err)? {
                spend(&mut budget)?;
                if die.tag() == g::DW_TAG_subprogram
                    && function_named(&dwarf, &unit, die, function_name)?
                    && !ranges(&dwarf, &unit, die)?.is_empty()
                {
                    if target.is_some() {
                        return Err("ambiguous_symbol");
                    }
                    target = Some((unit.header, die.offset()));
                }
            }
        }
        let (header, offset) = target.ok_or("unavailable")?;
        let unit = dwarf.unit(header).map_err(dwarf_err)?;
        let function = unit.entry(offset).map_err(dwarf_err)?;
        let bodies = ranges(&dwarf, &unit, &function)?;
        let [body] = bodies.as_slice() else {
            return Err(if matches!(location, Location::FunctionReturn {}) {
                "unsupported_return_flow"
            } else {
                "unsupported_location"
            });
        };
        if body.start != approved_pc || !function_named(&dwarf, &unit, &function, canonical)? {
            return Err("ambiguous_symbol");
        }
        // Another concrete function DIE covering any of this code is an alias whose
        // calls would be attributed to the requested name.
        // A second full walk; it gets its own budget so large binaries are not refused for it.
        let mut alias_budget = 2_000_000;
        let mut units = dwarf.units();
        while let Some(other) = units.next().map_err(dwarf_err)? {
            let same_unit = other.offset() == header.offset();
            let other = dwarf.unit(other).map_err(dwarf_err)?;
            let mut entries = other.entries();
            while let Some(die) = entries.next_dfs().map_err(dwarf_err)? {
                spend(&mut alias_budget)?;
                if die.tag() != g::DW_TAG_subprogram || (same_unit && die.offset() == offset) {
                    continue;
                }
                let mut it = dwarf.die_ranges(&other, die).map_err(dwarf_err)?;
                while let Some(r) = it.next().map_err(dwarf_err)? {
                    spend(&mut alias_budget)?;
                    // low_pc 0 marks a subprogram the linker garbage-collected, not code at 0.
                    if r.begin != 0 && r.begin < body.end && body.start < r.end {
                        return Err("ambiguous_symbol");
                    }
                }
            }
        }
        let mut symbol_name = None;
        for symbol in self.file.symbols().chain(self.file.dynamic_symbols()) {
            spend(&mut budget)?;
            // Untyped labels in code, such as hand-written assembly aliases, count too.
            let code = match symbol.kind() {
                SymbolKind::Text => true,
                SymbolKind::Unknown => symbol
                    .section_index()
                    .and_then(|i| self.file.section_by_index(i).ok())
                    .is_some_and(|s| s.kind() == SectionKind::Text),
                _ => false,
            };
            if !code || !symbol.is_definition() || symbol.address() != body.start {
                continue;
            }
            let name = symbol.name_bytes().map_err(|_| "malformed_elf")?;
            if symbol_name
                .replace(name)
                .is_some_and(|previous| previous != name)
            {
                return Err("ambiguous_symbol");
            }
        }
        let approved_size = if self.debug.is_some() {
            self.check_code(body.start, body.end)?;
            evidence
                .and_then(|e| e.function_sizes.get(canonical))
                .copied()
        } else {
            None
        };
        if symbol_name.is_none() && approved_size.is_none()
            || approved_size.is_some_and(|n| body.start.checked_add(n) != Some(body.end))
        {
            return Err("ambiguous_symbol");
        }
        if matches!(location, Location::FunctionReturn {}) {
            if variable != "$return" {
                return Err("unavailable");
            }
            let return_offsets = self.return_offsets(body.start, Some(body.end), approved_size)?;
            let (type_name, byte_width, value_type) = scalar_type(&dwarf, &unit, &function, false)?;
            return Ok(Resolution {
                members: None,
                return_offsets,
                pc: body.start,
                file_offset: self.instruction_offset(body.start)?,
                type_name,
                byte_width,
                value_type,
                operand: Operand::Register(0),
            });
        }
        if body.end - body.start > 1_048_576 {
            return Err("resolver_limit");
        }
        let code = self.executable_bytes(body.start, body.end - body.start)?.1;
        let mut decoder = Decoder::with_ip(64, code, body.start, DecoderOptions::NONE);
        let mut insns = BTreeMap::new();
        let mut decoded_end = body.start;
        while decoder.can_decode() {
            spend(&mut budget)?;
            let insn = decoder.decode();
            if insn.is_invalid() {
                break;
            }
            decoded_end = insn.next_ip();
            insns.insert(insn.ip(), insn);
        }
        let states = frames(&insns, body.start, &mut budget)?;

        // Only rustc opens a new lexical block at each binding. C and C++ blocks start
        // before a block-scoped declaration, so their PC ranges cannot decide shadowing.
        let rust = unit
            .entries()
            .next_dfs()
            .map_err(dwarf_err)?
            .and_then(|cu| cu.attr_value(g::DW_AT_language))
            == Some(A::Language(g::DW_LANG_Rust));
        let mut entries = unit.entries_at_offset(offset).map_err(dwarf_err)?;
        let root = entries
            .next_dfs()
            .map_err(dwarf_err)?
            .ok_or("malformed_dwarf")?
            .depth();
        type Chain = Vec<(g::UnitOffset, Vec<Range<u64>>)>;
        let mut scopes: Vec<(isize, g::UnitOffset, Vec<Range<u64>>)> =
            vec![(root, offset, vec![body.clone()])];
        let mut inlined = Vec::new();
        let mut candidates: Vec<(g::UnitOffset, Chain)> = Vec::new();
        while let Some(die) = entries.next_dfs().map_err(dwarf_err)? {
            spend(&mut budget)?;
            if die.depth() <= root {
                break;
            }
            while scopes
                .last()
                .is_some_and(|(depth, ..)| *depth >= die.depth())
            {
                scopes.pop();
            }
            match die.tag() {
                g::DW_TAG_lexical_block => {
                    let ranges = ranges(&dwarf, &unit, die)?;
                    scopes.push((die.depth(), die.offset(), ranges));
                }
                g::DW_TAG_inlined_subroutine | g::DW_TAG_subprogram => {
                    if die.tag() == g::DW_TAG_inlined_subroutine {
                        let mut it = dwarf.die_ranges(&unit, die).map_err(dwarf_err)?;
                        while let Some(r) = it.next().map_err(dwarf_err)? {
                            spend(&mut budget)?;
                            inlined.push(r.begin..r.end);
                        }
                    }
                    scopes.push((die.depth(), die.offset(), vec![]));
                }
                g::DW_TAG_variable | g::DW_TAG_formal_parameter
                    if named(&dwarf, &unit, die, path[0])?
                        && scopes.iter().all(|(_, _, rs)| !rs.is_empty()) =>
                {
                    let chain = scopes.iter().map(|(_, o, rs)| (*o, rs.clone())).collect();
                    candidates.push((die.offset(), chain));
                }
                _ => {}
            }
        }
        // The innermost enclosing scope's binding is the visible one; same-scope or
        // non-nested duplicates are ambiguous.
        let visible = |pc: u64| -> Result<Option<g::UnitOffset>> {
            let live: Vec<_> = candidates
                .iter()
                .filter(|(_, chain)| {
                    chain
                        .iter()
                        .all(|(_, rs)| rs.iter().any(|r| r.contains(&pc)))
                })
                .collect();
            let Some(inner) = live.iter().max_by_key(|(_, chain)| chain.len()) else {
                return Ok(None);
            };
            if !rust && live.len() > 1 {
                return Err("ambiguous_symbol");
            }
            for (other, chain) in &live {
                if *other != inner.0
                    && (chain.len() >= inner.1.len()
                        || chain.iter().zip(&inner.1).any(|(a, b)| a.0 != b.0))
                {
                    return Err("ambiguous_symbol");
                }
            }
            Ok(Some(inner.0))
        };
        let pe = prologue_end(&unit, body, &mut budget)?.filter(|pc| *pc > body.start);
        let prologue = body.start..pe.unwrap_or(body.start + 1);
        let pcs: Vec<u64> = match location {
            Location::SourceLine { line } => {
                let span = line_span(&unit, &function, body, &inlined, *line, &mut budget)?;
                if !insns.contains_key(&span.start) || span.end > decoded_end {
                    return Err("invalid_pc");
                }
                insns
                    .range(span)
                    .map(|(ip, _)| *ip)
                    .filter(|ip| !inlined.iter().any(|r| r.contains(ip)))
                    .collect()
            }
            _ if insns.contains_key(&body.start) => vec![body.start],
            _ => return Err("invalid_pc"),
        };
        let line = match location {
            Location::SourceLine { line } => Some(u64::from(*line)),
            _ => None,
        };
        let unestablished = std::cell::Cell::new(false);
        let evaluate = |target: g::UnitOffset, pc: u64| -> Result<Option<Resolution>> {
            let die = unit.entry(target).map_err(dwarf_err)?;
            // A variable cannot be read on or before the line that declares it.
            if let Some(line) = line
                && die.attr_value(g::DW_AT_decl_file) == function.attr_value(g::DW_AT_decl_file)
                && die
                    .attr_value(g::DW_AT_decl_line)
                    .and_then(|v| v.udata_value())
                    .is_some_and(|decl| line <= decl)
            {
                return Err("unavailable");
            }
            // Locals are uninitialized at entry; stack homes are written by the prologue.
            let entry_local = pc == body.start && die.tag() != g::DW_TAG_formal_parameter;
            let loc = die.attr_value(g::DW_AT_location);
            let constant = die.attr_value(g::DW_AT_const_value);
            if loc.is_none() && constant.is_none() {
                return Err("optimized_out");
            }
            let (type_name, byte_width, value_type, mut members, root_pointer) =
                members::resolve(&dwarf, &unit, &die, &path[1..], allow_string, rust)?;
            let operand = if let Some(value) = constant {
                if members.is_some() {
                    return Err("unsupported_location");
                }
                if loc.is_some() {
                    return Err("ambiguous_location");
                }
                Operand::Constant(scalar_constant(value, value_type, byte_width)?)
            } else {
                let expr = match loc.ok_or("optimized_out")? {
                    A::Exprloc(expr) => expr,
                    loc => {
                        let mut iter = dwarf
                            .attr_locations(&unit, loc)
                            .map_err(dwarf_err)?
                            .ok_or("unsupported_location")?;
                        let (mut hit, mut count) = (None, 0);
                        while let Some(entry) = iter.next().map_err(dwarf_err)? {
                            count += 1;
                            if count > 128 {
                                return Err("resolver_limit");
                            }
                            if (entry.range.begin..entry.range.end).contains(&pc)
                                && hit.replace(entry.data).is_some()
                            {
                                return Err("ambiguous_location");
                            }
                        }
                        match hit {
                            Some(expr) => expr,
                            None => return Ok(None),
                        }
                    }
                };
                let bit = if members.is_none() && value_type == ValueType::Bool {
                    boolean_bit(expr, unit.encoding())?
                } else {
                    None
                };
                let decoded = match bit {
                    Some(register) => Ok(Operand::RegisterBit(register)),
                    None => operand(expr, unit.encoding(), |frame_base| {
                        self.frame_base(&function, unit.encoding(), &states, pc, frame_base)
                    }),
                };
                match decoded {
                    // Not a usable PC for this frame-relative home; try a later one.
                    Err("frame_unestablished") => {
                        unestablished.set(unestablished.get() || !entry_local);
                        return Ok(None);
                    }
                    other => other?,
                }
            };
            if entry_local
                || (prologue.contains(&pc) && matches!(operand, Operand::RegisterAddress { .. }))
            {
                return Ok(None);
            }
            if let Some(plan) = &mut members {
                match operand {
                    Operand::Register(_) | Operand::RegisterValue { .. } if root_pointer => {
                        plan.links.remove(0);
                    }
                    Operand::RegisterAddress { .. } => (),
                    _ => return Err("unsupported_location"),
                }
            }
            Ok(Some(Resolution {
                members,
                return_offsets: Vec::new(),
                pc,
                file_offset: self.instruction_offset(pc)?,
                type_name,
                byte_width,
                value_type,
                operand,
            }))
        };
        let mut chosen = None;
        let mut resolved = None;
        for &pc in &pcs {
            let Some(binding) = visible(pc)? else {
                continue;
            };
            if chosen.replace(binding).is_some_and(|c| c != binding) {
                return Err("ambiguous_symbol");
            }
            if resolved.is_none() {
                resolved = evaluate(binding, pc)?;
            }
        }
        let chosen = chosen.ok_or("unavailable")?;
        let missing = if unestablished.get() {
            "unsupported_location"
        } else if line.is_some() {
            "optimized_out"
        } else {
            "unavailable"
        };
        if line.is_some() {
            return resolved.ok_or(missing);
        }
        // Debugger convention: a parameter is in its described home from the line
        // table's prologue_end on. Also require the prologue's store to that home.
        if resolved.is_none()
            && let Some(pe) = pe
            && unit.entry(chosen).map_err(dwarf_err)?.tag() == g::DW_TAG_formal_parameter
            && visible(pe)? == Some(chosen)
            && let Some(found) = evaluate(chosen, pe)?
            && (found.members.is_none()
                || members::root_is_pointer(&unit, &unit.entry(chosen).map_err(dwarf_err)?)?)
            && home_written(
                &insns,
                &states,
                body,
                pe,
                &found.operand,
                if found.members.is_some() {
                    8
                } else {
                    found.byte_width
                },
            )
        {
            resolved = Some(found);
        }
        resolved.ok_or(missing)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const ENC: g::Encoding = g::Encoding {
        format: g::Format::Dwarf32,
        version: 4,
        address_size: 8,
    };
    fn expression(bytes: &[u8]) -> g::Expression<Reader<'_>> {
        g::Expression(Reader::new(bytes, LittleEndian))
    }
    fn decode(bytes: &[u8]) -> Result<Operand> {
        operand(expression(bytes), ENC, |frame| {
            if frame { Ok((6, 16)) } else { Ok((7, 8)) }
        })
    }

    #[test]
    fn expression_retains_location_vs_value() {
        assert_eq!(decode(&[0x55]), Ok(Operand::Register(5)));
        assert_eq!(
            decode(&[0x77, 0x78, 0x23, 2]),
            Ok(Operand::RegisterAddress {
                register: 7,
                displacement: -6
            })
        );
        assert_eq!(
            decode(&[0x77, 0x78, 0x23, 2, 0x9f]),
            Ok(Operand::RegisterValue {
                register: 7,
                displacement: -6
            })
        );
        assert_eq!(
            decode(&[0x91, 0x78]),
            Ok(Operand::RegisterAddress {
                register: 6,
                displacement: 8
            })
        );
        assert_eq!(
            decode(&[0x9c, 0x23, 4]),
            Ok(Operand::RegisterAddress {
                register: 7,
                displacement: 12
            })
        );
        assert_eq!(decode(&[0x33, 0x23, 1, 0x9f]), Ok(Operand::Constant(4)));
        assert_eq!(decode(&[0x55, 0x93, 8]), Err("unsupported_location"));
        assert_eq!(decode(&[0x33]), Err("unsupported_location"));
    }

    #[test]
    fn empty_expression_is_optimized_out() {
        assert_eq!(decode(&[]), Err("optimized_out"));
    }

    #[test]
    fn frame_offsets_follow_hand_assembled_prologues() {
        // push rbp; mov rbp,rsp; sub rsp,0x10; je +2; leave; ret; add rsp,0x10; pop rbp; ret
        let code = [
            0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x10, 0x74, 0x02, 0xc9, 0xc3, 0x48, 0x83,
            0xc4, 0x10, 0x5d, 0xc3,
        ];
        let mut decoder = Decoder::with_ip(64, &code, 0x1000, DecoderOptions::NONE);
        let insns: BTreeMap<_, _> =
            std::iter::from_fn(|| decoder.can_decode().then(|| decoder.decode()))
                .map(|i| (i.ip(), i))
                .collect();
        let states = frames(&insns, 0x1000, &mut 1000).unwrap();
        let at = |pc| states.get(&pc).map(|f| (f.sp, f.bp));
        assert_eq!(at(0x1000), Some((Some(8), None)));
        assert_eq!(at(0x1004), Some((Some(16), Some(16))));
        assert_eq!(at(0x1008), Some((Some(32), Some(16))));
        assert_eq!(at(0x100b), Some((Some(8), None)));
        // Reached only by the branch: same frame as before `je`.
        assert_eq!(at(0x100c), Some((Some(32), Some(16))));
        assert_eq!(at(0x1011), Some((Some(8), None)));
    }

    #[test]
    fn only_proven_boolean_low_bit_is_selected() {
        assert_eq!(
            boolean_bit(expression(&[0x75, 0, 0x31, 0x1a, 0x9f]), ENC).unwrap(),
            Some(5)
        );
        assert_eq!(
            boolean_bit(expression(&[0x75, 0, 0x32, 0x1a, 0x9f]), ENC).unwrap(),
            None
        );
    }
}

#[cfg(test)]
mod return_flow_tests {
    use super::*;

    #[test]
    fn resolves_each_normal_exit_and_skips_diverging_call() {
        // test eax,eax; jz second; ret; nop; ret
        assert_eq!(
            decode_return_offsets(&[0x85, 0xc0, 0x74, 1, 0xc3, 0x90, 0xc3], 100, 20, false),
            Ok(vec![24, 26])
        );
        let panic_path = [0x74, 1, 0xc3, 0xff, 0xd0];
        assert_eq!(
            decode_return_offsets(&panic_path, 100, 20, true),
            Ok(vec![22])
        );
        assert_eq!(
            decode_return_offsets(&panic_path, 100, 20, false),
            Err("unsupported_return_flow")
        );
    }

    #[test]
    fn rejects_branches_that_would_restart_the_entry_timer() {
        for code in [
            &[0x85, 0xc0, 0x74, 1, 0xc3, 0xeb, 0xf9][..], // test; jz; ret; jmp entry
            &[0x85, 0xc0, 0x74, 0xfc, 0xc3],              // test; jz entry; ret
        ] {
            assert_eq!(
                decode_return_offsets(code, 100, 20, false),
                Err("unsupported_return_flow")
            );
        }
    }

    #[test]
    fn rejects_external_indirect_and_unprovable_exits() {
        for code in [&[0x90, 0xeb, 10][..], &[0x74, 10, 0xc3]] {
            assert_eq!(
                decode_return_offsets(code, 100, 20, false),
                Err("unsupported_tail_call")
            );
        }
        for code in [
            &[0xff, 0xe0][..],
            &[0x50, 0xc3],
            &[0x90, 0xcb],
            // An exception landing pad can fall through without an ordinary CFG edge.
            &[0x90, 0xc3, 0x90],
            &[0xc3],
            &[0x74, 1, 0x48, 0x89, 0xe5, 0xc3],
        ] {
            assert_eq!(
                decode_return_offsets(code, 100, 20, false),
                Err("unsupported_return_flow")
            );
        }
    }
}
