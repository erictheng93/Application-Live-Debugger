//! Resolve a named scalar to a PC-specific location in an approved ELF.
use crate::{
    artifact::{Artifact, BuildEvidence},
    request::Location,
};
use gimli::{self as g, AttributeValue as A, EndianSlice, LittleEndian, Operation};
use iced_x86::{Decoder, DecoderOptions};
use object::{Object, ObjectSection, ObjectSymbol, SymbolKind};
use serde::{Deserialize, Serialize};
use std::ops::Range;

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
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Resolution {
    pub value_type: ValueType,
    pub pc: u64,
    pub file_offset: u64,
    pub type_name: String,
    pub byte_width: u8,
    pub operand: Operand,
}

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
        ValueType::CString => unreachable!(),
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
    let first = ops.next().map_err(dwarf_err)?;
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

fn line_span(
    unit: &g::Unit<Reader>,
    function: &Die,
    body: &Range<u64>,
    line: u32,
    budget: &mut usize,
) -> Result<Range<u64>> {
    let Some(A::FileIndex(file)) = function.attr_value(g::DW_AT_decl_file) else {
        return Err("unavailable");
    };
    let mut rows = unit.line_program.clone().ok_or("no_debug_info")?.rows();
    let mut start = None;
    let mut found = None;
    while let Some((_, row)) = rows.next_row().map_err(dwarf_err)? {
        spend(budget)?;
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

impl Artifact<'_> {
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

    pub fn resolve_scalar(
        &self,
        function_name: &str,
        variable: &str,
        source_line: Option<u32>,
        evidence: Option<&BuildEvidence>,
    ) -> Result<Resolution> {
        let location = source_line.map_or(Location::FunctionEntry {}, |line| {
            Location::SourceLine { line }
        });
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
        let (canonical, approved_pc) = BuildEvidence::site(
            evidence,
            &self.id,
            function_name,
            matches!(location, Location::FunctionReturn {}),
        )?;
        let dwarf = g::Dwarf::load(|id: g::SectionId| {
            let data = match self.file.section_by_name(id.name()) {
                Some(section) => section.data().map_err(|_| "malformed_elf")?,
                None => &[],
            };
            Ok::<_, &'static str>(Reader::new(data, LittleEndian))
        })?;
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
            return Err("unsupported_location");
        };
        if body.start != approved_pc || !function_named(&dwarf, &unit, &function, canonical)? {
            return Err("ambiguous_symbol");
        }
        let mut symbol_name = None;
        for symbol in self.file.symbols().chain(self.file.dynamic_symbols()) {
            spend(&mut budget)?;
            if symbol.kind() != SymbolKind::Text
                || !symbol.is_definition()
                || symbol.address() != body.start
            {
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
        if symbol_name.is_none() {
            return Err("ambiguous_symbol");
        }
        if matches!(location, Location::FunctionReturn {}) {
            if variable != "$return" {
                return Err("unavailable");
            }
            let (type_name, byte_width, value_type) = scalar_type(&dwarf, &unit, &function, false)?;
            return Ok(Resolution {
                pc: body.start,
                file_offset: self.instruction_offset(body.start)?,
                type_name,
                byte_width,
                value_type,
                operand: Operand::Register(0),
            });
        }
        let span = match location {
            Location::SourceLine { line } => line_span(&unit, &function, body, *line, &mut budget)?,
            _ => body.start..body.start.checked_add(1).ok_or("invalid_pc")?,
        };
        if body.end - body.start > 1_048_576 {
            return Err("resolver_limit");
        }
        let section = self.executable_bytes(body.start, body.end - body.start)?.1;
        let mut decoder = Decoder::with_ip(64, section, body.start, DecoderOptions::NONE);
        let mut instructions = Vec::new();
        while decoder.can_decode() && decoder.ip() < span.end {
            let insn = decoder.decode();
            if insn.is_invalid() {
                return Err("invalid_pc");
            }
            if span.contains(&insn.ip()) {
                instructions.push(insn.ip());
            }
        }
        let mut entries = unit.entries_at_offset(offset).map_err(dwarf_err)?;
        let root = entries
            .next_dfs()
            .map_err(dwarf_err)?
            .ok_or("malformed_dwarf")?
            .depth();
        let mut scopes = vec![(root, vec![body.clone()])];
        let mut found = None;
        while let Some(die) = entries.next_dfs().map_err(dwarf_err)? {
            spend(&mut budget)?;
            if die.depth() <= root {
                break;
            }
            while scopes
                .last()
                .is_some_and(|(depth, _)| *depth >= die.depth())
            {
                scopes.pop();
            }
            match die.tag() {
                g::DW_TAG_lexical_block => {
                    let ranges = ranges(&dwarf, &unit, die)?;
                    scopes.push((die.depth(), ranges));
                }
                g::DW_TAG_inlined_subroutine | g::DW_TAG_subprogram => {
                    scopes.push((die.depth(), vec![]))
                }
                g::DW_TAG_variable | g::DW_TAG_formal_parameter
                    if named(&dwarf, &unit, die, variable)? =>
                {
                    let in_scope = |pc: &u64| {
                        scopes
                            .iter()
                            .all(|(_, rs)| rs.iter().any(|r| r.contains(pc)))
                    };
                    if !instructions.iter().any(in_scope) {
                        continue;
                    }
                    if found.is_some() {
                        return Err("ambiguous_symbol");
                    }
                    let resolved = (|| {
                        let loc = die.attr_value(g::DW_AT_location);
                        let constant = die.attr_value(g::DW_AT_const_value);
                        if loc.is_none() && constant.is_none() {
                            return Err("optimized_out");
                        }
                        let (type_name, byte_width, value_type) =
                            scalar_type(&dwarf, &unit, die, allow_string)?;
                        if let Some(value) = constant {
                            if loc.is_some() {
                                return Err("ambiguous_location");
                            }
                            let pc = instructions
                                .iter()
                                .copied()
                                .find(|pc| {
                                    in_scope(pc)
                                        && (*pc != body.start
                                            || die.tag() == g::DW_TAG_formal_parameter)
                                })
                                .ok_or("unavailable")?;
                            return Ok(Resolution {
                                pc,
                                file_offset: self.instruction_offset(pc)?,
                                byte_width,
                                type_name,
                                value_type,
                                operand: Operand::Constant(scalar_constant(
                                    value, value_type, byte_width,
                                )?),
                            });
                        }
                        let loc = loc.ok_or("optimized_out")?;
                        let mut choices = Vec::new();
                        if let A::Exprloc(expr) = loc {
                            choices.push((body.clone(), expr));
                        } else {
                            let mut iter = dwarf
                                .attr_locations(&unit, loc)
                                .map_err(dwarf_err)?
                                .ok_or("unsupported_location")?;
                            while let Some(loc) = iter.next().map_err(dwarf_err)? {
                                if choices.len() == 128 {
                                    return Err("resolver_limit");
                                }
                                choices.push((loc.range.begin..loc.range.end, loc.data));
                            }
                        }
                        for &pc in instructions.iter().filter(|pc| in_scope(pc)) {
                            let mut locations = choices.iter().filter(|(r, _)| r.contains(&pc));
                            if let Some((_, expr)) = locations.next() {
                                if locations.next().is_some() {
                                    return Err("ambiguous_location");
                                }
                                let bit = if value_type == ValueType::Bool {
                                    boolean_bit(*expr, unit.encoding())?
                                } else {
                                    None
                                };
                                let operand = if let Some(reg) = bit {
                                    Operand::RegisterBit(reg)
                                } else {
                                    operand(*expr, unit.encoding(), |frame_base| {
                                        if frame_base {
                                            let Some(A::Exprloc(frame)) =
                                                function.attr_value(g::DW_AT_frame_base)
                                            else {
                                                return Err("unsupported_location");
                                            };
                                            let mut ops = frame.operations(unit.encoding());
                                            let base = ops.next().map_err(dwarf_err)?;
                                            if ops.next().map_err(dwarf_err)?.is_some() {
                                                return Err("unsupported_location");
                                            }
                                            match base {
                                                Some(Operation::Register { register })
                                                    if matches!(register.0, 6 | 7) =>
                                                {
                                                    return Ok((register.0, 0));
                                                }
                                                Some(Operation::CallFrameCFA) => (),
                                                _ => return Err("unsupported_location"),
                                            }
                                        }
                                        self.cfa(pc)
                                    })?
                                };
                                // An unqualified stack home can precede the prologue store in O0 DWARF.
                                if pc == body.start
                                    && (die.tag() != g::DW_TAG_formal_parameter
                                        || matches!(operand, Operand::RegisterAddress { .. }))
                                {
                                    return Err("unavailable");
                                }
                                return Ok(Resolution {
                                    pc,
                                    file_offset: self.instruction_offset(pc)?,
                                    type_name,
                                    byte_width,
                                    value_type,
                                    operand,
                                });
                            }
                        }
                        Err("optimized_out")
                    })();
                    found = Some(resolved);
                }
                _ => {}
            }
        }
        found.unwrap_or(Err("unavailable"))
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
