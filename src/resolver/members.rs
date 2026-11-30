//! Derive every offset from the selected build's unit. No Rust ABI offsets are assumed.
use super::*;

fn ty<'a>(unit: &g::Unit<Reader<'a>>, die: &Die<'a>) -> Result<Die<'a>> {
    let Some(A::UnitRef(offset)) = die.attr_value(g::DW_AT_type) else {
        return Err("unsupported_type");
    };
    unit.entry(offset).map_err(dwarf_err)
}

pub(super) fn root_is_pointer<'a>(unit: &g::Unit<Reader<'a>>, root: &Die<'a>) -> Result<bool> {
    Ok(ty(unit, root)?.tag() == g::DW_TAG_pointer_type)
}

fn size(unit: &g::Unit<Reader>, die: &Die) -> Result<u64> {
    die.attr_value(g::DW_AT_byte_size)
        .and_then(|v| v.udata_value())
        .or_else(|| {
            (die.tag() == g::DW_TAG_pointer_type).then(|| u64::from(unit.encoding().address_size))
        })
        .ok_or("unsupported_type")
}

fn name<'a>(
    dwarf: &g::Dwarf<Reader<'a>>,
    unit: &g::Unit<Reader<'a>>,
    die: &Die<'a>,
) -> Result<&'a str> {
    let Some(attr) = die.attr_value(g::DW_AT_name) else {
        return Ok("");
    };
    std::str::from_utf8(dwarf.attr_string(unit, attr).map_err(dwarf_err)?.slice())
        .map_err(|_| "malformed_dwarf")
}

fn child<'a>(
    dwarf: &g::Dwarf<Reader<'a>>,
    unit: &g::Unit<Reader<'a>>,
    parent: &Die<'a>,
    tag: g::DwTag,
    key: &str,
) -> Result<Die<'a>> {
    let mut tree = unit
        .entries_tree(Some(parent.offset()))
        .map_err(dwarf_err)?;
    let root = tree.root().map_err(dwarf_err)?;
    let mut children = root.children();
    let mut found = None;
    for _ in 0..4096 {
        let Some(node) = children.next().map_err(dwarf_err)? else {
            return found.ok_or("unsupported_type");
        };
        let e = node.entry();
        if e.tag() == tag && named(dwarf, unit, e, key)? && found.replace(e.clone()).is_some() {
            return Err("unsupported_type");
        }
    }
    Err("resolver_limit")
}

fn member<'a>(
    dwarf: &g::Dwarf<Reader<'a>>,
    unit: &g::Unit<Reader<'a>>,
    parent: &Die<'a>,
    key: &str,
    offset: &mut u16,
) -> Result<Die<'a>> {
    if parent.tag() != g::DW_TAG_structure_type {
        return Err("unsupported_type");
    }
    let field = child(dwarf, unit, parent, g::DW_TAG_member, key)?;
    if [
        g::DW_AT_bit_size,
        g::DW_AT_bit_offset,
        g::DW_AT_data_bit_offset,
    ]
    .iter()
    .any(|a| field.attr_value(*a).is_some())
    {
        return Err("unsupported_type");
    }
    let delta = field
        .attr_value(g::DW_AT_data_member_location)
        .and_then(|a| a.udata_value())
        .ok_or("unsupported_type")?;
    let end = delta
        .checked_add(size(unit, &ty(unit, &field)?)?)
        .ok_or("unsupported_type")?;
    if end > size(unit, parent)? {
        return Err("unsupported_type");
    }
    *offset = offset
        .checked_add(u16::try_from(delta).map_err(|_| "unsupported_type")?)
        .ok_or("unsupported_type")?;
    Ok(field)
}

fn in_namespace(
    dwarf: &g::Dwarf<Reader>,
    unit: &g::Unit<Reader>,
    object: &Die,
    expected: &[&str],
) -> Result<bool> {
    let mut entries = unit.entries();
    let mut names = Vec::new();
    for _ in 0..2_000_000 {
        let Some(die) = entries.next_dfs().map_err(dwarf_err)? else {
            break;
        };
        let depth = usize::try_from(die.depth()).map_err(|_| "malformed_dwarf")?;
        names.truncate(depth);
        if die.offset() == object.offset() {
            return Ok(names.get(1..) == Some(expected));
        }
        names.push(if die.tag() == g::DW_TAG_namespace {
            name(dwarf, unit, die)?
        } else {
            ""
        });
    }
    Err("resolver_limit")
}

// Only a raw byte pointer may use the host-approved NUL-terminated string reader.
// Rust references and Box<T> authorize exactly one T.
fn rust_c_string_pointer(name: &str) -> bool {
    name.starts_with("*const ") || name.starts_with("*mut ")
}

type Layout = (String, u8, ValueType, Option<MemberPlan>, bool);

pub(super) fn resolve<'a>(
    dwarf: &g::Dwarf<Reader<'a>>,
    unit: &g::Unit<Reader<'a>>,
    root: &Die<'a>,
    path: &[&str],
    allow_string: bool,
    rust: bool,
) -> Result<Layout> {
    let initial = ty(unit, root)?;
    let c_string = allow_string
        && (!rust
            || initial.tag() == g::DW_TAG_pointer_type
                && rust_c_string_pointer(name(dwarf, unit, &initial)?));
    if path.is_empty()
        && let Ok((name, width, kind)) = scalar_type(dwarf, unit, root, c_string)
    {
        return Ok((name, width, kind, None, false));
    }
    let mut field = root.clone();
    let mut plan = MemberPlan::default();
    let mut root_pointer = false;
    for key in path.iter().copied().map(Some).chain(std::iter::once(None)) {
        let mut visited = Vec::new();
        let mut object = ty(unit, &field)?;
        while object.tag() == g::DW_TAG_pointer_type {
            let n = name(dwarf, unit, &object)?;
            if visited.contains(&object.offset()) {
                return Err("pointer_cycle");
            }
            if plan.links.len() >= 3 {
                return Err("path_too_deep");
            }
            if !rust
                || !(n.starts_with('&') || n.starts_with("alloc::boxed::Box<"))
                || size(unit, &object)? != 8
            {
                return Err("unsupported_type");
            }
            root_pointer |= field.offset() == root.offset();
            visited.push(object.offset());
            plan.links.push(std::mem::take(&mut plan.offset));
            field = object;
            object = ty(unit, &field)?;
        }
        if let Some(key) = key {
            field = member(dwarf, unit, &object, key, &mut plan.offset)?;
            continue;
        }
        if let Ok((n, w, k)) = scalar_type(dwarf, unit, &field, false) {
            return Ok((n, w, k, Some(plan), root_pointer));
        }
        if !rust || object.tag() != g::DW_TAG_structure_type {
            return Err("unsupported_type");
        }
        let n = name(dwarf, unit, &object)?;
        let string = matches!(n, "String" | "&str");
        let mut element = ("u8".into(), 1, ValueType::Unsigned);
        let (pointer, length) = if n == "&str" {
            (
                member(dwarf, unit, &object, "data_ptr", &mut plan.data_offset)?,
                member(dwarf, unit, &object, "length", &mut plan.length_offset)?,
            )
        } else {
            let vec = if n == "String" {
                if !in_namespace(dwarf, unit, &object, &["alloc", "string"])? {
                    return Err("unsupported_type");
                }
                let field = member(dwarf, unit, &object, "vec", &mut plan.offset)?;
                ty(unit, &field)?
            } else {
                object
            };
            if !name(dwarf, unit, &vec)?.starts_with("Vec<")
                || !in_namespace(dwarf, unit, &vec, &["alloc", "vec"])?
            {
                return Err("unsupported_type");
            }
            element = scalar_type(
                dwarf,
                unit,
                &child(dwarf, unit, &vec, g::DW_TAG_template_type_parameter, "T")?,
                false,
            )?;
            if string && element.0 != "u8"
                || !string
                    && (element.1 < 2
                        || !matches!(element.2, ValueType::Signed | ValueType::Unsigned))
            {
                return Err("unsupported_type");
            }
            let length = member(dwarf, unit, &vec, "len", &mut plan.length_offset)?;
            let mut current = vec;
            for field in ["buf", "inner"] {
                current = ty(
                    unit,
                    &member(dwarf, unit, &current, field, &mut plan.data_offset)?,
                )?;
            }
            let mut cap = plan.data_offset;
            let cap_ty = ty(unit, &member(dwarf, unit, &current, "cap", &mut cap)?)?;
            let cap_field = member(dwarf, unit, &cap_ty, "__0", &mut cap)?;
            if scalar_type(dwarf, unit, &cap_field, false)?.0 != "usize" {
                return Err("unsupported_type");
            }
            plan.capacity_offset = Some(cap);
            current = ty(
                unit,
                &member(dwarf, unit, &current, "ptr", &mut plan.data_offset)?,
            )?;
            (
                member(dwarf, unit, &current, "pointer", &mut plan.data_offset)?,
                length,
            )
        };
        let pointer_type = ty(unit, &pointer)?;
        if scalar_type(dwarf, unit, &length, false)?.0 != "usize"
            || pointer_type.tag() != g::DW_TAG_pointer_type
            || size(unit, &pointer_type)? != 8
            || scalar_type(dwarf, unit, &pointer_type, false)?.0 != "u8"
            || plan.data_offset.abs_diff(plan.length_offset) < 8
            || plan.capacity_offset.is_some_and(|c| {
                c.abs_diff(plan.length_offset) < 8 || c.abs_diff(plan.data_offset) < 8
            })
        {
            return Err("unsupported_type");
        }
        let (label, kind) = if string {
            (n.to_owned(), ValueType::RustString)
        } else {
            (
                format!("Vec<{}>", element.0),
                if element.2 == ValueType::Signed {
                    ValueType::SignedVec
                } else {
                    ValueType::UnsignedVec
                },
            )
        };
        return Ok((label, element.1, kind, Some(plan), root_pointer));
    }
    Err("unsupported_type")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_raw_rust_pointers_can_select_a_c_string_read() {
        for name in ["&u8", "&mut i8", "alloc::boxed::Box<u8>", ""] {
            assert!(!rust_c_string_pointer(name));
        }
        for name in ["*const i8", "*mut u8"] {
            assert!(rust_c_string_pointer(name));
        }
    }
}
