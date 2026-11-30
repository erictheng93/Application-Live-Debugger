//! Check the running kernel register layout before interpreting a uprobe context.
use btfparse::{Offset, Readable, TypeInformation, TypeVariant};
use std::{fs::File, io::Read, sync::OnceLock};

struct KernelBtf(Vec<u8>);

impl Readable for KernelBtf {
    fn read(&self, offset: u64, into: &mut [u8]) -> btfparse::Result<()> {
        let start = offset as usize;
        let from = self
            .0
            .get(start..)
            .and_then(|bytes| bytes.get(..into.len()))
            .ok_or_else(|| {
                btfparse::Error::new(btfparse::ErrorKind::EOF, "truncated kernel BTF")
            })?;
        into.copy_from_slice(from);
        Ok(())
    }
}

pub fn verify_kernel() -> Result<(), &'static str> {
    static LAYOUT: OnceLock<Result<(), &'static str>> = OnceLock::new();
    *LAYOUT.get_or_init(|| {
        const MAX_BYTES: usize = 64 * 1024 * 1024;
        let mut bytes = Vec::new();
        File::open("/sys/kernel/btf/vmlinux")
            .map_err(|_| "kernel_btf_unavailable")?
            .take(MAX_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| "kernel_btf_unavailable")?;
        if bytes.len() > MAX_BYTES || !bytes.starts_with(&[0x9f, 0xeb]) {
            return Err("unsupported_kernel");
        }
        let info = TypeInformation::new(&KernelBtf(bytes)).map_err(|_| "unsupported_kernel")?;
        let mut candidates = info.get().iter().filter_map(|(id, ty)| match ty {
            TypeVariant::Struct(s) if s.name().as_deref() == Some("pt_regs") => Some(*id),
            _ => None,
        });
        let regs = candidates.next().ok_or("unsupported_kernel")?;
        if candidates.next().is_some() {
            return Err("unsupported_kernel");
        }
        // Linux internal names differ from the uapi pt_regs names Aya uses.
        let slots = [
            ("r15", 0),
            ("r14", 8),
            ("r13", 16),
            ("r12", 24),
            ("bp", 32),
            ("bx", 40),
            ("r11", 48),
            ("r10", 56),
            ("r9", 64),
            ("r8", 72),
            ("ax", 80),
            ("cx", 88),
            ("dx", 96),
            ("si", 104),
            ("di", 112),
            ("sp", 152),
        ];
        for (name, offset) in slots {
            let (tid, actual) = info
                .offset_of(regs, name)
                .map_err(|_| "unsupported_kernel")?;
            let Some(TypeVariant::Int(word)) = info.get().get(&tid) else {
                return Err("unsupported_kernel");
            };
            if actual != Offset::ByteOffset(offset)
                || *word.size() != 8
                || *word.bits() != 64
                || *word.signed()
                || *word.offset() != 0
            {
                return Err("unsupported_kernel");
            }
        }
        Ok(())
    })
}
