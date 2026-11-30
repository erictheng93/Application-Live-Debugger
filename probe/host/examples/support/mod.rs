//! Independent GNU objdump oracle for the known, no_mangle kernel test functions.
use std::process::Command;

pub fn return_offsets(binary: &str, symbol: &str, entry_offset: u64) -> Vec<u64> {
    let result = Command::new("objdump")
        .args([
            "-d",
            "--no-show-raw-insn",
            &format!("--disassemble={symbol}"),
            binary,
        ])
        .output()
        .unwrap();
    assert!(result.status.success());
    let asm = String::from_utf8(result.stdout).unwrap();
    let mut lines = asm.lines();
    let entry = lines
        .find_map(|line| line.strip_suffix(&format!(" <{symbol}>:")))
        .map(|addr| u64::from_str_radix(addr.trim(), 16).unwrap())
        .expect("named test symbol missing");
    let mut sites = Vec::new();
    for line in lines {
        if let Some((addr, insn)) = line.trim().split_once(':')
            && matches!(insn.trim(), "ret" | "retq")
        {
            let pc = u64::from_str_radix(addr, 16).unwrap();
            sites.push(entry_offset + (pc - entry));
        }
    }
    assert!(!sites.is_empty(), "no RET in {symbol}");
    sites
}
