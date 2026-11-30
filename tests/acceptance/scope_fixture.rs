//! Small DWARF fixture for scope and name ambiguity checks.
use std::hint::black_box;

mod first {
    use super::black_box;
    #[inline(never)]
    pub fn duplicate(value: u32) -> u32 {
        black_box(value) + 1
    }
}

mod second {
    use super::black_box;
    #[inline(never)]
    pub fn duplicate(value: u32) -> u32 {
        black_box(value) + 2
    }
}

#[inline(never)]
fn observe(value: u32) -> u32 {
    black_box(value)
}

#[inline(never)]
fn scoped(value: u32, nested: bool) -> u32 {
    let level = black_box(value + 5);
    if nested {
        let level = black_box(value + 3);
        observe(level); // inner
    }
    black_box(tripled(value));
    observe(level) // outer
}

// Inlined into `scoped` and placed after it, so only the inlined-line exclusion, not
// the before-the-function check, can reject this line for `scoped`.
#[inline(always)]
fn tripled(value: u32) -> u32 {
    // The xor has line rows of its own; a black_box call line would have only hint.rs rows.
    let mixed = black_box(value) ^ 0x5a5a; // helper
    black_box(mixed)
}

#[inline(never)]
fn unused(value: u32) -> u32 {
    let obsolete = value.wrapping_sub(19);
    let _ = obsolete;
    black_box(value)
}

fn main() {
    let input = black_box(19);
    black_box(first::duplicate(input) + second::duplicate(input));
    black_box(scoped(input, black_box(true)));
    black_box(unused(input));
    black_box(ald_first_name(input));
    use std::io::BufRead;
    for line in std::io::stdin().lock().lines() {
        let n: u32 = line.unwrap().parse().unwrap();
        let n = observe(black_box(n));
        black_box(scoped(n, black_box(true)));
        println!("{n},{},{}", i64::from(n) - 50, 17 * i64::from(n) - 847);
    }
}

// Two retained ELF names for one body, independently of the compiler's private-function merging.
std::arch::global_asm!(
    ".globl ald_second_name",
    ".type ald_second_name,@function",
    ".set ald_second_name,ald_first_name"
);

#[inline(never)]
#[unsafe(no_mangle)]
pub extern "C" fn ald_first_name(value: u32) -> u32 {
    black_box(value).wrapping_mul(11)
}

