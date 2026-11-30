//! panic=unwind target: Rust unwinds cross frames whose return address a uretprobe replaced.
use std::{
    fs,
    hint::black_box,
    io::{self, BufRead},
    panic,
};

#[inline(never)]
fn inner(n: u64) -> u64 {
    if n == 1 {
        panic!("inner unwind");
    }
    black_box(n) * 3
}

#[inline(never)]
fn middle(n: u64) -> u64 {
    if n == 2 {
        panic!("middle unwind");
    }
    black_box(inner(black_box(n))) + 1
}

#[inline(never)]
fn outer(n: u64) -> u64 {
    panic::catch_unwind(|| middle(black_box(n))).unwrap_or(u64::MAX)
}

fn file_offset(pc: usize) -> u64 {
    let maps = fs::read_to_string("/proc/self/maps").unwrap();
    for line in maps.lines() {
        let cols: Vec<_> = line.split_whitespace().collect();
        let (start, end) = cols[0].split_once('-').unwrap();
        let start = usize::from_str_radix(start, 16).unwrap();
        let end = usize::from_str_radix(end, 16).unwrap();
        if (start..end).contains(&pc) && cols[1].contains('x') {
            return u64::from_str_radix(cols[2], 16).unwrap() + (pc - start) as u64;
        }
    }
    panic!("no executable mapping")
}

fn main() {
    println!(
        "ready {} {} {}",
        file_offset(outer as *const () as usize),
        file_offset(middle as *const () as usize),
        file_offset(inner as *const () as usize)
    );
    for line in io::stdin().lock().lines() {
        match outer(line.unwrap().parse().unwrap()) {
            u64::MAX => println!("caught"),
            v => println!("{v}"),
        }
    }
}
