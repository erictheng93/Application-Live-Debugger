//! Exercises a caught Rust unwind in the same thread as ordinary calls.
use std::io::{self, BufRead};

#[inline(never)]
fn maybe_unwind(value: u32) -> u32 {
    if value == 42 {
        panic!("fixture unwind");
    }
    std::hint::black_box(value)
}

fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    for line in io::stdin().lock().lines() {
        let value: u32 = line.unwrap().parse().unwrap();
        match std::panic::catch_unwind(|| maybe_unwind(value)) {
            Err(_) => println!("caught"),
            Ok(n) => println!("{n},{},{}", i64::from(n) - 50, 17 * i64::from(n) - 847),
        }
    }
}
