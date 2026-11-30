//! Known returns and a caught panic in the same thread.
use std::{
    hint::black_box,
    io::{self, BufRead},
};

#[inline(never)]
fn maybe_unwind(value: u32) -> u32 {
    if value == 42 {
        panic!("fixture unwind");
    }
    black_box(value)
}

#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn multi_return(value: u32) -> u32 {
    if value == 0 {
        return black_box(value).wrapping_add(13);
    }
    if value == 11 {
        return black_box(value).wrapping_add(23);
    }
    if value == 222 {
        return black_box(value).wrapping_add(33);
    }
    if value == 3333 {
        return black_box(value).wrapping_add(43);
    }
    black_box(value).wrapping_add(53)
}

#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn tail_return(value: u32) -> u32 {
    multi_return(value)
}

fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    for line in io::stdin().lock().lines() {
        let value: u32 = line.unwrap().parse().unwrap();
        black_box(tail_return(value));
        match std::panic::catch_unwind(|| maybe_unwind(value)) {
            Err(_) => println!("caught"),
            Ok(n) => println!("{n},{},{}", i64::from(n) - 50, 17 * i64::from(n) - 847),
        }
    }
}
