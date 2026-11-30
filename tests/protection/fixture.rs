use std::{
    hint::black_box,
    io::{self, BufRead},
    time::{Duration, Instant},
};

#[inline(never)]
#[unsafe(no_mangle)]
pub extern "C" fn fixture_quantity(sequence: u32) -> i64 {
    i64::from(sequence) - 50
}

fn main() {
    for line in io::stdin().lock().lines().map_while(Result::ok) {
        if line == "burn" {
            let start = Instant::now();
            let mut calls = 0;
            while start.elapsed() < Duration::from_secs(3) {
                // At most 30 hits, so the CPU stop finds events in flight within the budget.
                if start.elapsed() >= Duration::from_millis(100) * calls {
                    black_box(fixture_quantity(black_box(1000 + calls)));
                    calls += 1;
                }
                black_box(271_u64.wrapping_pow(black_box(177)));
            }
            println!("done");
        } else {
            let n: u32 = line.parse().unwrap();
            let q = fixture_quantity(black_box(n));
            println!("{n},{q},{}", q * 17 + 3);
        }
    }
}
