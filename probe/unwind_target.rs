use std::{
    fs,
    hint::black_box,
    io::{self, BufRead},
    panic,
};

#[inline(never)]
#[unsafe(no_mangle)]
fn inner(n: u64) -> u64 {
    if n == 1 {
        panic!("inner unwind");
    }
    if n == 8 {
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
    black_box(n) * 3
}

#[inline(never)]
#[unsafe(no_mangle)]
fn middle(n: u64) -> u64 {
    if n == 2 {
        panic!("middle unwind");
    }
    black_box(inner(black_box(n))) + 1
}

#[inline(never)]
#[unsafe(no_mangle)]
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

#[inline(never)]
fn at_depth(depth: usize, n: u64) -> u64 {
    let pad = [black_box(n); 8];
    let result = if depth == 0 {
        outer(n)
    } else {
        at_depth(depth - 1, n)
    };
    black_box(&pad);
    result
}

fn main() {
    panic::set_hook(Box::new(|_| {}));
    println!(
        "ready {} {} {}",
        file_offset(outer as *const () as usize),
        file_offset(middle as *const () as usize),
        file_offset(inner as *const () as usize)
    );
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let result = match line.as_str() {
            "storm" => {
                for i in 0..10_000 {
                    assert_eq!(at_depth(i % 192, 1), u64::MAX);
                }
                println!("caught 10000");
                continue;
            }
            "recover" => at_depth(224, 8),
            _ => outer(line.parse().unwrap()),
        };
        match result {
            u64::MAX => println!("caught"),
            v => println!("{v}"),
        }
    }
}
