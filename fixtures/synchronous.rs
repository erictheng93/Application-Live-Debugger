//! Deterministic probe target. Each input line drives exactly one paired call.
use std::hint::black_box;
use std::io::{self, BufRead, Write};

#[inline(never)]
#[unsafe(no_mangle)]
pub extern "C" fn fixture_quantity(sequence: u32) -> i64 {
    i64::from(sequence) - 50
}

#[inline(never)]
pub fn calculate_total(quantity: i64) -> i64 {
    let subtotal = quantity * 17;
    black_box(&subtotal); // Source-line probe: subtotal is live here.
    subtotal + 3
}

#[inline(never)]
fn reference_work(sequence: u32, iterations: u32) {
    let mut hash = u64::from(sequence);
    for _ in 0..iterations {
        hash = black_box((hash ^ (hash >> 17)).wrapping_mul(0x9e37_79b1_85eb_ca87));
    }
    black_box(hash);
}

fn main() -> io::Result<()> {
    let mut args = std::env::args().skip(1);
    let invalid = || io::Error::new(io::ErrorKind::InvalidInput, "expected --work-iterations N");
    let iterations = match args.next().as_deref() {
        None => 0,
        Some("--work-iterations") => args
            .next()
            .and_then(|n| n.parse::<u32>().ok())
            .ok_or_else(invalid)?,
        _ => return Err(invalid()),
    };
    if args.next().is_some() {
        return Err(invalid());
    }
    let mut output = io::BufWriter::new(io::stdout().lock());
    for input in io::stdin().lock().lines() {
        let sequence: u32 = input?
            .parse()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "expected a u32 sequence"))?;
        let quantity = fixture_quantity(black_box(sequence));
        let total = calculate_total(black_box(quantity));
        if iterations != 0 {
            reference_work(sequence, iterations);
        }
        writeln!(output, "{sequence},{quantity},{total}")?;
        output.flush()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixture_matches_truth_table() {
        for sequence in (0..100).chain([u32::MAX]) {
            let expected = i64::from(sequence) - 50;
            assert_eq!(fixture_quantity(sequence), expected);
            assert_eq!(calculate_total(expected), 17 * i64::from(sequence) - 847);
        }
    }
}
