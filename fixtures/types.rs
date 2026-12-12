//! Per-width entry points for the Linux capture acceptance matrix.
use std::{
    hint::black_box,
    io::{self, BufRead, Write},
};

macro_rules! observe {
    ($name:ident,$ty:ty,$tag:literal) => {
        #[inline(never)]
        #[unsafe(no_mangle)]
        pub extern "C" fn $name(value: $ty) {
            black_box(($tag, value));
        }
    };
}
observe!(observe_i8, i8, 1);
observe!(observe_i16, i16, 2);
observe!(observe_i32, i32, 3);
observe!(observe_i64, i64, 4);
observe!(observe_isize, isize, 5);
observe!(observe_u8, u8, 6);
observe!(observe_u16, u16, 7);
observe!(observe_u32, u32, 8);
observe!(observe_u64, u64, 9);
observe!(observe_usize, usize, 10);
observe!(observe_bool, bool, 11);
observe!(observe_text, *const i8, 12);

fn main() -> io::Result<()> {
    let mut out = io::stdout().lock();
    for line in io::stdin().lock().lines() {
        let i: u64 = line?
            .parse()
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
        observe_i8(black_box(i as i8).wrapping_sub(50));
        observe_i16(black_box(i as i16).wrapping_sub(50));
        observe_i32(black_box(i as i32).wrapping_sub(50));
        observe_i64((black_box(i) as i64).wrapping_sub(50));
        observe_isize((black_box(i) as isize).wrapping_sub(50));
        observe_u8(black_box(i as u8));
        observe_u16(black_box(i as u16));
        observe_u32(black_box(i as u32));
        observe_u64(black_box(i));
        observe_usize(black_box(i) as usize);
        observe_bool(black_box(i) % 2 == 1);
        static LONG: [u8; 256] = [b'x'; 256];
        let text = match i % 4 {
            0 => c"ready".as_ptr(),
            1 => c"test-private-field-canary-810f30".as_ptr(),
            2 => std::ptr::null(),
            _ => LONG.as_ptr().cast(),
        };
        observe_text(black_box(text));
        let quantity = i128::from(i) - 50;
        writeln!(out, "{i},{quantity},{}", quantity * 17 + 3)?;
        out.flush()?;
    }
    Ok(())
}
