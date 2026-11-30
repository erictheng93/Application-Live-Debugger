use std::io::{self, BufRead};

unsafe extern "C" {
    fn location_fixture(quantity: i64) -> i64;
    fn location_frame(quantity: i64) -> i64;
    fn location_rsp(quantity: i64) -> i64;
    fn location_c(quantity: i64) -> i64;
}

fn main() {
    for line in io::stdin().lock().lines() {
        let sequence: u32 = line.unwrap().parse().unwrap();
        let quantity = i64::from(sequence) - 50;
        let saved = unsafe { location_fixture(quantity) };
        assert_eq!(quantity, saved);
        // SAFETY: these assembly functions only copy their argument through a stack slot.
        assert_eq!(
            unsafe { (location_frame(quantity), location_rsp(quantity), location_c(quantity)) },
            (quantity, quantity, quantity)
        );
        println!("{sequence},{saved},{}", saved * 17 + 3);
    }
}
