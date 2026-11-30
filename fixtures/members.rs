use std::{
    hint::black_box,
    io::{self, BufRead, Write},
};

#[repr(C)]
pub struct Customer {
    pub private: u64,
    pub id: u32,
    pub label: String,
    pub values: Vec<i32>,
    pub category: &'static str,
    pub optional: Option<u32>,
    pub ratio: f64,
    pub outcome: Result<u32, u32>,
}
pub struct Order {
    pub customer: Box<Customer>,
}

#[inline(never)]
#[unsafe(no_mangle)]
pub extern "C" fn observe_order(order: &Order) -> u32 {
    black_box(order.customer.id)
}

fn main() {
    for input in io::stdin().lock().lines() {
        let i: u32 = input.unwrap().parse().unwrap();
        let order = Order {
            customer: Box::new(Customer {
                private: 0xdeadbeef,
                id: i,
                label: match i % 3 {
                    0 => "public".into(),
                    1 => "test-private-field-canary-810f30".into(),
                    _ => "x".repeat(257),
                },
                values: if i == 99 {
                    vec![1; 17]
                } else {
                    vec![i as i32, -(i as i32)]
                },
                category: "ready",
                optional: Some(i),
                ratio: f64::from(i),
                outcome: Ok(i),
            }),
        };
        assert_eq!(observe_order(black_box(&order)), i);
        let quantity = i64::from(i) - 50;
        println!("{i},{quantity},{}", 17 * quantity + 3);
        io::stdout().flush().unwrap();
    }
}
