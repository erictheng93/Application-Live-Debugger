// Stable adapter ABI. Each function is a distinct attachment point with one
// scalar argument. The trusted build manifest binds the ABI to the exact ELF.
const DESCRIPTOR: &[u8] = include_bytes!("marker-schema.txt");
#[cfg_attr(target_os = "linux", unsafe(link_section = ".ald.adapter"))]
static SCHEMA: [u8; DESCRIPTOR.len()] = *include_bytes!("marker-schema.txt");
macro_rules! marker {
    ($name:ident, $tag:expr) => {
        #[inline(never)]
        #[unsafe(no_mangle)]
        pub extern "C" fn $name(measurement: u64) {
            std::hint::black_box(($tag, measurement, &SCHEMA));
        }
    };
}
marker!(ald_http_v1, 1u64);
marker!(ald_sql_v1, 2u64);
marker!(ald_sync_v1, 3u64);
marker!(ald_future_v1, 4u64);
marker!(ald_future_terminal_v1, 5u64);
