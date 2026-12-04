#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "../../src/patoshi.rs"]
#[allow(dead_code)]
mod patoshi;

fuzz_target!(|data: &[u8]| {
    if data.len() > 512 * 1024 {
        return;
    }

    let csv_reader = std::io::Cursor::new(data);
    let _ = patoshi::load_patoshi_addresses_from_reader(csv_reader);
});
