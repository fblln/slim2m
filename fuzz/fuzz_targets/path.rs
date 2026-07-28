#![no_main]

use libfuzzer_sys::fuzz_target;
use slim2m_core::Path;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = core::str::from_utf8(data) {
        let _ = Path::parse(text);
    }
});
