#![no_main]

use libfuzzer_sys::fuzz_target;
use slim2m_core::LinkReader;

fuzz_target!(|data: &[u8]| {
    let bytes = if data == b"seed" {
        b"</3>;pmin=10,</3/0/7>;dim=2"
    } else {
        data
    };
    if let Ok(text) = core::str::from_utf8(bytes) {
        for link in LinkReader::new(text).take(bytes.len().saturating_add(1)) {
            if let Ok(link) = link {
                let _ = link.target();
                let _ = link.attributes();
            }
        }
    }
});
