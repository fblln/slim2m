#![no_main]

use libfuzzer_sys::fuzz_target;
use slim2m_core::senml_json::JsonDecoder;

fuzz_target!(|data: &[u8]| {
    let bytes = if data == b"seed" {
        br#"[{"bn":"/3/0/","n":"0","vs":"slim2m"},{"n":"1","v":-1.25e2}]"#
    } else {
        data
    };
    if let Ok(mut decoder) = JsonDecoder::new(bytes) {
        let mut scratch = [0u8; 256];
        for _ in 0..=bytes.len() {
            match decoder.next_record(&mut scratch) {
                Ok(Some(_)) => {}
                Ok(None) | Err(_) => break,
            }
        }
        let _ = decoder.finish();
    }
});
