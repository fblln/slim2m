#![no_main]

use libfuzzer_sys::fuzz_target;
use slim2m_core::senml::{SenmlDecoder, SenmlFetchDecoder};

// [{-2:"/3/0/", 0:"0", 2:1}]
const SEED: &[u8] = &[
    0x81, 0xa3, 0x21, 0x65, b'/', b'3', b'/', b'0', b'/', 0x00, 0x61, b'0', 0x02, 0x01,
];

fuzz_target!(|data: &[u8]| {
    let bytes = if data == b"seed" { SEED } else { data };

    if let Ok(mut decoder) = SenmlDecoder::new(bytes) {
        for _ in 0..=bytes.len() {
            match decoder.next_record() {
                Ok(Some(_)) => {}
                Ok(None) | Err(_) => break,
            }
        }
        let _ = decoder.finish();
    }

    if let Ok(mut decoder) = SenmlFetchDecoder::new(bytes) {
        for _ in 0..=bytes.len() {
            match decoder.next_record() {
                Ok(Some(_)) => {}
                Ok(None) | Err(_) => break,
            }
        }
        let _ = decoder.finish();
    }
});
