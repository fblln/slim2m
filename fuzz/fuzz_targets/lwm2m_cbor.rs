#![no_main]

use libfuzzer_sys::fuzz_target;
use slim2m_core::lwm2m_cbor::MapDecoder;

// {[3, 0, 0]: "Open Mobile Alliance"}
const SEED: &[u8] = &[
    0xa1, 0x83, 0x03, 0x00, 0x00, 0x74, b'O', b'p', b'e', b'n', b' ', b'M', b'o', b'b', b'i',
    b'l', b'e', b' ', b'A', b'l', b'l', b'i', b'a', b'n', b'c', b'e',
];

fuzz_target!(|data: &[u8]| {
    let bytes = if data == b"seed" { SEED } else { data };
    if let Ok(mut decoder) = MapDecoder::new(bytes) {
        for _ in 0..=bytes.len() {
            match decoder.next_record() {
                Ok(Some(record)) => {
                    let _ = record.path;
                    let _ = record.value;
                }
                Ok(None) | Err(_) => break,
            }
        }
        let _ = decoder.finish();
    }
});
