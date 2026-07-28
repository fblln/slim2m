#![no_main]

use libfuzzer_sys::fuzz_target;
use slim2m_core::{tlv::TlvDecoder, Path};

fuzz_target!(|data: &[u8]| {
    let bytes = if data == b"seed" {
        &[0x86, 0x06, 0x41, 0x00, 0x01, 0x41, 0x01, 0x05][..]
    } else {
        data
    };
    if let Ok(target) = Path::parse("/3/0") {
        if let Ok(mut decoder) = TlvDecoder::new(target, bytes) {
            for _ in 0..=bytes.len() {
                match decoder.next_record() {
                    Ok(Some(_)) => {}
                    Ok(None) | Err(_) => break,
                }
            }
            let _ = decoder.finish();
        }
    }
});
