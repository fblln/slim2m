#![no_main]

use libfuzzer_sys::fuzz_target;
use slim2m_core::coap::{option, Message};

const SEED: &[u8] = &[
    0x41, 0x01, 0x7d, 0x34, 0x42, 0xbb, b't', b'e', b'm', b'p', b'e', b'r', b'a', b't', b'u',
    b'r', b'e',
];

fuzz_target!(|data: &[u8]| {
    let bytes = if data == b"seed" { SEED } else { data };
    if let Ok(message) = Message::decode(bytes) {
        let _ = message.uri_path();
        let _ = message.option(option::CONTENT_FORMAT);
        let _ = message.option_uint(option::BLOCK1);
        let _ = message.unknown_critical_option(&[]);
        let _ = message.response_code();
    }
});
