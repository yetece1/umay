//! Secret Key text and QR payload parsers (§12.2).
#![no_main]

use libfuzzer_sys::fuzz_target;
use umay_crypto::SecretKey;

fuzz_target!(|data: &[u8]| {
    let Ok(s) = core::str::from_utf8(data) else { return };
    let _ = SecretKey::parse(s);
    let _ = SecretKey::parse_qr_payload(s);
});
