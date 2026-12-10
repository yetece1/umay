//! Plaintext framing (§6.3): unframe never panics; frame/unframe round-trips.
#![no_main]

use libfuzzer_sys::fuzz_target;
use umay_vault::padding;

fuzz_target!(|data: &[u8]| {
    let _ = padding::unframe(data);
    if data.len() <= 1 << 16 {
        let f = padding::frame(data).unwrap();
        assert_eq!(padding::unframe(&f), Some(data));
    }
});
