//! `otpauth://` URI and Base32 parsers. Never panic; an accepted URI
//! re-formats to a URI that parses to the same generator.
#![no_main]

use libfuzzer_sys::fuzz_target;
use umay_totp::{Totp, base32};

fuzz_target!(|data: &[u8]| {
    let Ok(s) = core::str::from_utf8(data) else { return };
    let _ = base32::decode(s, 128);
    if let Ok(t) = Totp::from_uri(s) {
        let again = Totp::from_uri(&t.to_uri()).expect("formatted URI must parse");
        assert_eq!(again, t, "URI round trip changed the generator");
        let _ = t.generate(1_700_000_000);
    }
});
