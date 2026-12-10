//! Structural parser of the vault file (§6, §7). Must never panic, and every
//! accepted container must re-encode to the same bytes.
#![no_main]

use libfuzzer_sys::fuzz_target;
use umay_vault::format;

fuzz_target!(|data: &[u8]| {
    if let Ok(c) = format::parse_container(data) {
        let (_, header_end) = format::parse_header(data).unwrap();
        let again = format::encode_container(&data[..header_end], &c.manifest, &c.items);
        assert_eq!(again, data, "accepted container did not round-trip");
        assert_eq!(c.header.encode(), &data[..header_end], "header did not round-trip");
    }
});
