//! Import parser for the bitwarden json format: never panics, never runs away with
//! memory (input is bounded by the fuzzer, items by the parser).
#![no_main]

use libfuzzer_sys::fuzz_target;
use umay_import::{Format, import};

fuzz_target!(|data: &[u8]| {
    let _ = umay_import::detect(data);
    if let Ok(r) = import(data, Format::BitwardenJson) {
        assert!(r.items.len() <= umay_import::MAX_ITEMS);
    }
});
