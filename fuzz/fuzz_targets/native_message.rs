//! Native messaging: frame reader then strict request parser over arbitrary
//! bytes. Never panic; a parsed request re-encodes and parses back equal.
#![no_main]

use libfuzzer_sys::fuzz_target;
use umay_app::native::frame::read_frame;
use umay_app::native::msg::{encode_request, parse_request};

fuzz_target!(|data: &[u8]| {
    let mut input = data;
    let Ok(body) = read_frame(&mut input) else { return };
    if let Ok(req) = parse_request(&body) {
        let again = parse_request(&encode_request(&req)).expect("re-encoded request must parse");
        assert_eq!(again, req);
    }
});
