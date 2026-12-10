//! Agent protocol framing and message decoding (`THREAT_MODEL.md` A-3).
//! Never panics; a decoded request or response re-encodes to a message that
//! decodes to the same value.
#![no_main]

use libfuzzer_sys::fuzz_target;
use umay_agent::frame;
use umay_agent::proto::{Request, Response};

fuzz_target!(|data: &[u8]| {
    if let Ok(r) = frame::read_request(&mut &data[..]) {
        assert_eq!(Request::from_value(r.to_value()).expect("re-encoded request must decode"), r);
    }
    if let Ok(r) = frame::read_response(&mut &data[..]) {
        assert_eq!(Response::from_value(r.to_value()).expect("re-encoded response must decode"), r);
    }
});
