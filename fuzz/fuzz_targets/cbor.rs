//! Strict CBOR decoder (§6.6). Never panics; accepted input decodes to a value
//! whose deterministic encoding decodes back to the same value.
#![no_main]

use libfuzzer_sys::fuzz_target;
use umay_vault::cbor;

fuzz_target!(|data: &[u8]| {
    if let Ok(v) = cbor::decode(data) {
        let enc = cbor::encode(&v);
        let back = cbor::decode(&enc).expect("re-encoded value must decode");
        assert_eq!(&cbor::encode(&back)[..], &enc[..], "encoding not deterministic");
    }
});
