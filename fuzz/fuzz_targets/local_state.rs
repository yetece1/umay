//! Device-local state decoder (`VAULT_FORMAT.md` §12.3). Never panics; accepted
//! input round-trips through its encoding.
#![no_main]

use libfuzzer_sys::fuzz_target;
use umay_vault::local::LocalState;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = LocalState::decode(data) {
        let enc = s.encode();
        let back = LocalState::decode(&enc).expect("re-encoded state must decode");
        assert_eq!(back, s, "round trip changed the state");
    }
});
