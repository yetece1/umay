//! Strength estimate on arbitrary text: never fails (a caught panic inside
//! zxcvbn would show up as `None`) and stays fast thanks to the length cap.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(s) = core::str::from_utf8(data) else { return };
    let (pw, user) = s.split_once('\u{0}').unwrap_or((s, ""));
    let e = umay_gen::estimate(pw, &[user]).expect("estimator must not fail");
    assert!(e.score <= 4);
});
