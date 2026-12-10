//! Page URL parser and login URL matching. Never panic; `Never` never matches.
#![no_main]

use libfuzzer_sys::fuzz_target;
use umay_agent::urlmatch::{match_login, parse_page};
use umay_vault::model::{UrlEntry, UrlMatch};

fuzz_target!(|data: &[u8]| {
    let Ok(s) = core::str::from_utf8(data) else { return };
    let (page, stored) = s.split_once('\n').unwrap_or((s, ""));
    let Ok(page) = parse_page(page) else { return };
    let _ = (page.host(), page.is_punycode(), page.is_http());
    for mode in [UrlMatch::Etld1, UrlMatch::Host, UrlMatch::Exact, UrlMatch::Never] {
        let entry = UrlEntry {
            url: stored.into(),
            match_mode: Some(mode),
            extra: Default::default(),
        };
        let got = match_login(&page, &[entry]);
        if mode == UrlMatch::Never {
            assert!(got.is_none(), "Never matched");
        }
    }
});
