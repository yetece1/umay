//! Talks to the real Have I Been Pwned API. Run with
//! `UMAY_TEST_NETWORK=1 cargo test -p umay-breach --test live -- --ignored`.

#![allow(clippy::unwrap_used, clippy::panic)]

use umay_breach::{Hibp, Status, Transport, check, parse_http_date, split_hash};

fn enabled() -> bool {
    std::env::var_os("UMAY_TEST_NETWORK").is_some_and(|v| v == "1")
}

#[test]
#[ignore = "uses the network"]
fn known_breached_and_random_password() {
    if !enabled() {
        return;
    }
    let hibp = Hibp::new();
    match check(&hibp, "password") {
        Status::Breached { count } => assert!(count > 1_000_000, "{count}"),
        other => panic!("expected breached, got {other:?}"),
    }
    let n = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    let random = format!("umay-selftest-{n:x}-{:x}", std::process::id());
    assert_eq!(check(&hibp, &random), Status::NotFound);
}

#[test]
#[ignore = "uses the network"]
fn response_is_padded_and_dated() {
    if !enabled() {
        return;
    }
    let (prefix, _) = split_hash("password");
    let r = Hibp::new().range(&prefix).unwrap();
    let lines = r.body.lines().count();
    let padding = r.body.lines().filter(|l| l.ends_with(":0")).count();
    assert!(lines >= 800 && padding > 0, "lines={lines} padding={padding}");
    let server = parse_http_date(r.date.as_deref().unwrap()).unwrap();
    let local =
        i64::try_from(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()).unwrap();
    assert!((server - local).abs() < 300, "clock offset {}", server - local);
}
