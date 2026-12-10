//! Item and manifest schema decoding (§6.4, §6.5) on arbitrary CBOR.
#![no_main]

use libfuzzer_sys::fuzz_target;
use umay_vault::cbor;
use umay_vault::model::{Item, Manifest};

fuzz_target!(|data: &[u8]| {
    let Ok(v) = cbor::decode(data) else { return };
    if let Ok(item) = Item::decode(v.clone()) {
        let back = Item::decode(cbor::decode(&cbor::encode(&item.encode())).unwrap()).unwrap();
        assert_eq!(back, item, "item did not round-trip");
    }
    if let Ok(m) = Manifest::decode(v) {
        let back = Manifest::decode(cbor::decode(&cbor::encode(&m.encode())).unwrap()).unwrap();
        assert_eq!(back, m, "manifest did not round-trip");
    }
});
