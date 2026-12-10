//! Full open path (§8) with known test credentials: header, Argon2id (test
//! floor), unwrap, manifest and item decryption. Seeded with the test vector.
#![no_main]

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use umay_crypto::{MasterPassword, SecretKey};
use umay_vault::{Unlock, Vault, format};

static PASSWORD: LazyLock<MasterPassword> = LazyLock::new(|| MasterPassword::new("correct horse battery staple").unwrap());
static KEYS: LazyLock<[SecretKey; 1]> =
    LazyLock::new(|| [SecretKey::insecure_from_bytes(&core::array::from_fn(|i| i as u8))]);

fuzz_target!(|data: &[u8]| {
    // Keep each run cheap: Argon2id memory/time come from the input. The real
    // ceiling (4 GiB) is tested separately; here we cap it to stay in RSS limits.
    if let Ok((h, _)) = format::parse_header(data) {
        if h.slots.iter().any(|s| s.params.m_cost_kib > 4096 || s.params.t_cost > 4 || s.params.p_cost > 4) {
            return;
        }
    }
    if let Ok(v) = Vault::open(data, Unlock::Vault { password: &PASSWORD, secret_keys: &*KEYS }) {
        // Anything that opens must survive a seal/verify cycle.
        let w = v.seal(umay_vault::WriteContext { device_id: [0; 16], now: 0 }, None).unwrap();
        assert!(v.verify(&w.bytes));
    }
});
