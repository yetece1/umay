//! Generates `docs/test-vectors/v1/` (`VAULT_FORMAT.md` §14).
//!
//! ```sh
//! cargo run -p umay-vault --features insecure-test-kdf --example gen-test-vectors -- docs/test-vectors/v1
//! ```
//!
//! The file contains random nonces and item ids, so regenerating produces a
//! different (equally valid) vault. The committed copy is the reference.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::print_stdout)]

use std::fmt::Write as _;
use std::path::PathBuf;

use umay_crypto::{KdfParams, KekInput, MasterPassword, SecretKey, SlotType, StretchedPassword, VaultKey};
use umay_vault::model::{Extra, ItemData, ItemKind, KindBody, Login, Note, UrlEntry};
use umay_vault::{Vault, WriteContext, cbor, format};

const PASSWORD: &str = "correct horse battery staple";
const SALT: &[u8; 32] = b"umay-test-salt-0123456789abcdef!";
const PARAMS: KdfParams = KdfParams { m_cost_kib: 64, t_cost: 1, p_cost: 1 };

fn hex(b: &[u8]) -> String {
    b.iter().fold(String::with_capacity(b.len() * 2), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

fn main() {
    let out = PathBuf::from(std::env::args().nth(1).expect("output directory"));
    let password = MasterPassword::new(PASSWORD).unwrap();
    let sk_bytes: [u8; 16] = core::array::from_fn(|i| u8::try_from(i).unwrap());
    let sk = SecretKey::insecure_from_bytes(&sk_bytes);
    let vault_id = [0x11; 16];
    let slot_id = [0x22; 16];
    let vk_bytes = [0x42; 32];
    let ctx = WriteContext { device_id: [0xD1; 16], now: 1_700_000_000 };

    let mut v = Vault::insecure_create_for_test_vectors(
        &password,
        &sk,
        PARAMS,
        vault_id,
        slot_id,
        *SALT,
        VaultKey::insecure_from_bytes(&vk_bytes),
        ctx,
    )
    .unwrap();
    v.create_item(
        ItemKind::Login,
        ItemData {
            title: Some("Example".into()),
            body: Some(KindBody::Login(Login {
                username: Some("alice".into()),
                password: Some("hunter2".into()),
                urls: vec![UrlEntry { url: "https://example.com".into(), match_mode: None, extra: Extra::new() }],
                ..Login::default()
            })),
            ..ItemData::default()
        },
        ctx,
    )
    .unwrap();
    v.create_item(
        ItemKind::Note,
        ItemData {
            title: Some("Note".into()),
            body: Some(KindBody::Note(Note { body: "Hello, Umay.".into(), extra: Extra::new() })),
            ..ItemData::default()
        },
        ctx,
    )
    .unwrap();
    let w = v.seal(ctx, None).unwrap();
    let file = w.bytes.clone();
    v.commit(w);

    let stretched = StretchedPassword::derive(&password, SALT, &PARAMS, SlotType::PasswordAndSecretKey).unwrap();
    let kek = stretched.kek(KekInput::WithSecretKey(&sk), SALT, &vault_id, &slot_id).unwrap();
    let vk = VaultKey::insecure_from_bytes(&vk_bytes);
    let sub = vk.subkeys(&vault_id).unwrap();
    let c = format::parse_container(&file).unwrap();
    let slot = c.header.slots[0];

    let mut t = String::new();
    let mut put = |k: &str, v: String| {
        let _ = writeln!(t, "{k} = {v}");
    };
    put("password_utf8", hex(PASSWORD.as_bytes()));
    put("secret_key", hex(&sk_bytes));
    put("secret_key_display", {
        use secrecy_display::Show;
        sk.show()
    });
    put("salt", hex(SALT));
    put("m_cost_kib", PARAMS.m_cost_kib.to_string());
    put("t_cost", PARAMS.t_cost.to_string());
    put("p_cost", PARAMS.p_cost.to_string());
    put("vault_id", hex(&vault_id));
    put("slot_id", hex(&slot_id));
    put("argon2id_output_A", hex(&stretched.insecure_bytes()));
    put("kek", hex(&kek.insecure_bytes()));
    put("vault_key", hex(&vk_bytes));
    put("slot_aad", hex(&c.header.slot_aad(&slot)));
    put("slot_nonce", hex(&slot.wrapped.nonce));
    put("wrapped_vault_key", hex(&slot.wrapped.ciphertext));
    put("k_item", hex(&sub.item.insecure_bytes()));
    put("k_manifest", hex(&sub.manifest.insecure_bytes()));
    put("k_local", hex(&sub.local.insecure_bytes()));
    put("header_hash", hex(&c.header_hash));
    put("manifest_aad", hex(&c.header.manifest_aad(&c.header_hash)));
    put("manifest_cbor", hex(&cbor::encode(&v.manifest().encode())));
    for (i, (id, item)) in v.items().enumerate() {
        put(&format!("item{i}_id"), hex(&id.0));
        put(&format!("item{i}_rev"), v.revision(id).unwrap().to_string());
        put(&format!("item{i}_aad"), hex(&c.header.item_aad(&id.0, v.revision(id).unwrap())));
        put(&format!("item{i}_cbor"), hex(&cbor::encode(&item.encode())));
    }
    put("file", "minimal.umay".into());

    std::fs::create_dir_all(&out).unwrap();
    std::fs::write(out.join("vectors.txt"), t).unwrap();
    std::fs::write(out.join("minimal.umay"), &file).unwrap();
    println!("wrote {} ({} bytes)", out.display(), file.len());
}

/// The display form is a `SecretString`; exposing it here is the point.
mod secrecy_display {
    pub trait Show {
        fn show(&self) -> String;
    }
    impl Show for umay_crypto::SecretKey {
        fn show(&self) -> String {
            use secrecy::ExposeSecret;
            self.to_display_string().expose_secret().to_owned()
        }
    }
}
