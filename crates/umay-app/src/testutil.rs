//! Test fixtures: a profile, its Secret Key in the file store and one
//! registered vault in a temporary state directory (test KDF floor).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;

use secrecy::ExposeSecret;
use umay_crypto::{KdfParams, MasterPassword, SecretKey, SlotType};
use umay_vault::local::{KnownVault, Profile, hex};
use umay_vault::model::{ItemData, ItemKind, KindBody, Login, VaultMeta};
use umay_vault::session::OpenVault;
use umay_vault::{Vault, WriteContext};

use crate::Context;

pub const PASSWORD: &str = "correct horse battery staple";
pub const DEVICE: [u8; 16] = [0xD1; 16];

/// Self-cleaning temporary directory.
pub struct TempDir(pub PathBuf);

impl TempDir {
    pub fn new(tag: &str) -> Self {
        let n: [u8; 8] = umay_crypto::rng::array().unwrap();
        let p = std::env::temp_dir().join(format!("umay-app-{tag}-{}", hex(&n)));
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub struct Fixture {
    pub _tmp: TempDir,
    pub ctx: Context,
    pub vault_path: PathBuf,
    pub vault_id: [u8; 16],
}

impl Fixture {
    pub fn known(&self) -> KnownVault {
        self.ctx.state().unwrap().vault(&self.vault_id).cloned().unwrap()
    }

    pub fn file(&self) -> Vec<u8> {
        std::fs::read(&self.vault_path).unwrap()
    }
}

pub fn pw(s: &str) -> MasterPassword {
    MasterPassword::new(s).unwrap()
}

pub fn login(title: &str, password: &str) -> ItemData {
    ItemData {
        title: Some(title.into()),
        body: Some(KindBody::Login(Login { password: Some(password.into()), ..Login::default() })),
        ..ItemData::default()
    }
}

/// A saved vault with `logins` (title, password), registered with the alias
/// "work" on a device with a profile.
pub fn fixture(tag: &str, logins: &[(&str, &str)]) -> Fixture {
    let tmp = TempDir::new(tag);
    let state = tmp.0.join("state");
    let sync = tmp.0.join("sync");
    std::fs::create_dir_all(&sync).unwrap();
    let ctx = Context::new(Some(&state), true).unwrap();
    let profile = Profile::new([0xAB; 16], 100);
    let sk = SecretKey::generate().unwrap();
    ctx.store.save_file(&profile.secret_key_name(), sk.to_display_string().expose_secret().as_bytes()).unwrap();

    let vault_path = sync.join("vault.umay");
    let wctx = WriteContext { device_id: DEVICE, now: 100 };
    let params = KdfParams::default_for(SlotType::PasswordAndSecretKey);
    let mut v = Vault::create(&pw(PASSWORD), &sk, params, VaultMeta::default(), wctx).unwrap();
    for (title, password) in logins {
        v.create_item(ItemKind::Login, login(title, password), wctx).unwrap();
    }
    let report = v.save(&vault_path, &ctx.lock_dir(), wctx, None).unwrap();
    let vault_id = v.vault_id();
    let p = vault_path.clone();
    ctx.update_state(|st| {
        st.device_id = DEVICE;
        st.profile = Some(profile);
        st.register_vault(vault_id, p, Some("work".into()))?;
        st.record_high_water(report.high_water_mark);
        Ok(())
    })
    .unwrap();
    Fixture { _tmp: tmp, ctx, vault_path, vault_id }
}

/// Opens the fixture's vault directly with `password`.
pub fn open(f: &Fixture, password: &str) -> OpenVault {
    crate::direct::open(&f.ctx, &f.known(), &pw(password)).unwrap().0
}
