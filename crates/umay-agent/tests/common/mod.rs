//! Shared fixtures: a registered vault in a temporary state directory.

#![allow(dead_code, clippy::unwrap_used)]

use std::path::PathBuf;

use umay_crypto::{KdfParams, MasterPassword, SecretKey, SlotType};
use umay_vault::local::{LocalState, hex};
use umay_vault::model::{Card, Extra, ItemData, ItemKind, KindBody, Login, UrlEntry, VaultMeta};
use umay_vault::session::{Credentials, OpenVault, RollbackPolicy};
use umay_vault::{Vault, WriteContext};

pub const PASSWORD: &str = "correct horse battery staple";
pub const DEVICE: [u8; 16] = [0xD1; 16];

/// Self-cleaning temporary directory.
pub struct TempDir(pub PathBuf);

impl TempDir {
    pub fn new(tag: &str) -> Self {
        let n: [u8; 8] = umay_crypto::rng::array().unwrap();
        let p = std::env::temp_dir().join(format!("umay-agent-{tag}-{}", hex(&n)));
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
    pub tmp: TempDir,
    pub state: PathBuf,
    pub vault_path: PathBuf,
    pub vault_id: [u8; 16],
}

pub fn pw() -> MasterPassword {
    MasterPassword::new(PASSWORD).unwrap()
}

pub fn sk() -> SecretKey {
    SecretKey::insecure_from_bytes(&[1; 16])
}

pub fn login(title: &str, password: &str) -> ItemData {
    ItemData {
        title: Some(title.into()),
        body: Some(KindBody::Login(Login {
            username: Some("alice".into()),
            password: Some(password.into()),
            urls: vec![UrlEntry { url: "https://bank.example".into(), match_mode: None, extra: Extra::new() }],
            ..Login::default()
        })),
        ..ItemData::default()
    }
}

pub fn card(title: &str, number: &str) -> ItemData {
    ItemData {
        title: Some(title.into()),
        body: Some(KindBody::Card(Card { number: Some(number.into()), ..Card::default() })),
        ..ItemData::default()
    }
}

/// An empty saved vault registered in a fresh local state.
pub fn fixture(tag: &str) -> Fixture {
    let tmp = TempDir::new(tag);
    let state = tmp.0.join("state");
    let sync = tmp.0.join("sync");
    std::fs::create_dir_all(&state).unwrap();
    std::fs::create_dir_all(&sync).unwrap();
    let vault_path = sync.join("vault.umay");
    let ctx = WriteContext { device_id: DEVICE, now: 100 };
    let params = KdfParams::default_for(SlotType::PasswordAndSecretKey);
    let mut v = Vault::create(&pw(), &sk(), params, VaultMeta::default(), ctx).unwrap();
    v.save(&vault_path, &state.join("locks"), ctx, None).unwrap();
    let vault_id = v.vault_id();
    LocalState::update(&state, |st| {
        st.device_id = DEVICE;
        st.register_vault(vault_id, vault_path.clone(), Some("work".into()))
    })
    .unwrap();
    Fixture { tmp, state, vault_path, vault_id }
}

pub fn open(f: &Fixture) -> OpenVault {
    let known = LocalState::load(&f.state).unwrap().unwrap().vault(&f.vault_id).cloned().unwrap();
    let (password, secret_key) = (pw(), sk());
    let creds = Credentials::Password { password: &password, secret_key: &secret_key };
    OpenVault::open(&f.state, known, DEVICE, creds, RollbackPolicy::Refuse, 200).unwrap().0
}

pub fn kinds() -> [ItemKind; 2] {
    [ItemKind::Login, ItemKind::Card]
}

/// A fixture with a profile and the Secret Key in the owner-only file store,
/// ready for the agent.
pub fn agent_fixture(tag: &str) -> Fixture {
    use secrecy::ExposeSecret;
    let f = fixture(tag);
    let profile = umay_vault::local::Profile::new([0xAB; 16], 100);
    let name = profile.secret_key_name();
    LocalState::update(&f.state, |st| {
        st.profile = Some(profile);
        Ok::<(), umay_vault::local::LocalStateError>(())
    })
    .unwrap();
    let store = umay_sys::secret_store::SecretStore::new(f.state.clone(), false);
    store.save_file(&name, sk().to_display_string().expose_secret().as_bytes()).unwrap();
    f
}

/// RFC 6238 Appendix B SHA-1 secret.
pub const RFC6238_SECRET: &[u8] = b"12345678901234567890";

/// Item ids of [`add_ext_items`].
pub struct ExtItems {
    /// `GitHub`: `https://github.com` (registrable domain), user `octo`, TOTP.
    pub github: umay_vault::model::ItemId,
    /// `X`: `https://x.com/a` (exact).
    pub exact: umay_vault::model::ItemId,
    /// `Old`: `http://old.example`, no TOTP.
    pub old: umay_vault::model::ItemId,
    /// `GitHub old`: `github.com`, trashed.
    pub trashed: umay_vault::model::ItemId,
    /// A card.
    pub card: umay_vault::model::ItemId,
}

pub fn web_login(
    title: &str,
    username: &str,
    password: &str,
    url: &str,
    mode: umay_vault::model::UrlMatch,
    totp: bool,
) -> ItemData {
    use umay_vault::model::{SecretBytes, TotpParams};
    ItemData {
        title: Some(title.into()),
        body: Some(KindBody::Login(Login {
            username: Some(username.into()),
            password: Some(password.into()),
            urls: vec![UrlEntry { url: url.into(), match_mode: Some(mode), extra: Extra::new() }],
            totp: totp.then(|| TotpParams {
                secret: SecretBytes::new(RFC6238_SECRET.to_vec()),
                algorithm: None,
                digits: None,
                period: None,
                issuer: None,
                account: None,
                extra: Extra::new(),
            }),
            ..Login::default()
        })),
        ..ItemData::default()
    }
}

/// Writes the extension test items into the fixture vault (directly).
pub fn add_ext_items(f: &Fixture) -> ExtItems {
    use umay_agent::proto::WriteOp;
    use umay_vault::model::UrlMatch;
    let create = |kind, data| WriteOp::Create { kind, data, skip_duplicate: false };
    let mut o = open(f);
    let ops = vec![
        create(ItemKind::Login, web_login("GitHub", "octo", "gh-pass", "https://github.com", UrlMatch::Etld1, true)),
        create(ItemKind::Login, web_login("X", "xuser", "x-pass", "https://x.com/a", UrlMatch::Exact, false)),
        create(ItemKind::Login, web_login("Old", "olduser", "old-pass", "http://old.example", UrlMatch::Etld1, false)),
        create(ItemKind::Login, web_login("GitHub old", "octo", "gh-old", "github.com", UrlMatch::Etld1, false)),
        create(ItemKind::Card, card("Visa", "4111111111111111")),
    ];
    let ids = umay_agent::ops::write(&mut o, &f.state, ops, 300).unwrap().ids;
    umay_agent::ops::write(&mut o, &f.state, vec![WriteOp::Trash { id: ids[3] }], 301).unwrap();
    ExtItems { github: ids[0], exact: ids[1], old: ids[2], trashed: ids[3], card: ids[4] }
}
