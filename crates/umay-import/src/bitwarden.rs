//! Bitwarden unencrypted JSON and CSV, import and export.
//!
//! Item types: 1 login, 2 secure note, 3 card, 4 identity, 5 SSH key (imported
//! as a note with hidden fields). Folders become tags; on export the first tag
//! becomes the folder. Passkeys (`fido2Credentials`) are not supported in v1
//! and are reported.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use umay_vault::model::{
    Card, CustomField, Extra, FieldType, Identity, IdentityField, Item, ItemData, ItemKind, ItemState, KindBody, Login,
    MAX_PASSWORD_HISTORY, Note, SecretText, TotpItem, UrlEntry, UrlMatch,
};
use zeroize::Zeroizing;

use crate::csvutil::{self, Table, get};
use crate::{CsvRisk, Export, ImportError, Imported, MAX_LIST, NewItem, Warning, WarningKind, clean, date, exact};

// ---------------------------------------------------------------------------
// JSON shapes. Every field is optional: exports from different Bitwarden
// versions differ, and a missing field must never fail the whole file.

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct BwFile {
    encrypted: bool,
    folders: Option<Vec<BwFolder>>,
    items: Option<Vec<Value>>,
}

#[derive(Deserialize, Serialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct BwFolder {
    id: Option<String>,
    name: Option<String>,
}

#[derive(Deserialize, Serialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct BwItem {
    id: Option<String>,
    folder_id: Option<String>,
    #[serde(rename = "type")]
    kind: Option<u8>,
    reprompt: Option<u8>,
    name: Option<String>,
    notes: Option<String>,
    favorite: Option<bool>,
    fields: Option<Vec<BwField>>,
    login: Option<BwLogin>,
    secure_note: Option<Value>,
    card: Option<BwCard>,
    identity: Option<BwIdentity>,
    ssh_key: Option<BwSshKey>,
    password_history: Option<Vec<BwHistory>>,
    revision_date: Option<String>,
    creation_date: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    deleted_date: Option<String>,
}

#[derive(Deserialize, Serialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct BwField {
    name: Option<String>,
    value: Option<String>,
    #[serde(rename = "type")]
    kind: Option<u8>,
}

#[derive(Deserialize, Serialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct BwLogin {
    uris: Option<Vec<BwUri>>,
    username: Option<String>,
    password: Option<String>,
    totp: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    fido2_credentials: Option<Vec<Value>>,
}

#[derive(Deserialize, Serialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct BwUri {
    #[serde(rename = "match")]
    match_mode: Option<u8>,
    uri: Option<String>,
}

#[derive(Deserialize, Serialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct BwCard {
    cardholder_name: Option<String>,
    brand: Option<String>,
    number: Option<String>,
    exp_month: Option<Value>,
    exp_year: Option<Value>,
    code: Option<String>,
}

#[derive(Deserialize, Serialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct BwIdentity {
    title: Option<String>,
    first_name: Option<String>,
    middle_name: Option<String>,
    last_name: Option<String>,
    address1: Option<String>,
    address2: Option<String>,
    address3: Option<String>,
    city: Option<String>,
    state: Option<String>,
    postal_code: Option<String>,
    country: Option<String>,
    company: Option<String>,
    email: Option<String>,
    phone: Option<String>,
    ssn: Option<String>,
    username: Option<String>,
    passport_number: Option<String>,
    license_number: Option<String>,
}

#[derive(Deserialize, Serialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct BwSshKey {
    private_key: Option<String>,
    public_key: Option<String>,
    key_fingerprint: Option<String>,
}

#[derive(Deserialize, Serialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct BwHistory {
    last_used_date: Option<String>,
    password: Option<String>,
}

// ---------------------------------------------------------------------------
// Import helpers

fn st(s: String) -> SecretText {
    SecretText::new(s)
}

fn field(name: &str, kind: FieldType, value: String) -> CustomField {
    CustomField { name: SecretText::new(name), field_type: kind, value: st(value), extra: Extra::new() }
}

fn value_text(v: Option<&Value>) -> Option<String> {
    match v? {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

/// Rough encoded size, to keep every item under the vault's 1 MiB limit.
fn approx_size(d: &ItemData) -> usize {
    let mut n = d.title.as_ref().map_or(0, |t| t.expose().len());
    n += d.custom_fields.iter().map(|c| c.name.expose().len() + c.value.expose().len() + 8).sum::<usize>();
    n += d.tags.iter().map(|t| t.expose().len() + 2).sum::<usize>();
    n += match &d.body {
        Some(KindBody::Login(l)) => {
            [&l.username, &l.password, &l.notes]
                .iter()
                .map(|v| v.as_ref().map_or(0, |s| s.expose().len()))
                .sum::<usize>()
                + l.urls.iter().map(|u| u.url.expose().len() + 8).sum::<usize>()
                + l.password_history.iter().map(|(_, p)| p.expose().len() + 12).sum::<usize>()
                + l.totp.as_ref().map_or(0, |_| 256)
        }
        Some(KindBody::Note(x)) => x.body.expose().len(),
        Some(KindBody::Card(c)) => [&c.cardholder, &c.number, &c.cvv, &c.pin, &c.notes]
            .iter()
            .map(|v| v.as_ref().map_or(0, |s| s.expose().len()))
            .sum(),
        Some(KindBody::Identity(i)) => i.fields.iter().map(|v| v.as_ref().map_or(0, |s| s.expose().len())).sum(),
        Some(KindBody::Totp(t)) => 256 + t.notes.as_ref().map_or(0, |s| s.expose().len()),
        None => 0,
    };
    n
}

/// Items larger than this are skipped (the vault limit is 1 MiB encoded,
/// including history, which grows with every later edit).
const MAX_ITEM_APPROX: usize = 512 << 10;

struct Ctx<'a> {
    warnings: &'a mut Vec<Warning>,
    index: usize,
}

impl Ctx<'_> {
    fn warn(&mut self, title: &str, kind: WarningKind) {
        self.warnings.push(Warning::item(self.index, Some(title), kind));
    }
    fn clean(&mut self, v: Option<&str>, what: &str) -> Option<String> {
        clean(v, what, self.index, self.warnings)
    }
    fn exact(&mut self, v: Option<&str>, what: &str) -> Option<String> {
        exact(v, what, self.index, self.warnings)
    }
}

fn convert_fields(c: &mut Ctx<'_>, title: &str, fields: Option<&[BwField]>) -> Vec<CustomField> {
    let mut out = Vec::new();
    let mut linked = false;
    for f in fields.unwrap_or_default() {
        let kind = match f.kind.unwrap_or(0) {
            0 | 2 => FieldType::Text,
            1 => FieldType::Hidden,
            _ => {
                linked = true;
                continue;
            }
        };
        let name = c.clean(f.name.as_deref(), "field name").unwrap_or_else(|| "Field".into());
        if let Some(v) = c.exact(f.value.as_deref(), "field value") {
            if out.len() >= MAX_LIST {
                c.warn(title, WarningKind::TooManyCustomFields);
                break;
            }
            out.push(field(&name, kind, v));
        }
    }
    if linked {
        c.warn(title, WarningKind::LinkedFieldsDropped);
    }
    out
}

fn convert_login(c: &mut Ctx<'_>, title: &str, l: &BwLogin, notes: Option<String>, history: &[BwHistory]) -> Login {
    let mut urls = Vec::new();
    for u in l.uris.as_deref().unwrap_or_default() {
        let Some(url) = c.clean(u.uri.as_deref(), "URL") else { continue };
        if urls.len() >= MAX_LIST {
            c.warn(title, WarningKind::TooManyUrls);
            break;
        }
        let match_mode = match u.match_mode {
            None | Some(0) => None,
            Some(1) => Some(UrlMatch::Host),
            Some(3) => Some(UrlMatch::Exact),
            Some(5) => Some(UrlMatch::Never),
            Some(_) => {
                c.warn(title, WarningKind::UrlMatchWidened);
                None
            }
        };
        urls.push(UrlEntry { url: st(url), match_mode, extra: Extra::new() });
    }
    let mut password_history: Vec<(i64, SecretText)> = Vec::new();
    for h in history {
        if let Some(p) = c.exact(h.password.as_deref(), "old password") {
            let when = h.last_used_date.as_deref().and_then(date::parse).unwrap_or(0);
            password_history.push((when, st(p)));
        }
    }
    password_history.sort_by_key(|h| core::cmp::Reverse(h.0));
    if password_history.len() > MAX_PASSWORD_HISTORY {
        c.warn(title, WarningKind::HistoryTruncated);
        password_history.truncate(MAX_PASSWORD_HISTORY);
    }
    if l.fido2_credentials.as_ref().is_some_and(|v| !v.is_empty()) {
        c.warn(title, WarningKind::PasskeysSkipped);
    }
    Login {
        username: c.clean(l.username.as_deref(), "username").map(st),
        password: c.exact(l.password.as_deref(), "password").map(st),
        urls,
        totp: None,
        notes: notes.map(st),
        password_history,
        apps: Vec::new(),
        extra: Extra::new(),
    }
}

fn convert_card(
    c: &mut Ctx<'_>,
    title: &str,
    k: &BwCard,
    notes: Option<String>,
    fields: &mut Vec<CustomField>,
) -> Card {
    let month = value_text(k.exp_month.as_ref()).and_then(|m| m.trim().parse::<u8>().ok());
    let month = match month {
        Some(m) if (1..=12).contains(&m) => Some(m),
        Some(_) => {
            c.warn(title, WarningKind::InvalidExpiryMonth);
            None
        }
        None => None,
    };
    let year = value_text(k.exp_year.as_ref())
        .and_then(|y| y.trim().parse::<u64>().ok())
        .map(|y| if y < 100 { 2000 + y } else { y });
    if let Some(b) = c.clean(k.brand.as_deref(), "brand") {
        fields.push(field("Brand", FieldType::Text, b));
    }
    Card {
        cardholder: c.clean(k.cardholder_name.as_deref(), "cardholder").map(st),
        number: c.clean(k.number.as_deref(), "card number").map(st),
        expiry_month: month,
        expiry_year: year,
        cvv: c.clean(k.code.as_deref(), "security code").map(st),
        pin: None,
        notes: notes.map(st),
        extra: Extra::new(),
    }
}

fn convert_identity(c: &mut Ctx<'_>, k: &BwIdentity, notes: Option<String>, fields: &mut Vec<CustomField>) -> Identity {
    let mut i = Identity::default();
    let first = c.clean(k.first_name.as_deref(), "first name");
    let middle = c.clean(k.middle_name.as_deref(), "middle name");
    let last = c.clean(k.last_name.as_deref(), "last name");
    let full: Vec<&str> = [&first, &middle, &last].into_iter().filter_map(|x| x.as_deref()).collect();
    if !full.is_empty() {
        i.set(IdentityField::FullName, Some(SecretText::new(full.join(" "))));
    }
    i.set(IdentityField::GivenName, first.map(st));
    i.set(IdentityField::FamilyName, last.map(st));
    let addr: Vec<String> =
        [&k.address1, &k.address2, &k.address3].into_iter().filter_map(|a| c.clean(a.as_deref(), "address")).collect();
    if !addr.is_empty() {
        i.set(IdentityField::AddressLine, Some(SecretText::new(addr.join(", "))));
    }
    i.set(IdentityField::City, c.clean(k.city.as_deref(), "city").map(st));
    i.set(IdentityField::Region, c.clean(k.state.as_deref(), "state").map(st));
    i.set(IdentityField::PostalCode, c.clean(k.postal_code.as_deref(), "postal code").map(st));
    i.set(IdentityField::Country, c.clean(k.country.as_deref(), "country").map(st));
    i.set(IdentityField::Email, c.clean(k.email.as_deref(), "email").map(st));
    i.set(IdentityField::Phone, c.clean(k.phone.as_deref(), "phone").map(st));
    i.set(IdentityField::Notes, notes.map(st));
    for (name, v, kind) in [
        ("Title", &k.title, FieldType::Text),
        ("Middle name", &middle, FieldType::Text),
        ("Company", &k.company, FieldType::Text),
        ("Username", &k.username, FieldType::Text),
        ("Social security number", &k.ssn, FieldType::Hidden),
        ("Passport number", &k.passport_number, FieldType::Hidden),
        ("License number", &k.license_number, FieldType::Hidden),
    ] {
        if let Some(v) = c.clean(v.as_deref(), name) {
            fields.push(field(name, kind, v));
        }
    }
    i
}

fn convert_item(c: &mut Ctx<'_>, it: &BwItem, folders: &BTreeMap<String, String>) -> Option<NewItem> {
    let title = c.clean(it.name.as_deref(), "name").unwrap_or_else(|| "Untitled".into());
    if it.deleted_date.is_some() {
        c.warn(&title, WarningKind::InBitwardenTrash);
        return None;
    }
    let notes = c.exact(it.notes.as_deref(), "notes");
    let mut custom = convert_fields(c, &title, it.fields.as_deref());
    let history = it.password_history.as_deref().unwrap_or_default();
    let (kind, body) = match it.kind {
        Some(1) => {
            let empty = BwLogin::default();
            let l = it.login.as_ref().unwrap_or(&empty);
            let mut login = convert_login(c, &title, l, notes, history);
            if let Some(t) = l.totp.as_deref().filter(|t| !t.trim().is_empty()) {
                login.totp = crate::totp(t, &title, c.index, c.warnings);
                if login.totp.is_none() {
                    custom.push(field("TOTP", FieldType::Hidden, t.trim().to_owned()));
                }
            }
            (ItemKind::Login, KindBody::Login(login))
        }
        Some(2) => (ItemKind::Note, KindBody::Note(Note { body: st(notes.unwrap_or_default()), extra: Extra::new() })),
        Some(3) => {
            let card = convert_card(c, &title, it.card.as_ref().unwrap_or(&BwCard::default()), notes, &mut custom);
            (ItemKind::Card, KindBody::Card(card))
        }
        Some(4) => {
            let idn = convert_identity(c, it.identity.as_ref().unwrap_or(&BwIdentity::default()), notes, &mut custom);
            (ItemKind::Identity, KindBody::Identity(idn))
        }
        Some(5) => {
            if let Some(k) = &it.ssh_key {
                for (name, v, kind) in [
                    ("Private key", &k.private_key, FieldType::Hidden),
                    ("Public key", &k.public_key, FieldType::Text),
                    ("Fingerprint", &k.key_fingerprint, FieldType::Text),
                ] {
                    if let Some(v) = c.exact(v.as_deref(), name) {
                        custom.push(field(name, kind, v));
                    }
                }
            }
            c.warn(&title, WarningKind::SshKeyAsNote);
            (ItemKind::Note, KindBody::Note(Note { body: st(notes.unwrap_or_default()), extra: Extra::new() }))
        }
        _ => {
            c.warn(&title, WarningKind::UnknownItemType);
            return None;
        }
    };
    let tags = it
        .folder_id
        .as_ref()
        .and_then(|f| folders.get(f))
        .map(|n| vec![SecretText::new(n.as_str())])
        .unwrap_or_default();
    let data = ItemData {
        title: Some(st(title.clone())),
        body: Some(body),
        custom_fields: custom,
        tags,
        favourite: it.favorite.filter(|f| *f),
    };
    if approx_size(&data) > MAX_ITEM_APPROX {
        c.warn(&title, WarningKind::ItemTooLarge);
        return None;
    }
    Some(NewItem { kind, data })
}

pub(crate) fn import_json(bytes: &[u8]) -> Result<Imported, ImportError> {
    let file: BwFile = serde_json::from_slice(bytes)
        .map_err(|e| ImportError::Malformed(format!("JSON error at line {} column {}", e.line(), e.column())))?;
    if file.encrypted {
        return Err(ImportError::EncryptedExport);
    }
    let items = file.items.ok_or_else(|| ImportError::Malformed("no \"items\" list".into()))?;
    if items.len() > crate::MAX_ITEMS {
        return Err(ImportError::TooManyItems);
    }
    let mut folders = BTreeMap::new();
    for f in file.folders.unwrap_or_default() {
        if let (Some(id), Some(name)) = (f.id, f.name.filter(|n| !n.trim().is_empty() && n.len() <= 256)) {
            folders.insert(id, name.trim().to_owned());
        }
    }
    let mut out = Imported::default();
    for (index, raw) in items.into_iter().enumerate() {
        let mut c = Ctx { warnings: &mut out.warnings, index };
        let Ok(it) = serde_json::from_value::<BwItem>(raw) else {
            c.warnings.push(Warning::item(index, None, WarningKind::NotABitwardenItem));
            continue;
        };
        if let Some(n) = convert_item(&mut c, &it, &folders) {
            out.items.push(n);
        }
    }
    Ok(out)
}

pub(crate) fn import_csv(bytes: &[u8]) -> Result<Imported, ImportError> {
    let t = Table::parse(bytes)?;
    t.require(&["type", "name"])?;
    let col = |n: &str| t.col(n);
    let (cf, cfav, ct, cn, cno, cfi, cu, cus, cp, cto) = (
        col("folder"),
        col("favorite"),
        col("type"),
        col("name"),
        col("notes"),
        col("fields"),
        col("login_uri"),
        col("login_username"),
        col("login_password"),
        col("login_totp"),
    );
    let mut out = Imported::default();
    for (index, r) in t.rows.iter().enumerate() {
        let mut c = Ctx { warnings: &mut out.warnings, index };
        let fields: Vec<BwField> = get(r, cfi)
            .unwrap_or_default()
            .lines()
            .filter_map(|l| l.split_once(": "))
            .map(|(n, v)| BwField { name: Some(n.to_owned()), value: Some(v.to_owned()), kind: Some(0) })
            .collect();
        let uris = get(r, cu).map(|u| {
            u.split(',').map(|x| BwUri { match_mode: None, uri: Some(x.trim().to_owned()) }).collect::<Vec<_>>()
        });
        let kind = match get(r, ct).map(str::trim) {
            Some("login") => 1,
            Some("note") => 2,
            other => {
                let title = get(r, cn).unwrap_or("Untitled").to_owned();
                c.warn(&title, WarningKind::UnsupportedCsvType { ty: other.unwrap_or("").to_owned() });
                continue;
            }
        };
        let item = BwItem {
            kind: Some(kind),
            name: get(r, cn).map(str::to_owned),
            notes: get(r, cno).map(str::to_owned),
            favorite: get(r, cfav).map(|f| f.trim() == "1" || f.trim().eq_ignore_ascii_case("true")),
            folder_id: get(r, cf).filter(|f| !f.trim().is_empty()).map(|f| f.trim().to_owned()),
            fields: Some(fields),
            login: Some(BwLogin {
                uris,
                username: get(r, cus).map(str::to_owned),
                password: get(r, cp).map(str::to_owned),
                totp: get(r, cto).map(str::to_owned),
                fido2_credentials: None,
            }),
            ..BwItem::default()
        };
        // In CSV the folder column holds the name itself.
        let folders: BTreeMap<String, String> = item.folder_id.iter().map(|f| (f.clone(), f.clone())).collect();
        if let Some(n) = convert_item(&mut c, &item, &folders) {
            out.items.push(n);
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Export

fn uuid(b: &[u8; 16]) -> String {
    let h = umay_vault::local::hex(b);
    format!("{}-{}-{}-{}-{}", &h[..8], &h[8..12], &h[12..16], &h[16..20], &h[20..])
}

fn ex(t: Option<&SecretText>) -> Option<String> {
    t.map(|s| s.expose().to_owned())
}

fn totp_uri(p: &umay_vault::model::TotpParams) -> Option<String> {
    use umay_vault::model::TotpAlgorithm;
    let alg = match p.algorithm.unwrap_or_default() {
        TotpAlgorithm::Sha1 => umay_totp::Algorithm::Sha1,
        TotpAlgorithm::Sha256 => umay_totp::Algorithm::Sha256,
        TotpAlgorithm::Sha512 => umay_totp::Algorithm::Sha512,
    };
    let mut t = umay_totp::Totp::new(
        p.secret.expose(),
        alg,
        p.digits.unwrap_or(umay_totp::DEFAULT_DIGITS),
        p.period.unwrap_or(umay_totp::DEFAULT_PERIOD),
    )
    .ok()?;
    t.issuer = ex(p.issuer.as_ref());
    t.account = ex(p.account.as_ref());
    Some(t.to_uri().to_string())
}

fn to_bw_fields(fields: &[CustomField]) -> Option<Vec<BwField>> {
    let v: Vec<BwField> = fields
        .iter()
        .map(|f| BwField {
            name: Some(f.name.expose().to_owned()),
            value: Some(f.value.expose().to_owned()),
            kind: Some(u8::from(f.field_type == FieldType::Hidden)),
        })
        .collect();
    (!v.is_empty()).then_some(v)
}

fn to_bw_item(id: [u8; 16], item: &Item, folder: Option<String>) -> BwItem {
    let d = &item.data;
    let mut fields = d.custom_fields.clone();
    let mut b = BwItem {
        id: Some(uuid(&id)),
        folder_id: folder,
        reprompt: Some(0),
        name: ex(d.title.as_ref()),
        favorite: Some(d.favourite == Some(true)),
        revision_date: Some(date::format(item.modified_at)),
        creation_date: Some(date::format(item.created_at)),
        ..BwItem::default()
    };
    match &d.body {
        Some(KindBody::Login(l)) => {
            b.kind = Some(1);
            b.notes = ex(l.notes.as_ref());
            b.login = Some(BwLogin {
                uris: Some(
                    l.urls
                        .iter()
                        .map(|u| BwUri {
                            match_mode: match u.match_mode {
                                None | Some(UrlMatch::Etld1) => None,
                                Some(UrlMatch::Host) => Some(1),
                                Some(UrlMatch::Exact) => Some(3),
                                Some(UrlMatch::Never) => Some(5),
                            },
                            uri: Some(u.url.expose().to_owned()),
                        })
                        .collect(),
                ),
                username: ex(l.username.as_ref()),
                password: ex(l.password.as_ref()),
                totp: l.totp.as_ref().and_then(totp_uri),
                fido2_credentials: None,
            });
            let hist: Vec<BwHistory> = l
                .password_history
                .iter()
                .map(|(t, p)| BwHistory {
                    last_used_date: Some(date::format(*t)),
                    password: Some(p.expose().to_owned()),
                })
                .collect();
            b.password_history = (!hist.is_empty()).then_some(hist);
        }
        Some(KindBody::Totp(t)) => {
            b.kind = Some(1);
            b.notes = ex(t.notes.as_ref());
            b.login = Some(BwLogin { totp: totp_uri(&t.params), ..BwLogin::default() });
        }
        Some(KindBody::Note(n)) => {
            b.kind = Some(2);
            b.notes = Some(n.body.expose().to_owned());
            b.secure_note = Some(serde_json::json!({ "type": 0 }));
        }
        Some(KindBody::Card(c)) => {
            b.kind = Some(3);
            b.notes = ex(c.notes.as_ref());
            if let Some(pin) = &c.pin {
                fields.push(field("PIN", FieldType::Hidden, pin.expose().to_owned()));
            }
            b.card = Some(BwCard {
                cardholder_name: ex(c.cardholder.as_ref()),
                brand: None,
                number: ex(c.number.as_ref()),
                exp_month: c.expiry_month.map(|m| Value::String(m.to_string())),
                exp_year: c.expiry_year.map(|y| Value::String(y.to_string())),
                code: ex(c.cvv.as_ref()),
            });
        }
        Some(KindBody::Identity(i)) => {
            b.kind = Some(4);
            b.notes = ex(i.get(IdentityField::Notes));
            if let Some(dob) = i.get(IdentityField::DateOfBirth) {
                fields.push(field("Date of birth", FieldType::Text, dob.expose().to_owned()));
            }
            let first = ex(i.get(IdentityField::GivenName));
            let last = ex(i.get(IdentityField::FamilyName));
            // Only the full name is known: put it in firstName so it is not lost.
            let first = first.or_else(|| if last.is_none() { ex(i.get(IdentityField::FullName)) } else { None });
            b.identity = Some(BwIdentity {
                first_name: first,
                last_name: last,
                address1: ex(i.get(IdentityField::AddressLine)),
                city: ex(i.get(IdentityField::City)),
                state: ex(i.get(IdentityField::Region)),
                postal_code: ex(i.get(IdentityField::PostalCode)),
                country: ex(i.get(IdentityField::Country)),
                email: ex(i.get(IdentityField::Email)),
                phone: ex(i.get(IdentityField::Phone)),
                ..BwIdentity::default()
            });
        }
        None => {
            b.kind = Some(2);
            b.secure_note = Some(serde_json::json!({ "type": 0 }));
        }
    }
    b.fields = to_bw_fields(&fields);
    b
}

/// Active items to export, and warnings about what is left out.
fn exportable<'a>(
    items: &[(umay_vault::model::ItemId, &'a Item)],
    warnings: &mut Vec<Warning>,
) -> Vec<(umay_vault::model::ItemId, &'a Item)> {
    let trashed = items.iter().filter(|(_, i)| i.state == ItemState::Trashed).count();
    if trashed > 0 {
        warnings.push(Warning::file(WarningKind::TrashNotExported { count: trashed }));
    }
    items.iter().filter(|(_, i)| i.state == ItemState::Active).copied().collect()
}

/// Bitwarden unencrypted JSON (plaintext!) of the active items.
///
/// # Errors
/// Only if serialization fails, which it does not for these types.
pub fn export_bitwarden_json(items: &[(umay_vault::model::ItemId, &Item)]) -> Result<Export, serde_json::Error> {
    let mut warnings = Vec::new();
    let items = exportable(items, &mut warnings);
    let mut folder_ids: BTreeMap<String, String> = BTreeMap::new();
    let mut extra_tags = 0usize;
    let mut out_items = Vec::with_capacity(items.len());
    for (id, item) in &items {
        let folder = item.data.tags.first().map(|t| {
            let name = t.expose().to_owned();
            let n = folder_ids.len();
            folder_ids
                .entry(name)
                .or_insert_with(|| {
                    let mut b = [0u8; 16];
                    b[..8].copy_from_slice(&(n as u64).to_be_bytes());
                    b[8..].copy_from_slice(b"umayfold");
                    uuid(&b)
                })
                .clone()
        });
        extra_tags += item.data.tags.len().saturating_sub(1);
        out_items.push(to_bw_item(id.0, item, folder));
    }
    if extra_tags > 0 {
        warnings.push(Warning::file(WarningKind::ExtraTagsNotExported { count: extra_tags }));
    }
    let folders: Vec<BwFolder> =
        folder_ids.into_iter().map(|(name, id)| BwFolder { id: Some(id), name: Some(name) }).collect();
    let doc = serde_json::json!({
        "encrypted": false,
        "folders": folders,
        "items": out_items,
    });
    Ok(Export { bytes: Zeroizing::new(serde_json::to_vec_pretty(&doc)?), csv_risk: CsvRisk::default(), warnings })
}

/// Bitwarden CSV (plaintext!). The format only holds logins and notes;
/// other items are counted in the warnings.
///
/// # Errors
/// CSV writer errors (in-memory, not expected).
pub fn export_bitwarden_csv(items: &[(umay_vault::model::ItemId, &Item)]) -> Result<Export, csv::Error> {
    let mut warnings = Vec::new();
    let items = exportable(items, &mut warnings);
    let header = [
        "folder",
        "favorite",
        "type",
        "name",
        "notes",
        "fields",
        "reprompt",
        "login_uri",
        "login_username",
        "login_password",
        "login_totp",
    ];
    let mut rows = Vec::new();
    let mut skipped = 0usize;
    for (_, item) in &items {
        let d = &item.data;
        let fields: Vec<String> =
            d.custom_fields.iter().map(|f| format!("{}: {}", f.name.expose(), f.value.expose())).collect();
        let folder = d.tags.first().map(|t| t.expose().to_owned()).unwrap_or_default();
        let fav = if d.favourite == Some(true) { "1" } else { "" }.to_owned();
        let name = d.title.as_ref().map(|t| t.expose().to_owned()).unwrap_or_default();
        let row = match &d.body {
            Some(KindBody::Login(l)) => vec![
                folder,
                fav,
                "login".into(),
                name,
                ex(l.notes.as_ref()).unwrap_or_default(),
                fields.join("\n"),
                "0".into(),
                l.urls.iter().map(|u| u.url.expose()).collect::<Vec<_>>().join(","),
                ex(l.username.as_ref()).unwrap_or_default(),
                ex(l.password.as_ref()).unwrap_or_default(),
                l.totp.as_ref().and_then(totp_uri).unwrap_or_default(),
            ],
            Some(KindBody::Note(n)) => vec![
                folder,
                fav,
                "note".into(),
                name,
                n.body.expose().to_owned(),
                fields.join("\n"),
                "0".into(),
                String::new(),
                String::new(),
                String::new(),
                String::new(),
            ],
            Some(KindBody::Totp(TotpItem { params, notes, .. })) => vec![
                folder,
                fav,
                "login".into(),
                name,
                ex(notes.as_ref()).unwrap_or_default(),
                fields.join("\n"),
                "0".into(),
                String::new(),
                String::new(),
                String::new(),
                totp_uri(params).unwrap_or_default(),
            ],
            _ => {
                skipped += 1;
                continue;
            }
        };
        rows.push(row);
    }
    if skipped > 0 {
        warnings.push(Warning::file(WarningKind::CardsNotExported { count: skipped }));
    }
    let (bytes, csv_risk) = csvutil::write(&header, &rows)?;
    Ok(Export { bytes: Zeroizing::new(bytes), csv_risk, warnings })
}

#[cfg(test)]
#[allow(clippy::many_single_char_names)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"{
      "encrypted": false,
      "folders": [{"id": "f1", "name": "Work"}],
      "items": [
        {"id":"1","folderId":"f1","type":1,"name":"GitHub","notes":"n","favorite":true,
         "fields":[{"name":"PIN","value":"1234","type":1},{"name":"L","value":null,"type":3,"linkedId":100}],
         "login":{"uris":[{"match":null,"uri":"https://github.com"},{"match":4,"uri":"^https://x"}],
                  "username":"alice","password":"pw","totp":"otpauth://totp/GH:alice?secret=JBSWY3DPEHPK3PXP",
                  "fido2Credentials":[{"credentialId":"x"}]},
         "passwordHistory":[{"lastUsedDate":"2023-11-14T22:13:20.000Z","password":"old"}]},
        {"type":2,"name":"Note","notes":"body text","secureNote":{"type":0}},
        {"type":3,"name":"Visa","card":{"cardholderName":"A","brand":"Visa","number":"4111111111111111","expMonth":"7","expYear":"2030","code":"123"}},
        {"type":4,"name":"Me","identity":{"firstName":"Ada","lastName":"Lovelace","email":"ada@x.org","ssn":"000-00-0000"}},
        {"type":1,"name":"Bad TOTP","login":{"totp":"steam://ABCDEF"}},
        {"type":99,"name":"Future"},
        "not an object",
        {"type":1,"name":"Gone","deletedDate":"2024-01-01T00:00:00Z","login":{}}
      ]
    }"#;

    #[test]
    fn imports_every_type() {
        let r = import_json(SAMPLE.as_bytes()).unwrap();
        assert_eq!(r.items.len(), 5, "{:?}", r.warnings);
        let KindBody::Login(l) = r.items[0].data.body.as_ref().unwrap() else { panic!() };
        assert_eq!(l.password.as_ref().unwrap().expose(), "pw");
        assert!(l.totp.is_some());
        assert_eq!(l.urls.len(), 2);
        assert_eq!(l.password_history, vec![(1_700_000_000, SecretText::new("old"))]);
        assert_eq!(r.items[0].data.tags, vec![SecretText::new("Work")]);
        assert_eq!(r.items[0].data.favourite, Some(true));
        assert_eq!(r.items[0].data.custom_fields.len(), 1);
        let KindBody::Card(c) = r.items[2].data.body.as_ref().unwrap() else { panic!() };
        assert_eq!((c.expiry_month, c.expiry_year), (Some(7), Some(2030)));
        let KindBody::Identity(i) = r.items[3].data.body.as_ref().unwrap() else { panic!() };
        assert_eq!(i.get(IdentityField::FullName).unwrap().expose(), "Ada Lovelace");
        assert!(r.items[3].data.custom_fields.iter().any(|f| f.field_type == FieldType::Hidden));
        // Unparseable TOTP is kept as a hidden field.
        assert!(r.items[4].data.custom_fields.iter().any(|f| f.name.expose() == "TOTP"));
        let w: Vec<String> = r.warnings.iter().map(ToString::to_string).collect();
        for needle in
            ["passkeys", "linked", "starts with", "TOTP not imported", "unknown item type", "not a valid", "trash"]
        {
            assert!(w.iter().any(|x| x.contains(needle)), "missing warning {needle}: {w:?}");
        }
        assert!(w.iter().all(|x| !x.contains("pw") || x.contains("passkeys")), "{w:?}");
    }

    #[test]
    fn encrypted_and_malformed() {
        assert_eq!(import_json(br#"{"encrypted":true,"items":[]}"#).unwrap_err(), ImportError::EncryptedExport);
        assert!(matches!(import_json(b"{"), Err(ImportError::Malformed(_))));
        assert!(matches!(import_json(b"{}"), Err(ImportError::Malformed(_))));
        assert!(matches!(import_json(b"[1,2]"), Err(ImportError::Malformed(_))));
    }

    #[test]
    fn deep_nesting_is_refused_not_overflowed() {
        let deep = format!("{{\"items\":[{}{}]}}", "[".repeat(100_000), "]".repeat(100_000));
        assert!(import_json(deep.as_bytes()).is_err());
    }

    fn as_items(n: &[NewItem]) -> Vec<(umay_vault::model::ItemId, Item)> {
        n.iter()
            .enumerate()
            .map(|(k, x)| {
                let mut id = [0u8; 16];
                id[0] = u8::try_from(k).unwrap();
                (
                    umay_vault::model::ItemId(id),
                    Item {
                        kind: x.kind,
                        rev_id: [0; 16],
                        ancestors: Vec::new(),
                        created_at: 1_700_000_000,
                        modified_at: 1_700_000_000,
                        state: ItemState::Active,
                        trashed_at: None,
                        data: x.data.clone(),
                        history: Vec::new(),
                        conflict_of: None,
                        last_device: None,
                        extra: Extra::new(),
                    },
                )
            })
            .collect()
    }

    #[test]
    fn json_round_trip() {
        let first = import_json(SAMPLE.as_bytes()).unwrap();
        let owned = as_items(&first.items);
        let refs: Vec<_> = owned.iter().map(|(i, it)| (*i, it)).collect();
        let json = export_bitwarden_json(&refs).unwrap().bytes;
        let again = import_json(&json).unwrap();
        assert_eq!(again.items.len(), first.items.len());
        for (a, b) in first.items.iter().zip(&again.items) {
            assert_eq!(a.kind, b.kind);
            assert_eq!(a.data.title, b.data.title);
            if let (Some(KindBody::Login(x)), Some(KindBody::Login(y))) = (&a.data.body, &b.data.body) {
                assert_eq!((&x.username, &x.password, &x.totp), (&y.username, &y.password, &y.totp));
                assert_eq!(x.password_history, y.password_history);
            }
        }
    }

    #[test]
    fn csv_round_trip_and_formula_risk() {
        let r = import_json(SAMPLE.as_bytes()).unwrap();
        let owned = as_items(&r.items);
        let refs: Vec<_> = owned.iter().map(|(i, it)| (*i, it)).collect();
        let e = export_bitwarden_csv(&refs).unwrap();
        assert!(e.warnings.iter().any(|w| w.to_string().contains("cards and identities")));
        assert_eq!(e.csv_risk.formula_like_cells, 0);
        let back = import_csv(&e.bytes).unwrap();
        assert_eq!(back.items.len(), 3, "{:?}", back.warnings); // two logins and a note
        let KindBody::Login(l) = back.items[0].data.body.as_ref().unwrap() else { panic!() };
        assert_eq!(l.password.as_ref().unwrap().expose(), "pw");
        assert_eq!(back.items[0].data.tags, vec![SecretText::new("Work")]);

        let mut evil = owned[0].1.clone();
        if let Some(KindBody::Login(l)) = &mut evil.data.body {
            l.password = Some(SecretText::new("=HYPERLINK(\"x\")"));
        }
        let e = export_bitwarden_csv(&[(owned[0].0, &evil)]).unwrap();
        assert_eq!(e.csv_risk.formula_like_cells, 1);
    }
}
