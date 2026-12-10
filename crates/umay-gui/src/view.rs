//! The masked item view: what the detail screen shows without the user
//! asking for one field (`THREAT_MODEL.md` decision 1).
//!
//! An [`ItemView`] carries no secret value: no login password or earlier
//! password, no card number beyond its last four digits, no CVV or PIN, no
//! hidden custom field value and no TOTP secret. Those are fetched one field
//! at a time, on an explicit user action, through [`resolve_field`].

use std::time::{SystemTime, UNIX_EPOCH};

use umay_agent::ops::last4;
use umay_app::identity::FIELDS as IDENTITY_FIELDS;
use umay_vault::local::hex;
use umay_vault::model::{
    Card, FieldType, IdentityField, Item, ItemId, ItemKind, ItemState, KindBody, SecretText, TotpAlgorithm, TotpParams,
};

use zeroize::Zeroizing;

use crate::dto::{
    BodyView, CustomView, ExpiryView, FieldRef, FieldTypeDto, IdentityFieldView, ItemView, TotpAlgorithmDto, TotpInfo,
};
use crate::urls::url_info;

/// TOTP defaults for unset parameters (`umay_totp::DEFAULT_DIGITS` and
/// `DEFAULT_PERIOD`, §6.5).
const DEFAULT_DIGITS: u8 = 6;
const DEFAULT_PERIOD: u32 = 30;

/// The identity field called `name` (as the CLI's `--field` takes it; not
/// `notes`, which is [`FieldRef::Notes`]).
#[must_use]
pub fn identity_field(name: &str) -> Option<IdentityField> {
    umay_app::identity::field(name)
}

/// The value of one field of `item`; for [`FieldRef::Totp`] the code at the
/// current time. `None` if the item has no such field, the field is empty,
/// or the TOTP parameters are unusable.
#[must_use]
pub fn resolve_field(item: &Item, f: &FieldRef) -> Option<Zeroizing<String>> {
    if *f == FieldRef::Totp {
        let p = umay_app::totp::params_of(item)?;
        let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
        return umay_app::totp::code_at(p, now).ok().map(|c| c.code);
    }
    let d = &item.data;
    let index = |i: u32| usize::try_from(i).ok();
    let value: Option<&SecretText> = match (f, &d.body) {
        (FieldRef::Username, Some(KindBody::Login(l))) => l.username.as_ref(),
        (FieldRef::Password, Some(KindBody::Login(l))) => l.password.as_ref(),
        (FieldRef::Url { index: i }, Some(KindBody::Login(l))) => index(*i).and_then(|i| l.urls.get(i)).map(|u| &u.url),
        (FieldRef::Notes, Some(KindBody::Login(l))) => l.notes.as_ref(),
        (FieldRef::Notes, Some(KindBody::Card(c))) => c.notes.as_ref(),
        (FieldRef::Notes, Some(KindBody::Identity(i))) => i.get(IdentityField::Notes),
        (FieldRef::Notes, Some(KindBody::Totp(t))) => t.notes.as_ref(),
        (FieldRef::NoteBody, Some(KindBody::Note(n))) => Some(&n.body),
        (FieldRef::Cardholder, Some(KindBody::Card(c))) => c.cardholder.as_ref(),
        (FieldRef::CardNumber, Some(KindBody::Card(c))) => c.number.as_ref(),
        (FieldRef::Cvv, Some(KindBody::Card(c))) => c.cvv.as_ref(),
        (FieldRef::Pin, Some(KindBody::Card(c))) => c.pin.as_ref(),
        (FieldRef::Identity { name }, Some(KindBody::Identity(i))) => identity_field(name).and_then(|f| i.get(f)),
        (FieldRef::Custom { index: i }, _) => index(*i).and_then(|i| d.custom_fields.get(i)).map(|c| &c.value),
        _ => None,
    };
    value.filter(|v| !v.expose().is_empty()).map(|v| Zeroizing::new(v.expose().to_owned()))
}

/// Builds the view of `item` (id `id`, at `revision`).
#[must_use]
pub fn item_view(id: ItemId, revision: u64, item: &Item) -> ItemView {
    let d = &item.data;
    let custom = d
        .custom_fields
        .iter()
        .zip(0u32..)
        .map(|(c, index)| {
            let (field_type, value) = match c.field_type {
                FieldType::Text => (FieldTypeDto::Text, Some(owned(&c.value))),
                FieldType::Url => (FieldTypeDto::Url, Some(owned(&c.value))),
                FieldType::Hidden => (FieldTypeDto::Hidden, None),
            };
            CustomView { index, name: owned(&c.name), field_type, value }
        })
        .collect();
    ItemView {
        id: hex(&id.0),
        revision,
        rev_id: hex(&item.rev_id),
        kind: item.kind.into(),
        trashed: item.state == ItemState::Trashed,
        title: d.title.as_ref().map(owned).unwrap_or_default(),
        favourite: d.favourite == Some(true),
        tags: d.tags.iter().map(owned).collect(),
        created_at: item.created_at,
        modified_at: item.modified_at,
        conflict_of: item.conflict_of.map(|c| hex(&c.0[..4])),
        body: body_view(item),
        custom,
    }
}

fn owned(s: &SecretText) -> String {
    s.expose().to_owned()
}

fn opt(s: Option<&SecretText>) -> Option<String> {
    s.map(owned)
}

/// Set and not empty.
fn has(s: Option<&SecretText>) -> bool {
    s.is_some_and(|s| !s.expose().is_empty())
}

fn body_view(item: &Item) -> BodyView {
    let totp = umay_app::totp::params_of(item).map(totp_info);
    match &item.data.body {
        Some(KindBody::Login(l)) => BodyView::Login {
            username: opt(l.username.as_ref()),
            has_password: has(l.password.as_ref()),
            urls: l.urls.iter().map(|u| url_info(u.url.expose())).collect(),
            totp,
            notes: opt(l.notes.as_ref()),
            history_count: u64::try_from(l.password_history.len()).unwrap_or(u64::MAX),
        },
        Some(KindBody::Note(n)) => BodyView::Note { body: owned(&n.body) },
        Some(KindBody::Card(c)) => card_view(c),
        Some(KindBody::Identity(i)) => BodyView::Identity {
            fields: IDENTITY_FIELDS
                .iter()
                // Empty counts as unset, as in `has` and `resolve_field`: a row
                // whose value cannot be revealed or copied is not shown.
                .filter_map(|&(name, f)| {
                    i.get(f).filter(|v| has(Some(v))).map(|v| IdentityFieldView { name, value: owned(v) })
                })
                .collect(),
            notes: opt(i.get(IdentityField::Notes)),
        },
        Some(KindBody::Totp(t)) => BodyView::Totp { totp: totp_info(&t.params), notes: opt(t.notes.as_ref()) },
        // No body stored: the empty body of the item's kind.
        None => empty_body(item.kind),
    }
}

fn empty_body(kind: ItemKind) -> BodyView {
    match kind {
        ItemKind::Login => BodyView::Login {
            username: None,
            has_password: false,
            urls: Vec::new(),
            totp: None,
            notes: None,
            history_count: 0,
        },
        ItemKind::Note => BodyView::Note { body: String::new() },
        ItemKind::Card => card_view(&Card::default()),
        ItemKind::Identity => BodyView::Identity { fields: Vec::new(), notes: None },
        // A TOTP item without parameters cannot be stored (`Item::validate`);
        // shown with the defaults rather than failing the whole view.
        ItemKind::Totp => BodyView::Totp {
            totp: TotpInfo {
                issuer: None,
                account: None,
                algorithm: TotpAlgorithmDto::Sha1,
                digits: DEFAULT_DIGITS,
                period: DEFAULT_PERIOD,
            },
            notes: None,
        },
    }
}

fn card_view(c: &Card) -> BodyView {
    let number_last4 = c.number.as_ref().and_then(|n| {
        // Only a number longer than four digits: the last four of a shorter
        // one would be all of it.
        let count = n.expose().chars().filter(char::is_ascii_digit).count();
        // `last4` formats `•••• 1234`; only the digits are sent.
        (count > 4).then(|| last4(n.expose()).chars().filter(char::is_ascii_digit).collect())
    });
    let expiry = (c.expiry_month.is_some() || c.expiry_year.is_some())
        .then_some(ExpiryView { month: c.expiry_month, year: c.expiry_year });
    BodyView::Card {
        cardholder: opt(c.cardholder.as_ref()),
        has_number: has(c.number.as_ref()),
        number_last4,
        expiry,
        has_cvv: has(c.cvv.as_ref()),
        has_pin: has(c.pin.as_ref()),
        notes: opt(c.notes.as_ref()),
    }
}

/// The parameters without the secret, defaults filled in as `umay-totp`
/// applies them.
fn totp_info(p: &TotpParams) -> TotpInfo {
    TotpInfo {
        issuer: opt(p.issuer.as_ref()),
        account: opt(p.account.as_ref()),
        algorithm: match p.algorithm.unwrap_or_default() {
            TotpAlgorithm::Sha1 => TotpAlgorithmDto::Sha1,
            TotpAlgorithm::Sha256 => TotpAlgorithmDto::Sha256,
            TotpAlgorithm::Sha512 => TotpAlgorithmDto::Sha512,
        },
        digits: p.digits.unwrap_or(DEFAULT_DIGITS),
        period: p.period.unwrap_or(DEFAULT_PERIOD),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::collections::BTreeMap;

    use umay_vault::model::ItemData;

    use super::*;

    fn item(kind: ItemKind, body: Option<KindBody>) -> Item {
        Item {
            kind,
            rev_id: [0; 16],
            ancestors: Vec::new(),
            created_at: 1,
            modified_at: 2,
            state: ItemState::Active,
            trashed_at: None,
            data: ItemData { body, ..ItemData::default() },
            history: Vec::new(),
            conflict_of: None,
            last_device: None,
            extra: BTreeMap::new(),
        }
    }

    #[test]
    fn conflict_copy_and_untitled() {
        let mut i = item(ItemKind::Note, None);
        i.conflict_of = Some(ItemId([0xab; 16]));
        i.state = ItemState::Trashed;
        let v = item_view(ItemId([1; 16]), 7, &i);
        assert_eq!(v.conflict_of.as_deref(), Some("abababab"));
        assert_eq!(v.title, "");
        assert!(v.trashed);
        assert_eq!((v.revision, v.created_at, v.modified_at), (7, 1, 2));
        assert_eq!(v.id, "01".repeat(16));
    }

    #[test]
    fn missing_body_is_the_empty_body_of_the_kind() {
        for kind in [ItemKind::Login, ItemKind::Note, ItemKind::Card, ItemKind::Identity, ItemKind::Totp] {
            let v = item_view(ItemId([1; 16]), 1, &item(kind, None));
            let json = serde_json::to_value(&v).unwrap();
            assert_eq!(json["kind"], json["body"]["kind"], "{kind:?}");
        }
    }

    #[test]
    fn card_number_shows_only_last_four_digits() {
        let card = |n: &str| {
            let c = Card { number: Some(SecretText::new(n)), ..Card::default() };
            let v = item_view(ItemId([1; 16]), 1, &item(ItemKind::Card, Some(KindBody::Card(c))));
            serde_json::to_value(&v.body).unwrap()
        };
        assert_eq!(card("4111 1111 1111 1234")["numberLast4"], "1234");
        assert_eq!(card("4111-1111-1111-9876")["numberLast4"], "9876");
        // No digits: nothing to show.
        assert!(card("n/a").get("numberLast4").is_none());
        // Four digits or fewer would be the whole number: left out.
        assert!(card("1234").get("numberLast4").is_none());
        assert!(card("12 3").get("numberLast4").is_none());
        assert_eq!(card("12345")["numberLast4"], "2345");
        // A short or digit-free number still has a (masked) row.
        for n in ["1234", "12 3", "n/a"] {
            assert_eq!(card(n)["hasNumber"], true, "{n}");
        }
        assert_eq!(card("")["hasNumber"], false);
        let empty = item_view(ItemId([1; 16]), 1, &item(ItemKind::Card, Some(KindBody::Card(Card::default()))));
        let json = serde_json::to_value(&empty.body).unwrap();
        assert!(json.get("numberLast4").is_none() && json.get("expiry").is_none());
        assert_eq!((json["hasCvv"].clone(), json["hasPin"].clone()), (false.into(), false.into()));
        assert_eq!(json["hasNumber"], false);
    }

    #[test]
    fn short_card_number_is_masked_but_revealable() {
        let c = Card { number: Some(SecretText::new("1234")), ..Card::default() };
        let card = item(ItemKind::Card, Some(KindBody::Card(c)));
        let v = item_view(ItemId([1; 16]), 1, &card);
        let json = serde_json::to_string(&v).unwrap();
        assert!(json.contains(r#""hasNumber":true"#), "{json}");
        assert!(!json.contains("numberLast4") && !json.contains("1234"), "{json}");
        assert_eq!(resolve_field(&card, &FieldRef::CardNumber).as_deref().map(String::as_str), Some("1234"));
    }

    #[test]
    fn empty_identity_fields_have_no_row() {
        let mut idn = umay_vault::model::Identity::default();
        idn.set(IdentityField::Email, Some(SecretText::new("")));
        idn.set(IdentityField::City, Some(SecretText::new("Ankara")));
        let it = item(ItemKind::Identity, Some(KindBody::Identity(idn)));
        let json = serde_json::to_value(item_view(ItemId([1; 16]), 1, &it).body).unwrap();
        assert_eq!(json["fields"], serde_json::json!([{ "name": "city", "value": "Ankara" }]));
        // Every shown row can be revealed.
        let email = FieldRef::Identity { name: "email".into() };
        assert_eq!(resolve_field(&it, &email), None);
        let city = FieldRef::Identity { name: "city".into() };
        assert_eq!(resolve_field(&it, &city).as_deref().map(String::as_str), Some("Ankara"));
    }

    #[test]
    fn empty_secrets_count_as_unset() {
        let c = Card { cvv: Some(SecretText::new("")), pin: Some(SecretText::new("")), ..Card::default() };
        let v = item_view(ItemId([1; 16]), 1, &item(ItemKind::Card, Some(KindBody::Card(c))));
        let json = serde_json::to_value(&v.body).unwrap();
        assert_eq!((json["hasCvv"].clone(), json["hasPin"].clone()), (false.into(), false.into()));
    }

    #[test]
    fn resolve_field_by_kind() {
        let c = Card {
            number: Some(SecretText::new("4111111111111111")),
            cvv: Some(SecretText::new("123")),
            pin: Some(SecretText::new("")),
            ..Card::default()
        };
        let card = item(ItemKind::Card, Some(KindBody::Card(c)));
        let get = |i: &Item, f: FieldRef| resolve_field(i, &f).map(|v| v.as_str().to_owned());
        assert_eq!(get(&card, FieldRef::CardNumber).as_deref(), Some("4111111111111111"));
        assert_eq!(get(&card, FieldRef::Cvv).as_deref(), Some("123"));
        // Empty counts as missing; another kind's field is missing.
        assert_eq!(get(&card, FieldRef::Pin), None);
        assert_eq!(get(&card, FieldRef::Password), None);
        assert_eq!(get(&card, FieldRef::Custom { index: 0 }), None);
        assert_eq!(get(&card, FieldRef::Totp), None);
        assert_eq!(identity_field("email"), Some(IdentityField::Email));
        assert_eq!(identity_field("notes"), None);
    }
}
