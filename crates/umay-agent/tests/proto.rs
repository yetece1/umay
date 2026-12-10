//! Protocol types and framing: round trips, limits, and secret hygiene.

#![allow(clippy::unwrap_used, clippy::panic)]

use std::path::PathBuf;

use proptest::prelude::*;
use umay_agent::frame::{self, FrameError};
use umay_agent::proto::{
    AgentStatus, AuditEntry, CopyField, ErrorCode, ExtMatch, ExtOp, MAX_FRAME, MAX_WRITE_OPS, PROTOCOL, PairState,
    PairedInfo, Request, Response, Summary, TriggerState, VaultInfo, WriteOp, WriteResult,
};
use umay_agent::urlmatch::{MAX_PAGE_URL, Strength};
use umay_crypto::{KdfParams, MasterPassword, SecretKey, SlotType};
use umay_vault::cbor::Value;
use umay_vault::local::MAX_EXTENSION_LABEL;
use umay_vault::model::{Item, ItemData, ItemId, ItemKind, ItemState, KindBody, Login, VaultMeta};
use umay_vault::session::Notice;
use umay_vault::{Vault, WriteContext};
use zeroize::Zeroizing;

const VID: [u8; 16] = [7; 16];
const ID: ItemId = ItemId([9; 16]);

fn login(title: &str, password: &str) -> ItemData {
    ItemData {
        title: Some(title.into()),
        body: Some(KindBody::Login(Login {
            username: Some("alice".into()),
            password: Some(password.into()),
            ..Login::default()
        })),
        ..ItemData::default()
    }
}

fn sample_item(password: &str) -> Item {
    let ctx = WriteContext { device_id: [1; 16], now: 100 };
    let pw = MasterPassword::new("correct horse battery staple").unwrap();
    let sk = SecretKey::insecure_from_bytes(&[1; 16]);
    let params = KdfParams::default_for(SlotType::PasswordAndSecretKey);
    let mut v = Vault::create(&pw, &sk, params, VaultMeta::default(), ctx).unwrap();
    let id = v.create_item(ItemKind::Login, login("Bank", password), ctx).unwrap();
    v.get(id).unwrap().clone()
}

fn requests() -> Vec<Request> {
    vec![
        Request::Hello { protocol: PROTOCOL, build: "0.1.0+abc".into() },
        Request::Status,
        Request::Unlock {
            vault_id: VID,
            password: Zeroizing::new("hunter2-secret".into()),
            accept_rollback: true,
            idle_secs: Some(600),
        },
        Request::Unlock {
            vault_id: VID,
            password: Zeroizing::new(String::new()),
            accept_rollback: false,
            idle_secs: None,
        },
        Request::Lock { vault_id: Some(VID) },
        Request::Lock { vault_id: None },
        Request::Stop,
        Request::Info { vault_id: VID },
        Request::List { vault_id: VID, state: ItemState::Trashed, kind: Some(ItemKind::Card) },
        Request::List { vault_id: VID, state: ItemState::Active, kind: None },
        Request::Search { vault_id: VID, query: "bank".to_owned().into() },
        Request::Resolve { vault_id: VID, selector: "abcd".to_owned().into(), include_trash: true },
        Request::GetItem { vault_id: VID, id: ID },
        Request::Write {
            vault_id: VID,
            ops: vec![
                WriteOp::Create { kind: ItemKind::Login, data: login("A", "pw-secret"), skip_duplicate: true },
                WriteOp::Update { id: ID, base_revision: 3, kind: ItemKind::Login, data: login("B", "x") },
                WriteOp::Trash { id: ID },
                WriteOp::Restore { id: ID },
                WriteOp::Delete { id: ID },
            ],
        },
        Request::Audit { vault_id: VID },
        Request::PairRequest { public_key: vec![4; 65], label: "Firefox on laptop".into() },
        Request::PairPoll { public_key: vec![4; 65] },
        Request::PairPending,
        Request::PairConfirm { code: "012345".into(), accept: true },
        Request::PairConfirm { code: "999999".into(), accept: false },
        Request::PairList,
        Request::PairRemove { id: [5; 16] },
        Request::ExtChallenge,
        ext(ExtOp::Matches { url: "https://bank.example/login".into() }),
        ext(ExtOp::Fill { vault_id: VID, item_id: ID, url: "https://bank.example/".into(), allow_http: true }),
        ext(copy(CopyField::Username)),
        ext(copy(CopyField::Password)),
        ext(copy(CopyField::Totp)),
    ]
}

fn copy(field: CopyField) -> ExtOp {
    ExtOp::Copy { vault_id: VID, item_id: ID, url: "https://bank.example/".into(), allow_http: false, field }
}

fn ext(op: ExtOp) -> Request {
    Request::Ext { key_id: [6; 16], origin: "chrome-extension://abcdef".into(), signature: vec![1; 64], op }
}

fn ext_match(title: &str, username: Option<&str>) -> ExtMatch {
    ExtMatch {
        vault_id: VID,
        vault_name: "Personal".into(),
        item_id: ID,
        title: title.to_owned().into(),
        username: username.map(|u| u.to_owned().into()),
        has_totp: true,
        strength: Strength::Host,
        downgrade: false,
    }
}

fn all_notices() -> Vec<Notice> {
    vec![
        Notice::Divergence,
        Notice::InvalidMarkReplaced,
        Notice::MergedConflictCopy { name: "a (conflict).umay".into(), changed: 3, conflicts: 1 },
        Notice::LeftConflictCopy { name: "b".into(), reason: "bad header".into() },
        Notice::MergedConcurrentWrite { items: 7 },
        Notice::MarkNotRecorded { reason: "disk full".into() },
        Notice::MoveFailed { from: PathBuf::from("/v/a"), to: PathBuf::from("/v/conflicts"), reason: "denied".into() },
    ]
}

fn notice_strategy() -> impl Strategy<Value = Notice> {
    prop_oneof![
        Just(Notice::Divergence),
        Just(Notice::InvalidMarkReplaced),
        (".{0,40}", any::<usize>(), any::<usize>()).prop_map(|(name, changed, conflicts)| Notice::MergedConflictCopy {
            name,
            changed,
            conflicts
        }),
        (".{0,40}", ".{0,40}").prop_map(|(name, reason)| Notice::LeftConflictCopy { name, reason }),
        any::<usize>().prop_map(|items| Notice::MergedConcurrentWrite { items }),
        ".{0,40}".prop_map(|reason| Notice::MarkNotRecorded { reason }),
        (".{0,40}", ".{0,40}", ".{0,40}").prop_map(|(f, t, reason)| Notice::MoveFailed {
            from: PathBuf::from(f),
            to: PathBuf::from(t),
            reason
        }),
    ]
}

fn responses() -> Vec<Response> {
    vec![
        Response::Hello { build: "0.1.0+abc".into() },
        Response::Ok,
        Response::Unlocked { notices: all_notices() },
        Response::RollbackSuspected { seen: 9, found: 4, written_by: [3; 16], written_at: -5 },
        Response::Status(AgentStatus {
            unlocked: vec![VID],
            idle_remaining_secs: Some(42),
            triggers: vec![
                ("idle".into(), TriggerState::Active),
                ("screen-lock".into(), TriggerState::Unavailable("no logind session".into())),
            ],
            memory_locked: true,
            rejected_peers: 2,
            build: "b".into(),
            idle_secs: 600,
            idle_override: false,
            pairing_pending: true,
            vault_settings: vec![(VID, Some(120), None)],
        }),
        Response::Info(VaultInfo {
            clipboard_clear_secs: 30,
            latest_change: 1_700_000_000,
            alias: Some("work".into()),
            autolock_setting: Some(120),
            clipboard_setting: Some(45),
        }),
        Response::Info(VaultInfo {
            clipboard_clear_secs: 0,
            latest_change: 0,
            alias: None,
            autolock_setting: None,
            clipboard_setting: None,
        }),
        Response::Summaries(vec![Summary {
            id: ID,
            kind: ItemKind::Login,
            state: ItemState::Active,
            title: "Bank".to_owned().into(),
            subtitle: "alice  https://bank.example".to_owned().into(),
            favourite: true,
        }]),
        Response::Resolved(ID),
        Response::Ambiguous(vec![(ID, "Bank".to_owned().into()), (ItemId([8; 16]), "Bank".to_owned().into())]),
        Response::Item { item: Box::new(sample_item("pw-secret")), revision: 4 },
        Response::Written(WriteResult { ids: vec![ID], skipped_duplicates: 1, notices: vec![Notice::Divergence] }),
        Response::Audit(vec![AuditEntry {
            id: ID,
            title: "Bank".to_owned().into(),
            weak_score: Some(1),
            reused_in: 3,
        }]),
        Response::Error { code: ErrorCode::Conflict, message: "changed meanwhile".into() },
        Response::PairCode { code: "012345".into() },
        Response::PairState(PairState::Pending),
        Response::PairState(PairState::Paired { id: [5; 16] }),
        Response::PairState(PairState::Rejected),
        Response::PairState(PairState::Expired),
        Response::PairPendingInfo(None),
        Response::PairPendingInfo(Some(("012345".into(), "Firefox".into()))),
        Response::PairedList(vec![PairedInfo { id: [5; 16], label: "Firefox".into(), paired_at: 1_700_000_000 }]),
        Response::Challenge { nonce: [2; 32] },
        Response::ExtMatches(vec![ext_match("Bank", Some("alice")), ext_match("Other", None)]),
        Response::Credential {
            username: Some(Zeroizing::new("alice".into())),
            password: Some(Zeroizing::new("pw-secret".into())),
        },
        Response::Credential { username: None, password: None },
        Response::CopyValue { value: Zeroizing::new("123456".into()), clear_secs: 30 },
        Response::Status(AgentStatus {
            unlocked: vec![],
            idle_remaining_secs: None,
            triggers: vec![],
            memory_locked: false,
            rejected_peers: 0,
            build: "b".into(),
            idle_secs: 28_800,
            idle_override: true,
            pairing_pending: false,
            vault_settings: vec![],
        }),
    ]
}

#[test]
fn every_request_round_trips() {
    for r in requests() {
        let back = Request::from_value(r.to_value()).unwrap_or_else(|e| panic!("{r:?}: {e}"));
        assert_eq!(back, r);
    }
}

#[test]
fn every_response_round_trips() {
    for r in responses() {
        let back = Response::from_value(r.to_value()).unwrap_or_else(|e| panic!("{r:?}: {e}"));
        assert_eq!(back, r);
    }
}

#[test]
fn every_error_code_round_trips() {
    for code in ErrorCode::ALL {
        let r = Response::Error { code, message: String::new() };
        assert_eq!(Response::from_value(r.to_value()).unwrap(), r);
    }
}

proptest! {
    #[test]
    fn write_op_round_trip(title in ".{0,40}", password in ".{0,40}", rev in any::<u64>(), skip in any::<bool>(), id in any::<[u8; 16]>()) {
        let r = Request::Write {
            vault_id: VID,
            ops: vec![
                WriteOp::Create { kind: ItemKind::Login, data: login(&title, &password), skip_duplicate: skip },
                WriteOp::Update { id: ItemId(id), base_revision: rev, kind: ItemKind::Login, data: login(&title, &password) },
            ],
        };
        prop_assert_eq!(Request::from_value(r.to_value()).unwrap(), r);
    }

    #[test]
    fn arbitrary_bytes_never_panic(data in proptest::collection::vec(any::<u8>(), 0..512)) {
        let _ = frame::read_request(&mut &data[..]);
        let _ = frame::read_response(&mut &data[..]);
    }
}

#[test]
fn frames_round_trip_through_a_byte_stream() {
    let mut buf = Vec::new();
    for r in requests() {
        frame::write_request(&mut buf, &r).unwrap();
    }
    let mut rd = &buf[..];
    for r in requests() {
        assert_eq!(frame::read_request(&mut rd).unwrap(), r);
    }
    assert!(matches!(frame::read_request(&mut rd), Err(FrameError::Closed)));
}

#[test]
fn oversized_length_rejected_without_allocation() {
    let data = [0xFF, 0xFF, 0xFF, 0xFF];
    assert!(matches!(frame::read_request(&mut &data[..]), Err(FrameError::TooLarge)));
    let just_over = u32::try_from(MAX_FRAME + 1).unwrap().to_be_bytes();
    assert!(matches!(frame::read_request(&mut &just_over[..]), Err(FrameError::TooLarge)));
}

#[test]
fn truncated_frame_is_error() {
    let mut buf = Vec::new();
    frame::write_request(&mut buf, &Request::Status).unwrap();
    for cut in 1..buf.len() {
        assert!(frame::read_request(&mut &buf[..cut]).is_err(), "cut at {cut}");
    }
    let empty_frame = 0u32.to_be_bytes();
    assert!(frame::read_request(&mut &empty_frame[..]).is_err());
}

#[test]
fn unknown_tag_is_malformed() {
    assert!(Request::from_value(Value::Map(vec![(0, Value::uint(999))])).is_err());
    assert!(Response::from_value(Value::Map(vec![(0, Value::uint(999))])).is_err());
    assert!(Request::from_value(Value::Null).is_err());
}

#[test]
fn unknown_keys_are_rejected() {
    let Value::Map(mut m) = Request::Status.to_value() else { panic!() };
    m.push((50, Value::uint(1)));
    assert!(Request::from_value(Value::Map(m)).is_err());
}

#[test]
fn too_many_write_ops_rejected() {
    let op = || WriteOp::Trash { id: ID };
    let ok = Request::Write { vault_id: VID, ops: (0..MAX_WRITE_OPS).map(|_| op()).collect() };
    assert!(Request::from_value(ok.to_value()).is_ok());
    let too_many = Request::Write { vault_id: VID, ops: (0..=MAX_WRITE_OPS).map(|_| op()).collect() };
    assert!(Request::from_value(too_many.to_value()).is_err());
}

fn status_with(unlocked: Vec<[u8; 16]>, vault_settings: Vec<([u8; 16], Option<u64>, Option<u64>)>) -> Response {
    Response::Status(AgentStatus {
        unlocked,
        idle_remaining_secs: Some(1),
        triggers: vec![],
        memory_locked: true,
        rejected_peers: 0,
        build: "b".into(),
        idle_secs: 600,
        idle_override: false,
        pairing_pending: false,
        vault_settings,
    })
}

#[test]
fn status_vault_settings_are_bounded_by_the_unlocked_vaults() {
    let other = [8; 16];
    let ok = status_with(vec![VID, other], vec![(VID, None, Some(45)), (other, Some(60), None)]);
    assert_eq!(Response::from_value(ok.to_value()).unwrap(), ok);
    for bad in [
        // A vault that is not unlocked.
        status_with(vec![VID], vec![(other, None, None)]),
        // The same vault twice (also more entries than unlocked vaults).
        status_with(vec![VID], vec![(VID, None, None), (VID, Some(60), None)]),
        status_with(vec![VID, other], vec![(VID, None, None), (VID, Some(60), None)]),
        status_with(vec![], vec![(VID, None, None)]),
    ] {
        assert!(Response::from_value(bad.to_value()).is_err(), "{bad:?}");
    }
}

/// A decoded CBOR map.
type Entry = Vec<(umay_vault::cbor::Key, Value)>;

#[test]
fn status_vault_settings_entry_is_strict() {
    let edit = |f: &dyn Fn(&mut Entry)| {
        let Value::Map(mut top) = status_with(vec![VID], vec![(VID, Some(60), Some(5))]).to_value() else { panic!() };
        for (k, v) in &mut top {
            let Value::Map(status) = v else { continue };
            assert_eq!(*k, 1);
            for (k, v) in status {
                if *k == 8
                    && let Value::Array(entries) = v
                    && let Some(Value::Map(entry)) = entries.first_mut()
                {
                    f(entry);
                }
            }
        }
        Response::from_value(Value::Map(top))
    };
    assert!(edit(&|_| {}).is_ok());
    assert!(edit(&|e| e.push((3, Value::uint(1)))).is_err(), "unknown key");
    assert!(edit(&|e| e.retain(|(k, _)| *k != 0)).is_err(), "missing id");
    assert!(edit(&|e| e[1].1 = Value::text("60")).is_err(), "wrong type");
    assert!(edit(&|e| e[0].1 = Value::bytes(&[7; 15])).is_err(), "short id");
}

#[test]
fn wrong_sized_ids_are_rejected() {
    let Value::Map(mut m) = (Request::Info { vault_id: VID }).to_value() else { panic!() };
    for (k, v) in &mut m {
        if *k == 1 {
            *v = Value::bytes(&[1; 15]);
        }
    }
    assert!(Request::from_value(Value::Map(m)).is_err());
}

#[test]
fn debug_hides_secrets() {
    let rendered: Vec<String> =
        requests().iter().map(|r| format!("{r:?}")).chain(responses().iter().map(|r| format!("{r:?}"))).collect();
    for r in &rendered {
        for needle in ["hunter2-secret", "pw-secret", "alice", "bank.example"] {
            assert!(!r.contains(needle), "{r} contains {needle}");
        }
    }
    let e = frame::read_request(&mut &[0, 0, 0, 3, 0x63, b'p', b'w'][..]).unwrap_err();
    assert!(!format!("{e} {e:?}").contains("pw"));
}

#[test]
fn record_debug_hides_titles_and_usernames() {
    let Response::Summaries(s) = &responses()[7] else { panic!() };
    let Response::Audit(a) = &responses()[12] else { panic!() };
    let Response::Info(i) = &responses()[5] else { panic!() };
    for r in [format!("{s:?}"), format!("{a:?}"), format!("{i:?}")] {
        for needle in ["Bank", "alice", "bank.example", "work"] {
            assert!(!r.contains(needle), "{r} contains {needle}");
        }
    }
}

#[test]
fn notice_round_trip_every_variant() {
    for n in all_notices() {
        let r = Response::Unlocked { notices: vec![n.clone()] };
        assert_eq!(Response::from_value(r.to_value()).unwrap(), r, "{n:?}");
    }
}

#[test]
fn notice_unknown_tag_is_rejected() {
    let bad = Value::Map(vec![(0, Value::uint(99))]);
    let v = Value::Map(vec![(0, Value::uint(3)), (1, Value::Array(vec![bad]))]);
    assert!(Response::from_value(v).is_err());
}

#[test]
fn notice_unknown_key_is_rejected() {
    let bad = Value::Map(vec![(0, Value::uint(1)), (9, Value::uint(1))]);
    let v = Value::Map(vec![(0, Value::uint(3)), (1, Value::Array(vec![bad]))]);
    assert!(Response::from_value(v).is_err());
}

#[test]
fn oversized_notice_text_is_rejected() {
    let bad = Value::Map(vec![(0, Value::uint(6)), (1, Value::text(&"x".repeat(4097)))]);
    let v = Value::Map(vec![(0, Value::uint(3)), (1, Value::Array(vec![bad]))]);
    assert!(Response::from_value(v).is_err());
    let ok = Response::Unlocked { notices: vec![Notice::MarkNotRecorded { reason: "x".repeat(4096) }] };
    assert_eq!(Response::from_value(ok.to_value()).unwrap(), ok);
}

#[test]
fn too_many_notices_rejected_on_decode() {
    let one = Value::Map(vec![(0, Value::uint(1))]);
    let v = Value::Map(vec![(0, Value::uint(3)), (1, Value::Array(vec![one; 65]))]);
    assert!(Response::from_value(v).is_err());
}

fn flood() -> Vec<Notice> {
    // 3-byte chars: 4096 is not a multiple of 3, so the cut must back off to a boundary.
    let long = "\u{20ac}".repeat(3334);
    let mut v = vec![
        Notice::MergedConflictCopy { name: long.clone(), changed: 1, conflicts: 2 },
        Notice::LeftConflictCopy { name: long.clone(), reason: long.clone() },
        Notice::MoveFailed { from: PathBuf::from(&long), to: PathBuf::from(&long), reason: long.clone() },
        Notice::MarkNotRecorded { reason: long },
    ];
    v.extend(std::iter::repeat_n(Notice::Divergence, 96));
    v
}

fn check_capped(sent: &[Notice], got: &[Notice]) {
    assert_eq!(got.len(), 64);
    assert_eq!(&got[4..], &sent[4..64]);
    let Notice::LeftConflictCopy { name, reason } = &got[1] else { panic!() };
    assert_eq!(name.len(), 4095);
    assert_eq!(reason.len(), 4095);
    assert!(sent[1].to_string().len() > got[1].to_string().len());
    let Notice::MoveFailed { from, to, .. } = &got[2] else { panic!() };
    assert_eq!(from.to_string_lossy().len(), 4095);
    assert_eq!(to.to_string_lossy().len(), 4095);
}

#[test]
fn unlocked_with_flood_is_capped_on_encode() {
    let sent = flood();
    assert_eq!(sent.len(), 100);
    let Response::Unlocked { notices } =
        Response::from_value(Response::Unlocked { notices: sent.clone() }.to_value()).unwrap()
    else {
        panic!()
    };
    check_capped(&sent, &notices);
}

#[test]
fn written_with_flood_is_capped_on_encode() {
    let sent = flood();
    let r = Response::Written(WriteResult { ids: vec![ID], skipped_duplicates: 0, notices: sent.clone() });
    let Response::Written(w) = Response::from_value(r.to_value()).unwrap() else { panic!() };
    assert_eq!(w.ids, vec![ID]);
    check_capped(&sent, &w.notices);
}

#[test]
fn notices_at_limit_round_trip() {
    let at_limit = Response::Unlocked { notices: vec![Notice::Divergence; 64] };
    assert_eq!(Response::from_value(at_limit.to_value()).unwrap(), at_limit);
}

proptest! {
    #[test]
    fn notices_round_trip(notices in proptest::collection::vec(notice_strategy(), 0..8)) {
        let r = Response::Written(WriteResult { ids: vec![], skipped_duplicates: 0, notices });
        prop_assert_eq!(Response::from_value(r.to_value()).unwrap(), r);
    }
}

fn decode_err(r: &Request) {
    assert!(Request::from_value(r.to_value()).is_err(), "{r:?}");
}

#[test]
fn ext_limits() {
    let ok = |label: &str| Request::PairRequest { public_key: vec![4; 65], label: label.into() };
    assert!(Request::from_value(ok(&"a".repeat(MAX_EXTENSION_LABEL)).to_value()).is_ok());
    decode_err(&ok(&"a".repeat(MAX_EXTENSION_LABEL + 1)));
    decode_err(&ok(""));
    decode_err(&ok("two\nlines"));
    decode_err(&ok("tab\there"));
    for bad in ["a\u{202E}b", "a\u{200B}b", "\u{FEFF}a", "a\u{00AD}b", "a\u{2067}b", "a\u{E0041}", "a\u{0890}b"] {
        decode_err(&ok(bad));
    }
    assert!(Request::from_value(ok("Firefox \u{2013} \u{c7}al\u{131}\u{15f}ma").to_value()).is_ok());
    decode_err(&Request::PairRequest { public_key: vec![4; 64], label: "x".into() });
    decode_err(&Request::PairRequest { public_key: vec![4; 66], label: "x".into() });
    decode_err(&Request::PairPoll { public_key: vec![4; 64] });

    let ext_with = |origin: String, sig: Vec<u8>, url: String| Request::Ext {
        key_id: [6; 16],
        origin,
        signature: sig,
        op: ExtOp::Matches { url },
    };
    let origin = "o".repeat(128);
    assert!(Request::from_value(ext_with(origin.clone(), vec![1; 64], "https://a.example/".into()).to_value()).is_ok());
    decode_err(&ext_with("o".repeat(129), vec![1; 64], "https://a.example/".into()));
    decode_err(&ext_with(origin.clone(), vec![1; 63], "https://a.example/".into()));
    decode_err(&ext_with(origin.clone(), vec![1; 65], "https://a.example/".into()));
    decode_err(&ext_with(origin.clone(), vec![1; 64], "u".repeat(MAX_PAGE_URL + 1)));
    assert!(Request::from_value(ext_with(origin, vec![1; 64], "u".repeat(MAX_PAGE_URL)).to_value()).is_ok());
    decode_err(&ext(ExtOp::Fill { vault_id: VID, item_id: ID, url: "u".repeat(MAX_PAGE_URL + 1), allow_http: false }));

    // Short ids, nonces and half-present pending info.
    let raw = |tag: u64, key: i128, v: Value| Value::Map(vec![(0, Value::uint(tag)), (key, v)]);
    assert!(Request::from_value(raw(18, 1, Value::bytes(&[1; 16]))).is_ok());
    assert!(Request::from_value(raw(18, 1, Value::bytes(&[1; 15]))).is_err());
    assert!(Response::from_value(raw(18, 1, Value::bytes(&[1; 32]))).is_ok());
    assert!(Response::from_value(raw(18, 1, Value::bytes(&[1; 31]))).is_err());
    assert!(Response::from_value(raw(16, 1, Value::text("012345"))).is_err());
    assert!(Response::from_value(raw(16, 2, Value::text("x"))).is_err());
    let paired = |n: usize| {
        Response::PairedList(
            (0..n)
                .map(|i| PairedInfo { id: [u8::try_from(i).unwrap(); 16], label: "x".into(), paired_at: 0 })
                .collect(),
        )
        .to_value()
    };
    assert!(Response::from_value(paired(32)).is_ok());
    assert!(Response::from_value(paired(33)).is_err());

    for bad in ["12345", "1234567", "12345a", "١٢٣٤٥٦", ""] {
        decode_err(&Request::PairConfirm { code: bad.into(), accept: true });
    }

    // The encoder caps at 50, so build the oversized reply by hand.
    let many = |n: usize| {
        let Value::Map(mut m) = Response::ExtMatches(vec![ext_match("t", None)]).to_value() else { panic!() };
        for (k, v) in &mut m {
            if *k == 1
                && let Value::Array(a) = v
            {
                let one = a[0].clone();
                *a = vec![one; n];
            }
        }
        Value::Map(m)
    };
    assert!(Response::from_value(many(50)).is_ok());
    assert!(Response::from_value(many(51)).is_err());
}

#[test]
fn ext_decode_is_strict() {
    // Unknown op tag, unknown copy field, missing op.
    let Value::Map(mut m) = ext(copy(CopyField::Password)).to_value() else { panic!() };
    let with_op = |f: &dyn Fn(&mut Entry)| {
        let mut m2 = m.clone();
        for (k, v) in &mut m2 {
            if *k == 4
                && let Value::Map(op) = v
            {
                f(op);
            }
        }
        assert!(Request::from_value(Value::Map(m2)).is_err());
    };
    let set = |op: &mut Entry, key: i128, val: u64| {
        for (k, v) in op {
            if *k == key {
                *v = Value::uint(val);
            }
        }
    };
    with_op(&|op| set(op, 0, 99));
    with_op(&|op| set(op, 5, 9));
    with_op(&|op| op.push((77, Value::uint(1))));
    m.retain(|(k, _)| *k != 4);
    assert!(Request::from_value(Value::Map(m)).is_err());
}

#[test]
fn ext_debug_redacts() {
    let secrets = ["s3cret-user", "s3cret-pw", "s3cret-title", "s3cret.example", "654321"];
    let rendered = [
        format!(
            "{:?}",
            Response::Credential {
                username: Some(Zeroizing::new("s3cret-user".into())),
                password: Some(Zeroizing::new("s3cret-pw".into())),
            }
        ),
        format!("{:?}", Response::CopyValue { value: Zeroizing::new("s3cret-pw".into()), clear_secs: 30 }),
        format!("{:?}", ext_match("s3cret-title", Some("s3cret-user"))),
        format!("{:?}", Response::ExtMatches(vec![ext_match("s3cret-title", Some("s3cret-user"))])),
        format!(
            "{:?}",
            ext(ExtOp::Fill { vault_id: VID, item_id: ID, url: "https://s3cret.example/".into(), allow_http: false })
        ),
        format!("{:?}", ext(ExtOp::Matches { url: "https://s3cret.example/".into() })),
        format!(
            "{:?}",
            ext(ExtOp::Copy {
                vault_id: VID,
                item_id: ID,
                url: "https://s3cret.example/".into(),
                allow_http: false,
                field: CopyField::Totp
            })
        ),
        format!("{:?}", Response::PairCode { code: "654321".into() }),
        format!("{:?}", Request::PairConfirm { code: "654321".into(), accept: true }),
        format!("{:?}", Response::PairPendingInfo(Some(("654321".into(), "x".into())))),
    ];
    for r in &rendered {
        for s in secrets {
            assert!(!r.contains(s), "{r} leaks {s}");
        }
    }
}

type Pick<T> = fn(&T) -> bool;

fn seed_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/seeds/agent")
}

/// Regenerates the tracked fuzz seeds: one framed message per file.
#[test]
#[ignore = "writes fuzz/seeds/agent; run on purpose"]
fn write_agent_fuzz_seeds() {
    let dir = seed_dir();
    std::fs::create_dir_all(&dir).unwrap();
    let reqs: Vec<(&str, Pick<Request>)> = vec![
        ("hello", |r| matches!(r, Request::Hello { .. })),
        ("status", |r| matches!(r, Request::Status)),
        ("unlock", |r| matches!(r, Request::Unlock { idle_secs: Some(_), .. })),
        ("lock", |r| matches!(r, Request::Lock { vault_id: Some(_) })),
        ("list", |r| matches!(r, Request::List { kind: Some(_), .. })),
        ("search", |r| matches!(r, Request::Search { .. })),
        ("write", |r| matches!(r, Request::Write { .. })),
        ("ext", |r| matches!(r, Request::Ext { op: ExtOp::Fill { .. }, .. })),
    ];
    let all = requests();
    for (name, pick) in reqs {
        let r = all.iter().find(|r| pick(r)).unwrap_or_else(|| panic!("no request for {name}"));
        let mut buf = Vec::new();
        frame::write_request(&mut buf, r).unwrap();
        std::fs::write(dir.join(format!("req-{name}.bin")), buf).unwrap();
    }
    let resps: Vec<(&str, Pick<Response>)> = vec![
        ("hello", |r| matches!(r, Response::Hello { .. })),
        ("ok", |r| matches!(r, Response::Ok)),
        ("unlocked", |r| matches!(r, Response::Unlocked { .. })),
        ("error", |r| matches!(r, Response::Error { .. })),
        ("summaries", |r| matches!(r, Response::Summaries(_))),
    ];
    let all = responses();
    for (name, pick) in resps {
        let r = all.iter().find(|r| pick(r)).unwrap_or_else(|| panic!("no response for {name}"));
        let mut buf = Vec::new();
        frame::write_response(&mut buf, r).unwrap();
        std::fs::write(dir.join(format!("resp-{name}.bin")), buf).unwrap();
    }
}

#[test]
fn agent_fuzz_seeds_decode() {
    let mut n = 0;
    for entry in std::fs::read_dir(seed_dir()).expect("fuzz/seeds/agent exists") {
        let bytes = std::fs::read(entry.unwrap().path()).unwrap();
        let ok = frame::read_request(&mut &bytes[..]).is_ok() || frame::read_response(&mut &bytes[..]).is_ok();
        assert!(ok, "seed does not decode");
        n += 1;
    }
    assert!(n >= 8, "expected at least 8 seeds, found {n}");
}
