//! G14: merging never silently drops a revision, under random concurrent edits.

// Test helpers may panic on setup failure; that is a test failure, not a bug.
#![allow(clippy::unwrap_used, clippy::panic, clippy::many_single_char_names)]

use proptest::prelude::*;
use umay_crypto::{KdfParams, MasterPassword, SecretKey, SlotType};
use umay_vault::model::{Extra, ItemData, ItemId, ItemKind, ItemState, KindBody, Note, VaultMeta};
use umay_vault::{Unlock, Vault, WriteContext};

#[derive(Debug, Clone)]
enum Op {
    Edit(usize, u8),
    Trash(usize),
    Delete(usize),
    Create(u8),
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        4 => (0usize..4, any::<u8>()).prop_map(|(i, t)| Op::Edit(i, t)),
        1 => (0usize..4).prop_map(Op::Trash),
        1 => (0usize..4).prop_map(Op::Delete),
        1 => any::<u8>().prop_map(Op::Create),
    ]
}

fn note(text: &str) -> ItemData {
    ItemData {
        title: Some(text.into()),
        body: Some(KindBody::Note(Note { body: text.into(), extra: Extra::new() })),
        ..ItemData::default()
    }
}

fn apply(v: &mut Vault, base_ids: &[ItemId], ops: &[Op], device: u8, t0: i64) {
    let mut now = t0;
    for op in ops {
        now += 1;
        let ctx = WriteContext { device_id: [device; 16], now };
        // Errors (editing a tombstone) are expected and ignored.
        let _ = match *op {
            Op::Edit(i, t) => v.update_item(base_ids[i], note(&format!("d{device}-{t}-{now}")), ctx),
            Op::Trash(i) => v.trash_item(base_ids[i], ctx),
            Op::Delete(i) => v.delete_item(base_ids[i], ctx),
            Op::Create(t) => v.create_item(ItemKind::Note, note(&format!("new{device}-{t}")), ctx).map(|_| ()),
        };
    }
}

fn open(bytes: &[u8]) -> Vault {
    let keys = [SecretKey::insecure_from_bytes(&[1; 16])];
    let password = MasterPassword::new("pw").unwrap();
    Vault::open(bytes, Unlock::Vault { password: &password, secret_keys: &keys }).unwrap()
}

/// Is `rev_id` of item `id` accounted for in `merged`?
fn accounted(merged: &Vault, id: ItemId, rev_id: [u8; 16]) -> bool {
    merged.items().any(|(mid, item)| {
        (mid == id || item.conflict_of == Some(id)) && (item.rev_id == rev_id || item.ancestors.contains(&rev_id))
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn no_revision_lost(left_ops in proptest::collection::vec(op(), 0..12),
                        right_ops in proptest::collection::vec(op(), 0..12),
                        right_first in any::<bool>()) {
        let ctx = WriteContext { device_id: [0; 16], now: 1 };
        let mut base = Vault::create(
            &MasterPassword::new("pw").unwrap(),
            &SecretKey::insecure_from_bytes(&[1; 16]),
            KdfParams::default_for(SlotType::PasswordAndSecretKey),
            VaultMeta::default(),
            ctx,
        ).unwrap();
        let ids: Vec<ItemId> = (0..4).map(|i| base.create_item(ItemKind::Note, note(&format!("base{i}")), ctx).unwrap()).collect();
        let bytes = base.seal(ctx, None).unwrap().bytes;

        let mut left = open(&bytes);
        let mut right = open(&bytes);
        // Clocks are deliberately interleaved so either side can win ties.
        apply(&mut left, &ids, &left_ops, 1, if right_first { 1000 } else { 100 });
        apply(&mut right, &ids, &right_ops, 2, if right_first { 100 } else { 1000 });

        let right_bytes = right.seal(WriteContext { device_id: [2; 16], now: 5000 }, None).unwrap().bytes;
        let left_heads: Vec<(ItemId, [u8; 16], ItemState, ItemData)> =
            left.items().map(|(id, i)| (id, i.rev_id, i.state, i.data.clone())).collect();
        let right_heads: Vec<(ItemId, [u8; 16], ItemState, ItemData)> =
            right.items().map(|(id, i)| (id, i.rev_id, i.state, i.data.clone())).collect();

        left.merge_file(&right_bytes, WriteContext { device_id: [1; 16], now: 6000 }).unwrap();

        for (id, rev_id, state, data) in left_heads.iter().chain(&right_heads) {
            prop_assert!(accounted(&left, *id, *rev_id), "head of {id:?} lost");
            // Non-deleted content survives: either as the item or as a conflict copy.
            if *state != ItemState::Tombstone {
                let superseded = left.get(*id).is_some_and(|m| m.ancestors.contains(rev_id) && m.rev_id != *rev_id)
                    && left_heads.iter().chain(&right_heads).filter(|h| h.0 == *id).count() == 1;
                let present = left.items().any(|(mid, item)| {
                    (mid == *id && item.data == *data)
                        || (item.conflict_of == Some(*id) && item.data.body == data.body)
                });
                prop_assert!(present || superseded || left.get(*id).is_some_and(|m| m.ancestors.contains(rev_id)),
                    "content of {id:?} lost");
            }
        }
        // The merged vault seals and reopens.
        let merged_bytes = left.seal(WriteContext { device_id: [1; 16], now: 7000 }, None).unwrap().bytes;
        let reopened = open(&merged_bytes);
        prop_assert_eq!(reopened.items().count(), left.items().count());
        // Merging is idempotent: merging the result back into right adds no conflict copies.
        let mut right2 = open(&right_bytes);
        let r = right2.merge_file(&merged_bytes, WriteContext { device_id: [2; 16], now: 8000 }).unwrap();
        prop_assert!(r.conflict_copies.is_empty());
    }
}
