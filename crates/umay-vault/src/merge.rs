//! Item merge, `VAULT_FORMAT.md` §10.2. Merging never drops a revision:
//! concurrent edits keep the loser as a separate conflict copy.

use std::collections::BTreeMap;

use umay_crypto::rng;

use crate::error::VaultError;
use crate::format::RawRecord;
use crate::model::{Item, ItemId, ItemState, MAX_ANCESTORS, SecretText, VaultMeta};
use crate::vault::WriteContext;

/// Suffix added to the title of a conflict copy.
pub const CONFLICT_SUFFIX: &str = " (conflict)";

/// What a merge did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MergeReport {
    /// Items taken unchanged from the other copy (new there, or newer there).
    pub taken_from_other: usize,
    /// Items edited on both sides and merged into a new revision.
    pub merged: usize,
    /// Conflict copies created for losing concurrent edits.
    pub conflict_copies: Vec<ItemId>,
}

/// How two versions of one item relate (§10.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Resolution {
    /// Same revision, or the local one is newer.
    Local,
    /// The remote one is newer.
    Remote,
    /// Concurrent edits. `local_wins` names the side whose content becomes the
    /// merged revision; the other side is kept as a conflict copy unless it is
    /// a tombstone.
    Concurrent {
        /// Whether the local side wins.
        local_wins: bool,
    },
}

/// Decides how two versions of the same item relate.
#[must_use]
pub fn resolve(local: &Item, remote: &Item) -> Resolution {
    if local.rev_id == remote.rev_id || local.ancestors.contains(&remote.rev_id) {
        return Resolution::Local;
    }
    if remote.ancestors.contains(&local.rev_id) {
        return Resolution::Remote;
    }
    let lt = local.state == ItemState::Tombstone;
    let rt = remote.state == ItemState::Tombstone;
    let local_wins = match (lt, rt) {
        // An edit always beats a concurrent delete: data is never dropped.
        (false, true) => true,
        (true, false) => false,
        _ => (local.modified_at, local.rev_id) > (remote.modified_at, remote.rev_id),
    };
    Resolution::Concurrent { local_wins }
}

/// Whether a merge takes the vault meta (name and settings) of the other side
/// (§10.2).
///
/// The side with the greater `(changed_at, changed_by)` stamp wins; a stamped
/// side beats an unstamped one. Equal stamps, or no stamp on either side,
/// fall back to the revision rule: the other side wins only with a strictly
/// higher `vault_revision`. Like items, this trusts device clocks
/// (`THREAT_MODEL.md` §10.7).
#[must_use]
pub(crate) fn take_other_meta(own: &VaultMeta, own_rev: u64, other: &VaultMeta, other_rev: u64) -> bool {
    match (own.changed_at, other.changed_at) {
        (None, None) => other_rev > own_rev,
        (Some(_), None) => false,
        (None, Some(_)) => true,
        (Some(own_at), Some(other_at)) => match (other_at, other.changed_by).cmp(&(own_at, own.changed_by)) {
            core::cmp::Ordering::Greater => true,
            core::cmp::Ordering::Less => false,
            core::cmp::Ordering::Equal => other_rev > own_rev,
        },
    }
}

/// One side's view of an item.
#[derive(Debug, Clone)]
pub(crate) struct Side {
    pub(crate) item: Item,
    pub(crate) rev: u64,
    pub(crate) raw: Option<RawRecord>,
}

fn push_unique(list: &mut Vec<[u8; 16]>, id: [u8; 16]) {
    if !list.contains(&id) {
        list.push(id);
    }
}

pub(crate) fn merge_items(
    mut local: BTreeMap<ItemId, Side>,
    remote: BTreeMap<ItemId, Side>,
    ctx: WriteContext,
) -> Result<(MergeReport, BTreeMap<ItemId, Side>), VaultError> {
    let mut report = MergeReport::default();
    let mut copies: Vec<(ItemId, Side)> = Vec::new();

    for (id, r) in remote {
        let Some(l) = local.get_mut(&id) else {
            local.insert(id, r);
            report.taken_from_other = report.taken_from_other.saturating_add(1);
            continue;
        };
        match resolve(&l.item, &r.item) {
            Resolution::Local => {}
            Resolution::Remote => {
                *l = r;
                report.taken_from_other = report.taken_from_other.saturating_add(1);
            }
            Resolution::Concurrent { local_wins } => {
                let (winner, loser) = if local_wins { (l.clone(), r) } else { (r, l.clone()) };
                let mut merged = winner.item.clone();
                let mut ancestors = Vec::with_capacity(MAX_ANCESTORS);
                push_unique(&mut ancestors, winner.item.rev_id);
                push_unique(&mut ancestors, loser.item.rev_id);
                for a in winner.item.ancestors.iter().chain(&loser.item.ancestors) {
                    push_unique(&mut ancestors, *a);
                }
                ancestors.truncate(MAX_ANCESTORS);
                merged.ancestors = ancestors;
                merged.rev_id = rng::array()?;
                merged.last_device = Some(ctx.device_id);
                let rev = winner.rev.max(loser.rev).checked_add(1).ok_or(VaultError::ItemTooLarge)?;
                *l = Side { item: merged, rev, raw: None };
                report.merged = report.merged.saturating_add(1);

                if loser.item.state != ItemState::Tombstone {
                    let mut copy = loser.item;
                    copy.conflict_of = Some(id);
                    let title = copy.data.title.as_ref().map_or("", |t| t.expose()).trim_start();
                    copy.data.title = Some(SecretText::new(format!("{title}{CONFLICT_SUFFIX}").trim_start()));
                    copy.ancestors = vec![copy.rev_id];
                    copy.rev_id = rng::array()?;
                    copy.last_device = Some(ctx.device_id);
                    copies.push((ItemId(rng::array()?), Side { item: copy, rev: 1, raw: None }));
                }
            }
        }
    }
    for (mut id, side) in copies {
        while local.contains_key(&id) {
            id = ItemId(rng::array()?);
        }
        report.conflict_copies.push(id);
        local.insert(id, side);
    }
    Ok((report, local))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn meta(at: Option<i64>, by: Option<[u8; 16]>) -> VaultMeta {
        VaultMeta { changed_at: at, changed_by: by, ..VaultMeta::default() }
    }

    #[test]
    fn meta_rule_orders_stamps_then_revisions() {
        let none = meta(None, None);
        let a = meta(Some(100), Some([1; 16]));
        let b = meta(Some(100), Some([2; 16]));
        let later = meta(Some(101), Some([0; 16]));
        // Neither stamped: strictly higher revision.
        assert!(take_other_meta(&none, 1, &none, 2));
        assert!(!take_other_meta(&none, 2, &none, 2));
        // Stamped beats unstamped, whatever the revisions.
        assert!(take_other_meta(&none, 9, &a, 1));
        assert!(!take_other_meta(&a, 1, &none, 9));
        // Later time, then greater device id.
        assert!(take_other_meta(&b, 9, &later, 1));
        assert!(take_other_meta(&a, 9, &b, 1));
        assert!(!take_other_meta(&b, 1, &a, 9));
        // Identical stamps: revision rule, so both sides converge.
        assert!(take_other_meta(&a, 1, &a, 2));
        assert!(!take_other_meta(&a, 2, &a, 1));
    }
}
