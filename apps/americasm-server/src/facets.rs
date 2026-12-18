//! Server side of the sync registry (`V4_FACETS`): per-sender rate, per-key order, the stored
//! value for late viewers and the relay sequence. Authority and recipients live in `server.rs`.

use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, Instant};

use americasm_proto::PlayerId;
use americasm_proto::facet::{FacetDelta, FacetId, FacetSpec, FacetTarget};

use crate::security::TokenBucket;

#[derive(Clone, Debug)]
struct Stored {
    sender: PlayerId,
    sender_seq: u32,
    seq: u32,
    epoch: u32,
    bytes: Vec<u8>,
    at: Instant,
}

/// Why a delta was not stored.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FacetDrop {
    /// Over the facet's byte budget for this sender.
    Rate,
    /// Same sender sent a newer change for this key already.
    Stale,
    /// Nothing changed.
    Same,
}

#[derive(Default)]
pub struct FacetStore {
    values: HashMap<(FacetTarget, FacetId), BTreeMap<u16, Stored>>,
    buckets: HashMap<(PlayerId, FacetId), TokenBucket>,
    next_seq: u32,
}

impl FacetStore {
    /// Stores one checked, authorised delta. Returns it with the server sequence to relay.
    pub fn apply(
        &mut self,
        spec: &FacetSpec,
        sender: PlayerId,
        mut d: FacetDelta,
        now: Instant,
    ) -> Result<FacetDelta, FacetDrop> {
        let budget = f64::from(spec.budget_bps);
        let bucket = self
            .buckets
            .entry((sender, d.facet))
            .or_insert_with(|| TokenBucket::new(budget * 2.0, budget, now));
        if !bucket.allow(d.wire_len() as f64, now) {
            return Err(FacetDrop::Rate);
        }
        let subs = self.values.entry((d.target, d.facet)).or_default();
        if let Some(old) = subs.get(&d.sub) {
            if old.sender == sender && d.seq <= old.sender_seq {
                return Err(FacetDrop::Stale);
            }
            if old.bytes == d.payload {
                return Err(FacetDrop::Same);
            }
        } else if d.payload.is_empty() {
            return Err(FacetDrop::Same);
        }
        self.next_seq = self.next_seq.wrapping_add(1);
        let sender_seq = d.seq;
        d.seq = self.next_seq;
        if d.payload.is_empty() {
            subs.remove(&d.sub);
            if subs.is_empty() {
                self.values.remove(&(d.target, d.facet));
            }
        } else {
            subs.insert(
                d.sub,
                Stored {
                    sender,
                    sender_seq,
                    seq: d.seq,
                    epoch: d.epoch,
                    bytes: d.payload.clone(),
                    at: now,
                },
            );
        }
        Ok(d)
    }

    /// Every stored change for `target`, for a player who just started seeing it.
    pub fn replay(&self, target: FacetTarget) -> Vec<FacetDelta> {
        self.replay_where(|t| t == target)
    }

    /// Every stored change, for a player who just entered this store's routing bucket.
    pub fn replay_all(&self) -> Vec<FacetDelta> {
        self.replay_where(|_| true)
    }

    /// How many targets have a stored value.
    pub fn len(&self) -> usize {
        self.values.len()
    }

    pub fn is_empty(&self) -> bool {
        self.values.is_empty()
    }

    /// Whether `target` has a stored value of `facet`.
    pub fn contains(&self, target: FacetTarget, facet: FacetId) -> bool {
        self.values.contains_key(&(target, facet))
    }

    fn replay_where(&self, keep: impl Fn(FacetTarget) -> bool) -> Vec<FacetDelta> {
        self.values
            .iter()
            .filter(|((t, _), _)| keep(*t))
            .flat_map(|((t, facet), subs)| {
                subs.iter().map(|(sub, v)| FacetDelta {
                    target: *t,
                    facet: *facet,
                    sub: *sub,
                    epoch: v.epoch,
                    seq: v.seq,
                    payload: v.bytes.clone(),
                })
            })
            .collect()
    }

    /// Forgets values older than `ttl`. Players who already have them keep them; later viewers
    /// do not get them, and a new change of the same key is stored again.
    pub fn expire(&mut self, now: Instant, ttl: Duration) {
        self.values.retain(|_, subs| {
            subs.retain(|_, v| now.saturating_duration_since(v.at) < ttl);
            !subs.is_empty()
        });
    }

    /// Forgets everything about a target that no longer exists.
    pub fn drop_target(&mut self, target: FacetTarget) {
        self.values.retain(|(t, _), _| *t != target);
    }

    /// Forgets a sender's rate state when it leaves.
    pub fn forget_sender(&mut self, sender: PlayerId) {
        self.buckets.retain(|(p, _), _| *p != sender);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use americasm_proto::NetEntityId;
    use americasm_proto::facet::{FACET_VEH_DEFORM, spec};

    fn delta(seq: u32, payload: Vec<u8>) -> FacetDelta {
        FacetDelta {
            target: FacetTarget::Entity(NetEntityId(7)),
            facet: FACET_VEH_DEFORM,
            sub: 0,
            epoch: 1,
            seq,
            payload,
        }
    }

    #[test]
    fn orders_per_sender_dedupes_and_resets() {
        let spec = spec(FACET_VEH_DEFORM).unwrap();
        let now = Instant::now();
        let mut store = FacetStore::default();
        let a = PlayerId(1);
        let b = PlayerId(2);
        let first = store.apply(spec, a, delta(5, vec![1, 2]), now).unwrap();
        assert_eq!(first.seq, 1);
        assert_eq!(store.apply(spec, a, delta(4, vec![3]), now), Err(FacetDrop::Stale));
        assert_eq!(store.apply(spec, a, delta(6, vec![1, 2]), now), Err(FacetDrop::Same));
        // Another driver has its own sequence.
        assert_eq!(store.apply(spec, b, delta(1, vec![9]), now).unwrap().seq, 2);
        assert_eq!(store.replay(FacetTarget::Entity(NetEntityId(7))).len(), 1);
        assert!(store.apply(spec, b, delta(2, Vec::new()), now).is_ok());
        assert!(store.replay(FacetTarget::Entity(NetEntityId(7))).is_empty());
        assert_eq!(store.apply(spec, b, delta(3, Vec::new()), now), Err(FacetDrop::Same));
    }

    #[test]
    fn expire_forgets_old_values_only() {
        let spec = spec(FACET_VEH_DEFORM).unwrap();
        let t0 = Instant::now();
        let mut store = FacetStore::default();
        store.apply(spec, PlayerId(1), delta(1, vec![1]), t0).unwrap();
        let ttl = Duration::from_secs(60);
        store.expire(t0 + Duration::from_secs(59), ttl);
        assert_eq!(store.len(), 1);
        store.expire(t0 + ttl, ttl);
        assert!(store.is_empty());
        // The same value is new again.
        assert!(store.apply(spec, PlayerId(1), delta(2, vec![1]), t0 + ttl).is_ok());
    }

    #[test]
    fn rate_limits_per_sender_and_facet() {
        let spec = spec(FACET_VEH_DEFORM).unwrap();
        let now = Instant::now();
        let mut store = FacetStore::default();
        let mut dropped = false;
        for seq in 1..200u32 {
            let payload = vec![(seq % 250) as u8 + 1; 380];
            if store.apply(spec, PlayerId(1), delta(seq, payload), now) == Err(FacetDrop::Rate) {
                dropped = true;
                break;
            }
        }
        assert!(dropped);
        // Another sender still has its own budget.
        assert!(store.apply(spec, PlayerId(2), delta(1, vec![1; 380]), now).is_ok());
    }
}
