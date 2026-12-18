use americasm_proto::combat_sync::Vitals;
use americasm_proto::{BagTarget, BagValue, PlayerId, StateBagStore};
use std::time::Duration;

fn reconcile(
    bags: &StateBagStore,
    player: PlayerId,
    blocked: bool,
    last: &mut Option<f32>,
    write: impl FnOnce(f32) -> bool,
) {
    let hp = match bags.get(BagTarget::Player(player), "ped:health") {
        Some(BagValue::Float(hp)) if !blocked && (1.0..=200.0).contains(hp) => *hp as f32,
        _ => {
            *last = None;
            return;
        }
    };
    if *last != Some(hp) && write(hp) {
        *last = Some(hp);
    }
}

/// # Safety
/// The script tick must supply a validated live remote avatar. Reset the cache on replacement.
pub unsafe fn apply(
    base: usize,
    cv: &crate::discovery::ResolvedCombatVehicleSync,
    ped: usize,
    bags: &StateBagStore,
    player: PlayerId,
    blocked: bool,
    last: &mut Option<f32>,
) {
    reconcile(bags, player, blocked, last, |hp| {
        // SAFETY: the caller checked this frame's avatar. Death and revival stay in world_sync.
        unsafe { crate::world_sync::engine_set_ped_health(base, cv, ped, hp, false) }
    });
}

#[test]
fn player_vitals_retry_failed_writes_without_reviving_dead_copies() {
    let mut bags = StateBagStore::new();
    let player = PlayerId(4);
    let mut last = None;
    let target = BagTarget::Player(player);
    bags.apply_authoritative(target, "ped:health", BagValue::Float(62.), true);
    reconcile(&bags, player, false, &mut last, |_| false);
    assert_eq!(last, None);
    reconcile(&bags, player, false, &mut last, |hp| hp == 62.);
    assert_eq!(last, Some(62.));
    reconcile(&bags, player, false, &mut last, |_| panic!());
    reconcile(&bags, player, true, &mut last, |_| panic!());
    assert_eq!(last, None);
    for invalid in [0., f64::NAN, 201.] {
        bags.apply_authoritative(target, "ped:health", BagValue::Float(invalid), true);
        reconcile(&bags, player, false, &mut last, |_| panic!());
    }
}

pub(crate) fn due(since: Duration, previous: Vitals, current: Vitals) -> bool {
    let armor_changed = match (previous.armor, current.armor) {
        (Some(a), Some(b)) => (a - b).abs() >= 1.0,
        (a, b) => a != b,
    };
    (since >= Duration::from_millis(250)
        && (armor_changed || (current.health - previous.health).abs() >= 1.0))
        || since >= Duration::from_secs(5)
}

#[test]
fn player_vitals_armor_changes_follow_the_health_budget() {
    let before = Vitals { health: 75., armor: Some(50.) };
    for armor in [Some(49.), None] {
        let after = Vitals { armor, ..before };
        assert!(!due(Duration::from_millis(249), before, after));
        assert!(due(Duration::from_millis(250), before, after));
    }
    assert!(!due(Duration::from_secs(4), before, before));
    assert!(due(Duration::from_secs(5), before, before));
}
