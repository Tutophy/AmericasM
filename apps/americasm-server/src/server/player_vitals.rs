use super::*;

impl Server {
    pub(super) fn tick_player_vitals(&mut self, now: Instant) {
        if self.next_player_vitals.is_some_and(|next| now < next) {
            return;
        }
        self.next_player_vitals = Some(now + Duration::from_millis(200));
        for client in self.clients.values_mut() {
            // Health also changes through server damage, heals and respawns.
            let hp = self.lag_comp.health(client.player_id);
            if hp <= 0.0 {
                client.reported_armor = None;
            }
            publish(
                &mut self.state_bags,
                &mut self.pending_state_bag_deltas,
                client.player_id,
                hp,
                client.reported_armor,
            );
        }
    }
}

fn publish(
    bags: &mut StateBagStore,
    pending: &mut BTreeMap<(BagTarget, String), StateBagDelta>,
    player: PlayerId,
    health: f32,
    armor: Option<f32>,
) {
    let target = BagTarget::Player(player);
    // Keep these display values separate from the player:health anticheat input.
    for (key, value) in [
        ("ped:health", Some(health)),
        ("ped:armor", armor),
    ] {
        let value = value.map_or(BagValue::Null, |v| BagValue::Float(f64::from(v)));
        if let Some(delta) = bags.apply_authoritative_if_changed(target, key, value, true) {
            pending.insert((target, delta.key.clone()), delta);
        }
    }
}

#[test]
fn player_vitals_publish_only_changes_and_clear_removed_armor() {
    let player = PlayerId(7);
    let target = BagTarget::Player(player);
    let mut bags = StateBagStore::new();
    let mut pending = BTreeMap::new();
    publish(&mut bags, &mut pending, player, 73., Some(20.));
    assert_eq!(bags.get(target, "ped:health"), Some(&BagValue::Float(73.)));
    assert_eq!(bags.get(target, "ped:armor"), Some(&BagValue::Float(20.)));
    assert_eq!(pending.len(), 2);
    assert!(pending.values().all(|d| d.replicated && d.target == target));
    assert!(!is_client_writable_player_bag_key("ped:health"));
    assert!(!is_client_writable_player_bag_key("ped:armor"));
    pending.clear();
    publish(&mut bags, &mut pending, player, 73., Some(20.));
    assert!(pending.is_empty());
    publish(&mut bags, &mut pending, player, 73., None);
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[&(target, "ped:armor".into())].value, BagValue::Null);
    assert!(bags.get(target, "ped:armor").is_none());
}
