//! Script ops for fightable server peds (`SetPedHealth` and friends, hits reported by clients,
//! `pedDamaged` / `pedDied`, dead bodies timing out) and per-player audio (`PlayPlayerSound`,
//! game volume and mute).
use americasm_proto::{
    BagTarget, BagValue, EVENT_SCRIPT_AUDIO, EventTarget, NetEntityId, NpcDamageWire, PlayerId,
    ScriptAudioCmd,
};
use americasm_scripting::{ScriptEvent, ScriptValue, ServerWorldOp};

use super::{Instant, ReliableLane, ReliableMsg, Server, player_flags};
use crate::entity_authority::SERVER_PED_META_BAG_KEY;
use crate::server_ped_damage::{self, Attacker};

/// Most `PlayPlayerSound` calls one player may receive per second, from all resources.
pub(crate) const MAX_SOUNDS_PER_PLAYER_PER_SEC: u32 = 10;

/// A server-originated event for one resource, dispatched once the op batch is done.
pub(crate) type ResourceEvent = (String, ScriptEvent);

fn ped_damaged_event(hit: &server_ped_damage::ServerPedHit) -> ScriptEvent {
    ScriptEvent {
        name: "pedDamaged".to_owned(),
        source: None,
        args: vec![
            ScriptValue::Int(i64::from(hit.net_id.raw())),
            ScriptValue::Int(i64::from(hit.attacker.raw())),
            ScriptValue::Int(i64::from(hit.weapon_hash)),
            ScriptValue::Float(f64::from(hit.damage)),
            ScriptValue::Float(f64::from(hit.remaining)),
            ScriptValue::Bool(hit.lethal),
        ],
    }
}

fn ped_died_event(net_id: NetEntityId, killer: PlayerId, weapon_hash: u32) -> ScriptEvent {
    ScriptEvent {
        name: "pedDied".to_owned(),
        source: None,
        args: vec![
            ScriptValue::Int(i64::from(net_id.raw())),
            ScriptValue::Int(i64::from(killer.raw())),
            ScriptValue::Int(i64::from(weapon_hash)),
        ],
    }
}

impl Server {
    /// Sends a server ped's current descriptor (health and death included) to every client.
    pub(super) fn publish_server_ped(&mut self, net_id: NetEntityId) {
        let Some(meta) = self
            .entity_authority
            .server_ped(net_id)
            .map(|p| p.to_state_bag_json())
        else {
            return;
        };
        if let Some(delta) = self.state_bags.apply_authoritative_if_changed(
            BagTarget::Entity(net_id),
            SERVER_PED_META_BAG_KEY,
            BagValue::Str(meta),
            true,
        ) {
            self.pending_state_bag_deltas
                .insert((delta.target, delta.key.clone()), delta);
        }
    }

    /// Removes a server ped and tells clients its body is gone.
    pub(super) fn remove_server_ped(&mut self, net_id: NetEntityId) {
        if self.entity_authority.delete_server_ped(net_id).is_some()
            && let Some(delta) = self.state_bags.apply_authoritative_if_changed(
                BagTarget::Entity(net_id),
                SERVER_PED_META_BAG_KEY,
                BagValue::Null,
                true,
            )
        {
            self.pending_state_bag_deltas
                .insert((delta.target, delta.key.clone()), delta);
        }
    }

    /// Applies `SetPedHealth`, `SetPedMaxHealth` and `SetPedInvincible`. The host already
    /// checked that `resource` spawned the ped; the server checks it again.
    pub(super) fn apply_script_ped_op(&mut self, op: ServerWorldOp, events: &mut Vec<ResourceEvent>) {
        let tick = u64::from(self.server_tick);
        let (resource, net_id) = match &op {
            ServerWorldOp::SetServerPedHealth {
                resource, net_id, ..
            }
            | ServerWorldOp::SetServerPedMaxHealth {
                resource, net_id, ..
            }
            | ServerWorldOp::SetServerPedInvincible {
                resource, net_id, ..
            } => (resource.clone(), *net_id),
            _ => return,
        };
        let Some(ped) = self
            .entity_authority
            .server_ped_mut(net_id)
            .filter(|p| p.owner_resource == resource)
        else {
            return;
        };
        let changed = match op {
            ServerWorldOp::SetServerPedHealth { health, .. } => {
                match server_ped_damage::set_health(ped, health, tick) {
                    Some(killed) => {
                        if killed {
                            events.push((
                                resource,
                                ped_died_event(net_id, PlayerId::SERVER, 0),
                            ));
                        }
                        true
                    }
                    None => false,
                }
            }
            ServerWorldOp::SetServerPedMaxHealth { max_health, .. } => {
                server_ped_damage::set_max_health(ped, max_health)
            }
            ServerWorldOp::SetServerPedInvincible { invincible, .. } => {
                let changed = ped.invincible != invincible;
                ped.invincible = invincible;
                changed
            }
            _ => false,
        };
        if changed {
            self.publish_server_ped(net_id);
        }
    }

    /// Handles a client's report that the local player hurt a server ped.
    pub(super) fn handle_server_ped_hit(
        &mut self,
        sender_id: PlayerId,
        payload: &[u8],
        events: &mut Vec<ResourceEvent>,
    ) {
        let Some(report) = NpcDamageWire::decode(payload) else {
            return;
        };
        let Some(attacker) = self
            .clients
            .get(&sender_id)
            .filter(|c| c.has_state)
            .map(|c| Attacker {
                id: sender_id,
                pos: c.latest_state.pos,
                bucket: c.routing_bucket,
                alive: (c.latest_state.flags & player_flags::DEAD) == 0
                    && !self.lag_comp.is_dead(sender_id)
                    && self.lag_comp.health(sender_id) > 0.0,
                weapon_hash: c.latest_state.weapon_hash,
            })
        else {
            return;
        };
        let tick = u64::from(self.server_tick);
        let hz = u32::from(self.config.tick_rate_hz.max(1));
        let Some(ped) = self.entity_authority.server_ped_mut(report.net_id) else {
            return;
        };
        let Ok(hit) = self
            .server_ped_damage
            .apply_hit(ped, attacker, &report, tick, hz)
        else {
            return;
        };
        self.publish_server_ped(hit.net_id);
        events.push((hit.owner_resource.clone(), ped_damaged_event(&hit)));
        if hit.lethal {
            events.push((
                hit.owner_resource,
                ped_died_event(hit.net_id, hit.attacker, hit.weapon_hash),
            ));
        }
    }

    /// Delivers `pedDamaged` / `pedDied` to the resources that own the peds.
    pub(super) fn dispatch_resource_events(&mut self, events: Vec<ResourceEvent>) {
        if events.is_empty() {
            return;
        }
        // Refresh what the scripts read first, so `GetPedHealth` inside a handler already
        // shows the hit it is told about.
        let clients = &self.clients;
        self.resource_mgr
            .sync_server_peds_and_audio(&self.entity_authority, |pid| clients.contains_key(&pid));
        for (resource, ev) in events {
            self.resource_mgr.dispatch_event_to_resource(&resource, &ev);
        }
    }

    /// Once per tick: removes dead bodies whose timer ran out and refreshes the health scripts
    /// read.
    pub(super) fn tick_server_peds(&mut self) {
        let tick = u64::from(self.server_tick);
        let hz = u32::from(self.config.tick_rate_hz.max(1));
        let expired: Vec<NetEntityId> = self
            .entity_authority
            .server_peds()
            .filter(|p| server_ped_damage::body_expired(p, tick, hz))
            .map(|p| p.net_id)
            .collect();
        for net_id in expired {
            self.remove_server_ped(net_id);
        }
        let clients = &self.clients;
        self.resource_mgr
            .sync_server_peds_and_audio(&self.entity_authority, |pid| clients.contains_key(&pid));
    }

    /// Applies the audio ops: checks the player, the file and the pace, then sends the
    /// command to that player's game only.
    pub(super) fn apply_script_audio_op(&mut self, op: ServerWorldOp, now: Instant) {
        let (target_id, cmd) = match op {
            ServerWorldOp::SetPlayerGameVolume {
                resource,
                target_id,
                volume,
            } => (target_id, ScriptAudioCmd::Volume { resource, volume }),
            ServerWorldOp::SetPlayerAudioMuted {
                resource,
                target_id,
                muted,
            } => (target_id, ScriptAudioCmd::Mute { resource, muted }),
            ServerWorldOp::PlayPlayerSound {
                resource,
                target_id,
                sound_id,
                file,
                opts,
            } => {
                if !americasm_scripting::valid_sound_path(&file)
                    || !self.resource_mgr.resource_ships_client_file(&resource, &file)
                    || !self.allow_script_sound(target_id)
                {
                    return;
                }
                (
                    target_id,
                    ScriptAudioCmd::Play {
                        resource,
                        sound_id,
                        file,
                        volume: opts.volume,
                        looped: opts.looped,
                        fade_in: opts.fade_in,
                    },
                )
            }
            ServerWorldOp::StopPlayerSound {
                resource,
                target_id,
                sound_id,
            } => (target_id, ScriptAudioCmd::Stop { resource, sound_id }),
            ServerWorldOp::StopAllPlayerSounds {
                resource,
                target_id,
            } => (target_id, ScriptAudioCmd::StopAll { resource }),
            _ => return,
        };
        if !self.clients.contains_key(&target_id) {
            return;
        }
        let Some(payload) = cmd.encode() else {
            return;
        };
        let _ = self.queue_client_reliable(
            target_id,
            ReliableLane::Events,
            ReliableMsg::NetEvent {
                sender_id: PlayerId::SERVER,
                target: EventTarget::Player(target_id),
                name: EVENT_SCRIPT_AUDIO.to_owned(),
                payload,
            },
            now,
        );
    }

    /// Paces `PlayPlayerSound` per receiving player (one-second windows).
    fn allow_script_sound(&mut self, target_id: PlayerId) -> bool {
        let tick = u64::from(self.server_tick);
        let hz = u64::from(self.config.tick_rate_hz.max(1));
        let window = self.script_sound_windows.entry(target_id).or_insert((tick, 0));
        if tick.saturating_sub(window.0) >= hz {
            *window = (tick, 0);
        }
        if window.1 >= MAX_SOUNDS_PER_PLAYER_PER_SEC {
            return false;
        }
        window.1 += 1;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_ped_damage_reaches_only_the_owning_js_resource() {
        use crate::resource_mgr::ResourceManager;
        use americasm_script_lua::sandbox::LuaSandboxConfig;
        use std::fs;

        let root = std::env::temp_dir().join(format!(
            "americasm_js_ped_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        for name in ["owner", "observer"] {
            let dir = root.join(name);
            fs::create_dir_all(&dir).unwrap();
            fs::write(
                dir.join("resource.toml"),
                format!(
                    "[resource]\nname = \"{name}\"\nversion = \"1.0.0\"\nruntime = \"js\"\n\
                     [scripts]\nserver = [\"main.js\"]\n"
                ),
            )
            .unwrap();
            fs::write(
                dir.join("main.js"),
                r#"
let hit = [];
let death = [];
AddEventHandler("pedDamaged", (id, attacker, weapon, damage, left, lethal) => {
    hit = [id, attacker, weapon, damage, left, lethal];
});
AddEventHandler("pedDied", (id, killer, weapon) => {
    death = [id, killer, weapon];
});
exports.register("events", () => [hit, death]);
"#,
            )
            .unwrap();
        }
        let mut mgr = ResourceManager::new(&root, LuaSandboxConfig::default());
        let (count, errors) = mgr.refresh();
        assert!(errors.is_empty(), "{errors:?}");
        assert_eq!(count, 2);
        mgr.start("owner").unwrap();
        mgr.start("observer").unwrap();
        let hit = server_ped_damage::ServerPedHit {
            net_id: NetEntityId(42),
            owner_resource: "owner".to_owned(),
            attacker: PlayerId(7),
            weapon_hash: 99,
            damage: 12.5,
            remaining: 0.0,
            lethal: true,
        };
        let death = ped_died_event(hit.net_id, hit.attacker, hit.weapon_hash);
        mgr.dispatch_event_to_resource(&hit.owner_resource, &ped_damaged_event(&hit));
        mgr.dispatch_event_to_resource(&hit.owner_resource, &death);
        assert_eq!(
            mgr.call_export("owner", "events", vec![]).unwrap(),
            ScriptValue::Array(vec![
                ScriptValue::Array(vec![
                    ScriptValue::Int(42),
                    ScriptValue::Int(7),
                    ScriptValue::Int(99),
                    ScriptValue::Float(12.5),
                    ScriptValue::Float(0.0),
                    ScriptValue::Bool(true),
                ]),
                ScriptValue::Array(death.args.clone())
            ])
        );
        assert_eq!(
            mgr.call_export("observer", "events", vec![]).unwrap(),
            ScriptValue::Array(vec![ScriptValue::Array(vec![]); 2])
        );
        // Prove the observer has a working handler of its own.
        mgr.dispatch_event_to_resource("observer", &death);
        assert_eq!(
            mgr.call_export("observer", "events", vec![]).unwrap(),
            ScriptValue::Array(vec![
                ScriptValue::Array(vec![]),
                ScriptValue::Array(death.args)
            ])
        );
        fs::remove_dir_all(root).unwrap();
    }
}
