//! Comprehensive Anti-Cheat & Security Hardening Exploit Test Suite.
//!
//! Covers:
//! 1. Movement & physics exploits: sub-50ms blink-teleport, out-of-world coordinate injection &
//!    float overflow, sustained on-foot vertical fly/noclip climb, spoofed vehicle state,
//!    plus zero-false-positive regressions for high-speed driving, skydives, respawns, and lag spikes.
//! 2. Combat exploits: 3-shot burst-reset rapid-fire bypass, non-finite weapon range, super-health
//!    tamper, repeated unauthorized self-heal godmode, and unowned weapon fire.
//! 3. Rate-limiting & identity exploits: TokenBucket negative/NaN cost minting, IpGuard dual-stack
//!    IPv4-mapped IPv6 bucket splitting, empty admin identity/entry bypass.
//! 4. Live Server packet/state-bag/event/RPC tampering: spoofed player_id, non-finite coords,
//!    state-bag write spoofing (global, other-player, server-only keys), reserved `__am:*` spoof,
//!    case-insensitive `ADMIN:*` escalation, unowned weapon fire.
//! 5. Owned bundled Lua resource exploits: remote map-wide CPR revive & self-revive while downed
//!    (`americasm-death-respawn`), out-of-world `/tp` & `/setdefaultspawn`, NaN item corruption
//!    (`americasm-compat-framework`), unthrottled welcome timer bomb (`americasm-welcome`), etc.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use americasm_proto::{
    BagTarget, BagValue, ClientEvent, ClientTransport, ConnectionStatus, NetEntityId, PlayerDied,
    PlayerId, PlayerIdentity, PlayerState, ShopAppearanceRequest, WeaponFireEvent, WorldSyncEvent,
};
use americasm_script_lua::sandbox::LuaSandboxConfig;
use americasm_scripting::{ScriptValue, decode_script_args, encode_script_args};
use americasm_server::security::{
    MAX_STATE_BAG_KEY_LEN, PayloadViolation, StateBagViolation, validate_net_event_envelope,
    validate_state_bag_write_policy,
};
use americasm_server::{
    AntiCheatAction, AntiCheatConfig, AntiCheatEngine, AntiCheatPolicy, AntiCheatRule,
    AnticheatViolation, ClientGuard, DEFAULT_TELEPORT_GRACE, IpGuard, MAX_WORLD_XY, MAX_WORLD_Z,
    MIN_WORLD_Z, MovementMode, RateLimitPolicy, Server, ServerConfig, StrikeAction, TokenBucket,
    is_authorized_admin,
};

fn bundled_resources_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../resources")
}

fn roomy_sandbox() -> LuaSandboxConfig {
    LuaSandboxConfig {
        hard_budget_us: 200_000,
        ..LuaSandboxConfig::default()
    }
}

struct TestSim {
    server: Server,
    clients: Vec<ClientTransport>,
    events: Vec<Vec<ClientEvent>>,
    world_events: Vec<Vec<WorldSyncEvent>>,
    force_teleports: Vec<Vec<americasm_proto::ForceTeleport>>,
    seq: Vec<u32>,
}

impl TestSim {
    fn new(mut cfg: ServerConfig) -> Self {
        cfg.bind = "127.0.0.1:0".to_owned();
        cfg.admin_api_bind = "127.0.0.1:0".to_owned();
        cfg.asset_http_bind = None;
        cfg.web_panel_bind = None;
        cfg.sanitize();
        let server = Server::bind(cfg).expect("bind test server");
        Self {
            server,
            clients: Vec::new(),
            events: Vec::new(),
            world_events: Vec::new(),
            force_teleports: Vec::new(),
            seq: Vec::new(),
        }
    }

    fn join(&mut self, name: &str) -> usize {
        let addr = self.server.local_addr().to_string();
        let mut c = ClientTransport::new();
        c.set_identity(PlayerIdentity::generate().expect("generate identity"));
        c.connect(&addr, name, 0).expect("connect");
        self.clients.push(c);
        self.events.push(Vec::new());
        self.world_events.push(Vec::new());
        self.force_teleports.push(Vec::new());
        self.seq.push(0);
        let i = self.clients.len() - 1;
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline && self.clients[i].status() != ConnectionStatus::Connected {
            self.pump(Duration::from_millis(5));
        }
        assert_eq!(
            self.clients[i].status(),
            ConnectionStatus::Connected,
            "{name} failed to connect"
        );
        i
    }

    fn pump(&mut self, dur: Duration) {
        let end = Instant::now() + dur;
        loop {
            self.server.step(Instant::now());
            for (i, c) in self.clients.iter_mut().enumerate() {
                let out = c.poll();
                self.events[i].extend(out.events);
                self.world_events[i].extend(c.drain_world_events());
                self.force_teleports[i].extend(c.drain_force_teleports());
            }
            if Instant::now() >= end {
                break;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    fn id(&self, i: usize) -> PlayerId {
        self.clients[i].local_player_id().expect("player id")
    }

    fn send_pos(&mut self, i: usize, pos: [f32; 3]) {
        self.seq[i] = self.seq[i].wrapping_add(1);
        let st = PlayerState {
            player_id: self.id(i),
            seq: self.seq[i],
            pos,
            ..PlayerState::default()
        };
        let _ = self.clients[i].send_local_state(&st);
    }

    fn chat_lines(&self, i: usize) -> Vec<String> {
        self.events[i]
            .iter()
            .filter_map(|e| match e {
                ClientEvent::NetEvent { name, payload, .. } if name == "cta:ui:chatMessage" => {
                    let args = decode_script_args(payload).ok()?;
                    match (args.first(), args.get(1)) {
                        (Some(ScriptValue::Str(a)), Some(ScriptValue::Str(b))) => {
                            Some(format!("{a}: {b}"))
                        }
                        _ => None,
                    }
                }
                ClientEvent::Chat {
                    sender_name,
                    message,
                    ..
                } => Some(format!("{sender_name}: {message}")),
                _ => None,
            })
            .collect()
    }
}

// =================================================================================================
// 1. Movement & Physics Exploits (security.rs + anticheat.rs)
// =================================================================================================

#[test]
fn exploit_sub_50ms_blink_teleport_is_rejected_by_client_guard() {
    let policy = RateLimitPolicy::default();
    let t0 = Instant::now();
    let mut guard = ClientGuard::new(&policy, t0);
    let anchor = PlayerState {
        player_id: PlayerId(1),
        pos: [100.0, 200.0, 20.0],
        ..PlayerState::default()
    };
    assert!(
        guard
            .validate_state_authoritative(PlayerId(1), &anchor, false, None, t0)
            .is_ok()
    );

    // Exploit: blink 100 m away in 10 ms (< 50 ms fast-packet path), then blink back.
    // Previously `instant_cap = 35 + 2000 * 0.05 = 135 m` let 100 m blinks slip through!
    let blink = PlayerState {
        player_id: PlayerId(1),
        pos: [200.0, 200.0, 20.0],
        ..PlayerState::default()
    };
    let err = guard
        .validate_state_authoritative(
            PlayerId(1),
            &blink,
            false,
            None,
            t0 + Duration::from_millis(10),
        )
        .expect_err("100 m sub-50ms blink teleport MUST be rejected");
    assert!(matches!(err, AnticheatViolation::ImpossibleSpeed { .. }));
}

#[test]
fn exploit_spoofed_veh_net_id_with_out_of_world_veh_pos_is_rejected() {
    let policy = RateLimitPolicy::default();
    let t0 = Instant::now();
    let mut guard = ClientGuard::new(&policy, t0);
    let spoof = PlayerState {
        player_id: PlayerId(1),
        pos: [10.0, 10.0, 10.0],
        veh_model: 0,
        veh_net_id: NetEntityId(42),
        veh_pos: [MAX_WORLD_XY + 5000.0, 0.0, 10.0],
        ..PlayerState::default()
    };
    let err = guard
        .validate_state_authoritative(PlayerId(1), &spoof, false, None, t0)
        .expect_err("out-of-world veh_pos with valid veh_net_id must be rejected");
    assert!(matches!(err, AnticheatViolation::OutOfWorldBounds { .. }));
}

#[test]
fn exploit_anticheat_v2_rejects_out_of_world_initial_anchor_and_overflow_coords() {
    let mut ac = AntiCheatEngine::default();
    let pid = PlayerId(10);
    let t0 = Instant::now();

    for bad_pos in [
        [MAX_WORLD_XY + 500.0, 0.0, 10.0],
        [-MAX_WORLD_XY - 1.0, 0.0, 10.0],
        [0.0, MAX_WORLD_XY + 1.0, 10.0],
        [0.0, 0.0, MAX_WORLD_Z + 100.0],
        [1e30, 0.0, 10.0],
        [f32::NAN, 0.0, 10.0],
        [f32::INFINITY, 0.0, 10.0],
    ] {
        let err = ac
            .validate_movement(pid, bad_pos, MovementMode::OnFoot, 30, false, t0)
            .expect_err(&format!("out-of-world/non-finite {bad_pos:?} must be rejected"));
        assert_eq!(err.rule, AntiCheatRule::Teleport);
    }

    // Falling below MIN_WORLD_Z inside world XY is still rejected as out-of-world by v2 if called directly,
    // wait: verify extreme Z below MIN_WORLD_Z - 1000 is rejected too.
    let err = ac
        .validate_movement(
            pid,
            [0.0, 0.0, MIN_WORLD_Z - 2000.0],
            MovementMode::OnFoot,
            30,
            false,
            t0,
        )
        .expect_err("extreme negative Z must be rejected");
    assert_eq!(err.rule, AntiCheatRule::Teleport);
}

#[test]
fn exploit_sustained_on_foot_vertical_flyhack_climb_is_caught() {
    let mut ac = AntiCheatEngine::default();
    let pid = PlayerId(11);
    let t0 = Instant::now();
    ac.validate_movement(pid, [0.0, 0.0, 10.0], MovementMode::OnFoot, 30, false, t0)
        .unwrap();

    // Cheater noclip-flies straight up at +14 m/s (under the 16 m/s horizontal speed cap!) for 4 s (+56 m Z).
    let mut caught = false;
    for i in 1..=80u64 {
        let t = t0 + Duration::from_millis(i * 50);
        let z = 10.0 + (i as f32) * 0.70; // 14 m/s straight up
        if let Err(finding) =
            ac.validate_movement(pid, [0.0, 0.0, z], MovementMode::OnFoot, 30, false, t)
        {
            assert_eq!(finding.rule, AntiCheatRule::MovementSpeed);
            caught = true;
            break;
        }
    }
    assert!(
        caught,
        "sustained 14 m/s vertical on-foot flyhack climb must be flagged"
    );
}

#[test]
fn regression_legitimate_jumps_stairs_high_speed_driving_and_teleport_grace_zero_fp() {
    let mut ac = AntiCheatEngine::default();
    let pid = PlayerId(12);
    let t0 = Instant::now();
    ac.validate_movement(pid, [0.0, 0.0, 10.0], MovementMode::OnFoot, 60, false, t0)
        .unwrap();

    // Legitimate jump (+2.2 m up over 0.35 s, then back down) + uphill stair run (+2.5 m/s Z, 6 m/s X).
    for i in 1..=7u64 {
        let z = 10.0 + (i as f32) * 0.31;
        ac.validate_movement(
            pid,
            [(i as f32) * 0.3, 0.0, z],
            MovementMode::OnFoot,
            60,
            false,
            t0 + Duration::from_millis(i * 50),
        )
        .expect("normal jump up must not trigger FP");
    }
    for i in 8..=40u64 {
        let z = 12.17 + ((i - 7) as f32) * 0.12; // 2.4 m/s stairs
        ac.validate_movement(
            pid,
            [(i as f32) * 0.3, 0.0, z],
            MovementMode::OnFoot,
            60,
            false,
            t0 + Duration::from_millis(i * 50),
        )
        .expect("normal stair climb must not trigger FP");
    }

    // Legitimate server teleport grace across the map.
    let tp_t = t0 + Duration::from_secs(3);
    ac.grant_teleport_grace(pid, [4000.0, -3000.0, 80.0], tp_t, DEFAULT_TELEPORT_GRACE);
    ac.validate_movement(
        pid,
        [4000.0, -3000.0, 80.0],
        MovementMode::OnFoot,
        60,
        false,
        tp_t + Duration::from_millis(100),
    )
    .expect("server teleport grace must not trigger FP");

    // Legitimate high-speed supercar driving at 115 m/s in GroundVehicle mode.
    let drive_t = tp_t + DEFAULT_TELEPORT_GRACE + Duration::from_millis(100);
    for i in 1..=40u64 {
        let x = 4000.0 + (i as f32) * 5.75; // 115 m/s at 20 Hz
        ac.validate_movement(
            pid,
            [x, -3000.0, 80.0],
            MovementMode::GroundVehicle,
            60,
            false,
            drive_t + Duration::from_millis(i * 50),
        )
        .expect("legitimate 115 m/s driving must not trigger FP");
    }
}

// =================================================================================================
// 2. Combat Integrity Exploits (anticheat.rs)
// =================================================================================================

#[test]
fn exploit_three_shot_burst_reset_rapid_fire_bypass_is_caught() {
    let mut ac = AntiCheatEngine::new(AntiCheatPolicy {
        fire_rate: AntiCheatAction::Kick,
        ..Default::default()
    });
    let pid = PlayerId(20);
    let t0 = Instant::now();
    // Weapon min fire interval = 200 ms (5 shots/sec).
    // Cheater fires 3 shots 1 ms apart, waits 210 ms (resetting old streak counter!), repeats!
    // Effective fire rate = ~14.3 shots/sec (~285% DPS!).
    let mut caught = false;
    for burst in 0..4u64 {
        let base = t0 + Duration::from_millis(burst * 210);
        for s in 0..3u64 {
            let res = ac.validate_weapon_shot(
                pid,
                200,
                120.0,
                25.0,
                base + Duration::from_millis(s),
            );
            if let Err(finding) = res {
                assert_eq!(finding.rule, AntiCheatRule::FireRate);
                caught = true;
                break;
            }
        }
        if caught {
            break;
        }
    }
    assert!(
        caught,
        "repeating 3-shot burst-reset rapid-fire bypass must be flagged"
    );
}

#[test]
fn exploit_non_finite_weapon_range_is_rejected() {
    let mut ac = AntiCheatEngine::default();
    let pid = PlayerId(21);
    let t0 = Instant::now();
    for bad_range in [f32::NAN, -10.0, f32::INFINITY] {
        let err = ac
            .validate_weapon_shot(pid, 150, bad_range, 10.0, t0)
            .expect_err("non-finite or negative max_range_m must be rejected");
        assert_eq!(err.rule, AntiCheatRule::WeaponRange);
    }
    for bad_dist in [f32::NAN, -1.0, f32::INFINITY] {
        let err = ac
            .validate_weapon_shot(pid, 150, 120.0, bad_dist, t0)
            .expect_err("non-finite or negative reported_distance_m must be rejected");
        assert_eq!(err.rule, AntiCheatRule::WeaponRange);
    }
}

#[test]
fn exploit_super_health_and_repeated_unauthorized_self_heal_caught_as_godmode() {
    let mut ac = AntiCheatEngine::new(AntiCheatPolicy {
        godmode: AntiCheatAction::Ban,
        godmode_damage_threshold: 150,
        ..Default::default()
    });

    // Vector A: client tampers health above any legitimate ceiling (e.g. 9999 HP).
    let tank = PlayerId(30);
    let err = ac
        .report_observed_health(tank, 9999)
        .expect_err("super-health 9999 must trigger godmode immediately");
    assert_eq!(err.rule, AntiCheatRule::Godmode);

    // Vector B: cheater takes 100 damage, self-heals +100 without server heal, takes 100 damage,
    // self-heals +100 again -> +200 unauthorized HP (>= 150 threshold) even without hitting
    // unaccounted damage threshold!
    let healer = PlayerId(31);
    assert!(ac.report_observed_health(healer, 200).is_ok());
    ac.record_expected_damage(healer, 100);
    assert!(ac.report_observed_health(healer, 100).is_ok());
    assert!(ac.report_observed_health(healer, 200).is_ok()); // +100 unauthorized
    assert!(ac.report_observed_health(healer, 100).is_ok());
    let err = ac
        .report_observed_health(healer, 200) // +200 unauthorized total >= 150!
        .expect_err("repeated unauthorized self-heal must trigger godmode");
    assert_eq!(err.rule, AntiCheatRule::Godmode);

    // Legitimate server-authorized heals never trigger FP.
    let legit = PlayerId(32);
    assert!(ac.report_observed_health(legit, 200).is_ok());
    for _ in 0..5 {
        ac.record_expected_damage(legit, 100);
        assert!(ac.report_observed_health(legit, 100).is_ok());
        ac.record_authorized_heal(legit, 200);
        assert!(ac.report_observed_health(legit, 200).is_ok());
    }
}

// =================================================================================================
// 3. Rate-Limiting, TokenBucket & Admin Authz Exploits (security.rs)
// =================================================================================================

#[test]
fn exploit_token_bucket_negative_or_nan_cost_cannot_mint_tokens() {
    let t0 = Instant::now();
    let mut bucket = TokenBucket::new(5.0, 1.0, t0);
    assert!(!bucket.allow(-100.0, t0), "negative cost must be rejected");
    assert!(!bucket.allow(f64::NAN, t0), "NaN cost must be rejected");
    assert!(
        !bucket.allow(f64::INFINITY, t0),
        "Inf cost must be rejected"
    );
    // Remaining tokens must still be <= 5.0 (only 5 unit requests allowed).
    for _ in 0..5 {
        assert!(bucket.allow(1.0, t0));
    }
    assert!(
        !bucket.allow(1.0, t0),
        "tokens must not have been inflated by negative cost"
    );
}

#[test]
fn exploit_ip_guard_ipv4_mapped_ipv6_cannot_split_rate_limit_or_strikes() {
    let policy = RateLimitPolicy {
        handshake_burst: 2.0,
        handshakes_per_sec: 0.0,
        warn_strikes: 2,
        kick_strikes: 4,
        temp_ban_strikes: 6,
        ..RateLimitPolicy::default()
    };
    let mut guard = IpGuard::new(policy);
    let t0 = Instant::now();
    let v4 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));
    let v6_mapped = IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0xc633, 0x6407));

    assert!(guard.allow_handshake(v4, t0));
    assert!(guard.allow_handshake(v6_mapped, t0));
    // 3rd handshake across the canonical same IP must be denied!
    assert!(
        !guard.allow_handshake(v4, t0),
        "IPv4-mapped IPv6 must share the exact same handshake bucket as IPv4"
    );

    // Strikes must also accumulate across v4 and v6_mapped!
    assert_eq!(guard.record_bad_packet(v4, t0), StrikeAction::Drop);
    assert_eq!(guard.record_bad_packet(v6_mapped, t0), StrikeAction::Warn);
    assert_eq!(guard.record_bad_packet(v4, t0), StrikeAction::Warn);
    assert_eq!(guard.record_bad_packet(v6_mapped, t0), StrikeAction::Kick);
}

#[test]
fn exploit_admin_identity_rejects_empty_config_and_ipv4_mapped_loopback_spoof() {
    let remote = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));
    let legit_ident = PlayerIdentity::generate().expect("id");
    let other_ident = PlayerIdentity::generate().expect("other");
    let legit = legit_ident.id();
    let other = other_ident.id();
    let config_entries = vec![
        "".to_owned(),
        "   ".to_owned(),
        legit.as_str().to_ascii_uppercase(),
    ];

    assert!(
        !is_authorized_admin(other, remote, &config_entries, false),
        "non-listed identity must NEVER match empty/whitespace entries"
    );
    assert!(
        is_authorized_admin(legit, remote, &config_entries, false),
        "listed identity must match case-insensitively"
    );
    // Remote non-loopback client with allow_loopback_admin=true must still be denied!
    assert!(!is_authorized_admin(other, remote, &[], true));
}

// =================================================================================================
// 4. Live Server Exploit Tests (State-Bag Spoofing, Event Forgery, Unowned Weapons, Spoofed IDs)
// =================================================================================================

#[test]
fn live_server_blocks_state_bag_spoofing_reserved_events_admin_case_bypass_and_unowned_weapons() {
    let mut cfg = ServerConfig {
        enable_anticheat: true,
        allow_loopback_admin: false,
        disable_sp_economy: true,
        ..ServerConfig::default()
    };
    cfg.anticheat.enabled = true;
    let mut sim = TestSim::new(cfg);
    let attacker = sim.join("Attacker");
    let victim = sim.join("Victim");
    let attacker_id = sim.id(attacker);
    let victim_id = sim.id(victim);

    sim.send_pos(attacker, [100.0, 100.0, 20.0]);
    sim.send_pos(victim, [105.0, 100.0, 20.0]);
    sim.pump(Duration::from_millis(120));

    // 1. Client tries to spoof Global state bag, victim's player bag, and own server-only economy bag.
    for (target, key, value) in [
        (
            BagTarget::Global,
            "world_weather",
            BagValue::Str("HACKED".to_owned()),
        ),
        (
            BagTarget::Player(victim_id),
            "player:anim",
            BagValue::Str("spoof".to_owned()),
        ),
        (
            BagTarget::Player(attacker_id),
            "economy:balance",
            BagValue::Str(r#"{"cash":999999999,"bank":999999999}"#.to_owned()),
        ),
        (
            BagTarget::Player(attacker_id),
            "admin:frozen",
            BagValue::Bool(false),
        ),
    ] {
        let _ = sim.clients[attacker].set_state_bag(target, key, value, true);
    }

    // 2. Client sends reserved `__am:rpc:resp` and case-bypass `ADMIN:KICK` net events.
    let _ = sim.clients[attacker].send_net_event("__am:rpc:resp", b"spoof");
    let _ = sim.clients[attacker].send_net_event("ADMIN:KICK", b"1");

    // 3. Client sends spoofed PlayerState claiming victim's player_id and NaN coords.
    let spoof_id_state = PlayerState {
        player_id: victim_id,
        seq: 999,
        pos: [500.0, 500.0, 50.0],
        ..PlayerState::default()
    };
    let _ = sim.clients[attacker].send_local_state(&spoof_id_state);
    let nan_state = PlayerState {
        player_id: attacker_id,
        seq: 1000,
        pos: [f32::NAN, 100.0, 20.0],
        ..PlayerState::default()
    };
    let _ = sim.clients[attacker].send_local_state(&nan_state);

    // 4. Client fires an unowned rifle (hash 0xBFEFFF6D) at victim -> MUST be rejected!
    let ev = WeaponFireEvent {
        shooter_id: attacker_id,
        shot_seq: 1,
        client_time_ms: 0,
        weapon_hash: 0xBFEFFF6D,
        origin: [100.0, 100.0, 20.0],
        dir: [1.0, 0.0, 0.0],
        claimed_target: Some(victim_id),
        claimed_hit_pos: [105.0, 100.0, 20.0],
        headshot: true,
    };
    let _ = sim.clients[attacker].send_weapon_fire(&ev);
    sim.pump(Duration::from_millis(200));

    // Victim must still be at original pos and untouched.
    let victim_pos = sim
        .server
        .players_snapshot()
        .into_iter()
        .find(|p| p.player_id == victim_id)
        .map(|p| p.pos)
        .expect("victim present");
    assert!((victim_pos[0] - 105.0).abs() < 1.0);

    // Attacker must have received an explicit rejected DamageAck for the unowned weapon.
    let rejected_ack = sim.world_events[attacker].iter().any(|e| {
        matches!(
            e,
            WorldSyncEvent::DamageAck(ack)
                if ack.shot_seq == 1 && !ack.accepted && ack.damage == 0.0
        )
    });
    assert!(rejected_ack, "unowned weapon shot must receive rejected DamageAck");

    // Server must NOT have applied any of the spoofed state bags.
    assert!(sim.server.state_bags().get(BagTarget::Global, "world_weather").is_none());
    assert!(
        sim.server
            .state_bags()
            .get(BagTarget::Player(victim_id), "player:anim")
            .is_none()
    );
    assert!(
        sim.server
            .state_bags()
            .get(BagTarget::Player(attacker_id), "admin:frozen")
            .is_none()
    );
}

// =================================================================================================
// 5. Owned Bundled Lua Resource Exploit Tests
// =================================================================================================

#[test]
fn exploit_death_respawn_blocks_remote_mapwide_cpr_revive_and_downed_self_revive() {
    let cfg = ServerConfig {
        enable_anticheat: false,
        allow_loopback_admin: false,
        resources_dir: bundled_resources_dir(),
        ensured_resources: vec![
            "americasm-lib".to_owned(),
            "americasm-permissions".to_owned(),
            "americasm-death-respawn".to_owned(),
        ],
        lua_sandbox: roomy_sandbox(),
        ..ServerConfig::default()
    };
    let mut sim = TestSim::new(cfg);
    let medic = sim.join("Medic");
    let patient = sim.join("Patient");
    let medic_id = sim.id(medic);
    let patient_id = sim.id(patient);

    // Grant medic EMS group via server console script command.
    assert!(
        sim.server
            .dispatch_console_script_command(&format!("setgroup {} ems", medic_id.raw()))
            .unwrap(),
        "console setgroup must succeed"
    );
    sim.pump(Duration::from_millis(100));

    // Place medic and patient 5,000 meters apart!
    sim.send_pos(medic, [0.0, 0.0, 20.0]);
    sim.send_pos(patient, [5000.0, 0.0, 20.0]);
    sim.pump(Duration::from_millis(120));

    // Down the patient via PlayerDied self-report.
    let _ = sim.clients[patient].send_player_died(&PlayerDied {
        player_id: patient_id,
        killer_id: None,
        weapon_hash: 0,
        pos: [5000.0, 0.0, 20.0],
    });
    sim.pump(Duration::from_millis(150));

    // Verify patient is downed!
    assert_eq!(
        sim.server
            .state_bags()
            .get(BagTarget::Player(patient_id), "player:downed"),
        Some(&BagValue::Bool(true)),
        "patient should be downed"
    );

    // EXPLOIT: Medic 5,000 meters away sends `cta:death:requestRevive` for patient!
    let payload = encode_script_args(&[ScriptValue::Int(i64::from(patient_id.raw()))]).unwrap();
    let _ = sim.clients[medic].send_net_event("cta:death:requestRevive", &payload);
    sim.pump(Duration::from_millis(150));

    // MUST BE DENIED: patient MUST remain downed!
    assert_eq!(
        sim.server
            .state_bags()
            .get(BagTarget::Player(patient_id), "player:downed"),
        Some(&BagValue::Bool(true)),
        "remote 5000m CPR revive MUST be denied (patient must stay downed)"
    );

    // EXPLOIT 2: Down the medic too, and have medic try to self-revive via `cta:death:requestRevive`!
    let _ = sim.clients[medic].send_player_died(&PlayerDied {
        player_id: medic_id,
        killer_id: None,
        weapon_hash: 0,
        pos: [0.0, 0.0, 20.0],
    });
    sim.pump(Duration::from_millis(150));
    assert_eq!(
        sim.server
            .state_bags()
            .get(BagTarget::Player(medic_id), "player:downed"),
        Some(&BagValue::Bool(true)),
        "medic should be downed"
    );
    let self_payload = encode_script_args(&[ScriptValue::Int(i64::from(medic_id.raw()))]).unwrap();
    let _ = sim.clients[medic].send_net_event("cta:death:requestRevive", &self_payload);
    sim.pump(Duration::from_millis(150));

    assert_eq!(
        sim.server
            .state_bags()
            .get(BagTarget::Player(medic_id), "player:downed"),
        Some(&BagValue::Bool(true)),
        "downed medic MUST NOT be able to self-revive via CPR"
    );

    // Legitimate nearby revive regression: bring a healthy 2nd medic within 3m of patient -> SUCCEEDS!
    let medic2 = sim.join("Medic2");
    let medic2_id = sim.id(medic2);
    assert!(
        sim.server
            .dispatch_console_script_command(&format!("setgroup {} ems", medic2_id.raw()))
            .unwrap()
    );
    sim.send_pos(medic2, [5002.0, 0.0, 20.0]);
    sim.pump(Duration::from_millis(150));
    let _ = sim.clients[medic2].send_net_event("cta:death:requestRevive", &payload);
    sim.pump(Duration::from_millis(150));
    assert_eq!(
        sim.server
            .state_bags()
            .get(BagTarget::Player(patient_id), "player:downed"),
        Some(&BagValue::Bool(false)),
        "legitimate nearby EMS CPR within 8m must succeed"
    );
}

#[test]
fn exploit_payload_envelope_and_state_bag_policy_validators_block_all_forgery_vectors() {
    // Empty, oversized, control-char, reserved namespace, oversized payload.
    assert_eq!(
        validate_net_event_envelope("", b"", false),
        Err(PayloadViolation::EmptyEventName)
    );
    let long_name = "a".repeat(300);
    assert!(matches!(
        validate_net_event_envelope(&long_name, b"", false),
        Err(PayloadViolation::EventNameTooLong { .. })
    ));
    assert_eq!(
        validate_net_event_envelope("bad\0name", b"", false),
        Err(PayloadViolation::InvalidEventNameControlChar)
    );
    assert_eq!(
        validate_net_event_envelope("bad\nname", b"", false),
        Err(PayloadViolation::InvalidEventNameControlChar)
    );
    assert_eq!(
        validate_net_event_envelope("__AM:rpc:resp", b"{}", true),
        Err(PayloadViolation::ReservedNamespaceSpoof)
    );
    assert_eq!(
        validate_net_event_envelope("__lmp3:scope", b"{}", true),
        Err(PayloadViolation::ReservedNamespaceSpoof)
    );
    assert_eq!(
        validate_net_event_envelope("__am:rpc:req", b"{}", false),
        Err(PayloadViolation::ReservedNamespaceSpoof)
    );
    assert!(validate_net_event_envelope("__am:rpc:req", b"{}", true).is_ok());
    let huge_payload = vec![0x41u8; 1024];
    assert!(matches!(
        validate_net_event_envelope("cta:chat:say", &huge_payload, false),
        Err(PayloadViolation::PayloadTooLarge { .. })
    ));
    assert!(validate_net_event_envelope("cta:chat:say", b"hello", false).is_ok());

    // State bag policy validation.
    let p1 = PlayerId(1);
    let p2 = PlayerId(2);
    assert_eq!(
        validate_state_bag_write_policy(p1, false, BagTarget::Global, "world_weather", None),
        Err(StateBagViolation::ForbiddenGlobalWrite)
    );
    assert_eq!(
        validate_state_bag_write_policy(p1, false, BagTarget::Player(p2), "player:anim", None),
        Err(StateBagViolation::CrossPlayerWrite {
            sender: p1,
            target: p2
        })
    );
    assert_eq!(
        validate_state_bag_write_policy(p1, false, BagTarget::Player(p1), "economy:balance", None),
        Err(StateBagViolation::ServerOnlyKey {
            key: "economy:balance".to_owned()
        })
    );
    assert_eq!(
        validate_state_bag_write_policy(p1, false, BagTarget::Player(p1), "Player:Anim", None),
        Err(StateBagViolation::ServerOnlyKey {
            key: "Player:Anim".to_owned()
        })
    );
    assert_eq!(
        validate_state_bag_write_policy(
            p1,
            false,
            BagTarget::Entity(NetEntityId(5)),
            "entity:lights",
            Some(p2)
        ),
        Err(StateBagViolation::UnownedEntityWrite { sender: p1 })
    );
    assert_eq!(
        validate_state_bag_write_policy(
            p1,
            false,
            BagTarget::Player(p1),
            &"k".repeat(MAX_STATE_BAG_KEY_LEN + 1),
            None
        ),
        Err(StateBagViolation::InvalidKey)
    );
    assert_eq!(
        validate_state_bag_write_policy(p1, false, BagTarget::Player(p1), "player:anim\0", None),
        Err(StateBagViolation::InvalidKey)
    );
    assert!(validate_state_bag_write_policy(p1, false, BagTarget::Player(p1), "player:anim", None).is_ok());
    assert!(
        validate_state_bag_write_policy(p1, false, BagTarget::Player(p1), "player:custom:emote", None)
            .is_ok()
    );
    assert!(
        validate_state_bag_write_policy(
            p1,
            false,
            BagTarget::Entity(NetEntityId(5)),
            "entity:lights",
            Some(p1)
        )
        .is_ok()
    );
    // The car's owner shares its look (issue #112); nobody else may change it.
    assert!(
        validate_state_bag_write_policy(
            p1,
            false,
            BagTarget::Entity(NetEntityId(5)),
            "entity:look",
            Some(p1)
        )
        .is_ok()
    );
    assert_eq!(
        validate_state_bag_write_policy(
            p1,
            false,
            BagTarget::Entity(NetEntityId(5)),
            "entity:look",
            Some(p2)
        ),
        Err(StateBagViolation::UnownedEntityWrite { sender: p1 })
    );
    // The car's owner shares its radio (issue #163). By ownership alone a rider may not; the
    // server lets riders write `entity:radio` through its own seat check.
    assert!(
        validate_state_bag_write_policy(
            p1,
            false,
            BagTarget::Entity(NetEntityId(5)),
            "entity:radio",
            Some(p1)
        )
        .is_ok()
    );
    assert_eq!(
        validate_state_bag_write_policy(
            p1,
            false,
            BagTarget::Entity(NetEntityId(5)),
            "entity:radio",
            Some(p2)
        ),
        Err(StateBagViolation::UnownedEntityWrite { sender: p1 })
    );
    assert_eq!(
        validate_state_bag_write_policy(p1, false, BagTarget::Player(p1), "entity:radio", None),
        Err(StateBagViolation::ServerOnlyKey {
            key: "entity:radio".to_owned()
        })
    );
    assert!(validate_state_bag_write_policy(p1, true, BagTarget::Global, "world_weather", None).is_ok());
}

#[test]
fn exploit_weapon_damage_multiplier_and_vehicle_warp_hijack_are_caught() {
    let mut ac = AntiCheatEngine::default();
    let pid = PlayerId(40);
    let veh = NetEntityId(77);

    // Weapon damage multiplier cheats (e.g. 5x damage, NaN, negative).
    assert!(ac.validate_weapon_damage(pid, 35.0, 35.0).is_ok());
    assert!(ac.validate_weapon_damage(pid, 36.0, 35.0).is_ok()); // within 5% tolerance
    let dmg_err = ac
        .validate_weapon_damage(pid, 200.0, 35.0)
        .expect_err("5x damage must be rejected");
    assert_eq!(dmg_err.rule, AntiCheatRule::WeaponRange);
    assert_eq!(
        dmg_err.action,
        ac.policy().action_for(AntiCheatRule::WeaponRange)
    );
    assert!(ac.validate_weapon_damage(pid, -10.0, 35.0).is_err());
    assert!(ac.validate_weapon_damage(pid, f32::NAN, 35.0).is_err());
    assert!(ac.validate_weapon_damage(pid, f32::INFINITY, 35.0).is_err());

    // Vehicle locked hijack by non-owner.
    assert!(
        ac.validate_vehicle_state(pid, veh, [10.0, 10.0, 10.0], [0.0; 3], 0.05, false, true)
            .is_err()
    );
    // Vehicle non-finite & out-of-world & supersonic velocity.
    assert!(
        ac.validate_vehicle_state(pid, veh, [f32::NAN, 0.0, 0.0], [0.0; 3], 0.05, true, false)
            .is_err()
    );
    assert!(
        ac.validate_vehicle_state(
            pid,
            veh,
            [MAX_WORLD_XY + 500.0, 0.0, 10.0],
            [0.0; 3],
            0.05,
            true,
            false
        )
        .is_err()
    );
    assert!(
        ac.validate_vehicle_state(pid, veh, [10.0, 10.0, 10.0], [900.0, 0.0, 0.0], 0.05, true, false)
            .is_err()
    );
    // Legitimate driving anchor + normal step -> Ok!
    assert!(
        ac.validate_vehicle_state(pid, veh, [10.0, 10.0, 10.0], [50.0, 0.0, 0.0], 0.05, true, false)
            .is_ok()
    );
    assert!(
        ac.validate_vehicle_state(pid, veh, [12.5, 10.0, 10.0], [50.0, 0.0, 0.0], 0.05, true, false)
            .is_ok()
    );
    // Single-tick 2000 m vehicle warp -> caught!
    assert!(
        ac.validate_vehicle_state(
            pid,
            veh,
            [2012.5, 10.0, 10.0],
            [50.0, 0.0, 0.0],
            0.05,
            true,
            false
        )
        .is_err()
    );
}

#[test]
fn exploit_owned_lua_resources_reject_out_of_world_tp_spawn_and_unauth_admin() {
    let cfg = ServerConfig {
        enable_anticheat: false,
        allow_loopback_admin: false,
        resources_dir: bundled_resources_dir(),
        ensured_resources: vec![
            "americasm-lib".to_owned(),
            "americasm-permissions".to_owned(),
            "americasm-admin".to_owned(),
            "americasm-spawnmanager".to_owned(),
            "americasm-welcome".to_owned(),
        ],
        lua_sandbox: roomy_sandbox(),
        ..ServerConfig::default()
    };
    let mut sim = TestSim::new(cfg);
    let user = sim.join("RegularUser");
    let admin = sim.join("StaffAdmin");
    let admin_id = sim.id(admin);
    let user_id = sim.id(user);
    sim.send_pos(user, [100.0, 100.0, 20.0]);
    sim.send_pos(admin, [100.0, 100.0, 20.0]);
    sim.pump(Duration::from_millis(120));

    assert!(
        sim.server
            .dispatch_console_script_command(&format!("setgroup {} owner", admin_id.raw()))
            .unwrap()
    );
    sim.pump(Duration::from_millis(100));

    // 1. Non-admin tries `/setdefaultspawn 10 10 20` and `/tp 1 10 10 20` -> MUST be denied!
    let _ = sim.clients[user].send_chat("/setdefaultspawn 10 10 20");
    let _ = sim.clients[user].send_chat(&format!("/tp {} 10 10 20", user_id.raw()));
    // 2. Even an owner cannot `/tp` or `/setdefaultspawn` outside world bounds (40000 > 16000)!
    let _ = sim.clients[admin].send_chat(&format!("/tp {} 40000 0 20", user_id.raw()));
    let _ = sim.clients[admin].send_chat("/setdefaultspawn 40000 0 20");
    // 3. Spamming `americasm:welcome:request` 6 times gets throttled cleanly (<= 1 response).
    for _ in 0..6 {
        let _ = sim.clients[user].send_net_event("americasm:welcome:request", b"");
    }
    sim.pump(Duration::from_millis(200));

    let user_chat = sim.chat_lines(user);
    let admin_chat = sim.chat_lines(admin);
    assert!(
        user_chat
            .iter()
            .any(|l| l.to_ascii_lowercase().contains("denied")),
        "unprivileged user must be denied admin commands: {user_chat:?}"
    );
    assert!(
        admin_chat.iter().any(|l| l.contains("Usage: /tp")),
        "out-of-world /tp 40000 must be rejected: {admin_chat:?}"
    );
    assert!(
        admin_chat.iter().any(|l| l.contains("Invalid spawn")),
        "out-of-world /setdefaultspawn 40000 must be rejected: {admin_chat:?}"
    );
    let welcome_shows = sim.events[user]
        .iter()
        .filter(|e| matches!(e, ClientEvent::NetEvent { name, .. } if name == "americasm:welcome:show"))
        .count();
    assert!(
        welcome_shows <= 2,
        "welcome:request flood must be throttled, got {welcome_shows} shows"
    );
}

#[test]
fn regression_respawn_and_heal_in_flight_stale_hp_and_natural_regen_zero_fp() {
    let mut ac = AntiCheatEngine::new(AntiCheatPolicy {
        godmode: AntiCheatAction::Ban,
        godmode_damage_threshold: 150,
        ..Default::default()
    });

    // (a) ServerRespawn calls record_authorized_heal(pid, 200), then 3 stale in-flight DEAD (0 HP)
    //     packets arrive during RTT before the client's post-respawn 200 HP arrives -> 0% FP!
    let respawner = PlayerId(50);
    assert!(ac.report_observed_health(respawner, 0).is_ok());
    ac.record_authorized_heal(respawner, 200);
    for _ in 0..3 {
        assert!(
            ac.report_observed_health(respawner, 0).is_ok(),
            "stale in-flight DEAD packet after respawn must not flag godmode"
        );
    }
    assert!(
        ac.report_observed_health(respawner, 200).is_ok(),
        "post-respawn convergence back to authorized 200 HP must NOT trigger godmode"
    );
    // Subsequent real combat damage after respawn is still cleanly accounted for!
    ac.record_expected_damage(respawner, 160);
    assert!(
        ac.report_observed_health(respawner, 40).is_ok(),
        "legitimate post-respawn damage drop 200 -> 40 must be credited cleanly"
    );

    // (b) Medkit / SetPlayerHealth(200) followed by stale in-flight 40 HP then 200 HP -> 0% FP!
    let medkit_user = PlayerId(51);
    assert!(ac.report_observed_health(medkit_user, 40).is_ok());
    ac.record_authorized_heal(medkit_user, 200);
    assert!(ac.report_observed_health(medkit_user, 40).is_ok());
    assert!(
        ac.report_observed_health(medkit_user, 200).is_ok(),
        "in-flight low-HP packet after authorized heal must NOT trigger godmode"
    );

    // (c) Repeated environmental car-crash damage + legacy 200-HP natural regeneration to 150 HP
    //     (server-authorized 200 HP scale via `record_authorized_heal`) -> 0% FP!
    let driver = PlayerId(52);
    ac.record_authorized_heal(driver, 200);
    assert!(ac.report_observed_health(driver, 200).is_ok());
    for _ in 0..10 {
        assert!(ac.report_observed_health(driver, 80).is_ok());
        assert!(
            ac.report_observed_health(driver, 150).is_ok(),
            "legacy 200-HP natural regeneration <= 150 HP without unaccounted combat damage must never flag"
        );
    }
}

#[test]
fn exploit_rejected_weapon_shots_cannot_double_refill_fire_rate_tokens() {
    let mut ac = AntiCheatEngine::new(AntiCheatPolicy {
        fire_rate: AntiCheatAction::Kick,
        ..Default::default()
    });
    let pid = PlayerId(53);
    let t0 = Instant::now();
    // Min fire interval = 200 ms -> effective min_interval = 170 ms.
    // Spend initial 4.0-token burst via 3-shot burst + pause + 2 shots so tokens drop < 1.0.
    for s in 0..3u64 {
        assert!(
            ac.validate_weapon_shot(pid, 200, 120.0, 20.0, t0 + Duration::from_millis(s))
                .is_ok()
        );
    }
    let t_b2 = t0 + Duration::from_millis(200);
    assert!(ac.validate_weapon_shot(pid, 200, 120.0, 20.0, t_b2).is_ok());
    assert!(
        ac.validate_weapon_shot(pid, 200, 120.0, 20.0, t_b2 + Duration::from_millis(1))
            .is_ok()
    );
    // Now tokens are ~0.18 (< 1.0) and last_shot_at = t_b2 + 1ms.
    // EXPLOIT: spam 20 rejected shots at t_b2 + 50ms. Previously each rejected shot added
    // +49/170 = +0.29 tokens in-place without updating last_shot_at, minting tokens out of thin air!
    let t_spam = t_b2 + Duration::from_millis(50);
    for attempt in 0..20 {
        let err = ac
            .validate_weapon_shot(pid, 200, 120.0, 20.0, t_spam)
            .expect_err(&format!(
                "rejected shot #{attempt} at fixed timestamp must NEVER inflate tokens to pass"
            ));
        assert_eq!(err.rule, AntiCheatRule::FireRate);
    }
}

// =================================================================================================
// 6. QA Security Audit Closure Tests (SEC-CRIT-02..03, SEC-HIGH-01..04, SEC-MED-01)
// =================================================================================================

#[test]
fn sec_crit_02_untracked_vehicle_claim_cannot_bypass_on_foot_speed_or_fly() {
    let mut sim = TestSim::new(ServerConfig {
        enable_anticheat: true,
        anticheat: AntiCheatConfig {
            enabled: true,
            policy: AntiCheatPolicy {
                movement_speed: AntiCheatAction::Snapback,
                teleport: AntiCheatAction::Snapback,
                ..Default::default()
            },
        },
        ..ServerConfig::default()
    });
    let cheater = sim.join("SpoofedDriver");
    let pid = sim.id(cheater);
    let mut pos = [200.0f32, 300.0, 25.0];
    for _ in 0..10 {
        sim.send_pos(cheater, pos);
        sim.pump(Duration::from_millis(50));
    }

    // (a) Claim seat_idx = 0 (driver) with non-zero veh_model and NetEntityId::NONE while running
    //     on foot at 80 m/s -> MUST NOT be promoted to Vehicle mode; MUST trigger snapback!
    for _ in 0..25 {
        pos[0] += 80.0 * 0.05;
        sim.seq[cheater] = sim.seq[cheater].wrapping_add(1);
        let st = PlayerState {
            player_id: pid,
            seq: sim.seq[cheater],
            pos,
            vel: [80.0, 0.0, 0.0],
            seat_idx: 0,
            veh_model: americasm_server::RAGE9_TRANSIT_TAXI_KEY,
            veh_net_id: NetEntityId::NONE,
            veh_pos: pos,
            ..PlayerState::default()
        };
        let _ = sim.clients[cheater].send_local_state(&st);
        sim.pump(Duration::from_millis(50));
    }
    let ft_driver_spoof = sim.force_teleports[cheater].len();
    assert!(
        ft_driver_spoof > 0,
        "SEC-CRIT-02: untracked seat_idx=0 speedhack at 80 m/s must be snapped back (got 0)"
    );

    // (b) Claim seat_idx = 1 (untracked passenger) with spoofed vel[2] = 0.0 while climbing +30 m/s!
    let flyer = sim.join("SpoofedPassengerFly");
    let fly_pid = sim.id(flyer);
    let mut fpos = [220.0f32, 320.0, 25.0];
    for _ in 0..10 {
        sim.send_pos(flyer, fpos);
        sim.pump(Duration::from_millis(50));
    }
    for _ in 0..25 {
        fpos[2] += 30.0 * 0.05; // +1.5 m per 50 ms = +30 m/s climb
        sim.seq[flyer] = sim.seq[flyer].wrapping_add(1);
        let st = PlayerState {
            player_id: fly_pid,
            seq: sim.seq[flyer],
            pos: fpos,
            vel: [0.0, 0.0, 0.0], // spoofed zero vertical velocity
            seat_idx: 1,
            veh_model: americasm_server::RAGE9_TRANSIT_TAXI_KEY,
            veh_net_id: NetEntityId::NONE,
            veh_pos: fpos,
            ..PlayerState::default()
        };
        let _ = sim.clients[flyer].send_local_state(&st);
        sim.pump(Duration::from_millis(50));
    }
    let ft_passenger_fly = sim.force_teleports[flyer].len();
    assert!(
        ft_passenger_fly > 0,
        "SEC-CRIT-02: untracked passenger climbing +30 m/s with spoofed vel[2]=0 must be caught (got 0)"
    );

    // (c) Pure-vertical +12 m/s flyhack (dx=0, dy=0) spoofing seat_idx=2, veh_model!=0,
    //     veh_net_id=NONE, veh_pos=pos MUST be caught by horizontal-slope-bound climb limit!
    let vfly = sim.join("PureVerticalPassengerFly");
    let vfly_pid = sim.id(vfly);
    let mut vpos = [240.0f32, 340.0, 25.0];
    for _ in 0..10 {
        sim.send_pos(vfly, vpos);
        sim.pump(Duration::from_millis(50));
    }
    for _ in 0..35 {
        vpos[2] += 12.0 * 0.05; // +0.6 m per 50 ms = +12 m/s pure vertical (dx=dy=0)
        sim.seq[vfly] = sim.seq[vfly].wrapping_add(1);
        let st = PlayerState {
            player_id: vfly_pid,
            seq: sim.seq[vfly],
            pos: vpos,
            vel: [0.0, 0.0, 0.0],
            seat_idx: 2,
            veh_model: americasm_server::RAGE9_TRANSIT_TAXI_KEY,
            veh_net_id: NetEntityId::NONE,
            veh_pos: vpos,
            ..PlayerState::default()
        };
        let _ = sim.clients[vfly].send_local_state(&st);
        sim.pump(Duration::from_millis(50));
    }
    let ft_pure_vertical = sim.force_teleports[vfly].len();
    assert!(
        ft_pure_vertical > 0,
        "SEC-CRIT-02: pure-vertical +12 m/s UntrackedPassenger flyhack (dx=dy=0) must be caught (got 0)"
    );
}

#[test]
fn sec_crit_03_sawtooth_parachute_and_24tick_dip_flyhack_are_caught() {
    let mut ac = AntiCheatEngine::new(AntiCheatPolicy {
        movement_speed: AntiCheatAction::Snapback,
        ..Default::default()
    });
    let t0 = Instant::now();

    // (a) Saw-tooth ±0.41 m Z oscillation at 39 m/s horizontal must NOT engage Parachute mode!
    let saw_pid = PlayerId(61);
    let mut pos = [0.0f32, 0.0, 50.0];
    assert!(
        ac.validate_movement(saw_pid, pos, MovementMode::OnFoot, 0, false, t0)
            .is_ok()
    );
    let mut caught_saw = false;
    for i in 1..=30u64 {
        pos[0] += 39.0 * 0.05; // 39 m/s horizontal
        pos[2] = if i % 2 == 1 { 49.59 } else { 50.0 }; // -0.41 m dip every odd tick
        if let Err(f) = ac.validate_movement(
            saw_pid,
            pos,
            MovementMode::OnFoot,
            0,
            false,
            t0 + Duration::from_millis(i * 50),
        ) {
            assert_eq!(f.rule, AntiCheatRule::MovementSpeed);
            caught_saw = true;
            break;
        }
    }
    assert!(
        caught_saw,
        "SEC-CRIT-03: saw-tooth ±0.41 m Z oscillation at 39 m/s must be flagged as MovementSpeed"
    );

    // (b) 24-tick climb (+14 m) + 1-tick -0.45 m dip repeated to +40 m must NOT reset climb budget!
    let fly_pid = PlayerId(62);
    let mut fpos = [0.0f32, 0.0, 20.0];
    assert!(
        ac.validate_movement(fly_pid, fpos, MovementMode::OnFoot, 0, false, t0)
            .is_ok()
    );
    let mut caught_fly = false;
    let mut tick = 0u64;
    'outer: for _cycle in 0..4 {
        for _ in 0..24 {
            tick += 1;
            fpos[2] += 0.58; // +11.6 m/s vertical climb (~13.92 m in 24 ticks)
            if let Err(f) = ac.validate_movement(
                fly_pid,
                fpos,
                MovementMode::OnFoot,
                0,
                false,
                t0 + Duration::from_millis(tick * 50),
            ) {
                assert_eq!(f.rule, AntiCheatRule::MovementSpeed);
                caught_fly = true;
                break 'outer;
            }
        }
        // Single -0.45 m dip tick that previously triggered Parachute and reset climb_budget_m to 100%!
        tick += 1;
        fpos[2] -= 0.45;
        let _ = ac.validate_movement(
            fly_pid,
            fpos,
            MovementMode::OnFoot,
            0,
            false,
            t0 + Duration::from_millis(tick * 50),
        );
    }
    assert!(
        caught_fly,
        "SEC-CRIT-03: 24-tick climb + 1-tick dip infinite flyhack must be flagged as MovementSpeed"
    );
}

#[test]
fn sec_high_01_unlocked_player_cannot_repeatable_teleport_via_creator_stage() {
    let Some((stage, _)) = americasm_proto::CREATOR_STAGE else {
        return;
    };
    let mut sim = TestSim::new(ServerConfig {
        enable_anticheat: true,
        anticheat: AntiCheatConfig {
            enabled: true,
            policy: AntiCheatPolicy {
                teleport: AntiCheatAction::Snapback,
                ..Default::default()
            },
        },
        ..ServerConfig::default()
    });
    let player = sim.join("CreatorAbuser");
    let spawn = [stage[0] + 4000.0, stage[1] + 4000.0, 60.0];

    // Legitimate first-join creator entry and exit (matches integration.rs creator flow).
    sim.send_pos(player, spawn);
    sim.pump(Duration::from_millis(120));
    sim.send_pos(player, [stage[0], stage[1], spawn[2]]);
    sim.pump(Duration::from_millis(120));
    sim.send_pos(player, stage);
    sim.pump(Duration::from_millis(120));
    sim.send_pos(player, spawn);
    sim.pump(Duration::from_millis(120));
    let ft_before = sim.force_teleports[player].len();
    assert_eq!(
        ft_before, 0,
        "legitimate one-shot creator entry/exit must have 0 snapbacks"
    );

    // Wait past the 5 s ClientGuard teleport grace window so the 2nd exploit teleport is judged cleanly.
    sim.pump(Duration::from_millis(5200));
    sim.send_pos(player, spawn);
    sim.pump(Duration::from_millis(60));

    // EXPLOIT: teleport back onto CREATOR_STAGE (~5.6 km away) a second time!
    sim.send_pos(player, stage);
    sim.pump(Duration::from_millis(120));
    let ft_after = sim.force_teleports[player].len();
    assert!(
        ft_after > ft_before,
        "SEC-HIGH-01: repeatable teleport back to CREATOR_STAGE must be snapped back"
    );
}

/// Live 3.2.0 (ASX identity): the character is saved and locked while the player is still in the
/// Creator, and stage positions keep arriving until the Creator closes. The one exit off the stage
/// must still be accepted after that; jumping back onto the stage must not.
#[test]
fn sec_high_01_character_locked_on_stage_still_gets_its_one_exit() {
    let (Some((stage, _)), Some((landing, _))) = (
        americasm_proto::CREATOR_STAGE,
        americasm_proto::NEW_CHARACTER_SPAWN,
    ) else {
        return;
    };
    let mut sim = TestSim::new(ServerConfig {
        enable_anticheat: true,
        anticheat: AntiCheatConfig {
            enabled: true,
            policy: AntiCheatPolicy {
                teleport: AntiCheatAction::Snapback,
                ..Default::default()
            },
        },
        ..ServerConfig::default()
    });
    let player = sim.join("LockedOnStage");
    let spawn = [stage[0] + 4000.0, stage[1] + 4000.0, 60.0];
    sim.send_pos(player, spawn);
    sim.pump(Duration::from_millis(120));
    sim.send_pos(player, stage);
    sim.pump(Duration::from_millis(120));
    // Time in the Creator outlasts the entry grace.
    sim.pump(Duration::from_millis(5200));
    sim.send_pos(player, stage);
    sim.pump(Duration::from_millis(120));
    let _ = sim.clients[player].send_character_create(&americasm_proto::CharacterCreateRequest {
        appearance: americasm_proto::CharacterAppearance {
            first_name: "Locked".to_owned(),
            last_name: "Exit".to_owned(),
            ped_model: 0x682F_7549_0EDA_43FB,
            ..americasm_proto::CharacterAppearance::default()
        },
    });
    sim.pump(Duration::from_millis(200));
    // Locked now, but the Creator is still closing.
    sim.send_pos(player, [stage[0] + 0.2, stage[1], stage[2]]);
    sim.pump(Duration::from_millis(120));
    sim.send_pos(player, landing);
    sim.pump(Duration::from_millis(120));
    let after_exit = sim.force_teleports[player].len();
    assert_eq!(
        after_exit, 0,
        "leaving the Creator stage after the character was locked was snapped back"
    );

    sim.pump(Duration::from_millis(5200));
    sim.send_pos(player, landing);
    sim.pump(Duration::from_millis(60));
    sim.send_pos(player, stage);
    sim.pump(Duration::from_millis(120));
    assert!(
        sim.force_teleports[player].len() > after_exit,
        "a locked character jumped back onto the Creator stage without a snap-back"
    );
}

#[test]
fn sec_high_02_raw_shop_appearance_without_paid_order_is_rejected_when_shops_active() {
    let mut cfg = ServerConfig {
        enable_anticheat: false,
        resources_dir: bundled_resources_dir(),
        ensured_resources: vec![
            "americasm-lib".to_owned(),
            "americasm-economy".to_owned(),
            "americasm-shops".to_owned(),
        ],
        lua_sandbox: roomy_sandbox(),
        ..ServerConfig::default()
    };
    cfg.shop_zones.push(americasm_proto::ShopZone {
        id: "midtown_clothing_1".to_owned(),
        kind: americasm_proto::ShopKind::Clothing,
        name: "Midtown Clothing".to_owned(),
        pos: [75.5, -1392.9, 29.4],
        radius: 15.0,
    });
    let mut sim = TestSim::new(cfg);
    let buyer = sim.join("FreeStylingCheater");
    // Create and lock character first so apply_shop_appearance would otherwise accept!
    let _ = sim.clients[buyer].send_character_create(&americasm_proto::CharacterCreateRequest {
        appearance: americasm_proto::CharacterAppearance {
            first_name: "Free".to_owned(),
            last_name: "Styler".to_owned(),
            ped_model: 0x682F_7549_0EDA_43FB,
            ..americasm_proto::CharacterAppearance::default()
        },
    });
    sim.send_pos(buyer, [75.5, -1392.9, 29.4]);
    sim.pump(Duration::from_millis(200));
    sim.world_events[buyer].clear();

    // Send raw ReliableMsg::ShopAppearance with $0 / no paid styling purchase!
    let mut cloth = ShopAppearanceRequest::clothing("midtown_clothing_1");
    cloth.top_drawable = Some(77);
    let _ = sim.clients[buyer].send_shop_appearance(&cloth);
    sim.pump(Duration::from_millis(200));

    let ack = sim.world_events[buyer]
        .iter()
        .find_map(|e| match e {
            WorldSyncEvent::CharacterResult(a) => Some(a.clone()),
            _ => None,
        })
        .expect("server must respond with CharacterResult");
    assert!(
        !ack.accepted && ack.reason.contains("not paid"),
        "SEC-HIGH-02: raw ShopAppearance without paid order must be rejected as unpaid when americasm-shops is active, got {ack:?}"
    );

    // Part 2: Funded player places a real styling order (`cta:shops:buy`), sends ShopAppearance,
    // and IMMEDIATELY disconnects without Lua confirmation -> cash MUST be debited atomically
    // when ShopAppearance persists (zero free styling via disconnect/skip-confirm)!
    let paid_buyer = sim.join("DisconnectFreeStylingAttempt");
    let paid_pid = sim.id(paid_buyer);
    let paid_cta = sim.clients[paid_buyer]
        .identity_id()
        .expect("identity")
        .as_str()
        .to_owned();
    let _ = sim.clients[paid_buyer].send_character_create(&americasm_proto::CharacterCreateRequest {
        appearance: americasm_proto::CharacterAppearance {
            first_name: "Paid".to_owned(),
            last_name: "Styler".to_owned(),
            ped_model: 0x682F_7549_0EDA_43FB,
            ..americasm_proto::CharacterAppearance::default()
        },
    });
    // Place player inside default `americasm-shops` clothing zone (`clothing_downtown` at
    // `-5099.4, 3538.4, 72.1`) AND add matching server shop zone so both Lua & Rust accept.
    sim.send_pos(paid_buyer, [75.5, -1392.9, 29.4]);
    sim.pump(Duration::from_millis(120));
    // Give player $500 cash via console `/givecash` and place authorized styling token via
    // server-side authoritative bag (matching what `americasm-shops` writes on `cta:shops:buy`).
    let give_cmd = americasm_server::ServerCommand::parse(&format!("givecash {} 500", paid_pid.raw()))
        .unwrap()
        .unwrap();
    let _ = sim.server.execute_command(give_cmd);
    sim.pump(Duration::from_millis(150));
    let parse_cash_bag = |server: &Server, pid: PlayerId| -> i64 {
        let Some(BagValue::Str(json)) = server
            .state_bags()
            .get(BagTarget::Player(pid), americasm_server::ECONOMY_BAG_KEY)
        else {
            panic!("expected economy:balance state bag");
        };
        let rest = json
            .split("\"cash\":")
            .nth(1)
            .expect("cash field in economy:balance JSON");
        let digits: String = rest
            .chars()
            .take_while(|c| c.is_ascii_digit() || *c == '-')
            .collect();
        digits.parse::<i64>().expect("parse cash int")
    };
    let before_cash = parse_cash_bag(&sim.server, paid_pid);
    assert!(before_cash >= 500, "expected >= 500 cash, got {before_cash}");

    // Authorize a $150 styling order via the REAL Lua `cta:shops:buy` NetEvent (`outfit_street`),
    // then send ShopAppearance and skip Lua confirmation / disconnect immediately!
    let buy_payload = encode_script_args(&[
        ScriptValue::Str("outfit_street".to_owned()),
        ScriptValue::Int(1),
    ])
    .unwrap();
    let _ = sim.clients[paid_buyer].send_net_event("cta:shops:buy", &buy_payload);
    sim.pump(Duration::from_millis(200));
    sim.world_events[paid_buyer].clear();
    let mut paid_cloth = ShopAppearanceRequest::clothing("midtown_clothing_1");
    paid_cloth.top_drawable = Some(42);
    let _ = sim.clients[paid_buyer].send_shop_appearance(&paid_cloth);
    sim.pump(Duration::from_millis(150));

    let paid_ack = sim.world_events[paid_buyer]
        .iter()
        .find_map(|e| match e {
            WorldSyncEvent::CharacterResult(a) => Some(a.clone()),
            _ => None,
        })
        .expect("server must respond to authorized ShopAppearance");
    assert!(
        paid_ack.accepted,
        "funded authorized ShopAppearance must succeed, got {paid_ack:?}"
    );
    // Cash MUST ALREADY be debited by $150 BEFORE any Lua confirmation or disconnect!
    let after_cash = parse_cash_bag(&sim.server, paid_pid);
    assert_eq!(
        after_cash,
        before_cash - 150,
        "SEC-HIGH-02: ShopAppearance MUST debit $150 atomically on persist (no free styling on disconnect)"
    );
    // Replaying a 2nd ShopAppearance without a fresh order MUST be rejected!
    sim.world_events[paid_buyer].clear();
    let mut replay_cloth = ShopAppearanceRequest::clothing("midtown_clothing_1");
    replay_cloth.top_drawable = Some(88);
    let _ = sim.clients[paid_buyer].send_shop_appearance(&replay_cloth);
    sim.pump(Duration::from_millis(150));
    let replay_ack = sim.world_events[paid_buyer]
        .iter()
        .find_map(|e| match e {
            WorldSyncEvent::CharacterResult(a) => Some(a.clone()),
            _ => None,
        })
        .expect("server must respond to replayed ShopAppearance");
    assert!(
        !replay_ack.accepted,
        "SEC-HIGH-02: replayed ShopAppearance after settled token must be rejected, got {replay_ack:?}"
    );
    // Disconnect immediately without sending Lua confirmation -> no refund, debit persisted!
    sim.clients[paid_buyer].disconnect("quit");
    sim.pump(Duration::from_millis(150));
    let _ = paid_cta;
}

#[test]
fn sec_high_03_lethal_pvp_hit_in_flight_non_dead_packet_does_not_false_kick_godmode() {
    let mut sim = TestSim::new(ServerConfig {
        enable_anticheat: true,
        disable_sp_economy: false,
        anticheat: AntiCheatConfig {
            enabled: true,
            policy: AntiCheatPolicy {
                godmode: AntiCheatAction::Kick,
                godmode_damage_threshold: 100,
                ..Default::default()
            },
        },
        ..ServerConfig::default()
    });
    let shooter = sim.join("Shooter");
    let victim = sim.join("InnocentVictim");
    let shooter_id = sim.id(shooter);
    let victim_id = sim.id(victim);
    let s_pos = [100.0f32, 100.0, 20.0];
    let v_pos = [105.0f32, 100.0, 20.0];
    for _ in 0..5 {
        sim.send_pos(shooter, s_pos);
        sim.send_pos(victim, v_pos);
        sim.pump(Duration::from_millis(50));
    }

    // Fire lethal pistol headshot burst (2x 50 dmg = 100 lethal damage) into victim.
    for shot in 0..4u32 {
        let _ = sim.clients[shooter].send_weapon_fire(&WeaponFireEvent {
            shooter_id,
            shot_seq: shot + 1,
            client_time_ms: 0,
            weapon_hash: 0x1b06_d571,
            origin: [s_pos[0], s_pos[1], s_pos[2] + 0.65],
            dir: [1.0, 0.0, 0.0],
            claimed_target: Some(victim_id),
            claimed_hit_pos: [v_pos[0], v_pos[1], v_pos[2] + 0.65],
            headshot: true,
        });
        sim.pump(Duration::from_millis(260));
    }
    let saw_lethal = sim.world_events[victim].iter().any(|e| {
        matches!(e, WorldSyncEvent::DamageAck(ack) if ack.accepted && ack.lethal)
    });
    assert!(
        saw_lethal,
        "SEC-HIGH-03 setup must actually land a lethal PvP hit before testing in-flight LocalState"
    );

    // Immediately while lethal DamageAck/PlayerDied is still in flight (within RTT),
    // victim's pre-death non-DEAD LocalState packet arrives!
    sim.send_pos(victim, v_pos);
    sim.pump(Duration::from_millis(80));

    assert_eq!(
        sim.clients[victim].status(),
        ConnectionStatus::Connected,
        "SEC-HIGH-03: innocent victim with in-flight pre-death LocalState must NOT be false-kicked for Godmode"
    );
}

#[test]
fn sec_high_04_natural_regen_to_150_then_pvp_damage_does_not_false_flag_godmode() {
    let mut ac = AntiCheatEngine::new(AntiCheatPolicy {
        godmode: AntiCheatAction::Kick,
        godmode_damage_threshold: 150,
        ..Default::default()
    });
    let pid = PlayerId(64);
    // Server authorizes legacy 200 HP scale on spawn; player drops to 10 HP from environmental fall.
    ac.record_authorized_heal(pid, 200);
    assert!(ac.report_observed_health(pid, 200).is_ok());
    assert!(ac.report_observed_health(pid, 10).is_ok());
    // Naturally regenerates to 150 HP (legacy half-health regen).
    assert!(ac.report_observed_health(pid, 80).is_ok());
    assert!(ac.report_observed_health(pid, 150).is_ok());
    // Now takes 150 PvP damage (150 -> 0 HP) -> MUST be credited cleanly without false kick!
    ac.record_expected_damage(pid, 150);
    assert!(
        ac.report_observed_health(pid, 0).is_ok(),
        "SEC-HIGH-04: innocent player who naturally regenerated 10 -> 150 HP and then took 150 PvP damage (150 -> 0) must NOT be kicked for Godmode"
    );
    // Even taking 150 damage (150 -> 10 HP, still alive!) MUST NOT false-flag!
    let pid2 = PlayerId(65);
    ac.record_authorized_heal(pid2, 200);
    assert!(ac.report_observed_health(pid2, 200).is_ok());
    assert!(ac.report_observed_health(pid2, 10).is_ok());
    assert!(ac.report_observed_health(pid2, 150).is_ok());
    ac.record_expected_damage(pid2, 150);
    assert!(
        ac.report_observed_health(pid2, 10).is_ok(),
        "SEC-HIGH-04: 10 -> 150 regen then 150 PvP damage leaving 10 HP must NOT false-kick Godmode"
    );
}

#[test]
fn sec_med_01_anticheat_v2_snapback_syncs_client_guard_without_ping_pong() {
    let mut sim = TestSim::new(ServerConfig {
        enable_anticheat: true,
        anticheat: AntiCheatConfig {
            enabled: true,
            policy: AntiCheatPolicy {
                movement_speed: AntiCheatAction::Snapback,
                ..Default::default()
            },
        },
        ..ServerConfig::default()
    });
    let p = sim.join("SnapbackSync");
    let anchor = [300.0f32, 300.0, 25.0];
    for _ in 0..5 {
        sim.send_pos(p, anchor);
        sim.pump(Duration::from_millis(50));
    }
    // Climb at 18 m/s (0.90 m per 50 ms) so ClientGuard accepts each step while anticheat_v2
    // exhausts its 10 m climb budget and emits a Snapback.
    let mut pos = anchor;
    let mut snap_pos = None;
    for _ in 0..30 {
        pos[2] += 0.90;
        sim.send_pos(p, pos);
        sim.pump(Duration::from_millis(50));
        if let Some(ft) = sim.force_teleports[p].last() {
            snap_pos = Some(ft.pos);
            break;
        }
    }
    let sp = snap_pos.expect("expected anticheat_v2 climb snapback");
    let count_after_first = sim.force_teleports[p].len();

    // Honest client immediately obeys ForceTeleport within 20 ms!
    sim.send_pos(p, sp);
    sim.pump(Duration::from_millis(20));
    sim.send_pos(p, [sp[0] + 0.2, sp[1], sp[2]]);
    sim.pump(Duration::from_millis(100));

    let count_after_obey = sim.force_teleports[p].len();
    assert_eq!(
        count_after_obey, count_after_first,
        "SEC-MED-01: obeying anticheat_v2 snapback within < 50 ms must not trigger a second ClientGuard snapback"
    );
}

#[test]
fn sec_med_05_06_07_native_ace_deny_ems_revive_cmd_and_creator_escape_blocked() {
    let cfg = ServerConfig {
        enable_anticheat: false,
        allow_loopback_admin: false,
        resources_dir: bundled_resources_dir(),
        ensured_resources: vec![
            "americasm-lib".to_owned(),
            "americasm-permissions".to_owned(),
            "americasm-admin".to_owned(),
            "americasm-death-respawn".to_owned(),
            "americasm-character-creator".to_owned(),
        ],
        lua_sandbox: roomy_sandbox(),
        ..ServerConfig::default()
    };
    let mut sim = TestSim::new(cfg);
    let ems = sim.join("EmsMedic");
    let patient = sim.join("FarPatient");
    let ems_id = sim.id(ems);
    let patient_id = sim.id(patient);
    sim.send_pos(ems, [0.0, 0.0, 20.0]);
    sim.send_pos(patient, [5000.0, 0.0, 20.0]);
    sim.pump(Duration::from_millis(150));

    // Promote `ems` to group `ems` (grants `medical.revive`).
    assert!(
        sim.server
            .dispatch_console_script_command(&format!("setgroup {} ems", ems_id.raw()))
            .unwrap()
    );
    sim.pump(Duration::from_millis(100));

    // Down the far patient and test `/revive <patient>` from 5000m away (`SEC-MED-06`) -> DENIED!
    let _ = sim.clients[patient].send_player_died(&PlayerDied {
        player_id: patient_id,
        killer_id: None,
        weapon_hash: 0,
        pos: [5000.0, 0.0, 20.0],
    });
    sim.pump(Duration::from_millis(150));
    let _ = sim.clients[ems].send_chat(&format!("/revive {}", patient_id.raw()));
    sim.pump(Duration::from_millis(150));
    assert_eq!(
        sim.server
            .state_bags()
            .get(BagTarget::Player(patient_id), "player:downed"),
        Some(&BagValue::Bool(true)),
        "SEC-MED-06: non-admin EMS `/revive` from 5000m away must be denied"
    );

    // Down the EMS medic and test self-`/revive` (`SEC-MED-06`) + `cta:creator:begin` escape (`SEC-MED-07`) -> BOTH DENIED!
    let _ = sim.clients[ems].send_player_died(&PlayerDied {
        player_id: ems_id,
        killer_id: None,
        weapon_hash: 0,
        pos: [0.0, 0.0, 20.0],
    });
    sim.pump(Duration::from_millis(150));
    let _ = sim.clients[ems].send_chat(&format!("/revive {}", ems_id.raw()));
    let _ = sim.clients[ems].send_net_event("cta:creator:begin", b"");
    sim.pump(Duration::from_millis(150));
    assert_eq!(
        sim.server
            .state_bags()
            .get(BagTarget::Player(ems_id), "player:downed"),
        Some(&BagValue::Bool(true)),
        "SEC-MED-06: downed EMS medic must not be able to self-`/revive`"
    );
    assert_ne!(
        sim.server
            .state_bags()
            .get(BagTarget::Player(ems_id), "creator:active"),
        Some(&BagValue::Bool(true)),
        "SEC-MED-07: downed player must not escape into Character Creator routing bucket"
    );

    // SEC-MED-05: Promote patient to `admin` group, then add explicit native ACE `deny` for
    // `command.tp` on patient's `identifier.<cta>` -> `/tp` MUST be DENIED despite Lua admin group!
    assert!(
        sim.server
            .dispatch_console_script_command(&format!("setgroup {} admin", patient_id.raw()))
            .unwrap()
    );
    let patient_cta = sim.clients[patient]
        .identity_id()
        .expect("patient identity")
        .as_str()
        .to_owned();
    let deny_cmd = americasm_server::ServerCommand::parse(&format!(
        "add_ace identifier.{patient_cta} command.tp deny"
    ))
    .unwrap()
    .unwrap();
    let _ = sim.server.execute_command(deny_cmd);
    sim.pump(Duration::from_millis(100));
    sim.events[patient].clear();
    let _ = sim.clients[patient].send_chat(&format!("/tp {} 10 10 20", patient_id.raw()));
    sim.pump(Duration::from_millis(150));
    let chat = sim.chat_lines(patient);
    assert!(
        chat.iter().any(|l| l.to_ascii_lowercase().contains("denied")),
        "SEC-MED-05: native ACE explicit deny must override americasm-permissions admin group: {chat:?}"
    );
}

#[test]
fn sec_crit_02_r2_zigzag_helical_flyhack_and_spoofed_model_speedhack_are_caught() {
    let mut sim = TestSim::new(ServerConfig {
        enable_anticheat: true,
        anticheat: AntiCheatConfig {
            enabled: true,
            policy: AntiCheatPolicy {
                movement_speed: AntiCheatAction::Snapback,
                teleport: AntiCheatAction::Snapback,
                ..Default::default()
            },
        },
        ..ServerConfig::default()
    });

    // (a) Bypass A1: In-place zig-zag +9.8 m/s flyhack (`dx = ±1.15 m, dz = +0.49 m` per 50 ms)
    //     even while spoofing the real RAGE9 taxi archetype key (`RAGE9_TRANSIT_TAXI_KEY`) & matching vel!
    let zig = sim.join("ZigZagFlyer");
    let zig_pid = sim.id(zig);
    let mut zpos = [100.0f32, 100.0, 25.0];
    for _ in 0..8 {
        sim.send_pos(zig, zpos);
        sim.pump(Duration::from_millis(50));
    }
    for tick in 0..40u32 {
        let dir = if tick % 2 == 0 { 1.0 } else { -1.0 };
        zpos[0] += dir * 1.15;
        zpos[2] += 0.49;
        sim.seq[zig] = sim.seq[zig].wrapping_add(1);
        let st = PlayerState {
            player_id: zig_pid,
            seq: sim.seq[zig],
            pos: zpos,
            vel: [dir * 23.0, 0.0, 9.8],
            seat_idx: 1,
            veh_model: americasm_server::RAGE9_TRANSIT_TAXI_KEY,
            veh_net_id: NetEntityId::NONE,
            veh_pos: zpos,
            ..PlayerState::default()
        };
        let _ = sim.clients[zig].send_local_state(&st);
        sim.pump(Duration::from_millis(50));
    }
    assert!(
        !sim.force_teleports[zig].is_empty(),
        "SEC-CRIT-02-R2: zig-zag dx=±1.15m dz=+0.49m UntrackedPassenger flyhack must be snapped back"
    );

    // (b) Bypass A2: Helical spiral +9.8 m/s flyhack (radius 4.0 m circular climb, no abrupt
    //     single-tick reversal) -> MUST be caught by rolling-window net-horizontal slope / tortuosity!
    let helix = sim.join("HelixFlyer");
    let helix_pid = sim.id(helix);
    let center = [200.0f32, 200.0];
    let radius = 4.0f32;
    let mut hpos = [center[0] + radius, center[1], 25.0];
    for _ in 0..8 {
        sim.send_pos(helix, hpos);
        sim.pump(Duration::from_millis(50));
    }
    for tick in 1..=60u32 {
        let prev = hpos;
        let theta = (tick as f32) * (23.0 * 0.05 / radius);
        hpos[0] = center[0] + radius * theta.cos();
        hpos[1] = center[1] + radius * theta.sin();
        hpos[2] += 0.49;
        let vel = [
            (hpos[0] - prev[0]) / 0.05,
            (hpos[1] - prev[1]) / 0.05,
            9.8,
        ];
        sim.seq[helix] = sim.seq[helix].wrapping_add(1);
        let st = PlayerState {
            player_id: helix_pid,
            seq: sim.seq[helix],
            pos: hpos,
            vel,
            seat_idx: 1,
            veh_model: americasm_server::RAGE9_TRANSIT_TAXI_KEY,
            veh_net_id: NetEntityId::NONE,
            veh_pos: hpos,
            ..PlayerState::default()
        };
        let _ = sim.clients[helix].send_local_state(&st);
        sim.pump(Duration::from_millis(50));
    }
    assert!(
        !sim.force_teleports[helix].is_empty(),
        "SEC-CRIT-02-R2: helical spiral +9.8 m/s UntrackedPassenger flyhack must be snapped back"
    );

    // (c) Bypass B1: Arbitrary non-transit `veh_model = 1` granting 44.9 m/s on-foot speedhack!
    let spoof_model = sim.join("ArbitraryModelSpeeder");
    let sm_pid = sim.id(spoof_model);
    let mut smpos = [300.0f32, 300.0, 25.0];
    for _ in 0..8 {
        sim.send_pos(spoof_model, smpos);
        sim.pump(Duration::from_millis(50));
    }
    for _ in 0..30 {
        smpos[0] += 44.5 * 0.05;
        sim.seq[spoof_model] = sim.seq[spoof_model].wrapping_add(1);
        let st = PlayerState {
            player_id: sm_pid,
            seq: sim.seq[spoof_model],
            pos: smpos,
            vel: [44.5, 0.0, 0.0],
            seat_idx: 1,
            veh_model: 1,
            veh_net_id: NetEntityId::NONE,
            veh_pos: smpos,
            ..PlayerState::default()
        };
        let _ = sim.clients[spoof_model].send_local_state(&st);
        sim.pump(Duration::from_millis(50));
    }
    assert!(
        !sim.force_teleports[spoof_model].is_empty(),
        "SEC-CRIT-02-R2: arbitrary veh_model=1 44.5 m/s speedhack must NOT get UntrackedPassenger envelope"
    );

    // (d) Bypass B2: Spoofed taxi hash with inconsistent `vel = [0, 0, 0]` moving at 44.5 m/s!
    let spoof_vel = sim.join("ZeroVelTaxiSpoofer");
    let sv_pid = sim.id(spoof_vel);
    let mut svpos = [400.0f32, 400.0, 25.0];
    for _ in 0..8 {
        sim.send_pos(spoof_vel, svpos);
        sim.pump(Duration::from_millis(50));
    }
    for _ in 0..30 {
        svpos[0] += 44.5 * 0.05;
        sim.seq[spoof_vel] = sim.seq[spoof_vel].wrapping_add(1);
        let st = PlayerState {
            player_id: sv_pid,
            seq: sim.seq[spoof_vel],
            pos: svpos,
            vel: [0.0, 0.0, 0.0],
            seat_idx: 1,
            veh_model: americasm_server::RAGE9_TRANSIT_TAXI_KEY,
            veh_net_id: NetEntityId::NONE,
            veh_pos: svpos,
            ..PlayerState::default()
        };
        let _ = sim.clients[spoof_vel].send_local_state(&st);
        sim.pump(Duration::from_millis(50));
    }
    assert!(
        !sim.force_teleports[spoof_vel].is_empty(),
        "SEC-CRIT-02-R2: velocity-inconsistent (vel=0) 44.5 m/s taxi spoof must be snapped back"
    );

    // (e) Zero-FP regression: Legitimate ambient taxi passenger riding a smooth road + gentle hill!
    let taxi = sim.join("HonestTaxiRider");
    let taxi_pid = sim.id(taxi);
    let mut tpos = [500.0f32, 500.0, 25.0];
    for _ in 0..8 {
        sim.send_pos(taxi, tpos);
        sim.pump(Duration::from_millis(50));
    }
    let tvel = [38.0f32, 5.0, 1.5]; // ~38.3 m/s smooth highway climb (~2.2 deg grade)
    for _ in 0..80 {
        tpos[0] += tvel[0] * 0.05;
        tpos[1] += tvel[1] * 0.05;
        tpos[2] += tvel[2] * 0.05;
        sim.seq[taxi] = sim.seq[taxi].wrapping_add(1);
        let st = PlayerState {
            player_id: taxi_pid,
            seq: sim.seq[taxi],
            pos: tpos,
            vel: tvel,
            seat_idx: 2,
            veh_model: americasm_server::RAGE9_TRANSIT_TAXI_KEY,
            veh_net_id: NetEntityId::NONE,
            veh_pos: tpos,
            ..PlayerState::default()
        };
        let _ = sim.clients[taxi].send_local_state(&st);
        sim.pump(Duration::from_millis(50));
    }
    assert_eq!(
        sim.force_teleports[taxi].len(),
        0,
        "SEC-CRIT-02-R2 zero-FP: honest ambient taxi passenger on smooth highway hill must have 0 snapbacks"
    );
}
