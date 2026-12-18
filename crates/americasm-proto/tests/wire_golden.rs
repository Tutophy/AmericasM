//! Frozen wire baseline shared by every AmericasM build (1.1.x, 2.0.0, forks).
//!
//! Each entry pins the exact bytes of one message as the released builds encode it. Crossplay
//! between builds of different ages depends on these bytes never changing, so this test must
//! keep passing **without editing an existing vector**:
//!
//! - never renumber, reuse or remove a message tag, an enum value or a flag bit;
//! - never reorder, resize or remove a field;
//! - add a message as a new tag with a new vector at the end of the list;
//! - add a field only at the end of a message, written only when it is set, and read as
//!   optional (see `WorldEnvState::enable_wanted_police`).
//!
//! Run with `WIRE_GOLDEN_PRINT=1` and `--nocapture` to print the current encodings.
//!
//! This file only uses API that exists since 1.1.6, so it can be dropped into an older
//! checkout to prove that checkout still speaks the same baseline.

use americasm_proto::{
    AnimSync, BagTarget, BagValue, CharacterAppearance, CharacterCreateRequest, CharacterResult,
    DamageAck, DoorState, EventTarget, ForceTeleport, NetEntityId, OwnershipTransfer, Packet,
    PacketHeader, PacketPayload, PeerInfo, PlayerDied, PlayerId, PlayerState, ReliableLane,
    ReliableMsg, ResourceManifestFile, ResourceManifestPacket, ServerInfo, ServerProfile,
    ServerRespawn, ShopAppearanceRequest, ShopKind, StateBagDelta, UnreliableMsg, VehicleState,
    VoiceFrame, VoiceRange, WeaponFireEvent, WorldEnvState, append_compact_player_state_wire,
    append_compact_vehicle_state_wire, begin_compact_state_snapshot,
    begin_compact_vehicle_snapshot, decode_packet, encode_packet, finish_compact_snapshot_packet,
    header_flags,
};

fn header(flags: u8) -> PacketHeader {
    PacketHeader {
        version: 2,
        flags,
        seq: 0x0102_0304,
        ack: 5,
        ack_bits: 6,
    }
}

fn player_state() -> PlayerState {
    PlayerState {
        player_id: PlayerId(7),
        seq: 9,
        tick_ms: 1000,
        pos: [1.5, -2.25, 30.0],
        heading: 0.5,
        vel: [0.25, 0.0, -1.0],
        ped_model: 0x1122_3344_5566_7788,
        weapon_hash: 0xa1b2_c3d4,
        flags: 5,
        veh_net_id: NetEntityId(42),
        veh_model: 0x0102_0304_0506_0708,
        veh_pos: [4.0, 5.0, 6.0],
        veh_heading: -0.5,
        seat_idx: 1,
    }
}

fn vehicle_state() -> VehicleState {
    VehicleState {
        net_id: NetEntityId(42),
        owner: PlayerId(7),
        model: 0x0102_0304_0506_0708,
        pos: [10.0, 20.0, 30.0],
        rot_quat: [0.0, 0.0, 0.0, 1.0],
        vel: [1.0, 2.0, 3.0],
        ang_vel: [0.5, 0.0, -0.5],
        steer_angle: 0.25,
        flags: 0x21,
        seat_occupants: vec![(0, PlayerId(7)), (1, PlayerId(8))],
        inputs: None,
    }
}

fn appearance() -> CharacterAppearance {
    CharacterAppearance {
        first_name: "Ada".to_owned(),
        last_name: "Low".to_owned(),
        ped_model: 0x1122_3344_5566_7788,
        hair_style: 3,
        hair_color: 4,
        beard_style: 5,
        top_drawable: 6,
        top_texture: 7,
        pants_drawable: 8,
        pants_texture: 9,
        shoes_drawable: 10,
        shoes_texture: 11,
        accessories_drawable: 12,
        accessories_texture: 13,
        hat: 0,
        glasses: 0,
        undershirt: 0,
        outfit: 0,
        settings: Vec::new(),
    }
}

fn bag_delta(target: BagTarget, value: BagValue) -> StateBagDelta {
    StateBagDelta {
        target,
        key: "k".to_owned(),
        value,
        revision: 3,
        replicated: true,
    }
}

fn reliable_samples() -> Vec<(&'static str, ReliableMsg)> {
    vec![
        (
            "01 Hello",
            ReliableMsg::Hello {
                protocol_version: 2,
                nickname: "ada".to_owned(),
                ped_model: 0x1122_3344_5566_7788,
            },
        ),
        (
            "02 Welcome",
            ReliableMsg::Welcome {
                player_id: PlayerId(7),
                server_info: ServerInfo {
                    name: "srv".to_owned(),
                    max_players: 64,
                    tick_rate_hz: 25,
                    server_profile: ServerProfile::High,
                    resources: vec!["a".to_owned(), "bc".to_owned()],
                },
                existing_players: vec![PeerInfo {
                    player_id: PlayerId(8),
                    nickname: "bob".to_owned(),
                    ped_model: 9,
                }],
            },
        ),
        (
            "03 PlayerJoin",
            ReliableMsg::PlayerJoin {
                player: PeerInfo {
                    player_id: PlayerId(8),
                    nickname: "bob".to_owned(),
                    ped_model: 9,
                },
            },
        ),
        (
            "04 PlayerLeave",
            ReliableMsg::PlayerLeave {
                player_id: PlayerId(8),
                reason: "quit".to_owned(),
            },
        ),
        (
            "05 Disconnect",
            ReliableMsg::Disconnect {
                reason: "bye".to_owned(),
            },
        ),
        (
            "06 SetModel",
            ReliableMsg::SetModel {
                player_id: PlayerId(7),
                ped_model: 0x1122_3344_5566_7788,
            },
        ),
        (
            "07 Ping",
            ReliableMsg::Ping {
                nonce: 1,
                client_time_ms: 2,
            },
        ),
        (
            "08 Pong",
            ReliableMsg::Pong {
                nonce: 1,
                client_time_ms: 2,
                server_time_ms: 3,
            },
        ),
        (
            "09 Chat",
            ReliableMsg::Chat {
                sender_id: PlayerId(7),
                sender_name: "ada".to_owned(),
                message: "hi".to_owned(),
            },
        ),
        (
            "10 NetEvent server",
            ReliableMsg::NetEvent {
                target: EventTarget::Server,
                sender_id: PlayerId(7),
                name: "ev".to_owned(),
                payload: vec![1, 2, 3],
            },
        ),
        (
            "10 NetEvent broadcast",
            ReliableMsg::NetEvent {
                target: EventTarget::Broadcast,
                sender_id: PlayerId(7),
                name: "ev".to_owned(),
                payload: vec![],
            },
        ),
        (
            "10 NetEvent player",
            ReliableMsg::NetEvent {
                target: EventTarget::Player(PlayerId(8)),
                sender_id: PlayerId(0),
                name: "ev".to_owned(),
                payload: vec![9],
            },
        ),
        (
            "11 StateBagDelta global null",
            ReliableMsg::StateBagDelta(bag_delta(BagTarget::Global, BagValue::Null)),
        ),
        (
            "11 StateBagDelta player bool",
            ReliableMsg::StateBagDelta(bag_delta(
                BagTarget::Player(PlayerId(7)),
                BagValue::Bool(true),
            )),
        ),
        (
            "11 StateBagDelta entity int",
            ReliableMsg::StateBagDelta(bag_delta(
                BagTarget::Entity(NetEntityId(42)),
                BagValue::Int(-2),
            )),
        ),
        (
            "11 StateBagDelta float",
            ReliableMsg::StateBagDelta(bag_delta(BagTarget::Global, BagValue::Float(1.5))),
        ),
        (
            "11 StateBagDelta str",
            ReliableMsg::StateBagDelta(bag_delta(BagTarget::Global, BagValue::Str("v".to_owned()))),
        ),
        (
            "11 StateBagDelta bytes",
            ReliableMsg::StateBagDelta(bag_delta(BagTarget::Global, BagValue::Bytes(vec![1, 2]))),
        ),
        (
            "12 OwnershipTransfer",
            ReliableMsg::OwnershipTransfer(OwnershipTransfer {
                net_id: NetEntityId(42),
                old_owner: PlayerId(7),
                new_owner: PlayerId(8),
                reason: "exit".to_owned(),
            }),
        ),
        (
            "13 WeaponFire",
            ReliableMsg::WeaponFire(WeaponFireEvent {
                shooter_id: PlayerId(7),
                shot_seq: 11,
                client_time_ms: 12,
                weapon_hash: 0xa1b2_c3d4,
                origin: [1.0, 2.0, 3.0],
                dir: [0.0, 1.0, 0.0],
                claimed_target: Some(PlayerId(8)),
                claimed_hit_pos: [4.0, 5.0, 6.0],
                headshot: true,
            }),
        ),
        (
            "14 DamageAck",
            ReliableMsg::DamageAck(DamageAck {
                shot_seq: 11,
                shooter_id: PlayerId(7),
                victim_id: PlayerId(8),
                weapon_hash: 0xa1b2_c3d4,
                accepted: true,
                damage: 25.0,
                remaining_health: 75.0,
                lethal: false,
                hit_pos: [4.0, 5.0, 6.0],
            }),
        ),
        (
            "15 PlayerDied",
            ReliableMsg::PlayerDied(PlayerDied {
                player_id: PlayerId(8),
                killer_id: Some(PlayerId(7)),
                weapon_hash: 0xa1b2_c3d4,
                pos: [4.0, 5.0, 6.0],
            }),
        ),
        (
            "16 ServerRespawn",
            ReliableMsg::ServerRespawn(ServerRespawn {
                player_id: PlayerId(8),
                pos: [4.0, 5.0, 6.0],
                heading: 1.0,
                ped_model: 9,
                health: 100.0,
            }),
        ),
        (
            "17 AnimSync",
            ReliableMsg::AnimSync(AnimSync {
                player_id: PlayerId(7),
                dict_hash: 1,
                clip_hash: 2,
                phase: 0.5,
                speed: 1.0,
                flags: 3,
            }),
        ),
        (
            "18 DoorState",
            ReliableMsg::DoorState(DoorState {
                door_hash: 0xdead_beef,
                locked: true,
                open_ratio: 0.5,
            }),
        ),
        (
            "19 WorldEnvState",
            ReliableMsg::WorldEnvState(WorldEnvState {
                hour: 13,
                minute: 14,
                second: 15,
                weather_hash: 1,
                next_weather_hash: 2,
                transition_pct: 0.5,
                freeze_clock: true,
                population_density: 0.75,
                server_controls_population: true,
                ..WorldEnvState::default()
            }),
        ),
        (
            "20 CharacterCreate",
            ReliableMsg::CharacterCreate(CharacterCreateRequest {
                appearance: appearance(),
            }),
        ),
        (
            "21 ShopAppearance",
            ReliableMsg::ShopAppearance(ShopAppearanceRequest {
                hair_style: Some(3),
                hair_color: Some(4),
                ..ShopAppearanceRequest::barber("shop1")
            }),
        ),
        (
            "21 ShopAppearance kind",
            ReliableMsg::ShopAppearance(ShopAppearanceRequest {
                kind: ShopKind::Clothing,
                top_drawable: Some(6),
                ..ShopAppearanceRequest::clothing("shop2")
            }),
        ),
        (
            "22 CharacterResult",
            ReliableMsg::CharacterResult(CharacterResult {
                accepted: true,
                locked: true,
                appearance: Some(appearance()),
                reason: "ok".to_owned(),
            }),
        ),
        (
            "23 StateBagBatch",
            ReliableMsg::StateBagBatch(vec![
                bag_delta(BagTarget::Global, BagValue::Int(1)),
                bag_delta(BagTarget::Player(PlayerId(7)), BagValue::Bool(false)),
            ]),
        ),
        (
            "24 ResourceManifest",
            ReliableMsg::ResourceManifest(ResourceManifestPacket {
                revision: 2,
                total_chunks: 1,
                chunk_index: 0,
                resource: "res".to_owned(),
                blake3_root: [0xaa; 32],
                files: vec![ResourceManifestFile {
                    path: "a.lua".to_owned(),
                    blake3: [0xbb; 32],
                    size: 1234,
                }],
            }),
        ),
        (
            "25 ForceTeleport",
            ReliableMsg::ForceTeleport(ForceTeleport {
                pos: [4.0, 5.0, 6.0],
                heading: 1.0,
                reason: "ac".to_owned(),
            }),
        ),
    ]
}

fn unreliable_samples() -> Vec<(&'static str, UnreliableMsg)> {
    vec![
        ("01 LocalState", UnreliableMsg::LocalState(player_state())),
        (
            "02 StateSnapshot",
            UnreliableMsg::StateSnapshot {
                server_tick: 100,
                server_time_ms: 4000,
                states: vec![player_state()],
            },
        ),
        (
            "03 Keepalive",
            UnreliableMsg::Keepalive {
                nonce: 1,
                client_time_ms: 2,
            },
        ),
        (
            "04 KeepaliveAck",
            UnreliableMsg::KeepaliveAck {
                nonce: 1,
                client_time_ms: 2,
                server_time_ms: 3,
            },
        ),
        (
            "05 LocalVehicleState",
            UnreliableMsg::LocalVehicleState(vehicle_state()),
        ),
        (
            "06 VehicleSnapshot",
            UnreliableMsg::VehicleSnapshot {
                server_tick: 100,
                vehicles: vec![vehicle_state()],
            },
        ),
        (
            "07 VoiceFrame",
            UnreliableMsg::VoiceFrame(VoiceFrame {
                speaker_id: PlayerId(7),
                seq: 3,
                codec_id: 0,
                sample_rate: 16000,
                channels: 1,
                range: VoiceRange::Shout,
                radio_freq: 0,
                data: vec![1, 2, 3, 4],
            }),
        ),
        (
            "10 LocalStateAcked",
            UnreliableMsg::LocalStateAcked {
                state: player_state(),
                acked_snapshot_tick: 99,
                ack_bits: 0xff,
            },
        ),
    ]
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Every baseline encoding, in a fixed order: `(label, hex of the whole inner packet)`.
fn current_encodings() -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (label, msg) in reliable_samples() {
        let lane = ReliableLane::for_message(&msg);
        let packet = Packet {
            header: header(header_flags::RELIABLE | lane.to_flag_bits()),
            payload: PacketPayload::Reliable(msg),
        };
        let wire = encode_packet(&packet).expect("encode reliable sample");
        assert_eq!(
            decode_packet(&wire).expect("decode reliable sample"),
            packet
        );
        out.push((format!("R {label}"), hex(&wire)));
    }
    for (label, msg) in unreliable_samples() {
        let packet = Packet {
            header: header(header_flags::UNRELIABLE),
            payload: PacketPayload::Unreliable(msg),
        };
        let wire = encode_packet(&packet).expect("encode unreliable sample");
        assert_eq!(
            decode_packet(&wire).expect("decode unreliable sample"),
            packet
        );
        out.push((format!("U {label}"), hex(&wire)));
    }

    // Compact quantized snapshots (tags 8 and 9) only exist as streaming encoders.
    for (label, high_precision, with_model) in [
        ("08 CompactStateSnapshot coarse", false, false),
        ("08 CompactStateSnapshot full", true, true),
    ] {
        let mut wire = Vec::new();
        let count_at =
            begin_compact_state_snapshot(header(header_flags::UNRELIABLE), 100, 4000, &mut wire);
        append_compact_player_state_wire(&player_state(), high_precision, with_model, &mut wire)
            .expect("compact player state");
        finish_compact_snapshot_packet(&mut wire, count_at, 1);
        decode_packet(&wire).expect("decode compact state snapshot");
        out.push((format!("U {label}"), hex(&wire)));
    }
    for (label, high_precision, with_model) in [
        ("09 CompactVehicleSnapshot coarse", false, false),
        ("09 CompactVehicleSnapshot full", true, true),
    ] {
        let mut wire = Vec::new();
        let count_at =
            begin_compact_vehicle_snapshot(header(header_flags::UNRELIABLE), 100, &mut wire);
        append_compact_vehicle_state_wire(&vehicle_state(), high_precision, with_model, &mut wire)
            .expect("compact vehicle state");
        finish_compact_snapshot_packet(&mut wire, count_at, 1);
        decode_packet(&wire).expect("decode compact vehicle snapshot");
        out.push((format!("U {label}"), hex(&wire)));
    }

    let ack = Packet {
        header: header(header_flags::ACK_ONLY | ReliableLane::Resources.to_flag_bits()),
        payload: PacketPayload::AckOnly,
    };
    out.push((
        "A AckOnly".to_owned(),
        hex(&encode_packet(&ack).expect("encode ack")),
    ));
    out
}

const GOLDEN: &str = include_str!("wire_golden.txt");

#[test]
fn wire_baseline_is_frozen() {
    let current = current_encodings();
    if std::env::var_os("WIRE_GOLDEN_PRINT").is_some() {
        for (label, wire) in &current {
            println!("{label} = {wire}");
        }
    }
    let golden: Vec<(&str, &str)> = GOLDEN
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| l.split_once(" = ").expect("golden line is `label = hex`"))
        .collect();
    assert_eq!(
        golden.len(),
        current.len(),
        "a baseline vector was added or removed; append new vectors, never drop old ones"
    );
    for ((label, wire), (golden_label, golden_wire)) in current.iter().zip(&golden) {
        assert_eq!(label, golden_label, "baseline vectors were reordered");
        assert_eq!(
            wire, golden_wire,
            "wire encoding of `{label}` changed; older builds can no longer read it"
        );
    }
}
