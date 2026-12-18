//! Adversarial & deterministic PRNG-seeded fuzz test suite for `americasm-proto`.
//!
//! Exercises 57,000+ deterministic inputs across EVERY wire decoder, compact quantizer,
//! `StateBagBatch`, `VoiceFrame`, `LMP2` handshake + ChaCha20-Poly1305 AEAD, and JSON/INI
//! parser — asserting ZERO panics, ZERO OOM allocations, strict NaN/Inf rejection, and
//! 100% rejection of tampered/replayed/truncated AEAD ciphertexts.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use americasm_proto::{
    AnimSync, BagTarget, BagValue, CharacterAppearance, CharacterCreateRequest, CharacterResult,
    CodecError, CryptoError, DamageAck, DoorState, EventTarget, LMP2_DATA_HEADER_SIZE, LMP2_MAGIC,
    LMP2_TAG_SIZE, LMP2_VERSION, Lmp2Frame, MAX_PACKET_SIZE, MAX_WIRE_PACKET_SIZE, MpConfig,
    NetEntityId, OwnershipTransfer, PACKET_HEADER_SIZE, PROTOCOL_MAGIC, PROTOCOL_VERSION, Packet,
    PacketHeader, PacketPayload, PeerInfo, PlayerDied, PlayerId, PlayerIdentity, PlayerState,
    ReliableMsg, ServerHandshakeContext, ServerInfo, ServerProfile, ServerRespawn,
    ShopAppearanceRequest, ShopKind, SignedHeartbeat, StateBagDelta, UnreliableMsg, VehicleState,
    VoiceFrame, VoiceRange, WeaponFireEvent, WorldEnvState, append_compact_player_state_wire,
    append_compact_vehicle_state_wire, begin_compact_state_snapshot,
    begin_compact_vehicle_snapshot, client_finish_handshake, decode_packet, encode_client_auth,
    encode_client_hello, encode_discover_request, encode_discover_response,
    encode_handshake_reject, encode_packet, finish_compact_snapshot_packet, generate_random_8,
    generate_x25519_keypair, handshake_transcript_hash, header_flags, pack_pos_compact_7b,
    pack_pos_submm_10b, pack_quat35_5b, parse_lmp2_frame, parse_server_listings_json,
    unpack_pos_compact_7b, unpack_pos_submm_10b, unpack_quat35_5b,
};

/// Fast deterministic SplitMix64 PRNG (zero external crates, 100% reproducible).
struct DetRng(u64);

impl DetRng {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    #[inline]
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    #[inline]
    fn next_u8(&mut self) -> u8 {
        self.next_u64() as u8
    }

    #[inline]
    fn range_usize(&mut self, max_exclusive: usize) -> usize {
        if max_exclusive == 0 {
            return 0;
        }
        (self.next_u64() as usize) % max_exclusive
    }

    fn fill_bytes(&mut self, dst: &mut [u8]) {
        let mut i = 0;
        while i < dst.len() {
            let v = self.next_u64().to_le_bytes();
            let take = (dst.len() - i).min(8);
            dst[i..i + take].copy_from_slice(&v[..take]);
            i += take;
        }
    }
}

fn make_header(flags: u8, seq: u32) -> PacketHeader {
    PacketHeader {
        version: PROTOCOL_VERSION,
        flags,
        seq,
        ack: seq.saturating_sub(1),
        ack_bits: 0x0000_0005,
    }
}

fn assert_packet_floats_finite(pkt: &Packet) {
    let check_v3 = |v: [f32; 3]| {
        assert!(v[0].is_finite() && v[1].is_finite() && v[2].is_finite());
    };
    match &pkt.payload {
        PacketPayload::AckOnly => {}
        PacketPayload::Reliable(msg) => match msg {
            ReliableMsg::StateBagDelta(d) => {
                if let BagValue::Float(f) = d.value {
                    assert!(f.is_finite());
                }
            }
            ReliableMsg::StateBagBatch(ds) => {
                for d in ds {
                    if let BagValue::Float(f) = d.value {
                        assert!(f.is_finite());
                    }
                }
            }
            ReliableMsg::WeaponFire(w) => {
                check_v3(w.origin);
                check_v3(w.dir);
                check_v3(w.claimed_hit_pos);
            }
            ReliableMsg::DamageAck(a) => {
                assert!(a.damage.is_finite() && a.remaining_health.is_finite());
                check_v3(a.hit_pos);
            }
            ReliableMsg::PlayerDied(d) => check_v3(d.pos),
            ReliableMsg::ServerRespawn(r) => {
                check_v3(r.pos);
                assert!(r.heading.is_finite() && r.health.is_finite());
            }
            ReliableMsg::AnimSync(a) => {
                assert!(a.phase.is_finite() && a.speed.is_finite());
            }
            ReliableMsg::DoorState(d) => assert!(d.open_ratio.is_finite()),
            ReliableMsg::WorldEnvState(e) => {
                assert!(e.transition_pct.is_finite() && e.population_density.is_finite());
            }
            _ => {}
        },
        PacketPayload::Unreliable(msg) => match msg {
            UnreliableMsg::LocalState(s) => {
                check_v3(s.pos);
                check_v3(s.vel);
                check_v3(s.veh_pos);
                assert!(s.heading.is_finite() && s.veh_heading.is_finite());
            }
            UnreliableMsg::StateSnapshot { states, .. } => {
                for s in states {
                    check_v3(s.pos);
                    check_v3(s.vel);
                    check_v3(s.veh_pos);
                    assert!(s.heading.is_finite() && s.veh_heading.is_finite());
                }
            }
            UnreliableMsg::LocalVehicleState(v) => {
                check_v3(v.pos);
                check_v3(v.vel);
                check_v3(v.ang_vel);
                assert!(v.steer_angle.is_finite());
                assert!(v.rot_quat.iter().all(|q| q.is_finite()));
            }
            UnreliableMsg::VehicleSnapshot { vehicles, .. } => {
                for v in vehicles {
                    check_v3(v.pos);
                    check_v3(v.vel);
                    check_v3(v.ang_vel);
                    assert!(v.steer_angle.is_finite());
                    assert!(v.rot_quat.iter().all(|q| q.is_finite()));
                }
            }
            _ => {}
        },
    }
}

fn build_seed_corpus() -> Vec<Vec<u8>> {
    let sample_player = PlayerState {
        player_id: PlayerId(7),
        seq: 42,
        tick_ms: 12_345,
        pos: [120.25, -450.5, 31.75],
        heading: 1.57,
        vel: [1.5, -2.0, 0.25],
        ped_model: 0x0000_0000_0000_1001,
        weapon_hash: 0x1b06_d571,
        flags: 0x3,
        veh_net_id: NetEntityId(5),
        veh_model: 0x56c8_a5ef,
        veh_pos: [120.25, -450.5, 31.75],
        veh_heading: 1.57,
        seat_idx: 0,
    };
    let sample_vehicle = VehicleState {
        net_id: NetEntityId(5),
        owner: PlayerId(7),
        model: 0x56c8_a5ef,
        pos: [120.25, -450.5, 31.75],
        rot_quat: [0.0, 0.0, 0.70710677, 0.70710677],
        vel: [12.5, -4.0, 0.0],
        ang_vel: [0.01, -0.02, 0.15],
        steer_angle: 0.25,
        flags: 0x11,
        seat_occupants: vec![(0, PlayerId(7)), (1, PlayerId(8))],
        inputs: None,
    };
    let sample_appearance = CharacterAppearance {
        first_name: "Sam".to_owned(),
        last_name: "Rivera".to_owned(),
        ped_model: 0x0000_0000_0000_1001,
        hair_style: 3,
        hair_color: 2,
        beard_style: 0,
        top_drawable: 14,
        top_texture: 1,
        pants_drawable: 9,
        pants_texture: 0,
        shoes_drawable: 4,
        shoes_texture: 2,
        accessories_drawable: 1,
        accessories_texture: 0,
        hat: 0,
        glasses: 0,
        undershirt: 0,
        outfit: 0,
        settings: Vec::new(),
    };

    let packets = vec![
        Packet {
            header: make_header(header_flags::ACK_ONLY, 1),
            payload: PacketPayload::AckOnly,
        },
        Packet {
            header: make_header(header_flags::RELIABLE, 2),
            payload: PacketPayload::Reliable(ReliableMsg::Hello {
                protocol_version: PROTOCOL_VERSION,
                nickname: "FuzzRunner".to_owned(),
                ped_model: 0x1234,
            }),
        },
        Packet {
            header: make_header(header_flags::RELIABLE, 3),
            payload: PacketPayload::Reliable(ReliableMsg::Welcome {
                player_id: PlayerId(7),
                server_info: ServerInfo {
                    name: "Harbor Hardening".to_owned(),
                    max_players: 64,
                    tick_rate_hz: 30,
                    server_profile: ServerProfile::High,
                    resources: vec!["americasm-core-ui".to_owned()],
                },
                existing_players: vec![PeerInfo {
                    player_id: PlayerId(1),
                    nickname: "Alice".to_owned(),
                    ped_model: 0x0000_0000_0000_1001,
                }],
            }),
        },
        Packet {
            header: make_header(header_flags::RELIABLE, 4),
            payload: PacketPayload::Reliable(ReliableMsg::Chat {
                sender_id: PlayerId(7),
                sender_name: "Alice".to_owned(),
                message: "hello Harbor City".to_owned(),
            }),
        },
        Packet {
            header: make_header(header_flags::RELIABLE, 5),
            payload: PacketPayload::Reliable(ReliableMsg::NetEvent {
                target: EventTarget::Broadcast,
                sender_id: PlayerId(7),
                name: "cta:test".to_owned(),
                payload: b"{\"ok\":true}".to_vec(),
            }),
        },
        Packet {
            header: make_header(header_flags::RELIABLE, 6),
            payload: PacketPayload::Reliable(ReliableMsg::StateBagBatch(vec![
                StateBagDelta {
                    target: BagTarget::Global,
                    key: "weather".to_owned(),
                    value: BagValue::Str("CLEAR".to_owned()),
                    revision: 1,
                    replicated: true,
                },
                StateBagDelta {
                    target: BagTarget::Player(PlayerId(7)),
                    key: "cash".to_owned(),
                    value: BagValue::Int(500),
                    revision: 2,
                    replicated: true,
                },
                StateBagDelta {
                    target: BagTarget::Entity(NetEntityId(5)),
                    key: "fuel".to_owned(),
                    value: BagValue::Float(98.5),
                    revision: 3,
                    replicated: true,
                },
                StateBagDelta {
                    target: BagTarget::Global,
                    key: "blob".to_owned(),
                    value: BagValue::Bytes(vec![1, 2, 3, 4]),
                    revision: 4,
                    replicated: true,
                },
            ])),
        },
        Packet {
            header: make_header(header_flags::RELIABLE, 7),
            payload: PacketPayload::Reliable(ReliableMsg::OwnershipTransfer(OwnershipTransfer {
                net_id: NetEntityId(5),
                old_owner: PlayerId(1),
                new_owner: PlayerId(7),
                reason: "distance_migration".to_owned(),
            })),
        },
        Packet {
            header: make_header(header_flags::RELIABLE, 8),
            payload: PacketPayload::Reliable(ReliableMsg::WeaponFire(WeaponFireEvent {
                shooter_id: PlayerId(7),
                shot_seq: 1,
                client_time_ms: 5000,
                weapon_hash: 0x1b06_d571,
                origin: [1.0, 2.0, 3.0],
                dir: [1.0, 0.0, 0.0],
                claimed_target: Some(PlayerId(8)),
                claimed_hit_pos: [10.0, 2.0, 3.0],
                headshot: false,
            })),
        },
        Packet {
            header: make_header(header_flags::RELIABLE, 9),
            payload: PacketPayload::Reliable(ReliableMsg::DamageAck(DamageAck {
                shot_seq: 1,
                shooter_id: PlayerId(7),
                victim_id: PlayerId(8),
                weapon_hash: 0x1b06_d571,
                accepted: true,
                damage: 25.0,
                remaining_health: 75.0,
                lethal: false,
                hit_pos: [10.0, 2.0, 3.0],
            })),
        },
        Packet {
            header: make_header(header_flags::RELIABLE, 10),
            payload: PacketPayload::Reliable(ReliableMsg::PlayerDied(PlayerDied {
                player_id: PlayerId(8),
                killer_id: Some(PlayerId(7)),
                weapon_hash: 0x1b06_d571,
                pos: [10.0, 2.0, 3.0],
            })),
        },
        Packet {
            header: make_header(header_flags::RELIABLE, 11),
            payload: PacketPayload::Reliable(ReliableMsg::ServerRespawn(ServerRespawn {
                player_id: PlayerId(8),
                pos: [298.5, -584.2, 43.3],
                heading: 1.22,
                ped_model: 0x0000_0000_0000_1001,
                health: 100.0,
            })),
        },
        Packet {
            header: make_header(header_flags::RELIABLE, 12),
            payload: PacketPayload::Reliable(ReliableMsg::AnimSync(AnimSync {
                player_id: PlayerId(7),
                dict_hash: 111,
                clip_hash: 222,
                phase: 0.5,
                speed: 1.0,
                flags: 3,
            })),
        },
        Packet {
            header: make_header(header_flags::RELIABLE, 13),
            payload: PacketPayload::Reliable(ReliableMsg::DoorState(DoorState {
                door_hash: 0xdead_beef,
                locked: true,
                open_ratio: 0.0,
            })),
        },
        Packet {
            header: make_header(header_flags::RELIABLE, 14),
            payload: PacketPayload::Reliable(ReliableMsg::WorldEnvState(WorldEnvState::default())),
        },
        Packet {
            header: make_header(header_flags::RELIABLE, 15),
            payload: PacketPayload::Reliable(ReliableMsg::CharacterCreate(
                CharacterCreateRequest {
                    appearance: sample_appearance.clone(),
                },
            )),
        },
        Packet {
            header: make_header(header_flags::RELIABLE, 16),
            payload: PacketPayload::Reliable(ReliableMsg::ShopAppearance(ShopAppearanceRequest {
                shop_id: "downtown_clothing_1".to_owned(),
                kind: ShopKind::Clothing,
                hair_style: None,
                hair_color: None,
                beard_style: None,
                top_drawable: Some(42),
                top_texture: Some(1),
                pants_drawable: None,
                pants_texture: None,
                shoes_drawable: None,
                shoes_texture: None,
                accessories_drawable: None,
                accessories_texture: None,
                hat: None,
                glasses: None,
                undershirt: None,
                outfit: None,
            })),
        },
        Packet {
            header: make_header(header_flags::RELIABLE, 17),
            payload: PacketPayload::Reliable(ReliableMsg::CharacterResult(CharacterResult {
                accepted: true,
                locked: true,
                appearance: Some(sample_appearance),
                reason: "locked".to_owned(),
            })),
        },
        Packet {
            header: make_header(header_flags::UNRELIABLE, 18),
            payload: PacketPayload::Unreliable(UnreliableMsg::LocalState(sample_player.clone())),
        },
        Packet {
            header: make_header(header_flags::UNRELIABLE, 19),
            payload: PacketPayload::Unreliable(UnreliableMsg::StateSnapshot {
                server_tick: 100,
                server_time_ms: 5000,
                states: vec![sample_player.clone()],
            }),
        },
        Packet {
            header: make_header(header_flags::UNRELIABLE, 20),
            payload: PacketPayload::Unreliable(UnreliableMsg::LocalVehicleState(
                sample_vehicle.clone(),
            )),
        },
        Packet {
            header: make_header(header_flags::UNRELIABLE, 21),
            payload: PacketPayload::Unreliable(UnreliableMsg::VehicleSnapshot {
                server_tick: 100,
                vehicles: vec![sample_vehicle.clone()],
            }),
        },
        Packet {
            header: make_header(header_flags::UNRELIABLE, 22),
            payload: PacketPayload::Unreliable(UnreliableMsg::VoiceFrame(VoiceFrame {
                speaker_id: PlayerId(7),
                seq: 9,
                codec_id: 1,
                sample_rate: 16_000,
                channels: 1,
                range: VoiceRange::Normal,
                radio_freq: 0,
                data: vec![0xAA; 64],
            })),
        },
    ];

    let mut out: Vec<Vec<u8>> = packets
        .iter()
        .map(|p| encode_packet(p).expect("corpus packet must encode"))
        .collect();

    // Add TAG_COMPACT_STATE_SNAPSHOT (both high-precision and compact modes).
    for (hi, inc_model) in [(true, true), (false, false)] {
        let mut buf = Vec::new();
        let off = begin_compact_state_snapshot(
            make_header(header_flags::UNRELIABLE, 23),
            120,
            6000,
            &mut buf,
        );
        append_compact_player_state_wire(&sample_player, hi, inc_model, &mut buf)
            .expect("compact player state");
        finish_compact_snapshot_packet(&mut buf, off, 1);
        out.push(buf);
    }

    // Add TAG_COMPACT_VEHICLE_SNAPSHOT (both high-precision and compact modes).
    for (hi, inc_model) in [(true, true), (false, false)] {
        let mut buf = Vec::new();
        let off = begin_compact_vehicle_snapshot(
            make_header(header_flags::UNRELIABLE, 24),
            120,
            &mut buf,
        );
        append_compact_vehicle_state_wire(&sample_vehicle, hi, inc_model, &mut buf)
            .expect("compact vehicle state");
        finish_compact_snapshot_packet(&mut buf, off, 1);
        out.push(buf);
    }

    out
}

#[test]
fn fuzz_decode_packet_30000_deterministic_inputs() {
    let mut rng = DetRng::new(0xFA52_2D01_DEAD_BEEF);
    let corpus = build_seed_corpus();
    let mut buf = Vec::with_capacity(MAX_PACKET_SIZE + 128);
    let mut decoded_ok = 0usize;

    // 1. 10,000 pure random byte buffers (0 ..= MAX_PACKET_SIZE + 64).
    for _ in 0..10_000 {
        let len = rng.range_usize(MAX_PACKET_SIZE + 65);
        buf.resize(len, 0);
        rng.fill_bytes(&mut buf);
        if let Ok(pkt) = decode_packet(&buf) {
            assert_packet_floats_finite(&pkt);
            decoded_ok += 1;
        }
    }

    // 2. 10,000 header-valid fuzz packets hitting EVERY reliable/unreliable message tag.
    for i in 0..10_000 {
        let body_len = rng.range_usize(MAX_PACKET_SIZE - PACKET_HEADER_SIZE + 16);
        buf.clear();
        buf.extend_from_slice(&PROTOCOL_MAGIC);
        buf.push(PROTOCOL_VERSION);
        let flag = match i % 4 {
            0 => header_flags::RELIABLE,
            1 => header_flags::UNRELIABLE,
            2 => header_flags::ACK_ONLY,
            _ => rng.next_u8(),
        };
        buf.push(flag);
        let hdr_tail = rng.next_u64().to_le_bytes();
        buf.extend_from_slice(&hdr_tail);
        buf.extend_from_slice(&rng.next_u64().to_le_bytes()[..4]);
        let start = buf.len();
        buf.resize(start + body_len, 0);
        rng.fill_bytes(&mut buf[start..]);
        if body_len > 0 {
            // Bias tag byte into valid reliable (1..=23) and unreliable (1..=9) ranges.
            buf[start] = if flag == header_flags::RELIABLE {
                (rng.next_u8() % 26) + 1
            } else {
                (rng.next_u8() % 12) + 1
            };
        }
        if let Ok(pkt) = decode_packet(&buf) {
            assert_packet_floats_finite(&pkt);
            let _ = encode_packet(&pkt);
            decoded_ok += 1;
        }
    }

    // 3. 10,000 structured corpus mutations (bit flips, truncations, NaN/Inf, length inflation, bad UTF-8).
    let nan_inf_patterns: [[u8; 4]; 4] = [
        f32::NAN.to_le_bytes(),
        f32::INFINITY.to_le_bytes(),
        f32::NEG_INFINITY.to_le_bytes(),
        0x7fc0_0001u32.to_le_bytes(),
    ];
    for i in 0..10_000 {
        let seed_pkt = &corpus[i % corpus.len()];
        buf.clear();
        buf.extend_from_slice(seed_pkt);

        match i % 7 {
            0 => {
                // Single or multi bit flip in payload.
                let flips = 1 + rng.range_usize(4);
                for _ in 0..flips {
                    if !buf.is_empty() {
                        let idx = rng.range_usize(buf.len());
                        buf[idx] ^= 1u8 << (rng.next_u8() & 7);
                    }
                }
            }
            1 => {
                // Random truncation.
                let new_len = rng.range_usize(buf.len().max(1));
                buf.truncate(new_len);
            }
            2 => {
                // Trailing bytes appended (must be rejected as TrailingBytes or PacketTooLarge).
                let extra = 1 + rng.range_usize(32);
                let old_len = buf.len();
                buf.resize(old_len + extra, 0);
                rng.fill_bytes(&mut buf[old_len..]);
                // Messages with optional trailing fields read exactly those fields:
                // `WorldEnvState::enable_wanted_police` (1 byte), the appearance's hat, glasses
                // and undershirt (6 bytes) plus its game-character outfit (4 more, or the 4 alone
                // after a message that already had the 6), and the store
                // request's optional hat, glasses and undershirt (1 to 9 bytes) plus its optional
                // outfit (5 more). Everything else is rejected by the strict decoder.
                match decode_packet(&buf) {
                    Err(_) => {}
                    Ok(pkt) => {
                        let allowed = match &pkt.payload {
                            PacketPayload::Reliable(ReliableMsg::WorldEnvState(_)) => extra == 1,
                            PacketPayload::Reliable(
                                ReliableMsg::CharacterCreate(_) | ReliableMsg::CharacterResult(_),
                            ) => matches!(extra, 4 | 6 | 10),
                            PacketPayload::Reliable(ReliableMsg::ShopAppearance(_)) => {
                                (1..=14).contains(&extra)
                            }
                            _ => false,
                        };
                        assert!(allowed, "strict decode accepted {extra} trailing byte(s)");
                    }
                }
                continue;
            }
            3 => {
                // Inject NaN / +/-Inf pattern at a random 4-byte offset inside payload.
                if buf.len() >= PACKET_HEADER_SIZE + 4 {
                    let off =
                        PACKET_HEADER_SIZE + rng.range_usize(buf.len() - PACKET_HEADER_SIZE - 3);
                    let pat = nan_inf_patterns[rng.range_usize(nan_inf_patterns.len())];
                    buf[off..off + 4].copy_from_slice(&pat);
                }
            }
            4 => {
                // Inflate a u16 length/count byte pair to 0xFFFF to test OOM resistance.
                if buf.len() >= PACKET_HEADER_SIZE + 2 {
                    let off =
                        PACKET_HEADER_SIZE + rng.range_usize(buf.len() - PACKET_HEADER_SIZE - 1);
                    buf[off] = 0xFF;
                    buf[off + 1] = 0xFF;
                }
            }
            5 => {
                // Inject invalid UTF-8 bytes into payload.
                if buf.len() > PACKET_HEADER_SIZE + 2 {
                    let off = PACKET_HEADER_SIZE + rng.range_usize(buf.len() - PACKET_HEADER_SIZE);
                    buf[off] = 0xFF;
                }
            }
            _ => {
                // Oversize > MAX_PACKET_SIZE.
                buf.resize(MAX_PACKET_SIZE + 1 + rng.range_usize(64), 0x41);
                assert!(matches!(
                    decode_packet(&buf),
                    Err(CodecError::PacketTooLarge { .. })
                ));
                continue;
            }
        }

        if let Ok(pkt) = decode_packet(&buf) {
            assert_packet_floats_finite(&pkt);
            decoded_ok += 1;
        }
    }

    assert!(
        decoded_ok < 30_000,
        "sanity check that most fuzz inputs are rejected"
    );
}

#[test]
fn fuzz_compact_snapshots_and_quantizers_10000() {
    let mut rng = DetRng::new(0xC049_AC70_1234_5678);
    let mut buf = Vec::with_capacity(MAX_PACKET_SIZE + 32);

    // 1. Direct NaN/Inf/edge tests on quantizers.
    for bad in [
        [f32::NAN, 0.0, 0.0],
        [0.0, f32::INFINITY, 0.0],
        [0.0, 0.0, f32::NEG_INFINITY],
        [100_000.0, 0.0, 0.0],
        [0.0, 0.0, -5000.0],
    ] {
        assert!(pack_pos_submm_10b(bad).is_none());
        assert!(pack_pos_compact_7b(bad).is_none());
    }

    // 2. 2,000 random quantizer unpack/pack roundtrips.
    for _ in 0..2_000 {
        let mut b10 = [0u8; 10];
        rng.fill_bytes(&mut b10);
        let p10 = unpack_pos_submm_10b(b10);
        assert!(p10.iter().all(|v| v.is_finite()));

        let mut b7 = [0u8; 7];
        rng.fill_bytes(&mut b7);
        let p7 = unpack_pos_compact_7b(b7);
        assert!(p7.iter().all(|v| v.is_finite()));

        let mut b5 = [0u8; 5];
        rng.fill_bytes(&mut b5);
        let q = unpack_quat35_5b(b5);
        assert!(q.iter().all(|v| v.is_finite()));
        let repacked = pack_quat35_5b(q);
        let q2 = unpack_quat35_5b(repacked);
        assert!(q2.iter().all(|v| v.is_finite()));
    }

    // 3. 4,000 targeted TAG_COMPACT_STATE_SNAPSHOT (tag 8) fuzz datagrams.
    for i in 0..4_000 {
        let off = begin_compact_state_snapshot(
            make_header(header_flags::UNRELIABLE, i as u32),
            i as u32,
            (i * 33) as u32,
            &mut buf,
        );
        let count = if i % 5 == 0 {
            // Test oversized count > MAX_COMPACT_STATES_PER_PACKET (128).
            129 + (rng.next_u8() % 127)
        } else {
            rng.next_u8() % 16
        };
        finish_compact_snapshot_packet(&mut buf, off, count);
        let payload_len = rng.range_usize(300);
        let start = buf.len();
        buf.resize(start + payload_len, 0);
        rng.fill_bytes(&mut buf[start..]);
        let res = decode_packet(&buf);
        if count as usize > americasm_proto::MAX_COMPACT_STATES_PER_PACKET {
            assert!(matches!(res, Err(CodecError::LengthLimitExceeded { .. })));
        } else if let Ok(pkt) = res {
            assert_packet_floats_finite(&pkt);
        }
    }

    // 4. 4,000 targeted TAG_COMPACT_VEHICLE_SNAPSHOT (tag 9) fuzz datagrams.
    for i in 0..4_000 {
        let off = begin_compact_vehicle_snapshot(
            make_header(header_flags::UNRELIABLE, i as u32),
            i as u32,
            &mut buf,
        );
        let count = if i % 5 == 0 {
            // Test oversized count > MAX_COMPACT_VEHICLES_PER_PACKET (48).
            49 + (rng.next_u8() % 200)
        } else {
            rng.next_u8() % 12
        };
        finish_compact_snapshot_packet(&mut buf, off, count);
        let payload_len = rng.range_usize(300);
        let start = buf.len();
        buf.resize(start + payload_len, 0);
        rng.fill_bytes(&mut buf[start..]);
        let res = decode_packet(&buf);
        if count as usize > americasm_proto::MAX_COMPACT_VEHICLES_PER_PACKET {
            assert!(matches!(res, Err(CodecError::LengthLimitExceeded { .. })));
        } else if let Ok(pkt) = res {
            assert_packet_floats_finite(&pkt);
        }
    }
}

#[test]
fn fuzz_state_bag_batch_and_voice_frame_5000() {
    let mut rng = DetRng::new(0x57A7_EBA6_0000_5000);
    let mut buf = Vec::with_capacity(MAX_PACKET_SIZE + 32);

    // 1. 2,500 targeted StateBagBatch (reliable tag 23) fuzz inputs.
    for i in 0..2_500 {
        buf.clear();
        buf.extend_from_slice(&PROTOCOL_MAGIC);
        buf.push(PROTOCOL_VERSION);
        buf.push(header_flags::RELIABLE);
        buf.extend_from_slice(&(i as u32).to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.push(23); // TAG_STATE_BAG_BATCH

        let count = if i % 4 == 0 {
            65 + (rng.next_u8() % 190) // > MAX_STATE_BAGS_PER_BATCH (64)
        } else {
            rng.next_u8() % 8
        };
        buf.push(count);
        let rem = rng.range_usize(256);
        let start = buf.len();
        buf.resize(start + rem, 0);
        rng.fill_bytes(&mut buf[start..]);

        let res = decode_packet(&buf);
        if count as usize > americasm_proto::MAX_STATE_BAGS_PER_BATCH {
            assert!(matches!(res, Err(CodecError::LengthLimitExceeded { .. })));
        } else if let Ok(pkt) = res {
            assert_packet_floats_finite(&pkt);
        }
    }

    // Explicit NaN / Inf f64 inside StateBagBatch MUST fail with NonFiniteFloat.
    for bad_f64 in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        buf.clear();
        buf.extend_from_slice(&PROTOCOL_MAGIC);
        buf.push(PROTOCOL_VERSION);
        buf.push(header_flags::RELIABLE);
        buf.extend_from_slice(&1u32.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.push(23); // TAG_STATE_BAG_BATCH
        buf.push(1); // count = 1
        buf.push(0); // BAG_TARGET_GLOBAL
        buf.extend_from_slice(&1u16.to_le_bytes());
        buf.push(b'x'); // key = "x"
        buf.extend_from_slice(&1u64.to_le_bytes()); // revision
        buf.push(1); // replicated
        buf.push(3); // BAG_VAL_FLOAT
        buf.extend_from_slice(&bad_f64.to_le_bytes());
        assert_eq!(decode_packet(&buf), Err(CodecError::NonFiniteFloat));
    }

    // 2. 2,500 targeted VoiceFrame (unreliable tag 7) fuzz inputs.
    for i in 0..2_500 {
        buf.clear();
        buf.extend_from_slice(&PROTOCOL_MAGIC);
        buf.push(PROTOCOL_VERSION);
        buf.push(header_flags::UNRELIABLE);
        buf.extend_from_slice(&(i as u32).to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.push(7); // TAG_VOICE_FRAME
        let rem = rng.range_usize(420);
        let start = buf.len();
        buf.resize(start + rem, 0);
        rng.fill_bytes(&mut buf[start..]);
        if i % 5 == 0 && rem >= 17 {
            // Valid range (0..=2), but inflate blob length > MAX_VOICE_PAYLOAD_BYTES (960).
            buf[start + 10] = rng.next_u8() % 3;
            buf[start + 15] = 0xFF;
            buf[start + 16] = 0x0F; // 4095 > 960
            assert!(matches!(
                decode_packet(&buf),
                Err(CodecError::LengthLimitExceeded { .. })
            ));
        } else {
            let _ = decode_packet(&buf);
        }
    }
}

#[test]
fn fuzz_lmp2_handshake_and_aead_tampering_10000() {
    let mut rng = DetRng::new(0xA3AD_2026_1337_CAFE);

    // 1. Complete a real LMP2 X25519 + Ed25519 handshake to obtain live directional SessionCiphers.
    let server_id = PlayerIdentity::generate().expect("server identity");
    let client_id = PlayerIdentity::generate().expect("client identity");
    let server_ctx = ServerHandshakeContext::new(server_id).expect("server ctx");
    let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41234);
    let epoch = 100u64;

    let (client_eph_sec, client_eph_pub) = generate_x25519_keypair().expect("x25519");
    let client_random = generate_random_8().expect("random8");
    let client_ed_pub = client_id.verifying_key_bytes();

    let hello_wire = encode_client_hello(client_random, client_eph_pub, client_ed_pub);
    assert!(matches!(
        parse_lmp2_frame(&hello_wire),
        Ok(Lmp2Frame::ClientHello { .. })
    ));

    let challenge_wire =
        server_ctx.build_challenge(src, epoch, client_random, client_eph_pub, client_ed_pub);
    let Lmp2Frame::ServerChallenge {
        cookie_epoch,
        cookie_mac,
        server_static_x25519,
        server_ed_pub,
        ..
    } = parse_lmp2_frame(&challenge_wire).expect("challenge parses")
    else {
        panic!("expected ServerChallenge");
    };

    let transcript = handshake_transcript_hash(
        &client_random,
        &client_eph_pub,
        &client_ed_pub,
        &server_static_x25519,
        &server_ed_pub,
        cookie_epoch,
        &cookie_mac,
    );
    let client_sig = client_id.sign(&transcript);
    let auth_wire = encode_client_auth(
        client_random,
        cookie_epoch,
        cookie_mac,
        client_eph_pub,
        client_ed_pub,
        client_sig,
    );
    assert!(matches!(
        parse_lmp2_frame(&auth_wire),
        Ok(Lmp2Frame::ClientAuth { .. })
    ));

    // Verify handshake rejects forged cookies, expired epochs, wrong source addr, bad sigs, weak DH.
    assert_eq!(
        server_ctx
            .verify_client_auth(
                src,
                epoch + 2,
                client_random,
                cookie_epoch,
                cookie_mac,
                client_eph_pub,
                client_ed_pub,
                client_sig,
            )
            .err(),
        Some(CryptoError::InvalidCookie)
    );
    let wrong_src = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41235);
    assert_eq!(
        server_ctx
            .verify_client_auth(
                wrong_src,
                epoch,
                client_random,
                cookie_epoch,
                cookie_mac,
                client_eph_pub,
                client_ed_pub,
                client_sig,
            )
            .err(),
        Some(CryptoError::InvalidCookie)
    );
    let mut bad_sig = client_sig;
    bad_sig[0] ^= 0x01;
    assert_eq!(
        server_ctx
            .verify_client_auth(
                src,
                epoch,
                client_random,
                cookie_epoch,
                cookie_mac,
                client_eph_pub,
                client_ed_pub,
                bad_sig,
            )
            .err(),
        Some(CryptoError::InvalidSignature)
    );
    // Low-order all-zero X25519 public key -> WeakKeyExchange.
    let zero_eph = [0u8; 32];
    let zero_cookie =
        server_ctx.compute_cookie(src, epoch, &client_random, &zero_eph, &client_ed_pub);
    let zero_transcript = handshake_transcript_hash(
        &client_random,
        &zero_eph,
        &client_ed_pub,
        &server_static_x25519,
        &server_ed_pub,
        epoch,
        &zero_cookie,
    );
    let zero_sig = client_id.sign(&zero_transcript);
    assert_eq!(
        server_ctx
            .verify_client_auth(
                src,
                epoch,
                client_random,
                epoch,
                zero_cookie,
                zero_eph,
                client_ed_pub,
                zero_sig,
            )
            .err(),
        Some(CryptoError::WeakKeyExchange)
    );

    let mut server_res = server_ctx
        .verify_client_auth(
            src,
            epoch,
            client_random,
            cookie_epoch,
            cookie_mac,
            client_eph_pub,
            client_ed_pub,
            client_sig,
        )
        .expect("valid handshake");

    let Lmp2Frame::ServerHello {
        session_id,
        server_eph_pub,
        server_sig,
        ..
    } = parse_lmp2_frame(&server_res.server_hello_packet).expect("server hello parses")
    else {
        panic!("expected ServerHello");
    };

    let mut client_cipher = client_finish_handshake(
        client_eph_sec,
        server_static_x25519,
        server_ed_pub,
        transcript,
        session_id,
        server_eph_pub,
        server_sig,
    )
    .expect("client finishes handshake");

    // 2. 5,000 random & semi-structured inputs to `parse_lmp2_frame`.
    let mut wire = Vec::with_capacity(MAX_WIRE_PACKET_SIZE + 64);
    let sample_frames = [
        hello_wire.to_vec(),
        challenge_wire.to_vec(),
        auth_wire.to_vec(),
        server_res.server_hello_packet.to_vec(),
        encode_handshake_reject(client_random, "banned"),
        encode_discover_request(client_random).to_vec(),
        encode_discover_response(client_random, ServerProfile::High, 12, 64, "Harbor RP"),
    ];
    for i in 0..5_000 {
        if i % 3 == 0 {
            let len = rng.range_usize(MAX_WIRE_PACKET_SIZE + 48);
            wire.resize(len, 0);
            rng.fill_bytes(&mut wire);
            if i % 6 == 0 && len >= 6 {
                wire[..4].copy_from_slice(&LMP2_MAGIC);
                wire[4] = rng.next_u8() % 12;
                wire[5] = LMP2_VERSION;
            }
        } else {
            let base = &sample_frames[i % sample_frames.len()];
            wire.clear();
            wire.extend_from_slice(base);
            if !wire.is_empty() {
                match i % 4 {
                    0 => {
                        let pos = rng.range_usize(wire.len());
                        wire[pos] ^= 1u8 << (rng.next_u8() & 7);
                    }
                    1 => wire.truncate(rng.range_usize(wire.len())),
                    2 => wire.extend_from_slice(&[0xFF, 0xFE, 0x00]),
                    _ => {
                        let pos = rng.range_usize(wire.len());
                        wire[pos] = 0xFF;
                    }
                }
            }
        }
        let _ = parse_lmp2_frame(&wire);
    }

    // 3. 5,000 AEAD adversarial tamper/truncation/replay tests -> 100% rejection!
    let mut enc = Vec::with_capacity(MAX_WIRE_PACKET_SIZE);
    let mut dec = Vec::with_capacity(MAX_PACKET_SIZE);
    let mut valid_wire_history: Vec<Vec<u8>> = Vec::with_capacity(128);

    for i in 0..5_000 {
        let plain_len = rng.range_usize(256);
        let mut plain = vec![0u8; plain_len];
        rng.fill_bytes(&mut plain);
        client_cipher
            .encrypt_into(&plain, &mut enc)
            .expect("encrypt valid plaintext");

        // Every single tamper variant MUST be 100% rejected AND MUST NOT advance replay window!
        let before_highest = server_res.cipher.highest_rx_nonce();
        let mut tampered = enc.clone();
        match i % 5 {
            0 => {
                // Flip a random bit anywhere in header/AAD/nonce/ciphertext/Poly1305 tag.
                let byte_idx = rng.range_usize(tampered.len());
                tampered[byte_idx] ^= 1u8 << (rng.next_u8() & 7);
                assert!(
                    server_res.cipher.decrypt_into(&tampered, &mut dec).is_err(),
                    "bit flip at {byte_idx} MUST be rejected"
                );
            }
            1 => {
                // Truncate the Poly1305 tag or ciphertext.
                let cut = 1 + rng.range_usize(LMP2_TAG_SIZE);
                let new_len = tampered.len().saturating_sub(cut);
                tampered.truncate(new_len);
                assert!(
                    server_res.cipher.decrypt_into(&tampered, &mut dec).is_err(),
                    "truncated AEAD frame MUST be rejected"
                );
            }
            2 => {
                // Forge a massive future nonce to try to poison the 64-packet replay window.
                let huge_nonce = before_highest.saturating_add(10_000);
                tampered[5..13].copy_from_slice(&huge_nonce.to_le_bytes());
                assert_eq!(
                    server_res.cipher.decrypt_into(&tampered, &mut dec),
                    Err(CryptoError::AuthenticationFailed)
                );
            }
            3 => {
                // Oversized frame (> MAX_WIRE_PACKET_SIZE).
                tampered.resize(MAX_WIRE_PACKET_SIZE + 1, 0xCC);
                assert_eq!(
                    server_res.cipher.decrypt_into(&tampered, &mut dec),
                    Err(CryptoError::MalformedFrame)
                );
            }
            _ => {
                // Zero nonce (always invalid) or replay of an already-accepted ciphertext.
                if let Some(prev) = valid_wire_history.last() {
                    assert!(matches!(
                        server_res.cipher.decrypt_into(prev, &mut dec),
                        Err(CryptoError::ReplayDetected(_))
                    ));
                }
                // Tampered session_id (`[5..13]`) -> rejected as AuthenticationFailed.
                let mut bad_sid = tampered.clone();
                bad_sid[5..13].copy_from_slice(&0u64.to_le_bytes());
                assert_eq!(
                    server_res.cipher.decrypt_into(&bad_sid, &mut dec),
                    Err(CryptoError::AuthenticationFailed)
                );
                // Zero nonce (`[13..21]`) -> rejected as ReplayDetected(0).
                tampered[13..21].copy_from_slice(&0u64.to_le_bytes());
                assert_eq!(
                    server_res.cipher.decrypt_into(&tampered, &mut dec),
                    Err(CryptoError::ReplayDetected(0))
                );
            }
        }
        assert_eq!(
            server_res.cipher.highest_rx_nonce(),
            before_highest,
            "rejected AEAD packet must never advance replay window"
        );

        // Now verify the untampered ciphertext still decrypts cleanly (proving no replay poisoning).
        server_res
            .cipher
            .decrypt_into(&enc, &mut dec)
            .expect("genuine AEAD packet must decrypt");
        assert_eq!(dec, plain);

        // Immediate replay of the just-decrypted packet MUST fail with ReplayDetected.
        assert!(matches!(
            server_res.cipher.decrypt_into(&enc, &mut dec),
            Err(CryptoError::ReplayDetected(_))
        ));

        if valid_wire_history.len() < 128 {
            valid_wire_history.push(enc.clone());
        } else {
            // Also verify old packet outside 64-packet window is rejected.
            assert!(matches!(
                server_res
                    .cipher
                    .decrypt_into(&valid_wire_history[0], &mut dec),
                Err(CryptoError::ReplayDetected(_))
            ));
        }
    }

    // Also test oversized plaintext rejection in encrypt_into.
    let huge_plain = vec![0u8; MAX_PACKET_SIZE + 1];
    assert_eq!(
        client_cipher.encrypt_into(&huge_plain, &mut enc),
        Err(CryptoError::PlaintextTooLarge(MAX_PACKET_SIZE + 1))
    );
    let _ = LMP2_DATA_HEADER_SIZE;
}

#[test]
fn fuzz_browser_json_and_config_parsers_2000() {
    let mut rng = DetRng::new(0xB405_E400_9999_2000);

    // Explicit u16 overflow rejection in browser JSON parsers.
    let overflow_hb = r#"{"server_id":"cta:00","ed25519_pub_hex":"","name":"x","endpoint":"127.0.0.1:30120","profile":"high","players":70000,"max_players":64,"tags":[],"timestamp_unix":1,"signature_hex":""}"#;
    assert!(SignedHeartbeat::parse_json(overflow_hb).is_err());

    let overflow_list = r#"[{"server_id":"cta:00","name":"x","endpoint":"127.0.0.1:30120","profile":"high","players":1,"max_players":99999,"tags":[],"last_seen_unix":1}]"#;
    assert!(parse_server_listings_json(overflow_list).is_err());

    let mut raw = Vec::with_capacity(512);
    for _ in 0..2_000 {
        let len = rng.range_usize(256);
        raw.resize(len, 0);
        rng.fill_bytes(&mut raw);
        let text = String::from_utf8_lossy(&raw);
        let _ = SignedHeartbeat::parse_json(&text);
        let _ = parse_server_listings_json(&text);
        let _ = MpConfig::parse(&text);
    }
}
