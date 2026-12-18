use std::f32::consts::PI;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use americasm_proto::{
    AnimSync, BagTarget, BagValue, BotMode, CharacterAppearance, CharacterCreateRequest,
    CharacterResult, CodecError, CryptoError, DEFAULT_IDLE_TIMEOUT, DamageAck, DoorState,
    EventTarget, HIGH_DEFAULT_MAX_PLAYERS, Lmp2Frame, MAX_PACKET_SIZE,
    MAX_STATES_PER_SNAPSHOT_PACKET, MAX_VEHICLE_SEATS, MAX_VEHICLES_PER_SNAPSHOT_PACKET,
    MAX_VOICE_PAYLOAD_BYTES, MAX_WIRE_PACKET_SIZE, MpConfig, NPC_MODELS, NetEntityId,
    OwnershipTransfer, PROTOCOL_MAGIC, PROTOCOL_VERSION, Packet, PacketHeader, PacketPayload,
    PeerInfo, PlayerDied, PlayerId, PlayerIdentity, PlayerIdentityId, PlayerState, ReliableChannel,
    ReliableMsg, RemotePlayer, STANDARD_DEFAULT_MAX_PLAYERS, ServerHandshakeContext, ServerInfo,
    ServerProfile, ServerRespawn, ShopAppearanceRequest, SignedHeartbeat, SpDisableSwitches,
    StateBagDelta, StateBagStore, UnreliableMsg, VehicleState, VoiceFrame, VoiceRange,
    WeaponFireEvent, WorldEnvState, client_finish_handshake, decode_admin_bot_add, decode_packet,
    encode_admin_bot_add, encode_client_auth, encode_client_hello, encode_discover_request,
    encode_discover_response, encode_packet, encode_server_listings_json, generate_random_8,
    generate_x25519_keypair, handshake_transcript_hash, header_flags, lerp_angle,
    npc_model_for_index, npc_model_name, parse_lmp2_frame, parse_server_listings_json,
    player_flags, vehicle_flags, verify_ed25519_strict,
};

fn sample_state(id: u16, seq: u32, pos: [f32; 3]) -> PlayerState {
    PlayerState {
        player_id: PlayerId(id),
        seq,
        tick_ms: 12_345,
        pos,
        heading: 1.25,
        vel: [1.5, -2.5, 0.25],
        ped_model: 0x0000_0000_0000_1002,
        weapon_hash: 0x1b06_d571,
        flags: player_flags::IN_VEHICLE | player_flags::SPRINTING,
        veh_net_id: NetEntityId(42),
        veh_model: 0xdead_beef_cafe_babe,
        veh_pos: [pos[0] + 0.5, pos[1], pos[2]],
        veh_heading: -0.75,
        seat_idx: 0,
    }
}

#[test]
fn codec_roundtrips_all_packet_variants() {
    let reliable_cases = vec![
        ReliableMsg::Hello {
            protocol_version: PROTOCOL_VERSION,
            nickname: "Alice".to_owned(),
            ped_model: 0x1122_3344_5566_7788,
        },
        ReliableMsg::Welcome {
            player_id: PlayerId(7),
            server_info: ServerInfo {
                name: "Harbor Freeroam".to_owned(),
                max_players: 64,
                tick_rate_hz: 25,
                server_profile: ServerProfile::High,
                resources: vec!["freeroam".to_owned(), "chat".to_owned()],
            },
            existing_players: vec![
                PeerInfo {
                    player_id: PlayerId(1),
                    nickname: "Bob".to_owned(),
                    ped_model: 0xaaaa,
                },
                PeerInfo {
                    player_id: PlayerId(2),
                    nickname: "Bot-1".to_owned(),
                    ped_model: 0,
                },
            ],
        },
        ReliableMsg::PlayerJoin {
            player: PeerInfo {
                player_id: PlayerId(9),
                nickname: "Charlie".to_owned(),
                ped_model: 0x9999,
            },
        },
        ReliableMsg::PlayerLeave {
            player_id: PlayerId(9),
            reason: "timeout".to_owned(),
        },
        ReliableMsg::Disconnect {
            reason: "bye".to_owned(),
        },
        ReliableMsg::SetModel {
            player_id: PlayerId(7),
            ped_model: 0x0000_0000_0000_1003,
        },
        ReliableMsg::Ping {
            nonce: 99,
            client_time_ms: 4200,
        },
        ReliableMsg::Pong {
            nonce: 99,
            client_time_ms: 4200,
            server_time_ms: 8400,
        },
        ReliableMsg::Chat {
            sender_id: PlayerId(7),
            sender_name: "Alice".to_owned(),
            message: "hello harbor city!".to_owned(),
        },
        ReliableMsg::NetEvent {
            target: EventTarget::Server,
            sender_id: PlayerId(7),
            name: "admin:bot_add".to_owned(),
            payload: encode_admin_bot_add(BotMode::Crowd, 50).to_vec(),
        },
        ReliableMsg::NetEvent {
            target: EventTarget::Broadcast,
            sender_id: PlayerId(7),
            name: "race:start".to_owned(),
            payload: vec![1, 2, 3, 4],
        },
        ReliableMsg::NetEvent {
            target: EventTarget::Player(PlayerId(12)),
            sender_id: PlayerId(7),
            name: "dm:whisper".to_owned(),
            payload: b"secret".to_vec(),
        },
    ];

    for (idx, msg) in reliable_cases.into_iter().enumerate() {
        let pkt = Packet {
            header: PacketHeader {
                version: PROTOCOL_VERSION,
                flags: header_flags::RELIABLE,
                seq: idx as u32 + 1,
                ack: idx as u32,
                ack_bits: 0x0000_0005,
            },
            payload: PacketPayload::Reliable(msg),
        };
        let encoded = encode_packet(&pkt).expect("encode reliable");
        assert!(encoded.len() <= MAX_PACKET_SIZE);
        let decoded = decode_packet(&encoded).expect("decode reliable");
        assert_eq!(decoded, pkt);

        // Every strict prefix must return an Err and never panic.
        for cut in 0..encoded.len() {
            assert!(decode_packet(&encoded[..cut]).is_err());
        }
    }

    // Unreliable LocalState & max-size MTU-safe StateSnapshot.
    let local_pkt = Packet {
        header: PacketHeader {
            version: PROTOCOL_VERSION,
            flags: header_flags::UNRELIABLE,
            seq: 100,
            ack: 50,
            ack_bits: 0,
        },
        payload: PacketPayload::Unreliable(UnreliableMsg::LocalState(sample_state(
            1,
            100,
            [10.0, 20.0, 30.0],
        ))),
    };
    let bytes = encode_packet(&local_pkt).expect("encode local state");
    assert_eq!(
        decode_packet(&bytes).expect("decode local state"),
        local_pkt
    );

    let acked_pkt = Packet {
        header: local_pkt.header,
        payload: PacketPayload::Unreliable(UnreliableMsg::LocalStateAcked {
            state: sample_state(1, 101, [1.0, 2.0, 3.0]),
            acked_snapshot_tick: 77,
            ack_bits: 0xA5A5_0000_0000_5A5B,
        }),
    };
    let bytes = encode_packet(&acked_pkt).expect("encode acked state");
    assert_eq!(
        decode_packet(&bytes).expect("decode acked state"),
        acked_pkt
    );

    let full_chunk: Vec<PlayerState> = (0..MAX_STATES_PER_SNAPSHOT_PACKET)
        .map(|i| sample_state(i as u16 + 1, 500 + i as u32, [i as f32 * 3.5, 0.0, 12.0]))
        .collect();
    let snap_pkt = Packet {
        header: PacketHeader {
            version: PROTOCOL_VERSION,
            flags: header_flags::UNRELIABLE,
            seq: 200,
            ack: 50,
            ack_bits: 0,
        },
        payload: PacketPayload::Unreliable(UnreliableMsg::StateSnapshot {
            server_tick: 777,
            server_time_ms: 9999,
            states: full_chunk,
        }),
    };
    let snap_bytes = encode_packet(&snap_pkt).expect("encode max chunk snapshot");
    assert!(
        snap_bytes.len() <= MAX_PACKET_SIZE,
        "chunked snapshot ({}) must stay under MTU cap ({})",
        snap_bytes.len(),
        MAX_PACKET_SIZE
    );
    assert_eq!(
        decode_packet(&snap_bytes).expect("decode snapshot"),
        snap_pkt
    );

    let ack_pkt = Packet {
        header: PacketHeader {
            version: PROTOCOL_VERSION,
            flags: header_flags::ACK_ONLY,
            seq: 0,
            ack: 123,
            ack_bits: 0x00ff_00ff,
        },
        payload: PacketPayload::AckOnly,
    };
    let ack_bytes = encode_packet(&ack_pkt).expect("encode ack");
    assert_eq!(decode_packet(&ack_bytes).expect("decode ack"), ack_pkt);

    for msg in [
        UnreliableMsg::Keepalive {
            nonce: 77,
            client_time_ms: 1234,
        },
        UnreliableMsg::KeepaliveAck {
            nonce: 77,
            client_time_ms: 1234,
            server_time_ms: 5678,
        },
    ] {
        let pkt = Packet {
            header: PacketHeader {
                version: PROTOCOL_VERSION,
                flags: header_flags::UNRELIABLE,
                seq: 300,
                ack: 10,
                ack_bits: 0,
            },
            payload: PacketPayload::Unreliable(msg),
        };
        let encoded = encode_packet(&pkt).expect("encode keepalive");
        assert_eq!(decode_packet(&encoded).expect("decode keepalive"), pkt);
    }
}

#[test]
fn codec_rejects_malformed_and_adversarial_packets_without_panicking() {
    assert!(matches!(
        decode_packet(&[]),
        Err(CodecError::Truncated { .. })
    ));

    let mut bad_magic = vec![0u8; 20];
    bad_magic[..4].copy_from_slice(b"NOPE");
    assert_eq!(decode_packet(&bad_magic), Err(CodecError::BadMagic));

    let mut bad_ver = vec![0u8; 18];
    bad_ver[..4].copy_from_slice(&PROTOCOL_MAGIC);
    bad_ver[4] = 99;
    assert_eq!(
        decode_packet(&bad_ver),
        Err(CodecError::UnsupportedVersion(99))
    );

    let mut bad_flags = vec![0u8; 18];
    bad_flags[..4].copy_from_slice(&PROTOCOL_MAGIC);
    bad_flags[4] = PROTOCOL_VERSION;
    bad_flags[5] = 0x7f;
    assert_eq!(
        decode_packet(&bad_flags),
        Err(CodecError::InvalidFlags(0x7f))
    );

    // Trailing bytes rejected.
    let mut ack_with_garbage = encode_packet(&Packet {
        header: PacketHeader {
            version: PROTOCOL_VERSION,
            flags: header_flags::ACK_ONLY,
            seq: 0,
            ack: 1,
            ack_bits: 0,
        },
        payload: PacketPayload::AckOnly,
    })
    .unwrap();
    ack_with_garbage.push(0xaa);
    assert_eq!(
        decode_packet(&ack_with_garbage),
        Err(CodecError::TrailingBytes(1))
    );

    // Non-finite floats rejected on both encode and decode.
    let mut nan_state = sample_state(1, 1, [f32::NAN, 0.0, 0.0]);
    let nan_pkt = Packet {
        header: PacketHeader {
            version: PROTOCOL_VERSION,
            flags: header_flags::UNRELIABLE,
            seq: 1,
            ack: 0,
            ack_bits: 0,
        },
        payload: PacketPayload::Unreliable(UnreliableMsg::LocalState(nan_state.clone())),
    };
    assert_eq!(encode_packet(&nan_pkt), Err(CodecError::NonFiniteFloat));

    // Inject Inf bytes directly into a valid encoded LocalState packet and verify decode rejects it.
    nan_state.pos[0] = 1.0;
    nan_state.veh_pos[0] = 1.5;
    let mut raw = encode_packet(&Packet {
        header: PacketHeader {
            version: PROTOCOL_VERSION,
            flags: header_flags::UNRELIABLE,
            seq: 1,
            ack: 0,
            ack_bits: 0,
        },
        payload: PacketPayload::Unreliable(UnreliableMsg::LocalState(nan_state)),
    })
    .unwrap();
    // Header(18) + tag(1) + player_id(2) + seq(4) + tick_ms(4) = offset 29 is pos[0].
    raw[29..33].copy_from_slice(&f32::INFINITY.to_le_bytes());
    assert_eq!(decode_packet(&raw), Err(CodecError::NonFiniteFloat));

    // Oversized packet rejected immediately.
    let huge = vec![0u8; MAX_PACKET_SIZE + 1];
    assert!(matches!(
        decode_packet(&huge),
        Err(CodecError::PacketTooLarge { .. })
    ));
}

#[test]
fn admin_bot_add_payload_codec_roundtrips() {
    for mode in [
        BotMode::Mirror,
        BotMode::Orbit,
        BotMode::Crowd,
        BotMode::Drive,
        BotMode::Hop,
    ] {
        let encoded = encode_admin_bot_add(mode, 256);
        assert_eq!(decode_admin_bot_add(&encoded), Some((mode, 256)));
    }
    assert_eq!(decode_admin_bot_add(&[]), None);
    assert_eq!(decode_admin_bot_add(&[99, 1, 0]), None);
    assert_eq!(decode_admin_bot_add(&[0, 1]), None);
}

#[test]
fn reliable_channel_reorders_deduplicates_and_acks_large_bursts() {
    let now = Instant::now();
    let mut sender = ReliableChannel::new();
    let mut receiver = ReliableChannel::new();

    // Send 3 packets; deliver 3, then 2, then duplicate 3, then 1.
    let p1 = sender.queue_reliable(
        ReliableMsg::Chat {
            sender_id: PlayerId(1),
            sender_name: "A".into(),
            message: "1".into(),
        },
        now,
    );
    let p2 = sender.queue_reliable(
        ReliableMsg::Chat {
            sender_id: PlayerId(1),
            sender_name: "A".into(),
            message: "2".into(),
        },
        now,
    );
    let p3 = sender.queue_reliable(
        ReliableMsg::Chat {
            sender_id: PlayerId(1),
            sender_name: "A".into(),
            message: "3".into(),
        },
        now,
    );
    assert_eq!(sender.in_flight_count(), 3);

    if let PacketPayload::Reliable(m) = p3.payload.clone() {
        receiver.on_receive_reliable(p3.header.seq, m);
    }
    assert!(receiver.drain_ordered().is_empty());

    if let PacketPayload::Reliable(m) = p2.payload.clone() {
        receiver.on_receive_reliable(p2.header.seq, m);
    }
    // Duplicate of seq 3 must not produce duplicate delivery.
    if let PacketPayload::Reliable(m) = p3.payload.clone() {
        receiver.on_receive_reliable(p3.header.seq, m);
    }

    // Selective ACK should acknowledge 2 and 3, leaving ONLY 1 in flight!
    let sack = receiver.build_ack_only();
    assert_eq!(sack.header.ack, 0);
    sender.process_ack(
        sack.header.ack,
        sack.header.ack_bits,
        now + Duration::from_millis(12),
    );
    assert_eq!(sender.in_flight_count(), 1);

    let resends =
        sender.collect_resends(now + Duration::from_millis(200), Duration::from_millis(150));
    assert_eq!(resends.len(), 1);
    assert_eq!(resends[0].header.seq, 1);

    // Deliver missing packet 1 -> receiver drains 1, 2, 3 in exact order.
    if let PacketPayload::Reliable(m) = p1.payload {
        receiver.on_receive_reliable(p1.header.seq, m);
    }
    let delivered = receiver.drain_ordered();
    assert_eq!(delivered.len(), 3);
    let ack_all = receiver.build_ack_only();
    assert_eq!(ack_all.header.ack, 3);
    sender.process_ack(
        ack_all.header.ack,
        ack_all.header.ack_bits,
        now + Duration::from_millis(210),
    );
    assert_eq!(sender.in_flight_count(), 0);

    // Now burst 256 reliable messages (like a stress bot spawn) and verify ONE cumulative ACK clears all 256!
    for i in 0..256u32 {
        let pkt = sender.queue_reliable(
            ReliableMsg::PlayerJoin {
                player: PeerInfo {
                    player_id: PlayerId((i + 10) as u16),
                    nickname: format!("Bot-{i}"),
                    ped_model: 0,
                },
            },
            now,
        );
        if let PacketPayload::Reliable(m) = pkt.payload {
            receiver.on_receive_reliable(pkt.header.seq, m);
        }
    }
    assert_eq!(receiver.drain_ordered().len(), 256);
    let burst_ack = receiver.build_ack_only();
    assert_eq!(burst_ack.header.ack, 259);
    sender.process_ack(
        burst_ack.header.ack,
        burst_ack.header.ack_bits,
        now + Duration::from_millis(5),
    );
    assert_eq!(sender.in_flight_count(), 0);
}

#[test]
fn interpolation_handles_midpoint_angle_wrap_and_bounded_extrapolation() {
    let mut rp = RemotePlayer::new(PlayerId(2), "Bob", 0);
    rp.set_interp_delay_ms(50);

    let mut s1 = sample_state(2, 1, [0.0, 0.0, 10.0]);
    s1.heading = PI - 0.1;
    s1.vel = [10.0, 0.0, 0.0];

    let mut s2 = sample_state(2, 2, [10.0, 20.0, 10.0]);
    s2.heading = -PI + 0.1;
    s2.vel = [10.0, 0.0, 0.0];

    rp.push_snapshot(s1, 1000);
    rp.push_snapshot(s2, 1100);

    // Sample at now=1100 -> target=1050 (exact midpoint between 1000 and 1100).
    let mid = rp.sample(1100).expect("midpoint sample");
    assert!((mid.pos[0] - 5.0).abs() < 1e-4);
    assert!((mid.pos[1] - 10.0).abs() < 1e-4);
    // Shortest arc between PI-0.1 and -PI+0.1 passes through +-PI, NOT 0!
    assert!(
        mid.heading.abs() > 3.0,
        "expected wrap near +-PI, got {}",
        mid.heading
    );

    // Extrapolation 500ms past newest snapshot must be capped to MAX_EXTRAPOLATION_MS (150ms -> +1.5m).
    let extrap = rp.sample(1650).expect("extrapolated sample");
    assert!((extrap.pos[0] - 11.5).abs() < 1e-3, "got {}", extrap.pos[0]);

    // Shortest-arc helper direct test.
    let wrapped = lerp_angle(PI - 0.2, -PI + 0.2, 0.5);
    assert!(wrapped.abs() > 3.0);
}

#[test]
fn mp_config_roundtrips_ini_and_handles_comments_and_bom() {
    // Legacy 5-key multiplayer.ini remains 100% backward-compatible.
    let raw = "\u{FEFF}# Header comment\n\
               [multiplayer]\n\
               server = 192.168.1.50:30120 ; lan host\n\
               nickname = HarborDriver\n\
               ped_model = 0x0000000000001002 # npc hash\n\
               disable_story = false\n\
               auto_connect = true\n";
    let parsed = MpConfig::parse(raw);
    assert_eq!(parsed.server, "192.168.1.50:30120");
    assert_eq!(parsed.nickname, "HarborDriver");
    assert_eq!(parsed.ped_model, 0x0000_0000_0000_1002);
    assert!(!parsed.disable_story);
    assert!(parsed.auto_connect);
    // Legacy `disable_story = false` clears story sub-switches while preserving other defaults.
    assert!(!parsed.switches.disable_story_missions);
    assert!(!parsed.switches.disable_story_phone_sms);
    assert!(parsed.switches.disable_sp_autosave);
    assert!(parsed.switches.disable_pause_on_menu_or_focus);
    assert!(!parsed.switches.disable_wanted);
    assert!(!parsed.switches.server_controls_population);

    let serialized = parsed.to_ini_string();
    assert_eq!(MpConfig::parse(&serialized), parsed);

    let temp_path = std::env::temp_dir().join("americasm-proto-test-multiplayer.ini");
    parsed.save(&temp_path).expect("save multiplayer.ini");
    let loaded = MpConfig::load(&temp_path).expect("load multiplayer.ini");
    let _ = std::fs::remove_file(&temp_path);
    assert_eq!(loaded, parsed);
}

#[test]
fn sp_disable_switches_defaults_and_full_matrix_roundtrip() {
    let def = SpDisableSwitches::default();
    // Story / pause / online protection ON by default.
    assert!(def.disable_story_missions);
    assert!(def.disable_cutscenes);
    assert!(def.disable_intro_prologue);
    assert!(def.disable_sp_autosave);
    assert!(def.disable_character_switch);
    assert!(def.disable_story_phone_sms);
    assert!(def.disable_mission_markers_blips);
    assert!(def.disable_sp_random_events);
    assert!(def.disable_sp_criminal_profile);
    assert!(def.disable_sp_story_hud);
    assert!(def.disable_pause_on_menu_or_focus);
    assert!(def.disable_slowmo_special_ability);
    assert!(def.disable_achievements);
    assert!(def.block_platform_online);
    // Police/wanted and ambient NPCs & traffic stay ON by default!
    assert!(!def.disable_wanted);
    assert!(!def.server_controls_population);
    assert!(!def.disable_sp_economy);
    assert!(!def.disable_sp_shops_garages);
    assert!(!def.disable_sp_stats);
    assert!(!def.server_controls_respawn);
    assert!(def.server_controls_time_weather);

    // Flip every switch to non-default and verify lossless INI round-trip.
    let custom = MpConfig {
        disable_story: false,
        switches: SpDisableSwitches {
            disable_story_missions: false,
            disable_cutscenes: false,
            disable_intro_prologue: false,
            disable_sp_autosave: false,
            disable_character_switch: false,
            disable_story_phone_sms: true, // explicit override beats legacy disable_story=false!
            disable_mission_markers_blips: false,
            disable_sp_random_events: false,
            disable_sp_criminal_profile: false,
            disable_sp_story_hud: false,
            disable_pause_on_menu_or_focus: false,
            disable_slowmo_special_ability: false,
            disable_wanted: true,
            disable_sp_economy: true,
            disable_sp_shops_garages: true,
            disable_sp_stats: true,
            server_controls_respawn: true,
            disable_achievements: false,
            block_platform_online: false,
            server_controls_time_weather: false,
            server_controls_population: true,
            disable_highlight_mode: true,
            disable_alarm_highlight: false,
            disable_focus_mode: true,
            disable_native_weapon_wheel: true,
            disable_native_radio_panel: false,
            disable_native_phone: true,
            disable_open_interiors: true,
        },
        ..MpConfig::default()
    };
    let ini = custom.to_ini_string();
    assert_eq!(MpConfig::parse(&ini), custom);
}

#[test]
fn server_profile_defaults_and_parsing() {
    assert_eq!(
        ServerProfile::Standard.default_max_players(),
        STANDARD_DEFAULT_MAX_PLAYERS
    );
    assert_eq!(ServerProfile::Standard.default_max_players(), 32);
    assert_eq!(
        ServerProfile::High.default_max_players(),
        HIGH_DEFAULT_MAX_PLAYERS
    );
    assert_eq!(ServerProfile::High.default_max_players(), 64);
    assert_eq!(ServerProfile::default(), ServerProfile::High);
    assert_eq!(
        "standard".parse::<ServerProfile>().unwrap(),
        ServerProfile::Standard
    );
    assert_eq!(
        "high".parse::<ServerProfile>().unwrap(),
        ServerProfile::High
    );
    assert_eq!(
        ServerProfile::from_u8(ServerProfile::Standard.as_u8()),
        Some(ServerProfile::Standard)
    );
    assert_eq!(
        ServerProfile::from_u8(ServerProfile::High.as_u8()),
        Some(ServerProfile::High)
    );
    assert_eq!(ServerProfile::from_u8(99), None);
}

#[test]
fn ed25519_identity_generate_persist_sign_and_verify() {
    let temp_key = std::env::temp_dir().join("americasm-proto-test-identity.key");
    let _ = std::fs::remove_file(&temp_key);

    let id1 = PlayerIdentity::load_or_generate(&temp_key).expect("generate identity");
    assert!(id1.id().as_str().starts_with("cta:"));
    assert_eq!(id1.id().as_str().len(), 4 + 32);
    assert_eq!(
        PlayerIdentityId::parse(id1.id().as_str()),
        Some(id1.id().clone())
    );
    assert_eq!(PlayerIdentityId::parse("cta:not-valid"), None);

    // Reloading from the same file yields identical pubkey and cta: ID.
    let id2 = PlayerIdentity::load_or_generate(&temp_key).expect("reload identity");
    let _ = std::fs::remove_file(&temp_key);
    assert_eq!(id1.verifying_key_bytes(), id2.verifying_key_bytes());
    assert_eq!(id1.id(), id2.id());

    let msg = b"LMP2 transcript test";
    let sig = id1.sign(msg);
    assert!(verify_ed25519_strict(&id1.verifying_key_bytes(), msg, &sig));

    let mut tampered = *msg;
    tampered[0] ^= 0x01;
    assert!(!verify_ed25519_strict(
        &id1.verifying_key_bytes(),
        &tampered,
        &sig
    ));

    let other = PlayerIdentity::generate().unwrap();
    assert!(!verify_ed25519_strict(
        &other.verifying_key_bytes(),
        msg,
        &sig
    ));
}

#[test]
fn lmp2_handshake_aead_tamper_and_64_packet_replay_window() {
    let server_id = PlayerIdentity::generate().unwrap();
    let server_ctx = ServerHandshakeContext::new(server_id).unwrap();
    let client_id = PlayerIdentity::generate().unwrap();

    let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)), 41234);
    let epoch = 1000u64;

    let (client_eph_secret, client_eph_pub) = generate_x25519_keypair().unwrap();
    let client_random = generate_random_8().unwrap();
    let client_ed_pub = client_id.verifying_key_bytes();

    // 1. ClientHello and ServerChallenge match in length (1.00x anti-amplification).
    let ch_bytes = encode_client_hello(client_random, client_eph_pub, client_ed_pub);
    let sc_bytes =
        server_ctx.build_challenge(src, epoch, client_random, client_eph_pub, client_ed_pub);
    assert_eq!(ch_bytes.len(), sc_bytes.len());

    let Lmp2Frame::ServerChallenge {
        cookie_epoch,
        cookie_mac,
        server_static_x25519,
        server_ed_pub,
        ..
    } = parse_lmp2_frame(&sc_bytes).unwrap()
    else {
        panic!("expected ServerChallenge");
    };

    // 2. Client signs transcript and submits ClientAuth.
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
    let auth_bytes = encode_client_auth(
        client_random,
        cookie_epoch,
        cookie_mac,
        client_eph_pub,
        client_ed_pub,
        client_sig,
    );
    assert!(matches!(
        parse_lmp2_frame(&auth_bytes),
        Ok(Lmp2Frame::ClientAuth { .. })
    ));

    // Wrong source IP must fail cookie check.
    let wrong_src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 8)), 41234);
    assert!(matches!(
        server_ctx.verify_client_auth(
            wrong_src,
            epoch,
            client_random,
            cookie_epoch,
            cookie_mac,
            client_eph_pub,
            client_ed_pub,
            client_sig,
        ),
        Err(CryptoError::InvalidCookie)
    ));

    // Expired cookie (2 epochs old) must fail.
    assert!(matches!(
        server_ctx.verify_client_auth(
            src,
            epoch + 2,
            client_random,
            cookie_epoch,
            cookie_mac,
            client_eph_pub,
            client_ed_pub,
            client_sig,
        ),
        Err(CryptoError::InvalidCookie)
    ));

    // Forged signature must fail.
    let mut bad_sig = client_sig;
    bad_sig[0] ^= 0xff;
    assert!(matches!(
        server_ctx.verify_client_auth(
            src,
            epoch,
            client_random,
            cookie_epoch,
            cookie_mac,
            client_eph_pub,
            client_ed_pub,
            bad_sig,
        ),
        Err(CryptoError::InvalidSignature)
    ));

    // 3. Valid ClientAuth establishes mutual SessionCiphers.
    let srv_res = server_ctx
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
        .unwrap();
    assert_eq!(&srv_res.identity_id, client_id.id());

    let Lmp2Frame::ServerHello {
        session_id,
        server_eph_pub,
        server_sig,
        ..
    } = parse_lmp2_frame(&srv_res.server_hello_packet).unwrap()
    else {
        panic!("expected ServerHello");
    };

    let mut client_cipher = client_finish_handshake(
        client_eph_secret,
        server_static_x25519,
        server_ed_pub,
        transcript,
        session_id,
        server_eph_pub,
        server_sig,
    )
    .unwrap();
    let mut server_cipher = srv_res.cipher;
    assert_eq!(client_cipher.session_id(), server_cipher.session_id());

    // 4. Bidirectional AEAD encrypt/decrypt + tamper rejection + anti-replay!
    let mut wire = Vec::new();
    let mut plain = Vec::new();
    client_cipher
        .encrypt_into(b"hello encrypted world", &mut wire)
        .unwrap();
    assert!(wire.len() <= MAX_WIRE_PACKET_SIZE);

    // Flip 1 bit in ciphertext -> rejected AND does NOT advance replay window!
    let mut tampered_ct = wire.clone();
    tampered_ct[15] ^= 0x01;
    assert_eq!(
        server_cipher.decrypt_into(&tampered_ct, &mut plain),
        Err(CryptoError::AuthenticationFailed)
    );
    assert_eq!(server_cipher.highest_rx_nonce(), 0);

    // Flip 1 bit in AAD header (nonce) -> rejected!
    let mut tampered_hdr = wire.clone();
    tampered_hdr[5] ^= 0x02;
    assert_eq!(
        server_cipher.decrypt_into(&tampered_hdr, &mut plain),
        Err(CryptoError::AuthenticationFailed)
    );
    assert_eq!(server_cipher.highest_rx_nonce(), 0);

    // Original unmodified packet still decrypts cleanly!
    server_cipher.decrypt_into(&wire, &mut plain).unwrap();
    assert_eq!(plain, b"hello encrypted world");

    // Replaying the exact same wire packet MUST be rejected!
    assert_eq!(
        server_cipher.decrypt_into(&wire, &mut plain),
        Err(CryptoError::ReplayDetected(1))
    );

    // Out-of-order delivery within the 1024-packet window succeeds; >= 1024 packets old is rejected!
    let mut saved_packets: Vec<Vec<u8>> = Vec::new();
    for i in 0..1033u32 {
        let mut w = Vec::new();
        client_cipher
            .encrypt_into(format!("pkt-{i}").as_bytes(), &mut w)
            .unwrap();
        saved_packets.push(w);
    }
    // Deliver newest packet first (index 1032, nonce = 1034).
    server_cipher
        .decrypt_into(&saved_packets[1032], &mut plain)
        .unwrap();
    assert_eq!(plain, b"pkt-1032");
    // 200 packets behind (index 832, nonce = 834, diff = 200) is inside the window -> accepted!
    server_cipher
        .decrypt_into(&saved_packets[832], &mut plain)
        .unwrap();
    assert_eq!(plain, b"pkt-832");
    // 600 packets behind (index 432, diff = 600) was outside the old 256 window -> accepted now!
    server_cipher
        .decrypt_into(&saved_packets[432], &mut plain)
        .unwrap();
    assert_eq!(plain, b"pkt-432");
    // 1000 packets behind (index 32, nonce = 34, diff = 1000) is inside the 1024-packet window -> accepted!
    server_cipher
        .decrypt_into(&saved_packets[32], &mut plain)
        .unwrap();
    assert_eq!(plain, b"pkt-32");
    // Packet at index 9 (nonce = 11, diff = 1023) is the oldest edge inside the 1024-packet window -> accepted!
    server_cipher
        .decrypt_into(&saved_packets[9], &mut plain)
        .unwrap();
    assert_eq!(plain, b"pkt-9");
    // Replaying index 9 -> rejected!
    assert_eq!(
        server_cipher.decrypt_into(&saved_packets[9], &mut plain),
        Err(CryptoError::ReplayDetected(11))
    );
    // Packet at index 8 (nonce = 10, diff = 1024) is OUTSIDE the 1024-packet window -> rejected!
    assert_eq!(
        server_cipher.decrypt_into(&saved_packets[8], &mut plain),
        Err(CryptoError::ReplayDetected(10))
    );
}

#[test]
fn state_bag_codec_and_store_monotonic_revisions() {
    let cases = vec![
        StateBagDelta {
            target: BagTarget::Global,
            key: "weather".to_owned(),
            value: BagValue::Str("EXTRASUNNY".to_owned()),
            revision: 1,
            replicated: true,
        },
        StateBagDelta {
            target: BagTarget::Player(PlayerId(5)),
            key: "cash".to_owned(),
            value: BagValue::Int(250_000),
            revision: 2,
            replicated: true,
        },
        StateBagDelta {
            target: BagTarget::Entity(NetEntityId(19)),
            key: "fuel".to_owned(),
            value: BagValue::Float(0.875),
            revision: 3,
            replicated: true,
        },
        StateBagDelta {
            target: BagTarget::Entity(NetEntityId(19)),
            key: "siren".to_owned(),
            value: BagValue::Bool(true),
            revision: 4,
            replicated: true,
        },
        StateBagDelta {
            target: BagTarget::Player(PlayerId(5)),
            key: "blob".to_owned(),
            value: BagValue::Bytes(vec![1, 2, 3, 255]),
            revision: 5,
            replicated: false,
        },
        StateBagDelta {
            target: BagTarget::Player(PlayerId(5)),
            key: "removed".to_owned(),
            value: BagValue::Null,
            revision: 6,
            replicated: true,
        },
    ];

    for delta in cases {
        let pkt = Packet {
            header: PacketHeader {
                version: PROTOCOL_VERSION,
                flags: header_flags::RELIABLE,
                seq: 1,
                ack: 0,
                ack_bits: 0,
            },
            payload: PacketPayload::Reliable(ReliableMsg::StateBagDelta(delta)),
        };
        let bytes = encode_packet(&pkt).expect("encode state bag delta");
        assert_eq!(decode_packet(&bytes).expect("decode state bag delta"), pkt);
    }

    // Non-finite float rejected.
    let bad_float = Packet {
        header: PacketHeader {
            version: PROTOCOL_VERSION,
            flags: header_flags::RELIABLE,
            seq: 1,
            ack: 0,
            ack_bits: 0,
        },
        payload: PacketPayload::Reliable(ReliableMsg::StateBagDelta(StateBagDelta {
            target: BagTarget::Global,
            key: "bad".to_owned(),
            value: BagValue::Float(f64::NAN),
            revision: 1,
            replicated: true,
        })),
    };
    assert_eq!(encode_packet(&bad_float), Err(CodecError::NonFiniteFloat));

    // Store rejects stale revision.
    let mut store = StateBagStore::new();
    let d1 = store.apply_authoritative(BagTarget::Global, "k", BagValue::Int(10), true);
    let d2 = store.apply_authoritative(BagTarget::Global, "k", BagValue::Int(20), true);
    assert!(d2.revision > d1.revision);

    let mut client_store = StateBagStore::new();
    assert!(client_store.apply_remote(&d2));
    assert!(!client_store.apply_remote(&d1));
    assert_eq!(
        client_store.get(BagTarget::Global, "k"),
        Some(&BagValue::Int(20))
    );
}

#[test]
fn signed_heartbeat_anti_spoof_json_and_discover_frames() {
    let srv_a = PlayerIdentity::generate().unwrap();
    let srv_b = PlayerIdentity::generate().unwrap();
    let now = 1_750_000_000u64;

    let hb = SignedHeartbeat::sign(
        &srv_a,
        "Harbor Freeroam",
        "203.0.113.5:30120",
        ServerProfile::High,
        12,
        64,
        vec!["freeroam".to_owned(), "drift".to_owned()],
        now,
    );
    assert_eq!(hb.verify(now), Ok(()));

    let json = hb.to_json();
    let parsed = SignedHeartbeat::parse_json(&json).expect("parse heartbeat json");
    assert_eq!(parsed, hb);
    assert_eq!(parsed.verify(now + 30), Ok(()));

    // Tampered player count fails signature verification.
    let mut tampered = hb.clone();
    tampered.players = 64;
    assert!(tampered.verify(now).is_err());

    // Spoofing Server A's server_id with Server B's key fails verification.
    let mut spoof = SignedHeartbeat::sign(
        &srv_b,
        "Fake A",
        "198.51.100.1:30120",
        ServerProfile::High,
        0,
        64,
        vec![],
        now,
    );
    spoof.server_id = srv_a.id().as_str().to_owned();
    assert!(spoof.verify(now).is_err());

    // Expired timestamp rejected.
    assert!(hb.verify(now + 500).is_err());

    // ServerListing JSON array roundtrip.
    let listings = vec![hb.to_listing(now)];
    let list_json = encode_server_listings_json(&listings);
    assert_eq!(parse_server_listings_json(&list_json).unwrap(), listings);

    // LAN discovery frame codec roundtrip.
    let nonce = [1, 2, 3, 4, 5, 6, 7, 8];
    let req = encode_discover_request(nonce);
    assert_eq!(
        parse_lmp2_frame(&req).unwrap(),
        Lmp2Frame::Discover { nonce }
    );
    let resp = encode_discover_response(nonce, ServerProfile::Standard, 4, 32, "LAN Box");
    assert_eq!(
        parse_lmp2_frame(&resp).unwrap(),
        Lmp2Frame::DiscoverResponse {
            nonce,
            profile: ServerProfile::Standard,
            players: 4,
            max_players: 32,
            name: "LAN Box".to_owned(),
        }
    );
}

#[test]
fn npc_models_catalog_contains_11_unique_live_verified_hashes() {
    assert_eq!(NPC_MODELS.len(), 11);
    assert_eq!(DEFAULT_IDLE_TIMEOUT, Duration::from_secs(15));
    let mut seen = std::collections::HashSet::new();
    for (idx, &(label, hash)) in NPC_MODELS.iter().enumerate() {
        assert_ne!(hash, 0);
        assert!(seen.insert(hash), "duplicate NPC model hash 0x{hash:016x}");
        assert_eq!(npc_model_for_index(idx), hash);
        assert_eq!(npc_model_for_index(idx + NPC_MODELS.len()), hash);
        assert_eq!(npc_model_name(hash), Some(label));
    }
    assert_eq!(npc_model_name(0), None);
}

#[test]
fn fas_c_sync_and_rp_character_codec_roundtrip_and_validation() {
    let veh = VehicleState {
        net_id: NetEntityId(42),
        owner: PlayerId(7),
        model: 0x0000_0000_0000_1001,
        pos: [120.5, -225.25, 54.0],
        rot_quat: [0.0, 0.0, 0.707_106_77, 0.707_106_77],
        vel: [12.0, -3.5, 0.0],
        ang_vel: [0.0, 0.0, 0.25],
        steer_angle: -0.15,
        flags: vehicle_flags::HEADLIGHTS | vehicle_flags::ENGINE_ON | vehicle_flags::SIREN_LIGHTS,
        seat_occupants: vec![(0, PlayerId(7)), (1, PlayerId(8))],
        inputs: None,
    };

    let app = CharacterAppearance {
        first_name: "Alex".to_owned(),
        last_name: "Rivera".to_owned(),
        ped_model: 0x0000_0000_0000_1001,
        hair_style: 4,
        hair_color: 2,
        beard_style: 0,
        top_drawable: 11,
        top_texture: 3,
        pants_drawable: 7,
        pants_texture: 1,
        shoes_drawable: 5,
        shoes_texture: 0,
        accessories_drawable: 2,
        accessories_texture: 1,
        hat: 0,
        glasses: 0,
        undershirt: 0,
        outfit: 0,
        settings: Vec::new(),
    };

    let mut cloth_req = ShopAppearanceRequest::clothing("midtown_clothing_1");
    cloth_req.top_drawable = Some(44);
    cloth_req.top_texture = Some(2);

    let reliable_cases = vec![
        ReliableMsg::OwnershipTransfer(OwnershipTransfer {
            net_id: NetEntityId(42),
            old_owner: PlayerId(7),
            new_owner: PlayerId(9),
            reason: "distance_migration".to_owned(),
        }),
        ReliableMsg::WeaponFire(WeaponFireEvent {
            shooter_id: PlayerId(7),
            shot_seq: 19,
            client_time_ms: 42_150,
            weapon_hash: 0x1b06_d571,
            origin: [1.0, 2.0, 3.0],
            dir: [0.0, 1.0, 0.0],
            claimed_target: Some(PlayerId(8)),
            claimed_hit_pos: [1.0, 12.0, 3.0],
            headshot: true,
        }),
        ReliableMsg::DamageAck(DamageAck {
            shot_seq: 19,
            shooter_id: PlayerId(7),
            victim_id: PlayerId(8),
            weapon_hash: 0x1b06_d571,
            accepted: true,
            damage: 50.0,
            remaining_health: 50.0,
            lethal: false,
            hit_pos: [1.0, 12.0, 3.0],
        }),
        ReliableMsg::PlayerDied(PlayerDied {
            player_id: PlayerId(8),
            killer_id: Some(PlayerId(7)),
            weapon_hash: 0x1b06_d571,
            pos: [1.0, 12.0, 3.0],
        }),
        ReliableMsg::ServerRespawn(ServerRespawn {
            player_id: PlayerId(8),
            pos: [298.5, -584.2, 43.3],
            heading: 1.22,
            ped_model: 0x0000_0000_0000_1001,
            health: 100.0,
        }),
        ReliableMsg::AnimSync(AnimSync {
            player_id: PlayerId(7),
            dict_hash: 0x1122_3344,
            clip_hash: 0x5566_7788,
            phase: 0.45,
            speed: 1.0,
            flags: 0x31,
        }),
        ReliableMsg::DoorState(DoorState {
            door_hash: 0xabcd_ef01,
            locked: true,
            open_ratio: 0.25,
        }),
        ReliableMsg::WorldEnvState(WorldEnvState::default()),
        ReliableMsg::CharacterCreate(CharacterCreateRequest {
            appearance: app.clone(),
        }),
        ReliableMsg::ShopAppearance(cloth_req),
        ReliableMsg::CharacterResult(CharacterResult {
            accepted: true,
            locked: true,
            appearance: Some(app),
            reason: "ok".to_owned(),
        }),
    ];

    assert!(!WorldEnvState::default().server_controls_population);

    for (idx, msg) in reliable_cases.into_iter().enumerate() {
        let pkt = Packet {
            header: PacketHeader {
                version: PROTOCOL_VERSION,
                flags: header_flags::RELIABLE,
                seq: (idx + 1) as u32,
                ack: 0,
                ack_bits: 0,
            },
            payload: PacketPayload::Reliable(msg),
        };
        let bytes = encode_packet(&pkt).expect("encode fas c reliable");
        assert!(bytes.len() <= MAX_PACKET_SIZE);
        assert_eq!(decode_packet(&bytes).expect("decode fas c reliable"), pkt);
    }

    // Unreliable 6-DOF vehicle state + max-chunk VehicleSnapshot (10 vehicles) fit cleanly under MTU.
    let single_veh = Packet {
        header: PacketHeader {
            version: PROTOCOL_VERSION,
            flags: header_flags::UNRELIABLE,
            seq: 1,
            ack: 0,
            ack_bits: 0,
        },
        payload: PacketPayload::Unreliable(UnreliableMsg::LocalVehicleState(veh.clone())),
    };
    let bytes = encode_packet(&single_veh).expect("encode local vehicle");
    assert_eq!(
        decode_packet(&bytes).expect("decode local vehicle"),
        single_veh
    );

    // Worst-case VehicleSnapshot: MAX_VEHICLES_PER_SNAPSHOT_PACKET (9) vehicles EACH with all
    // MAX_VEHICLE_SEATS (16) seats filled MUST stay strictly under MAX_PACKET_SIZE (1200 B)!
    let full_seats: Vec<(i8, PlayerId)> = (0..MAX_VEHICLE_SEATS)
        .map(|s| (s as i8, PlayerId((s + 1) as u16)))
        .collect();
    let snap_veh = Packet {
        header: PacketHeader {
            version: PROTOCOL_VERSION,
            flags: header_flags::UNRELIABLE,
            seq: 2,
            ack: 0,
            ack_bits: 0,
        },
        payload: PacketPayload::Unreliable(UnreliableMsg::VehicleSnapshot {
            server_tick: 123,
            vehicles: (0..MAX_VEHICLES_PER_SNAPSHOT_PACKET)
                .map(|i| VehicleState {
                    net_id: NetEntityId((i + 1) as u32),
                    seat_occupants: full_seats.clone(),
                    ..veh.clone()
                })
                .collect(),
        }),
    };
    let snap_bytes = encode_packet(&snap_veh).expect("encode max worst-case vehicle snapshot");
    assert!(
        snap_bytes.len() <= MAX_PACKET_SIZE,
        "worst-case VehicleSnapshot {} B exceeded MAX_PACKET_SIZE {} B",
        snap_bytes.len(),
        MAX_PACKET_SIZE
    );
    assert_eq!(
        decode_packet(&snap_bytes).expect("decode max vehicle snapshot"),
        snap_veh
    );

    // Non-finite float rejected on VehicleState.
    let mut bad_veh = veh;
    bad_veh.steer_angle = f32::NAN;
    let bad_pkt = Packet {
        header: PacketHeader {
            version: PROTOCOL_VERSION,
            flags: header_flags::UNRELIABLE,
            seq: 3,
            ack: 0,
            ack_bits: 0,
        },
        payload: PacketPayload::Unreliable(UnreliableMsg::LocalVehicleState(bad_veh)),
    };
    assert_eq!(encode_packet(&bad_pkt), Err(CodecError::NonFiniteFloat));

    // Encrypted-transport VoiceFrame codec round-trip + MTU/length cap check.
    let vf_pkt = Packet {
        header: PacketHeader {
            version: PROTOCOL_VERSION,
            flags: header_flags::UNRELIABLE,
            seq: 4,
            ack: 0,
            ack_bits: 0,
        },
        payload: PacketPayload::Unreliable(UnreliableMsg::VoiceFrame(VoiceFrame {
            speaker_id: PlayerId(3),
            seq: 77,
            codec_id: 1,
            sample_rate: 16_000,
            channels: 1,
            range: VoiceRange::Shout,
            radio_freq: 145_500,
            data: vec![0x5A; 164],
        })),
    };
    let vf_bytes = encode_packet(&vf_pkt).expect("encode voice frame");
    assert!(vf_bytes.len() <= MAX_PACKET_SIZE);
    assert_eq!(
        decode_packet(&vf_bytes).expect("decode voice frame"),
        vf_pkt
    );

    let oversize_vf = Packet {
        header: vf_pkt.header,
        payload: PacketPayload::Unreliable(UnreliableMsg::VoiceFrame(VoiceFrame {
            speaker_id: PlayerId(3),
            seq: 78,
            codec_id: 1,
            sample_rate: 16_000,
            channels: 1,
            range: VoiceRange::Normal,
            radio_freq: 0,
            data: vec![0u8; MAX_VOICE_PAYLOAD_BYTES + 1],
        })),
    };
    assert!(matches!(
        encode_packet(&oversize_vf),
        Err(CodecError::LengthLimitExceeded { .. })
    ));
}

#[test]
fn zero_alloc_encoders_state_bag_batch_and_dedup_wire_identical() {
    use americasm_proto::{
        append_player_state_wire, encode_ack_only_into, encode_reliable_msg_into,
        encode_state_snapshot_preencoded_into, encode_vehicle_snapshot_indexed_into,
        encode_voice_frame_into, patch_packet_header_in_place,
    };

    // 1. StateBagBatch roundtrip + unchanged-value dedup.
    let mut store = StateBagStore::new();
    let d1 = store
        .apply_authoritative_if_changed(
            BagTarget::Player(PlayerId(1)),
            "rp:job",
            BagValue::Str("ems".to_owned()),
            true,
        )
        .expect("initial insert must emit delta");
    assert!(
        store
            .apply_authoritative_if_changed(
                BagTarget::Player(PlayerId(1)),
                "rp:job",
                BagValue::Str("ems".to_owned()),
                true,
            )
            .is_none(),
        "identical value write must be deduplicated"
    );
    let d2 = store
        .apply_authoritative_if_changed(BagTarget::Global, "tax", BagValue::Int(7), true)
        .expect("new global key");
    let batch_pkt = Packet {
        header: PacketHeader {
            version: PROTOCOL_VERSION,
            flags: header_flags::RELIABLE,
            seq: 9,
            ack: 4,
            ack_bits: 0b101,
        },
        payload: PacketPayload::Reliable(ReliableMsg::StateBagBatch(vec![d1, d2])),
    };
    let expected = encode_packet(&batch_pkt).expect("encode batch");
    assert_eq!(decode_packet(&expected).expect("decode batch"), batch_pkt);

    // 2. encode_reliable_msg_into + patch_packet_header_in_place wire-identical.
    let mut buf = Vec::new();
    let mut placeholder = batch_pkt.header;
    placeholder.seq = 0;
    placeholder.ack = 0;
    placeholder.ack_bits = 0;
    if let PacketPayload::Reliable(ref msg) = batch_pkt.payload {
        encode_reliable_msg_into(placeholder, msg, &mut buf).expect("encode reliable msg");
    }
    patch_packet_header_in_place(&mut buf, batch_pkt.header);
    assert_eq!(buf, expected);

    // 3. Pre-encoded StateSnapshot wire-identical to encode_packet.
    let states = vec![
        PlayerState {
            player_id: PlayerId(2),
            seq: 10,
            tick_ms: 330,
            pos: [1.0, 2.0, 3.0],
            heading: 0.5,
            vel: [1.0, 0.0, 0.0],
            ped_model: 0x1234,
            ..PlayerState::default()
        },
        PlayerState {
            player_id: PlayerId(5),
            seq: 11,
            tick_ms: 330,
            pos: [-50.0, 75.0, 12.0],
            heading: -1.0,
            vel: [0.0, 2.0, 0.0],
            ped_model: 0x5678,
            ..PlayerState::default()
        },
    ];
    let snap_hdr = PacketHeader {
        version: PROTOCOL_VERSION,
        flags: header_flags::UNRELIABLE,
        seq: 42,
        ack: 3,
        ack_bits: 0,
    };
    let snap_ref = encode_packet(&Packet {
        header: snap_hdr,
        payload: PacketPayload::Unreliable(UnreliableMsg::StateSnapshot {
            server_tick: 99,
            server_time_ms: 3300,
            states: vec![states[1].clone()],
        }),
    })
    .expect("ref snap");
    let mut pre = Vec::new();
    for s in &states {
        append_player_state_wire(s, &mut pre).expect("append player state");
    }
    encode_state_snapshot_preencoded_into(snap_hdr, 99, 3300, &pre, &[1], &mut buf)
        .expect("preencoded snap");
    assert_eq!(buf, snap_ref);

    // 4. Indexed VehicleSnapshot, VoiceFrame, and AckOnly wire-identical.
    let vehicles = vec![VehicleState {
        net_id: NetEntityId(7),
        owner: PlayerId(2),
        model: 0xAABB,
        pos: [10.0, 20.0, 5.0],
        rot_quat: [0.0, 0.0, 0.0, 1.0],
        seat_occupants: vec![(0, PlayerId(2))],
        ..VehicleState::default()
    }];
    let veh_ref = encode_packet(&Packet {
        header: snap_hdr,
        payload: PacketPayload::Unreliable(UnreliableMsg::VehicleSnapshot {
            server_tick: 99,
            vehicles: vehicles.clone(),
        }),
    })
    .expect("ref veh");
    encode_vehicle_snapshot_indexed_into(snap_hdr, 99, &vehicles, &[0], &mut buf)
        .expect("indexed veh");
    assert_eq!(buf, veh_ref);

    let vf = VoiceFrame {
        speaker_id: PlayerId(2),
        seq: 5,
        codec_id: 1,
        sample_rate: 16_000,
        channels: 1,
        range: VoiceRange::Normal,
        radio_freq: 0,
        data: vec![7u8; 64],
    };
    let vf_ref = encode_packet(&Packet {
        header: snap_hdr,
        payload: PacketPayload::Unreliable(UnreliableMsg::VoiceFrame(vf.clone())),
    })
    .expect("ref vf");
    encode_voice_frame_into(snap_hdr, &vf, &mut buf).expect("vf into");
    assert_eq!(buf, vf_ref);

    let ack_hdr = PacketHeader {
        version: PROTOCOL_VERSION,
        flags: header_flags::ACK_ONLY,
        seq: 0,
        ack: 11,
        ack_bits: 0b11,
    };
    let ack_ref = encode_packet(&Packet {
        header: ack_hdr,
        payload: PacketPayload::AckOnly,
    })
    .expect("ref ack");
    encode_ack_only_into(ack_hdr, &mut buf).expect("ack into");
    assert_eq!(buf, ack_ref);
}

#[test]
fn compact_quantized_player_and_vehicle_snapshots_preserve_submm_precision_and_quat() {
    use americasm_proto::{
        append_compact_player_state_wire, append_compact_vehicle_state_wire,
        begin_compact_state_snapshot, begin_compact_vehicle_snapshot,
        finish_compact_snapshot_packet, pack_pos_submm_10b, pack_quat35_5b, unpack_pos_submm_10b,
        unpack_quat35_5b,
    };

    // 1. Sub-millimeter position quantization error strictly < 0.0005 m across full map.
    for pos in [
        [0.0, 0.0, 0.0],
        [298.5123, -584.2789, 43.3141],
        [-15_900.125, 15_850.625, 4950.25],
        [45.1234, -22.9876, -450.5],
    ] {
        let packed = pack_pos_submm_10b(pos).expect("within world bounds");
        let unpacked = unpack_pos_submm_10b(packed);
        for axis in 0..3 {
            assert!(
                (unpacked[axis] - pos[axis]).abs() < 0.0005,
                "axis {axis} error too large: orig={} unpacked={}",
                pos[axis],
                unpacked[axis]
            );
        }
    }

    // 2. Smallest-Three 35-bit quaternion reconstruction error < 0.04 deg (~0.0007 rad).
    let angle = 1.234f32;
    let axis = [0.26726124f32, 0.5345225, 0.8017837];
    let (s, c) = (angle * 0.5).sin_cos();
    let q = [axis[0] * s, axis[1] * s, axis[2] * s, c];
    let q_rec = unpack_quat35_5b(pack_quat35_5b(q));
    let dot = (q[0] * q_rec[0] + q[1] * q_rec[1] + q[2] * q_rec[2] + q[3] * q_rec[3])
        .abs()
        .min(1.0);
    let ang_err_deg = (2.0 * dot.acos()).to_degrees();
    assert!(
        ang_err_deg < 0.04,
        "quat angular error {ang_err_deg} deg >= 0.04 deg"
    );

    // 3. Compact PlayerState snapshot round-trip (Near sub-mm + Mid/Far compact) decodes cleanly
    //    into standard `UnreliableMsg::StateSnapshot`.
    let hdr = PacketHeader {
        version: PROTOCOL_VERSION,
        flags: header_flags::UNRELIABLE,
        seq: 7,
        ack: 2,
        ack_bits: 0,
    };
    let near_p = PlayerState {
        player_id: PlayerId(10),
        seq: 55,
        tick_ms: 1800,
        pos: [12.3456, -45.6789, 25.1234],
        heading: 1.75,
        vel: [3.25, -1.5, 0.0],
        ped_model: 0x0000_0000_0000_1002,
        weapon_hash: 0x1b06_d571,
        flags: player_flags::SPRINTING,
        ..PlayerState::default()
    };
    let far_p = PlayerState {
        player_id: PlayerId(11),
        seq: 55,
        tick_ms: 1800,
        pos: [1200.5, -900.25, 42.0],
        heading: 0.5,
        vel: [0.0, 0.0, 0.0],
        ped_model: 0x0000_0000_0000_1003,
        ..PlayerState::default()
    };

    let mut buf = Vec::new();
    let cnt_off = begin_compact_state_snapshot(hdr, 55, 1800, &mut buf);
    let before_near = buf.len();
    append_compact_player_state_wire(&near_p, true, false, &mut buf).expect("near compact");
    let near_bytes = buf.len() - before_near;
    let before_far = buf.len();
    append_compact_player_state_wire(&far_p, false, false, &mut buf).expect("far compact");
    let far_bytes = buf.len() - before_far;
    finish_compact_snapshot_packet(&mut buf, cnt_off, 2);

    assert!(
        near_bytes <= 30,
        "near compact should be <= 30 B (got {near_bytes})"
    );
    assert!(
        far_bytes <= 14,
        "idle far compact should be <= 14 B (got {far_bytes})"
    );

    let decoded = decode_packet(&buf).expect("decode compact state snapshot");
    let PacketPayload::Unreliable(UnreliableMsg::StateSnapshot {
        server_tick,
        server_time_ms,
        states,
    }) = decoded.payload
    else {
        panic!("expected decoded StateSnapshot");
    };
    assert_eq!(server_tick, 55);
    assert_eq!(server_time_ms, 1800);
    assert_eq!(states.len(), 2);
    for a in 0..3 {
        assert!((states[0].pos[a] - near_p.pos[a]).abs() < 0.0005);
        assert!((states[0].vel[a] - near_p.vel[a]).abs() < 0.02);
    }
    assert_eq!(states[0].weapon_hash, near_p.weapon_hash);
    assert_eq!(states[0].flags, near_p.flags);
    assert_eq!(states[1].vel, [0.0; 3]);

    // 4. Compact VehicleState snapshot round-trip.
    let veh = VehicleState {
        net_id: NetEntityId(9),
        owner: PlayerId(10),
        model: 0x3d45_e1e6_9ec0_9232,
        pos: [200.125, -350.875, 18.5],
        rot_quat: q,
        vel: [22.5, -4.0, 0.0],
        ang_vel: [0.0, 0.0, 0.15],
        steer_angle: 0.25,
        flags: vehicle_flags::ENGINE_ON,
        seat_occupants: vec![(0, PlayerId(10))],
        inputs: None,
    };
    let vcnt_off = begin_compact_vehicle_snapshot(hdr, 55, &mut buf);
    let v_start = buf.len();
    append_compact_vehicle_state_wire(&veh, true, false, &mut buf).expect("compact veh");
    let v_bytes = buf.len() - v_start;
    finish_compact_snapshot_packet(&mut buf, vcnt_off, 1);
    assert!(
        v_bytes <= 44,
        "compact vehicle steady-state should be <= 44 B (got {v_bytes})"
    );

    let v_dec = decode_packet(&buf).expect("decode compact vehicle snapshot");
    let PacketPayload::Unreliable(UnreliableMsg::VehicleSnapshot {
        server_tick: vtick,
        vehicles,
    }) = v_dec.payload
    else {
        panic!("expected decoded VehicleSnapshot");
    };
    assert_eq!(vtick, 55);
    assert_eq!(vehicles.len(), 1);
    assert_eq!(vehicles[0].net_id, veh.net_id);
    assert_eq!(vehicles[0].seat_occupants, veh.seat_occupants);
    for a in 0..3 {
        assert!((vehicles[0].pos[a] - veh.pos[a]).abs() < 0.0005);
    }
}

#[test]
fn tofu_known_servers_store_persists_and_rejects_key_change() {
    use americasm_proto::{
        KnownServersStore, TofuError, TofuOutcome, decode_ed25519_pubkey_hex,
        encode_ed25519_pubkey_hex,
    };

    let tmp = std::env::temp_dir().join(format!("cta_tofu_test_{}.json", std::process::id()));
    let _ = std::fs::remove_file(&tmp);

    let key_a = [0x11u8; 32];
    let key_b = [0x22u8; 32];
    assert_eq!(
        decode_ed25519_pubkey_hex(&encode_ed25519_pubkey_hex(&key_a)),
        Some(key_a)
    );
    assert_eq!(decode_ed25519_pubkey_hex("short"), None);
    assert_eq!(decode_ed25519_pubkey_hex(&"z".repeat(64)), None);

    let mut store = KnownServersStore::load(&tmp).expect("load missing returns empty");
    assert_eq!(
        store.verify_or_trust("127.0.0.1:30120", &key_a),
        Ok(TofuOutcome::TrustedNew)
    );
    assert_eq!(
        store.verify_or_trust("127.0.0.1:30120", &key_a),
        Ok(TofuOutcome::Matched)
    );
    store.save(&tmp).expect("save known_servers.json");

    let mut reloaded = KnownServersStore::load(&tmp).expect("reload known_servers.json");
    assert_eq!(reloaded.get("127.0.0.1:30120"), Some(&key_a));
    assert_eq!(
        reloaded.verify_or_trust("127.0.0.1:30120", &key_a),
        Ok(TofuOutcome::Matched)
    );
    // Changed server key (MITM) MUST be rejected with a clear error!
    let err = reloaded
        .verify_or_trust("127.0.0.1:30120", &key_b)
        .expect_err("changed key must be rejected");
    assert!(matches!(err, TofuError::KeyChanged { .. }));
    assert!(err.to_string().contains("MITM"), "err={err}");

    let _ = std::fs::remove_file(&tmp);
}

#[test]
fn codec_roundtrips_resource_manifest_force_teleport_and_transcript_binding() {
    use americasm_proto::{
        DEFAULT_GAME_BUILD_HASH, ForceTeleport, ResourceManifestFile, ResourceManifestPacket,
        handshake_transcript_hash_with_context,
    };

    let hdr = PacketHeader {
        version: PROTOCOL_VERSION,
        flags: header_flags::RELIABLE,
        seq: 77,
        ack: 0,
        ack_bits: 0,
    };

    // 1. ResourceManifestPacket roundtrip
    let manifest_pkt = Packet {
        header: hdr,
        payload: PacketPayload::Reliable(ReliableMsg::ResourceManifest(ResourceManifestPacket {
            revision: 3,
            total_chunks: 1,
            chunk_index: 0,
            resource: "americasm-chat".to_owned(),
            blake3_root: [0xAB; 32],
            files: vec![ResourceManifestFile {
                path: "client/main.lua".to_owned(),
                blake3: [0xCD; 32],
                size: 4096,
            }],
        })),
    };
    let wire = encode_packet(&manifest_pkt).expect("encode ResourceManifest");
    let dec = decode_packet(&wire).expect("decode ResourceManifest");
    assert_eq!(dec, manifest_pkt);

    // 2. ForceTeleport roundtrip + NaN rejection
    let tp_pkt = Packet {
        header: hdr,
        payload: PacketPayload::Reliable(ReliableMsg::ForceTeleport(ForceTeleport {
            pos: [12.5, -45.25, 30.0],
            heading: 1.57,
            reason: "anticheat snap-back".to_owned(),
        })),
    };
    let tp_wire = encode_packet(&tp_pkt).expect("encode ForceTeleport");
    assert_eq!(
        decode_packet(&tp_wire).expect("decode ForceTeleport"),
        tp_pkt
    );

    let nan_tp = Packet {
        header: hdr,
        payload: PacketPayload::Reliable(ReliableMsg::ForceTeleport(ForceTeleport {
            pos: [f32::NAN, 0.0, 0.0],
            heading: 0.0,
            reason: "bad".to_owned(),
        })),
    };
    assert_eq!(encode_packet(&nan_tp), Err(CodecError::NonFiniteFloat));

    // 3. Transcript hash binds BOTH protocol_version AND game_build_hash!
    let t_default = handshake_transcript_hash_with_context(
        &[1; 8],
        &[2; 32],
        &[3; 32],
        &[4; 32],
        &[5; 32],
        10,
        &[6; 32],
        PROTOCOL_VERSION,
        &DEFAULT_GAME_BUILD_HASH,
    );
    let t_diff_proto = handshake_transcript_hash_with_context(
        &[1; 8],
        &[2; 32],
        &[3; 32],
        &[4; 32],
        &[5; 32],
        10,
        &[6; 32],
        PROTOCOL_VERSION.wrapping_add(1),
        &DEFAULT_GAME_BUILD_HASH,
    );
    let t_diff_build = handshake_transcript_hash_with_context(
        &[1; 8],
        &[2; 32],
        &[3; 32],
        &[4; 32],
        &[5; 32],
        10,
        &[6; 32],
        PROTOCOL_VERSION,
        &[0xEE; 32],
    );
    assert_ne!(t_default, t_diff_proto);
    assert_ne!(t_default, t_diff_build);
}

#[test]
fn multi_lane_reliable_eliminates_cross_lane_hol_blocking() {
    use americasm_proto::{
        BagTarget, BagValue, ReliableChannel, ReliableLane, ResourceManifestPacket, StateBagDelta,
    };

    let now = Instant::now();
    let mut tx = ReliableChannel::new();
    let mut rx = ReliableChannel::new();

    // Send 2 ResourceManifest chunks on Lane::Resources (seq 1 DROPPED, seq 2 arrives!).
    let res1 = tx.queue_reliable(
        ReliableMsg::ResourceManifest(ResourceManifestPacket {
            revision: 1,
            total_chunks: 2,
            chunk_index: 0,
            resource: "mod-a".to_owned(),
            blake3_root: [1; 32],
            files: vec![],
        }),
        now,
    );
    let res2 = tx.queue_reliable(
        ReliableMsg::ResourceManifest(ResourceManifestPacket {
            revision: 1,
            total_chunks: 2,
            chunk_index: 1,
            resource: "mod-a".to_owned(),
            blake3_root: [1; 32],
            files: vec![],
        }),
        now,
    );
    assert_eq!(
        ReliableLane::from_flag_bits(res1.header.flags),
        ReliableLane::Resources
    );
    assert_eq!(
        ReliableLane::from_flag_bits(res2.header.flags),
        ReliableLane::Resources
    );

    // Send Chat on Lane::Events, StateBagDelta on Lane::StateBags, and radio event on Lane::VoiceControl!
    let chat = tx.queue_reliable(
        ReliableMsg::Chat {
            sender_id: PlayerId(1),
            sender_name: "Alice".to_owned(),
            message: "No HOL blocking!".to_owned(),
        },
        now,
    );
    let bag = tx.queue_reliable(
        ReliableMsg::StateBagDelta(StateBagDelta {
            target: BagTarget::Global,
            key: "weather".to_owned(),
            value: BagValue::Str("SUNNY".to_owned()),
            revision: 1,
            replicated: true,
        }),
        now,
    );
    let voice_ctrl = tx.queue_reliable(
        ReliableMsg::NetEvent {
            target: EventTarget::Server,
            sender_id: PlayerId(1),
            name: "radio:tune".to_owned(),
            payload: b"77".to_vec(),
        },
        now,
    );
    assert_eq!(
        ReliableLane::from_flag_bits(chat.header.flags),
        ReliableLane::Events
    );
    assert_eq!(
        ReliableLane::from_flag_bits(bag.header.flags),
        ReliableLane::StateBags
    );
    assert_eq!(
        ReliableLane::from_flag_bits(voice_ctrl.header.flags),
        ReliableLane::VoiceControl
    );

    // Deliver res2 (res1 is LOST!), chat, bag, and voice_ctrl — round-tripping through binary codec!
    for pkt in [&res2, &chat, &bag, &voice_ctrl] {
        let wire = encode_packet(pkt).expect("encode multi-lane packet");
        let dec = decode_packet(&wire).expect("decode multi-lane packet");
        let lane = ReliableLane::from_flag_bits(dec.header.flags);
        if let PacketPayload::Reliable(msg) = dec.payload {
            rx.on_receive_reliable_on_lane(lane, dec.header.seq, msg);
        }
    }

    // Events, StateBags, and VoiceControl ALL deliver IMMEDIATELY even though Resources seq 1 is missing!
    let delivered = rx.drain_ordered();
    assert_eq!(
        delivered.len(),
        3,
        "Events/StateBags/VoiceControl must not be blocked by Resources"
    );
    assert!(
        delivered
            .iter()
            .any(|m| matches!(m, ReliableMsg::Chat { .. }))
    );
    assert!(
        delivered
            .iter()
            .any(|m| matches!(m, ReliableMsg::StateBagDelta(_)))
    );
    assert!(
        delivered
            .iter()
            .any(|m| matches!(m, ReliableMsg::NetEvent { name, .. } if name == "radio:tune"))
    );

    // Flush ACKs for all dirty lanes back to tx -> Events/StateBags/VoiceControl clear from in_flight,
    // while Resources seq 1 remains in_flight for retransmission!
    for ack_pkt in rx.build_all_pending_acks() {
        let wire = encode_packet(&ack_pkt).expect("encode lane ack");
        let dec = decode_packet(&wire).expect("decode lane ack");
        tx.process_ack_for_flags(dec.header.flags, dec.header.ack, dec.header.ack_bits, now);
    }
    assert_eq!(tx.in_flight_count_lane(ReliableLane::Events), 0);
    assert_eq!(tx.in_flight_count_lane(ReliableLane::StateBags), 0);
    assert_eq!(tx.in_flight_count_lane(ReliableLane::VoiceControl), 0);
    assert_eq!(tx.in_flight_count_lane(ReliableLane::Resources), 1);

    // Now deliver missing res1 -> both res1 and buffered res2 deliver in order!
    if let PacketPayload::Reliable(msg) = res1.payload {
        rx.on_receive_reliable_on_lane(ReliableLane::Resources, res1.header.seq, msg);
    }
    let res_delivered = rx.drain_ordered();
    assert_eq!(res_delivered.len(), 2);
}

#[test]
fn wan_impairment_config_parsing_mtu_and_socket_simulation() {
    use americasm_proto::{ImpairedUdpSocket, NetImpairmentConfig};
    use std::net::UdpSocket;

    assert_eq!(NetImpairmentConfig::parse_spec(""), None);
    assert_eq!(NetImpairmentConfig::parse_spec("off"), None);
    let cfg = NetImpairmentConfig::parse_spec(
        "loss=3,rtt=100,jitter=20,reorder=5,dup=1,mtu=1280,seed=99",
    )
    .expect("parse impairment spec");
    assert_eq!(cfg.loss_pct, 3.0);
    assert_eq!(cfg.rtt_ms, 100);
    assert_eq!(cfg.jitter_ms, 20);
    assert_eq!(cfg.reorder_pct, 5.0);
    assert_eq!(cfg.duplicate_pct, 1.0);
    assert_eq!(cfg.mtu_bytes, 1280);
    assert_eq!(cfg.seed, 99);

    // Verify MTU 1280 cap + loss/dup/delay delivery on ImpairedUdpSocket.
    let rx_raw = UdpSocket::bind("127.0.0.1:0").unwrap();
    rx_raw.set_nonblocking(true).unwrap();
    let rx_addr = rx_raw.local_addr().unwrap();

    let tx_raw = UdpSocket::bind("127.0.0.1:0").unwrap();
    tx_raw.set_nonblocking(true).unwrap();
    let mut tx = ImpairedUdpSocket::new(
        tx_raw,
        NetImpairmentConfig {
            loss_pct: 10.0,
            rtt_ms: 20,
            jitter_ms: 5,
            reorder_pct: 10.0,
            duplicate_pct: 10.0,
            mtu_bytes: 1280,
            seed: 777,
        },
    );

    let now = Instant::now();
    // Oversized packet > 1280 B MUST be dropped by MTU cap!
    let huge = vec![0xAAu8; 1400];
    tx.send_to(&huge, rx_addr, now).unwrap();
    assert_eq!(tx.stats().tx_mtu_dropped, 1);

    // Send 80 valid small packets -> verify loss, duplication, reordering, and delivery!
    for i in 0..80u8 {
        tx.send_to(&[i; 64], rx_addr, now).unwrap();
    }
    let future = now + Duration::from_millis(200);
    tx.pump(future);
    let st = tx.stats();
    assert!(st.tx_dropped > 0, "expected simulated drops: {st:?}");
    assert!(
        st.tx_duplicated > 0,
        "expected simulated duplicates: {st:?}"
    );
    assert!(st.tx_reordered > 0, "expected simulated reorders: {st:?}");
    assert!(st.tx_delivered > 0, "expected delivered packets: {st:?}");
}

#[test]
fn signed_heartbeat_whitelist_flag_and_tamper_rejection() {
    use americasm_proto::{
        PlayerIdentity, ServerProfile, SignedHeartbeat, encode_server_listings_json,
        parse_server_listings_json,
    };

    let id = PlayerIdentity::generate().unwrap();
    let now = 1_750_000_000u64;

    let hb_wl = SignedHeartbeat::sign_with_whitelist(
        &id,
        "Private RP Server".to_owned(),
        "127.0.0.1:30120".to_owned(),
        ServerProfile::High,
        8,
        64,
        vec!["rp".to_owned()],
        true,
        now,
    );
    assert!(hb_wl.whitelisted);
    hb_wl.verify(now).expect("valid whitelisted heartbeat");

    let json = hb_wl.to_json();
    assert!(json.contains(r#""whitelisted":true"#), "json={json}");
    let parsed = SignedHeartbeat::parse_json(&json).expect("parse whitelisted heartbeat");
    assert!(parsed.whitelisted);
    parsed.verify(now).expect("re-parsed heartbeat verifies");

    // Flipping `whitelisted` in transit MUST invalidate the Ed25519 signature!
    let tampered_json = json.replace(r#""whitelisted":true"#, r#""whitelisted":false"#);
    let tampered = SignedHeartbeat::parse_json(&tampered_json).expect("parse tampered json");
    assert!(!tampered.whitelisted);
    assert!(
        tampered.verify(now).is_err(),
        "flipping whitelisted flag must invalidate Ed25519 signature"
    );

    // Listing JSON preserves whitelisted flag seamlessly without breaking struct literals.
    let listing_wl = hb_wl.to_listing(now);
    assert!(listing_wl.is_whitelisted());

    let hb_pub = SignedHeartbeat::sign(
        &id,
        "Public Freeroam".to_owned(),
        "127.0.0.1:30121".to_owned(),
        ServerProfile::High,
        12,
        64,
        vec!["freeroam".to_owned()],
        now,
    );
    assert!(!hb_pub.whitelisted);
    let listing_pub = hb_pub.to_listing(now);
    assert!(!listing_pub.is_whitelisted());

    let arr_json = encode_server_listings_json(&[listing_wl.clone(), listing_pub.clone()]);
    assert!(arr_json.contains(r#""whitelisted":true"#));
    assert!(arr_json.contains(r#""whitelisted":false"#));
    let decoded = parse_server_listings_json(&arr_json).expect("parse listings array");
    assert_eq!(decoded.len(), 2);
    assert!(decoded[0].is_whitelisted());
    assert!(!decoded[1].is_whitelisted());
}

#[test]
fn default_synced_daytime_clock_clear_weather_and_human_readable_client_errors() {
    use americasm_proto::{ClientTransport, SpDisableSwitches, WorldEnvState};

    let switches = SpDisableSwitches::default();
    assert!(
        switches.server_controls_time_weather,
        "server_controls_time_weather must default to true for synced daytime world"
    );

    let env = WorldEnvState::default();
    assert_eq!(env.hour, 12);
    assert_eq!(env.minute, 0);
    assert_eq!(env.second, 0);
    assert_eq!(
        env.weather_hash, 0x36a8_3d84,
        "default weather must be CLEAR"
    );
    assert!(
        !env.freeze_clock,
        "natural day/night cycle must remain unfrozen by default"
    );

    // ClientTransport preserves clear human-readable errors even on immediate address errors.
    let mut client = ClientTransport::new();
    let err = client
        .connect("not-a-valid-host-or-port", "Tester", 0x1)
        .expect_err("invalid address should fail");
    assert!(!err.to_string().is_empty());
    let reason = client
        .last_disconnect_reason()
        .expect("human-readable last_disconnect_reason must be populated");
    assert!(
        reason.contains("Invalid server address") || reason.contains("not-a-valid-host-or-port"),
        "reason={reason}"
    );
    assert!(!client.last_disconnect_is_tofu_mismatch());
}

#[test]
fn p0_01_fast_path_unreliable_encoders_preserve_lane_mask_and_prevent_cross_lane_ack_corruption() {
    use americasm_proto::{
        ReliableLane, append_compact_player_state_wire, append_compact_vehicle_state_wire,
        append_player_state_wire, begin_compact_state_snapshot, begin_compact_vehicle_snapshot,
        encode_state_snapshot_into, encode_state_snapshot_preencoded_into,
        encode_vehicle_snapshot_indexed_into, encode_vehicle_snapshot_into,
        encode_voice_frame_into, finish_compact_snapshot_packet,
    };

    let lane = ReliableLane::StateBags;
    let header = PacketHeader {
        version: PROTOCOL_VERSION,
        flags: header_flags::UNRELIABLE | lane.to_flag_bits(),
        seq: 42,
        ack: 99,
        ack_bits: 0x15,
    };
    let st = sample_state(3, 10, [1.0, 2.0, 3.0]);
    let veh = VehicleState {
        net_id: NetEntityId(7),
        owner: PlayerId(3),
        model: 0x1234,
        pos: [10.0, 20.0, 30.0],
        rot_quat: [0.0, 0.0, 0.0, 1.0],
        vel: [1.0, 0.0, 0.0],
        ang_vel: [0.0, 0.0, 0.0],
        steer_angle: 0.1,
        flags: vehicle_flags::ENGINE_ON,
        seat_occupants: vec![(0, PlayerId(3))],
        inputs: None,
    };
    let vf = VoiceFrame {
        speaker_id: PlayerId(3),
        seq: 7,
        codec_id: 1,
        sample_rate: 48_000,
        channels: 1,
        range: VoiceRange::Normal,
        radio_freq: 0,
        data: vec![0xaa, 0xbb, 0xcc],
    };

    let mut buf = Vec::new();

    // 1. encode_state_snapshot_into
    encode_state_snapshot_into(header, 100, 4000, std::slice::from_ref(&st), &mut buf).unwrap();
    assert_eq!(
        ReliableLane::from_flag_bits(decode_packet(&buf).unwrap().header.flags),
        lane
    );

    // 2. encode_vehicle_snapshot_into
    encode_vehicle_snapshot_into(header, 100, std::slice::from_ref(&veh), &mut buf).unwrap();
    assert_eq!(
        ReliableLane::from_flag_bits(decode_packet(&buf).unwrap().header.flags),
        lane
    );

    // 3. encode_vehicle_snapshot_indexed_into
    encode_vehicle_snapshot_indexed_into(header, 100, std::slice::from_ref(&veh), &[0], &mut buf)
        .unwrap();
    assert_eq!(
        ReliableLane::from_flag_bits(decode_packet(&buf).unwrap().header.flags),
        lane
    );

    // 4. encode_voice_frame_into
    encode_voice_frame_into(header, &vf, &mut buf).unwrap();
    assert_eq!(
        ReliableLane::from_flag_bits(decode_packet(&buf).unwrap().header.flags),
        lane
    );

    // 5. encode_state_snapshot_preencoded_into
    let mut pre = Vec::new();
    append_player_state_wire(&st, &mut pre).unwrap();
    encode_state_snapshot_preencoded_into(header, 100, 4000, &pre, &[0], &mut buf).unwrap();
    assert_eq!(
        ReliableLane::from_flag_bits(decode_packet(&buf).unwrap().header.flags),
        lane
    );

    // 6. begin_compact_state_snapshot
    let off = begin_compact_state_snapshot(header, 100, 4000, &mut buf);
    append_compact_player_state_wire(&st, true, true, &mut buf).unwrap();
    finish_compact_snapshot_packet(&mut buf, off, 1);
    assert_eq!(
        ReliableLane::from_flag_bits(decode_packet(&buf).unwrap().header.flags),
        lane
    );

    // 7. begin_compact_vehicle_snapshot
    let voff = begin_compact_vehicle_snapshot(header, 100, &mut buf);
    append_compact_vehicle_state_wire(&veh, true, true, &mut buf).unwrap();
    finish_compact_snapshot_packet(&mut buf, voff, 1);
    assert_eq!(
        ReliableLane::from_flag_bits(decode_packet(&buf).unwrap().header.flags),
        lane
    );

    // Transport test: drop 1 Events packet while streaming StateBags + fast-path StateSnapshot.
    // The dropped Events packet must NOT be falsely ACKed by the StateBags piggybacked ACK.
    let now = Instant::now();
    let mut tx = ReliableChannel::new();
    let mut rx = ReliableChannel::new();

    let dropped_ev = tx.queue_reliable(
        ReliableMsg::Chat {
            sender_id: PlayerId(1),
            sender_name: "A".to_owned(),
            message: "must-retransmit".to_owned(),
        },
        now,
    );
    assert_eq!(dropped_ev.header.seq, 1);
    // Drop `dropped_ev` on the wire, but deliver 3 StateBags packets on lane 1.
    for i in 1..=3 {
        let bag = tx.queue_reliable(
            ReliableMsg::StateBagDelta(StateBagDelta {
                target: BagTarget::Global,
                key: format!("k{i}"),
                value: BagValue::Int(i),
                revision: i as u64,
                replicated: true,
            }),
            now,
        );
        let lane_rx = ReliableLane::from_flag_bits(bag.header.flags);
        let PacketPayload::Reliable(msg) = bag.payload else {
            unreachable!();
        };
        rx.on_receive_reliable_on_lane(lane_rx, bag.header.seq, msg);
    }
    let _ = rx.drain_ordered();

    // Receiver emits a fast-path unreliable snapshot carrying the dirty StateBags ACK (ack=3).
    let ack_hdr = rx.next_unreliable_header();
    encode_state_snapshot_into(ack_hdr, 1, 40, std::slice::from_ref(&st), &mut buf).unwrap();
    let decoded = decode_packet(&buf).unwrap();
    tx.process_ack_for_flags(
        decoded.header.flags,
        decoded.header.ack,
        decoded.header.ack_bits,
        now + Duration::from_millis(10),
    );

    // StateBags lane (3 packets) must be fully ACKed, while dropped Events packet #1 remains in-flight!
    assert_eq!(tx.in_flight_count_lane(ReliableLane::StateBags), 0);
    assert_eq!(tx.in_flight_count_lane(ReliableLane::Events), 1);

    // After resend interval, the dropped Events packet retransmits and delivers cleanly.
    let resends = tx.collect_resends(now + Duration::from_millis(200), Duration::from_millis(150));
    assert_eq!(resends.len(), 1);
    let PacketPayload::Reliable(msg) = resends[0].payload.clone() else {
        unreachable!();
    };
    rx.on_receive_reliable_on_lane(
        ReliableLane::from_flag_bits(resends[0].header.flags),
        resends[0].header.seq,
        msg,
    );
    let delivered = rx.drain_ordered();
    assert_eq!(delivered.len(), 1);
}

#[test]
fn p0_07_burst_server_time_interpolation_teleport_snap_and_seq_wrap() {
    use americasm_proto::DEFAULT_INTERP_DELAY_MS;

    assert_eq!(DEFAULT_INTERP_DELAY_MS, 100);

    let mut rp = RemotePlayer::new(PlayerId(5), "BurstPeer", 0);
    rp.set_interp_delay_ms(0);

    // Two snapshots arriving in the exact same local ms burst (recv_ms = 5000) with
    // wire server_time_ms = 1000 and 1040 must interpolate smoothly at server midpoint 1020.
    let mut a = sample_state(5, u32::MAX, [0.0, 0.0, 10.0]);
    a.veh_net_id = NetEntityId::NONE;
    a.flags = 0;
    let mut b = sample_state(5, 1, [2.0, 0.0, 10.0]);
    b.veh_net_id = NetEntityId::NONE;
    b.flags = 0;

    rp.push_snapshot_with_server_time(a, 5000, 1000);
    // Sequence wrapped u32::MAX -> 1: must be accepted (wrap-safe)!
    rp.push_snapshot_with_server_time(b, 5000, 1040);
    assert_eq!(rp.snapshot_count(), 2);
    assert_eq!(rp.latest_server_time_ms(), 1040);

    let mid = rp.sample_at_server_time(1020).expect("server midpoint");
    assert!(
        (mid.pos[0] - 1.0).abs() < 1e-4,
        "burst midpoint must interpolate cleanly, got {}",
        mid.pos[0]
    );

    // 100 m teleport between snapshots must snap directly to destination instead of lerping.
    let mut c = sample_state(5, 2, [102.0, 0.0, 10.0]);
    c.veh_net_id = NetEntityId::NONE;
    c.flags = 0;
    rp.push_snapshot_with_server_time(c, 5040, 1080);

    let snapped = rp.sample_at_server_time(1060).expect("teleport sample");
    assert!(
        (snapped.pos[0] - 102.0).abs() < 1e-4,
        "100 m teleport must snap to destination, got {}",
        snapped.pos[0]
    );
}

#[test]
fn p1_01_reliable_queue_full_backpressure_and_round_robin_idle_ack() {
    use americasm_proto::{MAX_IN_FLIGHT, ReliableError, ReliableLane};

    let now = Instant::now();
    let mut ch = ReliableChannel::new();

    for i in 0..MAX_IN_FLIGHT {
        let pkt = ch
            .try_queue_reliable_on_lane(
                ReliableLane::Events,
                ReliableMsg::Ping {
                    nonce: i as u32,
                    client_time_ms: i as u32,
                },
                now,
            )
            .expect("within MAX_IN_FLIGHT");
        assert_eq!(pkt.header.seq, (i + 1) as u32);
    }
    assert!(ch.is_lane_full(ReliableLane::Events));

    let err = ch
        .try_queue_reliable_on_lane(
            ReliableLane::Events,
            ReliableMsg::Ping {
                nonce: 9999,
                client_time_ms: 9999,
            },
            now,
        )
        .expect_err("must return QueueFull at MAX_IN_FLIGHT");
    assert_eq!(
        err,
        ReliableError::QueueFull {
            lane: ReliableLane::Events,
            limit: MAX_IN_FLIGHT,
        }
    );
    assert_eq!(ch.in_flight_count_lane(ReliableLane::Events), MAX_IN_FLIGHT);

    // Oldest packet (seq = 1) must NOT have been evicted; it must still retransmit!
    let resends = ch.collect_resends(now + Duration::from_millis(200), Duration::from_millis(150));
    assert_eq!(resends[0].header.seq, 1);

    // Idle ACK selection must round-robin across all 4 reliable lanes.
    let mut idle = ReliableChannel::new();
    let lanes: Vec<ReliableLane> = (0..4)
        .map(|_| ReliableLane::from_flag_bits(idle.next_ack_only_header().flags))
        .collect();
    assert_eq!(
        lanes,
        vec![
            ReliableLane::Events,
            ReliableLane::StateBags,
            ReliableLane::VoiceControl,
            ReliableLane::Resources,
        ]
    );
}

#[test]
fn p1_02_state_bag_cap_tombstones_and_all_entries_snapshot() {
    use americasm_proto::MAX_STATE_BAG_ENTRIES;

    let mut store = StateBagStore::new();
    // Private (replicated = false) + public (replicated = true) entries.
    store.apply_authoritative(BagTarget::Global, "secret", BagValue::Int(42), false);
    store.apply_authoritative(BagTarget::Global, "public", BagValue::Int(7), true);
    assert_eq!(store.replicated_snapshot().len(), 1);
    assert_eq!(store.all_entries_snapshot().len(), 2);

    // Delete tombstones prevent stale packets from resurrecting deleted keys.
    let set_rev1 = StateBagDelta {
        target: BagTarget::Global,
        key: "ephemeral".to_owned(),
        value: BagValue::Str("alive".to_owned()),
        revision: 10,
        replicated: true,
    };
    let del_rev2 = StateBagDelta {
        target: BagTarget::Global,
        key: "ephemeral".to_owned(),
        value: BagValue::Null,
        revision: 20,
        replicated: true,
    };
    assert!(store.apply_remote(&set_rev1));
    assert!(store.apply_remote(&del_rev2));
    assert!(store.get(BagTarget::Global, "ephemeral").is_none());
    // Replaying older revision 10 must be rejected by the tombstone at rev 20!
    assert!(!store.apply_remote(&set_rev1));
    assert!(store.get(BagTarget::Global, "ephemeral").is_none());
    // A strictly newer revision 25 supersedes the tombstone cleanly.
    let newer = StateBagDelta {
        revision: 25,
        ..set_rev1
    };
    assert!(store.apply_remote(&newer));
    assert_eq!(
        store.get(BagTarget::Global, "ephemeral"),
        Some(&BagValue::Str("alive".to_owned()))
    );

    // Fill store to MAX_STATE_BAG_ENTRIES and assert try_apply_authoritative returns None.
    let mut full = StateBagStore::new();
    for i in 0..MAX_STATE_BAG_ENTRIES {
        assert!(
            full.try_apply_authoritative(
                BagTarget::Global,
                format!("k{i}"),
                BagValue::Int(i as i64),
                true
            )
            .is_some()
        );
    }
    assert_eq!(full.len(), MAX_STATE_BAG_ENTRIES);
    assert!(
        full.try_apply_authoritative(BagTarget::Global, "overflow", BagValue::Int(1), true)
            .is_none()
    );
    assert!(
        full.apply_authoritative_if_changed(BagTarget::Global, "overflow", BagValue::Int(1), true)
            .is_none()
    );
    // Updating an existing key at capacity still succeeds.
    assert!(
        full.try_apply_authoritative(BagTarget::Global, "k0", BagValue::Int(999), true)
            .is_some()
    );
}

#[test]
fn hat_and_glasses_slots_roundtrip_and_keep_old_bytes_when_unset() {
    let roundtrip = |msg: ReliableMsg| -> ReliableMsg {
        let pkt = Packet {
            header: PacketHeader {
                version: PROTOCOL_VERSION,
                flags: header_flags::RELIABLE,
                seq: 1,
                ack: 0,
                ack_bits: 0,
            },
            payload: PacketPayload::Reliable(msg),
        };
        let bytes = encode_packet(&pkt).expect("encode");
        match decode_packet(&bytes).expect("decode").payload {
            PacketPayload::Reliable(m) => m,
            other => panic!("unexpected payload {other:?}"),
        }
    };
    let encoded_len = |msg: ReliableMsg| -> usize {
        encode_packet(&Packet {
            header: PacketHeader {
                version: PROTOCOL_VERSION,
                flags: header_flags::RELIABLE,
                seq: 1,
                ack: 0,
                ack_bits: 0,
            },
            payload: PacketPayload::Reliable(msg),
        })
        .expect("encode")
        .len()
    };
    let mut app = CharacterAppearance {
        first_name: "Alex".to_owned(),
        last_name: "Rivera".to_owned(),
        ped_model: 0x682F_7549_0EDA_43FB,
        hat: 12,
        glasses: 3,
        undershirt: 7,
        outfit: 0,
        ..CharacterAppearance::default()
    };
    let create = ReliableMsg::CharacterCreate(CharacterCreateRequest {
        appearance: app.clone(),
    });
    assert_eq!(roundtrip(create.clone()), create);
    let result = ReliableMsg::CharacterResult(CharacterResult {
        accepted: true,
        locked: true,
        appearance: Some(app.clone()),
        reason: "ok".to_owned(),
    });
    assert_eq!(roundtrip(result.clone()), result);
    assert!(
        app.to_state_bag_json()
            .ends_with(r#""hat":12,"glasses":3,"under":7,"outfit":0}"#)
    );

    // Without a hat or glasses the message is byte-for-byte the older one.
    let with = encoded_len(create);
    app.hat = 0;
    app.glasses = 0;
    app.undershirt = 0;
    let without = encoded_len(ReliableMsg::CharacterCreate(CharacterCreateRequest {
        appearance: app,
    }));
    assert_eq!(with, without + 6);

    let mut shop = ShopAppearanceRequest::clothing("harbor_clothing");
    shop.hat = Some(5);
    let msg = ReliableMsg::ShopAppearance(shop.clone());
    assert_eq!(roundtrip(msg), ReliableMsg::ShopAppearance(shop));
    let plain = ShopAppearanceRequest::clothing("harbor_clothing");
    let mut glasses_only = plain.clone();
    glasses_only.glasses = Some(2);
    glasses_only.undershirt = Some(9);
    assert_eq!(
        roundtrip(ReliableMsg::ShopAppearance(glasses_only.clone())),
        ReliableMsg::ShopAppearance(glasses_only)
    );
    assert_eq!(
        roundtrip(ReliableMsg::ShopAppearance(plain.clone())),
        ReliableMsg::ShopAppearance(plain)
    );

    // A game character's outfit: alone, and after the three extras.
    let mut npc = CharacterAppearance {
        first_name: "Abe".to_owned(),
        last_name: "Gonzales".to_owned(),
        ped_model: 0x7D5C_1964_D94F_2D9D,
        outfit: 0xF1A3_2C07,
        ..CharacterAppearance::default()
    };
    let create = ReliableMsg::CharacterCreate(CharacterCreateRequest {
        appearance: npc.clone(),
    });
    assert_eq!(roundtrip(create.clone()), create);
    npc.hat = 4;
    npc.undershirt = 2;
    let result = ReliableMsg::CharacterResult(CharacterResult {
        accepted: true,
        locked: true,
        appearance: Some(npc.clone()),
        reason: String::new(),
    });
    assert_eq!(roundtrip(result.clone()), result);
    assert!(npc.to_state_bag_json().ends_with(r#""outfit":4054002695}"#));
    let mut shop_outfit = ShopAppearanceRequest::clothing("harbor_clothing");
    shop_outfit.outfit = Some(0xF1A3_2C07);
    assert_eq!(
        roundtrip(ReliableMsg::ShopAppearance(shop_outfit.clone())),
        ReliableMsg::ShopAppearance(shop_outfit)
    );
}

#[test]
fn creator_settings_roundtrip_in_create_but_never_in_result() {
    use americasm_proto::AppearanceSetting;
    let pkt = |msg: ReliableMsg| Packet {
        header: PacketHeader {
            version: PROTOCOL_VERSION,
            flags: header_flags::RELIABLE,
            seq: 1,
            ack: 0,
            ack_bits: 0,
        },
        payload: PacketPayload::Reliable(msg),
    };
    let roundtrip = |msg: ReliableMsg| -> ReliableMsg {
        let bytes = encode_packet(&pkt(msg)).expect("encode");
        match decode_packet(&bytes).expect("decode").payload {
            PacketPayload::Reliable(m) => m,
            other => panic!("unexpected payload {other:?}"),
        }
    };
    let settings = vec![
        AppearanceSetting { key: 1, value: 250 },
        AppearanceSetting { key: 256, value: 3 },
    ];
    let mut app = CharacterAppearance {
        first_name: "Alex".to_owned(),
        last_name: "Rivera".to_owned(),
        ped_model: 0x682F_7549_0EDA_43FB,
        settings: settings.clone(),
        ..CharacterAppearance::default()
    };
    let create = ReliableMsg::CharacterCreate(CharacterCreateRequest {
        appearance: app.clone(),
    });
    assert_eq!(roundtrip(create.clone()), create);

    // Old clients reject trailing bytes, so a result never carries settings.
    let result = ReliableMsg::CharacterResult(CharacterResult {
        accepted: true,
        locked: true,
        appearance: Some(app.clone()),
        reason: String::new(),
    });
    let ReliableMsg::CharacterResult(back) = roundtrip(result) else {
        panic!("not a result");
    };
    assert!(back.appearance.expect("appearance").settings.is_empty());

    // Others get them through the state bag.
    assert!(app.to_state_bag_json().ends_with(r#","set":"1:250,256:3"}"#));
    assert_eq!(AppearanceSetting::list_to_text(&settings), "1:250,256:3");
    assert_eq!(
        AppearanceSetting::list_from_text("1:250,256:3"),
        Some(settings)
    );
    assert_eq!(AppearanceSetting::list_from_text(""), Some(Vec::new()));
    for bad in ["256:3,1:250", "1:1,1:2", "1:1501", "256:-1", "512:0", "x", "1:"] {
        assert_eq!(AppearanceSetting::list_from_text(bad), None, "{bad}");
    }
    let too_many: Vec<_> = (0..=AppearanceSetting::MAX as u16)
        .map(|key| AppearanceSetting { key, value: 0 })
        .collect();
    assert!(!AppearanceSetting::list_is_valid(&too_many));

    // Without settings the bytes and the bag stay as before: the run adds the
    // hat block (6), the outfit (4), a version (1), a length (2) and 6 per pair.
    let len = |app: &CharacterAppearance| {
        encode_packet(&pkt(ReliableMsg::CharacterCreate(CharacterCreateRequest {
            appearance: app.clone(),
        })))
        .expect("encode")
        .len()
    };
    let with = len(&app);
    app.settings.clear();
    assert_eq!(with, len(&app) + 6 + 4 + 1 + 2 + 12);
    assert!(!app.to_state_bag_json().contains("\"set\""));
}

#[test]
fn server_listing_json_accepts_control_char_and_unicode_escapes() {
    // Our own encoder emits `\u0001` for control chars; one such server name must not
    // make the whole masterlist unparsable.
    let mk = |name: &str| americasm_proto::ServerListing {
        server_id: "a".into(),
        name: name.into(),
        endpoint: "1.2.3.4:30120".into(),
        profile: americasm_proto::ServerProfile::High,
        players: 1,
        max_players: 2,
        tags: vec![],
        last_seen_unix: 3,
        ..americasm_proto::ServerListing::default()
    };
    let listings = vec![mk("bad\u{1}name\u{8}\u{c}"), mk("ok")];
    let json = encode_server_listings_json(&listings);
    assert_eq!(parse_server_listings_json(&json).unwrap(), listings);

    let json = r#"[{"server_id":"a","name":"é😀","endpoint":"e"}]"#;
    assert_eq!(parse_server_listings_json(json).unwrap()[0].name, "é😀");
    for bad in [
        r#"\ud83d"#,
        r#"\ud83dx"#,
        r#"\ud83dA"#,
        r#"\u12"#,
        r#"\u+123"#,
        r#"\udc00"#,
    ] {
        let json = format!(r#"[{{"name":"{bad}"}}]"#);
        assert!(parse_server_listings_json(&json).is_err(), "{bad}");
    }
}

#[test]
fn server_listing_json_skips_unknown_nested_fields() {
    let json =
        r#"[{"name":"n","meta":{"a":[1,2,{"b":"}]"}],"c":null},"nums":[1,2],"endpoint":"e"}]"#;
    let l = parse_server_listings_json(json).unwrap();
    assert_eq!((l[0].name.as_str(), l[0].endpoint.as_str()), ("n", "e"));
    // Unbalanced / deeply nested garbage errors out instead of panicking.
    assert!(parse_server_listings_json(r#"[{"x":[[[[[[ "#).is_err());
    let deep = format!(r#"[{{"x":{}}}]"#, "[".repeat(200_000));
    assert!(parse_server_listings_json(&deep).is_err());
}

#[test]
fn signed_heartbeat_optional_metadata_backwards_compat_and_sanitization() {
    use americasm_proto::{
        MAX_SERVER_DESCRIPTION_CHARS, MAX_SERVER_IMAGE_URL_LEN, MAX_SERVER_WEBSITE_URL_LEN,
        ServerMetadata, sanitize_discord_invite_url, sanitize_https_public_url,
        sanitize_server_description,
    };

    let srv = PlayerIdentity::generate().unwrap();
    let now = 1_800_000_500u64;

    // 1. 1.x heartbeat without metadata has identical Ed25519 signature & compact JSON.
    let hb_v1 = SignedHeartbeat::sign(
        &srv,
        "Legacy 1.x Server",
        "203.0.113.5:30120",
        ServerProfile::High,
        8,
        64,
        vec!["freeroam".to_owned()],
        now,
    );
    let hb_empty_meta = SignedHeartbeat::sign_with_metadata(
        &srv,
        "Legacy 1.x Server",
        "203.0.113.5:30120",
        ServerProfile::High,
        8,
        64,
        vec!["freeroam".to_owned()],
        false,
        ServerMetadata::default(),
        now,
    );
    assert_eq!(hb_v1.signature_hex, hb_empty_meta.signature_hex);
    let v1_json = hb_v1.to_json();
    assert!(!v1_json.contains("icon_url"));
    assert_eq!(SignedHeartbeat::parse_json(&v1_json).unwrap().verify(now), Ok(()));

    // Injecting metadata onto a signed 1.x heartbeat fails verification.
    let mut injected = hb_v1.clone();
    injected.website = Some("https://phishing.example".to_owned());
    assert!(injected.verify(now).is_err());

    // 2. 2.0 heartbeat with valid showcase metadata signs, verifies, and round-trips cleanly.
    let meta = ServerMetadata {
        icon_url: Some("https://cdn.americasm.tech/servers/portwatch-icon.png".to_owned()),
        banner_url: Some("https://cdn.americasm.tech/servers/portwatch-banner.jpg".to_owned()),
        description: Some("Serious coastal roleplay with custom jobs & player economy.".to_owned()),
        website: Some("https://portwatch-rp.example.com".to_owned()),
        discord: Some("https://discord.gg/portwatch2026".to_owned()),
    };
    let hb_v2 = SignedHeartbeat::sign_with_metadata(
        &srv,
        "Portwatch RP",
        "203.0.113.5:30120",
        ServerProfile::High,
        42,
        64,
        vec!["rp".to_owned()],
        true,
        meta.clone(),
        now,
    );
    assert_eq!(hb_v2.verify(now), Ok(()));
    let parsed = SignedHeartbeat::parse_json(&hb_v2.to_json()).unwrap();
    assert_eq!(parsed, hb_v2);
    assert_eq!(parsed.verify(now), Ok(()));

    let listing = parsed.to_listing(now);
    assert_eq!(listing.icon_url, meta.icon_url);
    assert_eq!(listing.banner_url, meta.banner_url);
    assert_eq!(listing.description, meta.description);
    assert_eq!(listing.website, meta.website);
    assert_eq!(listing.discord, meta.discord);
    let encoded = encode_server_listings_json(std::slice::from_ref(&listing));
    assert_eq!(parse_server_listings_json(&encoded).unwrap(), vec![listing]);

    // 3. Rejects javascript:/http:///SSRF/oversized URLs and bad discord invites.
    for bad in [
        "javascript:alert(1)",
        "http://cdn.example.com/icon.png",
        "https://127.0.0.1/icon.png",
        "https://0.0.0.1/icon.png",
        "https://192.0.0.1/icon.png",
        "https://198.18.0.1/icon.png",
        "https://240.0.0.1/icon.png",
        "https://localhost/icon.png",
        "https://169.254.169.254/latest",
        "https://[::127.0.0.1]/icon.png",
        "https://[::169.254.169.254]/icon.png",
        "https://[::ffff:127.0.0.1]/icon.png",
        "https://[::ffff:0:127.0.0.1]/icon.png",
        "https://[2002:7f00:1::]/icon.png",
        "https://[fec0::1]/icon.png",
        "https://[100::1]/icon.png",
        "https://[64:ff9b::127.0.0.1]/icon.png",
        "https://[64:ff9b:1::1]/icon.png",
        "https://[2001:db8::1]/icon.png",
        "https://2130706433/icon.png",
        "https://0x7f000001/icon.png",
    ] {
        assert_eq!(
            sanitize_https_public_url(bad, MAX_SERVER_IMAGE_URL_LEN),
            None,
            "unsafe URL must be rejected: {bad}"
        );
    }
    assert_eq!(
        sanitize_https_public_url(
            "https://[2606:4700:4700::1111]/icon.png",
            MAX_SERVER_IMAGE_URL_LEN
        ),
        Some("https://[2606:4700:4700::1111]/icon.png".to_owned())
    );
    assert_eq!(
        sanitize_https_public_url(
            &format!("https://example.com/{}", "a".repeat(MAX_SERVER_WEBSITE_URL_LEN)),
            MAX_SERVER_WEBSITE_URL_LEN
        ),
        None
    );
    assert_eq!(
        sanitize_discord_invite_url("https://discord.com/invite/PortWatch_2"),
        Some("https://discord.com/invite/PortWatch_2".to_owned())
    );
    assert_eq!(sanitize_discord_invite_url("https://discord.com/channels/1/2"), None);
    assert_eq!(
        sanitize_server_description("  Hi\u{202E}\x00\nWorld  "),
        Some("Hi World".to_owned())
    );
    assert_eq!(
        sanitize_server_description(&"x".repeat(MAX_SERVER_DESCRIPTION_CHARS + 20))
            .unwrap()
            .chars()
            .count(),
        MAX_SERVER_DESCRIPTION_CHARS
    );
}

#[test]
fn story_switch_bits_round_trip_and_tolerate_other_versions() {
    let mut sw = SpDisableSwitches {
        disable_highlight_mode: true,
        disable_wanted: true,
        ..SpDisableSwitches::default()
    };
    let bits = sw.to_bits();
    assert_eq!(bits.len(), SpDisableSwitches::NAMES.len());
    let mut back = SpDisableSwitches::default();
    back.apply_bits(&bits);
    assert_eq!(back, sw);

    // An older server sends fewer switches: the rest keep their value.
    let mut old = SpDisableSwitches::default();
    old.apply_bits(&bits[..21]);
    assert!(!old.disable_highlight_mode);
    assert!(old.disable_wanted);
    // A newer server sends more: extra characters are ignored.
    let mut new = SpDisableSwitches::default();
    new.apply_bits(&format!("{bits}1x0"));
    assert_eq!(new, sw);

    assert!(sw.set("disable_focus_mode", true));
    assert_eq!(sw.get("disable_focus_mode"), Some(true));
    assert!(!sw.set("no_such_switch", true));

    // The game's own systems are on by default; turning one off hides its control.
    for in_vehicle in [false, true] {
        assert_eq!(
            SpDisableSwitches::default()
                .native_blocked_controls(in_vehicle)
                .count(),
            0
        );
    }
    sw.disable_native_weapon_wheel = true;
    assert_eq!(
        sw.native_blocked_controls(false).collect::<Vec<_>>(),
        vec![37]
    );
    // The radio panel's control is hidden in a car only: on foot its key takes cover.
    sw.disable_native_radio_panel = true;
    assert_eq!(
        sw.native_blocked_controls(false).collect::<Vec<_>>(),
        vec![37]
    );
    assert_eq!(
        sw.native_blocked_controls(true).collect::<Vec<_>>(),
        vec![37, 85]
    );
}

#[test]
fn only_the_directory_can_mark_a_listing_verified() {
    use americasm_proto::browser::{
        encode_server_listings_json, encode_server_listings_json_verified,
        parse_server_listings_json, parse_verified_endpoints_json,
    };
    let plain = r#"[{"server_id":"cta:a","name":"A","endpoint":"203.0.113.5:30120","profile":"high","players":1,"max_players":64,"tags":["verified"],"whitelisted":false,"last_seen_unix":5},{"server_id":"cta:b","name":"B \"verified\":true","endpoint":"203.0.113.6:30120","profile":"high","players":0,"max_players":64,"tags":[],"whitelisted":false,"last_seen_unix":5}]"#;
    let list = parse_server_listings_json(plain).unwrap();
    // A tag or a name that says "verified" is not the field.
    assert!(parse_verified_endpoints_json(&encode_server_listings_json(&list)).is_empty());
    let marked = encode_server_listings_json_verified(&list, &|s| s.server_id == "cta:b");
    assert_eq!(parse_verified_endpoints_json(&marked), vec!["203.0.113.6:30120".to_owned()]);
    // Older clients still read the marked list.
    assert_eq!(parse_server_listings_json(&marked).unwrap(), list);
    assert!(parse_verified_endpoints_json("not json").is_empty());
    assert!(parse_verified_endpoints_json("[]").is_empty());
}

#[test]
fn codec_roundtrips_facets_on_both_lanes_and_caps_the_count() {
    use americasm_proto::UnreliableMsg;
    use americasm_proto::facet::{FacetDelta, FacetTarget, MAX_FACETS_PER_MSG};

    let delta = |target| FacetDelta {
        target,
        facet: 1,
        sub: 3,
        epoch: 9,
        seq: 41,
        payload: vec![1, 2, 3],
    };
    let deltas = vec![
        delta(FacetTarget::Player(PlayerId(5))),
        delta(FacetTarget::Entity(NetEntityId(70_000))),
        FacetDelta {
            payload: Vec::new(),
            ..delta(FacetTarget::World(u64::MAX - 1))
        },
    ];
    let hdr = PacketHeader {
        version: PROTOCOL_VERSION,
        flags: header_flags::RELIABLE,
        seq: 5,
        ack: 0,
        ack_bits: 0,
    };
    let reliable = Packet {
        header: hdr,
        payload: PacketPayload::Reliable(ReliableMsg::Facets(deltas.clone())),
    };
    let wire = encode_packet(&reliable).expect("encode Facets");
    assert_eq!(decode_packet(&wire).expect("decode Facets"), reliable);

    let unreliable = Packet {
        header: PacketHeader {
            flags: header_flags::UNRELIABLE,
            ..hdr
        },
        payload: PacketPayload::Unreliable(UnreliableMsg::Facets(deltas)),
    };
    let wire = encode_packet(&unreliable).expect("encode unreliable Facets");
    assert_eq!(decode_packet(&wire).expect("decode unreliable Facets"), unreliable);

    let too_many = Packet {
        header: hdr,
        payload: PacketPayload::Reliable(ReliableMsg::Facets(vec![
            delta(FacetTarget::Entity(NetEntityId(1)));
            MAX_FACETS_PER_MSG + 1
        ])),
    };
    assert!(encode_packet(&too_many).is_err());
}
