//! Scripted fake server for in-process loopback tests of the client transport (wire fixes).
#![allow(dead_code)]

use americasm_proto::*;
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub struct Fake {
    pub sock: UdpSocket,
    pub ctx: ServerHandshakeContext,
    pub cipher: Option<SessionCipher>,
    pub chan: ReliableChannel,
    pub client_addr: Option<SocketAddr>,
    /// Answer ClientHello with a genuine ServerChallenge automatically.
    pub auto_challenge: bool,
    /// Answer a valid ClientAuth with ServerHello automatically.
    pub auto_auth: bool,
    pub hello_random: Option<[u8; 8]>,
    pub hello_count: u32,
    pub auth_count: u32,
    pub got_client_hello_msg: bool,
    /// (flags, seq, ack, ack_bits) of the most recent encrypted packet from the client.
    pub last_client_hdr: Option<(u8, u32, u32, u32)>,
    /// Most recent ack-carrying header per lane-0 reliable receive: highest `ack` the client sent.
    pub max_client_ack_lane0: u32,
    pub plain: Vec<u8>,
    pub wire: Vec<u8>,
    /// Reliable messages the client delivered in order (what a server would act on).
    pub received: Vec<ReliableMsg>,
}

pub fn now_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        / COOKIE_EPOCH_SECS
}

impl Fake {
    pub fn new() -> Self {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        sock.set_nonblocking(true).unwrap();
        let ctx = ServerHandshakeContext::new(PlayerIdentity::generate().unwrap()).unwrap();
        Self {
            sock,
            ctx,
            cipher: None,
            chan: ReliableChannel::new(),
            client_addr: None,
            auto_challenge: true,
            auto_auth: true,
            hello_random: None,
            hello_count: 0,
            auth_count: 0,
            got_client_hello_msg: false,
            last_client_hdr: None,
            max_client_ack_lane0: 0,
            plain: Vec::new(),
            wire: Vec::new(),
            received: Vec::new(),
        }
    }

    pub fn endpoint(&self) -> String {
        self.sock.local_addr().unwrap().to_string()
    }

    /// Reads every pending datagram and reacts. Returns the raw frames seen (type tags only).
    pub fn service(&mut self) {
        let mut buf = vec![0u8; 2048];
        while let Ok((len, src)) = self.sock.recv_from(&mut buf) {
            self.client_addr = Some(src);
            let raw = buf[..len].to_vec();
            match parse_lmp2_frame(&raw) {
                Ok(Lmp2Frame::ClientHello {
                    client_random,
                    client_eph_pub,
                    client_ed_pub,
                }) => {
                    self.hello_random = Some(client_random);
                    self.hello_count += 1;
                    if self.auto_challenge {
                        let ch = self.ctx.build_challenge(
                            src,
                            now_epoch(),
                            client_random,
                            client_eph_pub,
                            client_ed_pub,
                        );
                        self.sock.send_to(&ch, src).unwrap();
                    }
                }
                Ok(Lmp2Frame::ClientAuth {
                    client_random,
                    cookie_epoch,
                    cookie_mac,
                    client_eph_pub,
                    client_ed_pub,
                    client_sig,
                }) => {
                    self.auth_count += 1;
                    if self.auto_auth && self.cipher.is_none() {
                        let res = self
                            .ctx
                            .verify_client_auth(
                                src,
                                now_epoch(),
                                client_random,
                                cookie_epoch,
                                cookie_mac,
                                client_eph_pub,
                                client_ed_pub,
                                client_sig,
                            )
                            .expect("client auth must verify");
                        self.sock.send_to(&res.server_hello_packet, src).unwrap();
                        self.cipher = Some(res.cipher);
                    }
                }
                Ok(Lmp2Frame::EncryptedData { .. }) => {
                    let Some(c) = self.cipher.as_mut() else {
                        continue;
                    };
                    if c.decrypt_into(&raw, &mut self.plain).is_err() {
                        continue;
                    }
                    if let Ok(DecodedPacket::Known { packet, .. }) =
                        decode_packet_compat(&self.plain)
                    {
                        let h = packet.header;
                        self.last_client_hdr = Some((h.flags, h.seq, h.ack, h.ack_bits));
                        if ReliableLane::from_flag_bits(h.flags) == ReliableLane::Events {
                            self.max_client_ack_lane0 = self.max_client_ack_lane0.max(h.ack);
                        }
                        self.chan
                            .process_ack_for_flags(h.flags, h.ack, h.ack_bits, Instant::now());
                        if let PacketPayload::Reliable(msg) = packet.payload {
                            if matches!(msg, ReliableMsg::Hello { .. }) {
                                self.got_client_hello_msg = true;
                            }
                            let lane = ReliableLane::from_flag_bits(h.flags);
                            self.chan.on_receive_reliable_on_lane(lane, h.seq, msg);
                            self.received.extend(self.chan.drain_ordered());
                        }
                    }
                }
                _ => {}
            }
        }
    }

    pub fn send_plain(&mut self, bytes: &[u8]) {
        let addr = self.client_addr.expect("client address unknown");
        let c = self.cipher.as_mut().expect("no session");
        c.encrypt_into(bytes, &mut self.wire).unwrap();
        self.sock.send_to(&self.wire, addr).unwrap();
    }

    pub fn send_pkt(&mut self, pkt: &Packet) {
        let bytes = encode_packet(pkt).expect("encode");
        self.send_plain(&bytes);
    }

    pub fn send_reliable(&mut self, msg: ReliableMsg) -> u32 {
        let pkt = self.chan.queue_reliable(msg, Instant::now());
        let seq = pkt.header.seq;
        self.send_pkt(&pkt);
        seq
    }

    pub fn send_unreliable(&mut self, msg: UnreliableMsg) {
        let pkt = self.chan.build_unreliable(msg);
        self.send_pkt(&pkt);
    }

    pub fn flush_acks(&mut self) {
        for p in self.chan.build_all_pending_acks() {
            self.send_pkt(&p);
        }
    }
}

/// Polls the client and services the fake until `done` or `timeout`. Returns every client event.
pub fn drive(
    client: &mut ClientTransport,
    fake: &mut Fake,
    timeout: Duration,
    mut done: impl FnMut(&ClientTransport, &Fake) -> bool,
) -> Vec<ClientEvent> {
    let end = Instant::now() + timeout;
    let mut events = Vec::new();
    while Instant::now() < end {
        events.extend(client.poll().events);
        fake.service();
        if done(client, fake) {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    events
}

pub fn new_client() -> ClientTransport {
    let mut c = ClientTransport::new();
    c.set_identity(PlayerIdentity::generate().unwrap());
    c.set_timeouts(Duration::from_secs(30), Duration::from_secs(120));
    c
}

/// Full handshake plus Welcome. Returns the connected client.
pub fn connected(fake: &mut Fake, max_players: u16) -> (ClientTransport, Vec<ClientEvent>) {
    let mut client = new_client();
    client.connect(&fake.endpoint(), "tester", 0x1234).unwrap();
    let mut events = drive(&mut client, fake, Duration::from_secs(5), |c, f| {
        c.is_encrypted() && f.got_client_hello_msg
    });
    assert!(client.is_encrypted(), "handshake did not complete");
    assert!(
        fake.got_client_hello_msg,
        "client Hello not received by fake"
    );
    fake.send_reliable(ReliableMsg::Welcome {
        player_id: PlayerId(1),
        server_info: ServerInfo {
            name: "r6w".into(),
            max_players,
            tick_rate_hz: 30,
            server_profile: ServerProfile::default(),
            resources: vec![],
        },
        existing_players: vec![],
    });
    events.extend(drive(&mut client, fake, Duration::from_secs(5), |c, _| {
        c.status() == ConnectionStatus::Connected
    }));
    assert_eq!(client.status(), ConnectionStatus::Connected, "no Welcome");
    (client, events)
}

pub fn chats(events: &[ClientEvent]) -> Vec<String> {
    events
        .iter()
        .filter_map(|e| match e {
            ClientEvent::Chat { message, .. } => Some(message.clone()),
            _ => None,
        })
        .collect()
}
