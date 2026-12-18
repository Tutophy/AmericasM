//! A reliable message with a KNOWN tag that fails to decode must not wedge the lane.
//! Scripted fake server (public encoders + ServerHandshakeContext) drives a real ClientTransport.
mod support;
use americasm_proto::*;
use std::time::Duration;
use support::*;

fn chat(seq_text: &str) -> ReliableMsg {
    ReliableMsg::Chat {
        sender_id: PlayerId(2),
        sender_name: "Peer-2".into(),
        message: seq_text.into(),
    }
}

/// Encodes `msg` as the server would (real seq from the server channel) and returns the plaintext bytes.
fn encode_next(fake: &mut Fake, msg: ReliableMsg) -> (u32, Vec<u8>) {
    let pkt = fake.chan.queue_reliable(msg, std::time::Instant::now());
    (pkt.header.seq, encode_packet(&pkt).unwrap())
}

#[test]
fn known_tag_with_truncated_body_does_not_wedge_reliable_lane() {
    let mut fake = Fake::new();
    let (mut client, _) = connected(&mut fake, 32);
    let mut got: Vec<String> = Vec::new();

    // --- CONTROL: unknown tag (reliable) is skipped and the next message flows ---
    let (seq_unknown, mut bytes) = encode_next(&mut fake, chat("unused"));
    assert!(reliable_tag_known(bytes[PACKET_HEADER_SIZE]));
    bytes[PACKET_HEADER_SIZE] = 0xEE; // tag unknown to this build
    assert!(matches!(
        decode_packet_compat(&bytes).unwrap(),
        DecodedPacket::Skipped(_)
    ));
    fake.send_plain(&bytes);
    fake.send_reliable(chat("after-unknown"));
    let ev = drive(&mut client, &mut fake, Duration::from_secs(2), |_, _| false);
    got.extend(chats(&ev));
    println!(
        "control: unknown-tag seq={seq_unknown}; chats delivered = {got:?}; skipped_unknown_packets={}",
        client.skipped_unknown_packets()
    );
    assert_eq!(
        got,
        vec!["after-unknown".to_string()],
        "control: unknown tag must be skipped"
    );

    // --- TEST: known tag, truncated body ---
    let (seq_bad, full) = encode_next(&mut fake, chat("will be truncated"));
    let truncated = full[..full.len() - 4].to_vec();
    let err = decode_packet_compat(&truncated)
        .expect_err("truncated known-tag message must fail to decode");
    println!("truncated seq={seq_bad}: decode error = {err}");
    // The server (never acked) keeps retransmitting the same bytes; the next message is fine.
    fake.send_plain(&truncated);
    let (seq_next, next_bytes) = encode_next(&mut fake, chat("after-truncated"));
    fake.send_plain(&next_bytes);
    for _ in 0..5 {
        fake.send_plain(&truncated); // resends of the same malformed bytes
        let ev = drive(
            &mut client,
            &mut fake,
            Duration::from_millis(300),
            |_, _| false,
        );
        got.extend(chats(&ev));
        fake.send_plain(&next_bytes); // resend of the good one too
    }
    // Give the client time to send its acks and read them.
    let ev = drive(&mut client, &mut fake, Duration::from_secs(1), |_, _| false);
    got.extend(chats(&ev));
    println!(
        "bad seq={seq_bad}, next seq={seq_next}; client highest lane0 ack seen by server = {}; last hdr = {:?}",
        fake.max_client_ack_lane0, fake.last_client_hdr
    );
    println!("chats delivered overall = {got:?}");
    println!("client status = {:?}", client.status());
    assert!(
        got.contains(&"after-truncated".to_string()),
        "later reliable message was never delivered: lane wedged behind the undecodable seq {seq_bad}"
    );
    assert!(
        fake.max_client_ack_lane0 >= seq_bad,
        "client never acked/consumed the undecodable seq {seq_bad} (highest ack {})",
        fake.max_client_ack_lane0
    );
}
