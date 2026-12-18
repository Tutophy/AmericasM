//! A client message the wire format cannot carry must be refused before it takes a
//! reliable sequence number. Queued first, it never left, every later message on its lane
//! waited behind it, and the server dropped the player for lost packets 30 s later.
mod support;
use americasm_proto::*;
use std::time::Duration;
use support::*;

fn events_named(fake: &Fake, wanted: &str) -> usize {
    fake.received
        .iter()
        .filter(|m| matches!(m, ReliableMsg::NetEvent { name, .. } if name == wanted))
        .count()
}

#[test]
fn oversized_event_is_refused_and_later_events_still_arrive() {
    let mut fake = Fake::new();
    let (mut client, _) = connected(&mut fake, 32);

    let big = vec![b'x'; MAX_EVENT_PAYLOAD_LEN + 100];
    let err = client
        .send_net_event("test:big", &big)
        .expect_err("an event over the wire limit must be refused");
    assert!(
        matches!(err, TransportError::Codec(_)),
        "a script author needs the codec reason, got {err:?}"
    );
    assert!(client.send_script_event("test:big", &big).is_err());
    assert_eq!(
        client.script_event_backlog(),
        (0, 0),
        "nothing is queued for a refused event"
    );

    // The limit itself is fine.
    let at_limit = vec![b'y'; MAX_EVENT_PAYLOAD_LEN];
    assert!(client.send_script_event("test:limit", &at_limit).unwrap());
    client.send_net_event("test:small", b"hi").unwrap();

    drive(&mut client, &mut fake, Duration::from_secs(2), |_, f| {
        events_named(f, "test:small") == 1
    });
    assert_eq!(events_named(&fake, "test:big"), 0);
    assert_eq!(
        events_named(&fake, "test:limit"),
        1,
        "an event of exactly the limit is sent"
    );
    assert_eq!(
        events_named(&fake, "test:small"),
        1,
        "the lane must not wedge behind the big event"
    );
    assert_eq!(client.status(), ConnectionStatus::Connected);
}

#[test]
fn oversized_chat_and_state_bag_are_refused_without_wedging_the_lane() {
    let mut fake = Fake::new();
    let (mut client, _) = connected(&mut fake, 32);

    assert!(client.send_chat(&"c".repeat(5000)).is_err());
    let huge = BagValue::Str("v".repeat(5000));
    assert!(
        client
            .set_state_bag(BagTarget::Global, "k", huge, true)
            .is_err()
    );

    client.send_net_event("test:after", b"ok").unwrap();
    drive(&mut client, &mut fake, Duration::from_secs(2), |_, f| {
        events_named(f, "test:after") == 1
    });
    assert_eq!(events_named(&fake, "test:after"), 1);
}

#[test]
fn unsendable_nickname_ends_the_connect_with_a_reason() {
    let mut fake = Fake::new();
    let mut client = new_client();
    client
        .connect(&fake.endpoint(), "n".repeat(1000), 1)
        .unwrap();
    let events = drive(&mut client, &mut fake, Duration::from_secs(5), |c, _| {
        c.status() == ConnectionStatus::Disconnected
    });
    let reason = events
        .iter()
        .find_map(|e| match e {
            ClientEvent::Disconnected { reason } => Some(reason.clone()),
            _ => None,
        })
        .expect("a nickname that cannot be sent ends the attempt at once");
    assert!(reason.contains("nickname"), "{reason}");
}
