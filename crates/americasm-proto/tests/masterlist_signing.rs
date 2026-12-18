//! Masterlist heartbeat privacy and server-info signatures.
//!
//! The golden signatures were produced by the heartbeat code before `ServerPrivacy` existed, so a
//! server that never sets `sv_privacy*` keeps sending exactly the bytes older masterlists accept.

use americasm_proto::{
    PlayerIdentity, ReportedResource, ServerInfoReport, ServerLocale, ServerMetadata,
    ServerPrivacy, ServerProfile, SignedHeartbeat, normalize_language_tag, parse_server_locale,
    verify_ed25519_strict,
};

const TS: u64 = 1_765_000_000;

/// Signature of the plain heartbeat below, made by the pre-privacy code.
const GOLDEN_PLAIN: &str = "86ad4b008614224c94b179ddb49e59da8dd0f4eadba70de522e5b3ba6891fd9c323a1c556151397c473fb5ff7af57b037caa2bca8f6d775f5ec137f738083c00";
/// Signature of the heartbeat with showcase metadata below, made by the pre-privacy code.
const GOLDEN_META: &str = "cd56d80d964b48bd4851219d409c1e7844f70486009670950d91dea25a8aa6c4f3147fad8507feb291f0939993b205d0a7c103e3bdfc6278d11b3c916fe1b50d";

fn identity() -> PlayerIdentity {
    PlayerIdentity::from_secret_bytes([7u8; 32])
}

fn meta() -> ServerMetadata {
    ServerMetadata {
        icon_url: Some("https://cdn.example.com/i.png".into()),
        description: Some("Serious RP".into()),
        ..Default::default()
    }
}

fn heartbeat(
    whitelisted: bool,
    metadata: ServerMetadata,
    privacy: ServerPrivacy,
) -> SignedHeartbeat {
    SignedHeartbeat::sign_with_privacy(
        &identity(),
        "Harbor RP",
        "203.0.113.10:30120",
        ServerProfile::High,
        3,
        64,
        vec!["rp".into()],
        whitelisted,
        metadata,
        privacy,
        TS,
    )
}

#[test]
fn default_privacy_keeps_the_old_signature_and_json() {
    let plain = heartbeat(false, ServerMetadata::default(), ServerPrivacy::default());
    assert_eq!(plain.signature_hex, GOLDEN_PLAIN);
    let json = plain.to_json();
    assert!(!json.contains("privacy"), "{json}");
    assert!(!json.contains("join_id_epoch"), "{json}");
    let with_meta = heartbeat(true, meta(), ServerPrivacy::default());
    assert_eq!(with_meta.signature_hex, GOLDEN_META);
    SignedHeartbeat::parse_json(&with_meta.to_json())
        .unwrap()
        .verify(TS)
        .unwrap();
}

#[test]
fn each_privacy_setting_changes_the_signature_and_verifies() {
    let settings = [
        ServerPrivacy {
            hide_endpoint: true,
            ..Default::default()
        },
        ServerPrivacy {
            hide_player_names: true,
            ..Default::default()
        },
        ServerPrivacy {
            join_id_epoch: 1,
            ..Default::default()
        },
        ServerPrivacy {
            hide_endpoint: true,
            hide_player_names: true,
            join_id_epoch: 42,
        },
    ];
    let mut seen = vec![GOLDEN_META.to_owned()];
    for privacy in settings {
        let hb = heartbeat(true, meta(), privacy);
        assert!(
            !seen.contains(&hb.signature_hex),
            "{privacy:?} did not change the signature"
        );
        seen.push(hb.signature_hex.clone());
        let parsed = SignedHeartbeat::parse_json(&hb.to_json()).unwrap();
        assert_eq!(parsed.privacy_settings(), privacy);
        parsed.verify(TS).unwrap();

        // Dropping the privacy fields after signing breaks the signature.
        let mut stripped = parsed.clone();
        stripped.privacy = false;
        stripped.privacy_players = false;
        stripped.join_id_epoch = 0;
        assert!(stripped.verify(TS).is_err());
    }
    let json = heartbeat(false, ServerMetadata::default(), settings[3]).to_json();
    assert!(
        json.contains(r#""privacy":true,"privacy_players":true,"join_id_epoch":42"#),
        "{json}"
    );
}

/// The digest from the masterlist's server-integration spec, written out independently:
/// `"LMP2-masterlist-server-info-v1" || server_id || pubkey || u64_le(ts) || u32_le(n) ||
/// (u16_le(len) || name || u8(started))* || u32_le(m) || (u16_le(len) || name)*`.
fn spec_report_digest(r: &ServerInfoReport, pubkey: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"LMP2-masterlist-server-info-v1");
    h.update(r.server_id.as_bytes());
    h.update(pubkey);
    h.update(&r.timestamp_unix.to_le_bytes());
    h.update(&(r.resources.len() as u32).to_le_bytes());
    for res in &r.resources {
        h.update(&(res.name.len() as u16).to_le_bytes());
        h.update(res.name.as_bytes());
        h.update(&[u8::from(res.started)]);
    }
    h.update(&(r.players.len() as u32).to_le_bytes());
    for p in &r.players {
        h.update(&(p.len() as u16).to_le_bytes());
        h.update(p.as_bytes());
    }
    *h.finalize().as_bytes()
}

fn hex_to<const N: usize>(s: &str) -> [u8; N] {
    let mut out = [0u8; N];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap();
    }
    out
}

#[test]
fn server_info_report_matches_the_spec_and_verifies() {
    let id = identity();
    let report = ServerInfoReport::sign(
        &id,
        vec![
            ReportedResource {
                name: "chat".into(),
                started: true,
            },
            ReportedResource {
                name: "[jobs]/police".into(),
                started: false,
            },
        ],
        vec!["Dominik".into(), "Michael".into()],
        TS,
    );
    let pubkey = id.verifying_key_bytes();
    let sig = hex_to::<64>(&report.signature_hex);
    assert!(verify_ed25519_strict(
        &pubkey,
        &spec_report_digest(&report, &pubkey),
        &sig
    ));

    let json = report.to_json();
    assert!(
        json.contains(r#"{"name":"[jobs]/police","state":"stopped"}"#),
        "{json}"
    );
    assert!(
        json.contains(r#""players":["Dominik","Michael"]"#),
        "{json}"
    );
    let parsed = ServerInfoReport::parse_json(&json).unwrap();
    assert_eq!(parsed, report);
    parsed.verify(TS + 10).unwrap();

    let mut renamed = parsed.clone();
    renamed.players[0] = "Player".into();
    assert!(renamed.verify(TS).is_err());
}

fn heartbeat_with_locale(tag: &str) -> SignedHeartbeat {
    SignedHeartbeat::sign_with_locale(
        &identity(),
        "Harbor RP",
        "203.0.113.10:30120",
        ServerProfile::High,
        3,
        64,
        vec!["rp".into()],
        true,
        meta(),
        ServerPrivacy::default(),
        ServerLocale { tag: tag.into() },
        TS,
    )
}

#[test]
fn no_locale_keeps_the_old_signature_and_json() {
    let hb = heartbeat_with_locale("");
    assert_eq!(hb.signature_hex, GOLDEN_META);
    assert!(!hb.to_json().contains("locale"), "{}", hb.to_json());
    let parsed = SignedHeartbeat::parse_json(&hb.to_json()).unwrap();
    assert!(parsed.locale_settings().is_international());
    parsed.verify(TS).unwrap();
}

#[test]
fn a_locale_is_signed_sent_and_checked() {
    let hb = heartbeat_with_locale("pt-BR");
    assert_ne!(hb.signature_hex, GOLDEN_META, "the locale is in the digest");
    let json = hb.to_json();
    assert!(json.contains(r#""locale":"pt-BR""#), "{json}");
    let parsed = SignedHeartbeat::parse_json(&json).unwrap();
    assert_eq!(parsed.locale_settings().tag, "pt-BR");
    assert!(!parsed.locale_settings().is_international());
    parsed.verify(TS).unwrap();

    // Changing or dropping the locale after signing breaks the signature.
    let mut changed = parsed.clone();
    changed.locale = "en-US".into();
    assert!(changed.verify(TS).is_err());
    let mut dropped = parsed.clone();
    dropped.locale.clear();
    assert!(dropped.verify(TS).is_err());

    let mut oversized = parsed;
    oversized.locale = "x".repeat(41);
    assert_eq!(oversized.verify(TS), Err("oversized locale"));
}

#[test]
fn locale_tags_are_normalized_and_lists_are_refused() {
    assert_eq!(normalize_language_tag("pt_br").as_deref(), Some("pt-BR"));
    assert_eq!(normalize_language_tag("PT-br").as_deref(), Some("pt-BR"));
    assert_eq!(
        normalize_language_tag("zh-hant-tw").as_deref(),
        Some("zh-Hant-TW")
    );
    assert_eq!(normalize_language_tag("es-419").as_deref(), Some("es-419"));
    assert_eq!(normalize_language_tag(" en ").as_deref(), Some("en"));
    for bad in ["", "e", "english", "pt-BR,en-US", "pt-BR en-US", "pt-BR-PT", "12"] {
        assert_eq!(parse_server_locale(bad), None, "{bad:?}");
    }
    assert_eq!(
        ServerLocale {
            tag: "pt-BR,en-US".into()
        }
        .sanitized(),
        ServerLocale::default()
    );
}
