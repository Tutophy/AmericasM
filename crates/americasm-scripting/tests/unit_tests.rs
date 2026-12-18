use std::collections::BTreeMap;

use americasm_proto::{BagTarget, BagValue};
use americasm_scripting::{
    BUILTIN_API_DOCS, ConvarStore, InMemoryHostApi, MAX_CONVAR_KEY_LEN, MAX_CONVAR_VAL_LEN,
    MAX_CONVARS, MAX_EVENT_PAYLOAD_BYTES, MAX_VALUE_DEPTH, ScriptError, ScriptHostApi, ScriptValue,
    decode_script_args, decode_script_value, encode_script_args, encode_script_value,
    resource_db_table_prefix, validate_resource_sql,
};

#[test]
fn script_value_codec_roundtrip_and_bounds() {
    let mut map = BTreeMap::new();
    map.insert("name".to_owned(), ScriptValue::Str("Harbor".to_owned()));
    map.insert("score".to_owned(), ScriptValue::Int(1337));
    map.insert("ratio".to_owned(), ScriptValue::Float(0.75));
    map.insert("raw".to_owned(), ScriptValue::Bytes(vec![1, 2, 3, 4]));
    map.insert("flag".to_owned(), ScriptValue::Bool(true));
    map.insert("empty".to_owned(), ScriptValue::Null);

    let val = ScriptValue::Array(vec![ScriptValue::Map(map), ScriptValue::Int(-42)]);
    let bytes = encode_script_value(&val).expect("encode");
    assert_eq!(decode_script_value(&bytes).expect("decode"), val);

    let args = vec![val.clone(), ScriptValue::Str("ok".to_owned())];
    let arg_bytes = encode_script_args(&args).expect("encode args");
    assert_eq!(decode_script_args(&arg_bytes).expect("decode args"), args);

    // Payload exceeding 64 KiB rejected.
    let huge = ScriptValue::Str("A".repeat(MAX_EVENT_PAYLOAD_BYTES + 16));
    assert!(matches!(
        encode_script_value(&huge),
        Err(ScriptError::PayloadTooLarge { .. })
    ));

    // Non-finite float rejected.
    assert!(matches!(
        encode_script_value(&ScriptValue::Float(f64::NAN)),
        Err(ScriptError::InvalidPayload(_))
    ));

    // Excessive nesting depth rejected.
    let mut deep = ScriptValue::Int(1);
    for _ in 0..=(MAX_VALUE_DEPTH + 2) {
        deep = ScriptValue::Array(vec![deep]);
    }
    assert!(matches!(
        encode_script_value(&deep),
        Err(ScriptError::MaxDepthExceeded(_))
    ));
}

#[test]
fn disposed_player_flags_follow_the_last_writer_across_flushes() {
    use americasm_proto::{PlayerId, StateBagStore};
    let host = InMemoryHostApi::new();
    host.watch_player_flags(&["held", "waiting"]);
    let set = |res: &str, id, key: &str, value| {
        host.set_state_bag(
            res,
            BagTarget::Player(PlayerId(id)),
            key,
            BagValue::Bool(value),
            true,
        )
        .unwrap()
    };
    set("lost", 1, "held", true);
    set("lost", 2, "held", true);
    set("lost", 3, "waiting", true);
    set("lost", 4, "other", true);
    let mut store = StateBagStore::new();
    for (target, key, value, rep) in host.drain_dirty_state_bags() {
        store.apply_authoritative(target, key, value, rep);
    }
    host.sync_state_bags_from(&store);
    set("healthy", 2, "held", true); // same value, different timer owner
    set("lost", 3, "waiting", false);
    host.dispose_resource("lost");
    // A quarantined Lua VM is disposed before its final queued writes reach the host.
    set("lost", 5, "waiting", true);
    let mut abandoned = host.drain_abandoned_player_flags();
    abandoned.sort();
    assert_eq!(
        abandoned,
        vec![(PlayerId(1), "held"), (PlayerId(5), "waiting")]
    );
    assert!(host.drain_abandoned_player_flags().is_empty());
    host.dispose_resource("healthy");
    assert_eq!(
        host.drain_abandoned_player_flags(),
        vec![(PlayerId(2), "held")]
    );
}

#[test]
fn disposed_player_flags_forget_departed_players_and_cleared_values() {
    use americasm_proto::{PlayerId, StateBagStore};
    let host = InMemoryHostApi::new();
    host.watch_player_flags(&["held"]);
    for id in 1..=3 {
        host.set_state_bag(
            "lost",
            BagTarget::Player(PlayerId(id)),
            "held",
            BagValue::Bool(true),
            true,
        )
        .unwrap();
    }
    host.drain_dirty_state_bags();
    let mut store = StateBagStore::new();
    for id in 2..=3 {
        store.apply_authoritative(
            BagTarget::Player(PlayerId(id)),
            "held",
            BagValue::Bool(id == 3),
            true,
        );
    }
    host.sync_state_bags_from(&store);
    host.dispose_resource("lost");
    assert_eq!(
        host.drain_abandoned_player_flags(),
        vec![(PlayerId(3), "held")]
    );
}

#[test]
fn state_bag_writes_coalesce_and_deduplicate_per_tick() {
    let host = InMemoryHostApi::new();
    // 100 rapid writes to the same key within 1 tick collapse into ONE dirty entry!
    for i in 0..100 {
        host.set_state_bag("res", BagTarget::Global, "counter", BagValue::Int(i), true)
            .unwrap();
    }
    let drained = host.drain_dirty_state_bags();
    assert_eq!(drained.len(), 1);
    assert_eq!(drained[0].2, BagValue::Int(99));

    // Writing the identical value again produces ZERO dirty entries!
    host.set_state_bag("res", BagTarget::Global, "counter", BagValue::Int(99), true)
        .unwrap();
    assert!(host.drain_dirty_state_bags().is_empty());

    // Flipping `replicated` (`false -> true`) with an unchanged value MUST NOT be deduplicated away!
    host.set_state_bag("res", BagTarget::Global, "secret", BagValue::Int(7), false)
        .unwrap();
    let d1 = host.drain_dirty_state_bags();
    assert_eq!(d1.len(), 1);
    assert!(!d1[0].3);
    host.set_state_bag("res", BagTarget::Global, "secret", BagValue::Int(7), true)
        .unwrap();
    let d2 = host.drain_dirty_state_bags();
    assert_eq!(d2.len(), 1);
    assert!(d2[0].3);

    // Server-private (`replicated == false`) bags survive `sync_state_bags_from`!
    let mut store = americasm_proto::StateBagStore::new();
    store.apply_authoritative(
        BagTarget::Global,
        "srv_only",
        BagValue::Str("priv".to_owned()),
        false,
    );
    store.apply_authoritative(BagTarget::Global, "pub_key", BagValue::Int(1), true);
    host.sync_state_bags_from(&store);
    assert_eq!(
        host.get_state_bag(BagTarget::Global, "srv_only"),
        Some(BagValue::Str("priv".to_owned()))
    );
    assert_eq!(
        host.get_state_bag(BagTarget::Global, "pub_key"),
        Some(BagValue::Int(1))
    );

    // Deleting a key with `BagValue::Null` clears `get_state_bag` immediately; deleting an absent key is a no-op!
    host.set_state_bag("res", BagTarget::Global, "pub_key", BagValue::Null, true)
        .unwrap();
    assert_eq!(host.get_state_bag(BagTarget::Global, "pub_key"), None);
    assert_eq!(host.drain_dirty_state_bags().len(), 1);
    host.set_state_bag(
        "res",
        BagTarget::Global,
        "never_existed",
        BagValue::Null,
        true,
    )
    .unwrap();
    assert!(host.drain_dirty_state_bags().is_empty());

    // Structured ScriptValue round-trips losslessly through BagValue via BAG_STRUCTURED_MAGIC.
    let mut nested = BTreeMap::new();
    nested.insert("a".to_owned(), ScriptValue::Int(42));
    nested.insert(
        "list".to_owned(),
        ScriptValue::Array(vec![ScriptValue::Str("x".to_owned())]),
    );
    let sv = ScriptValue::Map(nested);
    let bv = sv.to_bag_value().unwrap();
    assert_eq!(ScriptValue::from_bag_value(bv), sv);

    assert!(!BUILTIN_API_DOCS.is_empty());
}

#[test]
fn resource_sql_validator_enforces_namespace_and_parameterization() {
    assert_eq!(resource_db_table_prefix("cta-shop"), "res_cta_shop__");
    assert_eq!(resource_db_table_prefix("cta__shop"), "res_cta_shop__");
    assert_eq!(resource_db_table_prefix("Mod_Alpha"), "res_mod_alpha__");

    // Valid canonical (`res_<clean>__*`) and collision-free legacy (`res_<clean>_<word>`) SQL.
    assert!(
        validate_resource_sql(
            "cta-shop",
            "CREATE TABLE IF NOT EXISTS res_cta_shop__orders (id INTEGER PRIMARY KEY, res_id INTEGER, item TEXT, price INTEGER)",
            0,
            false
        )
        .is_ok()
    );
    assert!(
        validate_resource_sql(
            "cta-shop",
            "CREATE TABLE IF NOT EXISTS res_cta_shop_orders (id INTEGER PRIMARY KEY, item TEXT, price INTEGER)",
            0,
            false
        )
        .is_ok()
    );
    // Single-quoted literals containing `;`, `--`, `/*` MUST succeed!
    assert!(
        validate_resource_sql("a", "INSERT INTO res_a__t1 VALUES ('a;b--c')", 0, false).is_ok()
    );
    assert!(
        validate_resource_sql(
            "a",
            "SELECT res_id FROM res_a__t1 WHERE note = '/*ok*/' AND id = ?",
            1,
            true
        )
        .is_ok()
    );
    // Prefix-collision hijack: resource `"cta"` MUST NOT touch `"cta-shop"` tables (canonical or legacy)!
    assert!(validate_resource_sql("cta", "DROP TABLE res_cta_shop__items", 0, false).is_err());
    assert!(validate_resource_sql("cta", "DROP TABLE res_cta_shop_items", 0, false).is_err());
    assert!(
        validate_resource_sql("cta", "SELECT * FROM res_cta_inventory_items", 0, true).is_err()
    );
    // Comma-after-JOIN bypass MUST be rejected!
    assert!(
        validate_resource_sql(
            "a",
            "SELECT * FROM res_a__t1 JOIN res_a__t2 ON 1=1, sqlite_stat1",
            0,
            true
        )
        .is_err()
    );
    // Valid JOIN with commas inside ON expression + ORDER BY MUST succeed!
    assert!(
        validate_resource_sql(
            "a",
            "SELECT res_a__t1.id FROM res_a__t1 JOIN res_a__t2 ON coalesce(res_a__t1.id, 0) = res_a__t2.id ORDER BY res_a__t1.id, res_a__t2.id",
            0,
            true
        )
        .is_ok()
    );
    assert!(
        validate_resource_sql(
            "cta-shop",
            "INSERT INTO res_cta_shop_orders (item, price) VALUES (?, ?)",
            2,
            false
        )
        .is_ok()
    );
    assert!(
        validate_resource_sql(
            "cta-shop",
            "SELECT id, item, price FROM res_cta_shop_orders WHERE item = ? ORDER BY id DESC",
            1,
            true
        )
        .is_ok()
    );
    assert!(
        validate_resource_sql(
            "cta-shop",
            "UPDATE res_cta_shop_orders SET price = ? WHERE id = ?",
            2,
            false
        )
        .is_ok()
    );
    assert!(
        validate_resource_sql(
            "cta-shop",
            "DELETE FROM res_cta_shop_orders WHERE id = ?",
            1,
            false
        )
        .is_ok()
    );
    assert!(
        validate_resource_sql(
            "cta-shop",
            "DROP TABLE IF EXISTS res_cta_shop_orders",
            0,
            false
        )
        .is_ok()
    );

    // Core server tables & SQLite catalog tables MUST be rejected.
    for forbidden in [
        "SELECT * FROM characters",
        "SELECT * FROM economy_accounts",
        "SELECT * FROM economy",
        "SELECT * FROM bans",
        "SELECT * FROM schema_migrations",
        "SELECT * FROM sqlite_master",
        "SELECT * FROM sqlite_schema",
        "SELECT * FROM \"characters\"",
        "SELECT * FROM `bans`",
        "SELECT * FROM [economy_accounts]",
        // Cross-resource table access (direct, comma-join, aliased comma-join, NOT INDEXED / INDEXED BY, FK REFERENCES) MUST be rejected!
        "SELECT * FROM res_other_mod_orders",
        "SELECT * FROM res_cta_shop_orders, res_other_mod_orders",
        "SELECT * FROM res_cta_shop_orders AS a, res_other_mod_orders AS b",
        "SELECT * FROM res_cta_shop_orders a, res_other_mod_orders b",
        "SELECT * FROM res_cta_shop_orders NOT INDEXED, res_other_mod_orders",
        "SELECT * FROM res_cta_shop_orders INDEXED BY idx_shop, res_other_mod_orders",
        "SELECT res_other_mod_orders.id FROM res_cta_shop_orders",
        "CREATE TABLE res_cta_shop_x (id INT REFERENCES res_other_mod_orders(id))",
        // PRAGMA table-valued functions & WITH CTE shadowing MUST be rejected!
        "SELECT * FROM res_cta_shop_orders, pragma_table_list",
        "WITH res_cta_shop_fake AS (SELECT 1) SELECT * FROM res_cta_shop_fake",
        // Multi-statement & SQL comments MUST be rejected!
        "SELECT * FROM res_cta_shop_orders; DROP TABLE characters",
        "SELECT * FROM res_cta_shop_orders -- comment",
        "SELECT * FROM res_cta_shop_orders /* comment */",
        // Named/numbered parameters MUST be rejected!
        "SELECT * FROM res_cta_shop_orders WHERE id = ?1",
        "SELECT * FROM res_cta_shop_orders WHERE id = :id",
        // PRAGMA / ATTACH / VACUUM MUST be rejected!
        "PRAGMA journal_mode = DELETE",
        "ATTACH DATABASE 'evil.db' AS evil",
        "VACUUM",
    ] {
        assert!(
            validate_resource_sql("cta-shop", forbidden, 0, true).is_err(),
            "query should have been rejected: {forbidden}"
        );
        assert!(
            validate_resource_sql("cta-shop", forbidden, 0, false).is_err(),
            "execute should have been rejected: {forbidden}"
        );
    }

    // 4. SEC-03: Subquery comma-join bypasses, `whitelist`, `zeroblob`/`randomblob`, and
    //    cross-resource single-underscore tables MUST ALL be rejected!
    for sec03_bad in [
        "SELECT * FROM (SELECT 1) a, whitelist",
        "SELECT * FROM (SELECT 1) a, res_cta_inventory_items",
        "SELECT * FROM res_other__t1, (SELECT 1) a, whitelist",
        "SELECT * FROM res_other__t1, (SELECT 1) a, res_cta_inventory_items",
        "SELECT * FROM whitelist",
        "SELECT * FROM schema_meta",
        "SELECT * FROM sqlite_stat1",
        "SELECT zeroblob(100000000) FROM res_other__t1",
        "SELECT randomblob(100000000) FROM res_other__t1",
        "SELECT * FROM res_cta_inventory_items",
    ] {
        assert!(
            validate_resource_sql("other", sec03_bad, 0, true).is_err(),
            "SEC-03 SQL must be rejected for 'other': {sec03_bad}"
        );
    }

    // Wrong placeholder count & query/execute statement mismatch rejected.
    assert!(
        validate_resource_sql(
            "cta-shop",
            "SELECT * FROM res_cta_shop_orders WHERE id = ?",
            0,
            true
        )
        .is_err()
    );
    assert!(
        validate_resource_sql(
            "cta-shop",
            "DELETE FROM res_cta_shop_orders WHERE id = ?",
            1,
            true
        )
        .is_err()
    );
    assert!(
        validate_resource_sql("cta-shop", "SELECT * FROM res_cta_shop_orders", 0, false).is_err()
    );
}

#[test]
fn convar_store_bounds_validation_and_replicated_snapshot() {
    let mut store = ConvarStore::new();
    store.set("SV_MaxClients", "64", true).unwrap();
    store.set("sv_secret_key", "hidden", false).unwrap();
    store.set("sv_neg_offset", "-42", false).unwrap();
    store.set("sv_float_val", "19.8", false).unwrap();
    store.set("sv_text", "Harbor", true).unwrap();

    assert_eq!(store.get("sv_maxclients"), Some("64"));
    assert_eq!(store.get("SV_MAXCLIENTS"), Some("64"));
    assert_eq!(store.get_int("sv_maxclients"), Some(64));
    assert_eq!(store.get_int("sv_neg_offset"), Some(-42));
    assert_eq!(store.get_int("sv_float_val"), Some(19));
    assert_eq!(store.get_int("sv_text"), None);
    assert_eq!(store.get("missing"), None);

    let rep = store.replicated_snapshot();
    assert_eq!(
        rep,
        vec![
            ("sv_maxclients".to_owned(), "64".to_owned()),
            ("sv_text".to_owned(), "Harbor".to_owned()),
        ]
    );

    // Boundary key/value lengths and invalid inputs rejected.
    let ok_key = "k".repeat(MAX_CONVAR_KEY_LEN);
    let ok_val = "v".repeat(MAX_CONVAR_VAL_LEN);
    assert!(store.set(&ok_key, &ok_val, false).is_ok());

    let bad_key = "k".repeat(MAX_CONVAR_KEY_LEN + 1);
    assert!(matches!(
        store.set(&bad_key, "1", false),
        Err(ScriptError::InvalidPayload(_))
    ));
    assert!(matches!(
        store.set("bad key!", "1", false),
        Err(ScriptError::InvalidPayload(_))
    ));
    assert!(matches!(
        store.set("", "1", false),
        Err(ScriptError::InvalidPayload(_))
    ));

    let bad_val = "v".repeat(MAX_CONVAR_VAL_LEN + 1);
    assert!(matches!(
        store.set("sv_big", &bad_val, false),
        Err(ScriptError::PayloadTooLarge { .. })
    ));
    assert!(matches!(
        store.set("sv_nul", "abc\0def", false),
        Err(ScriptError::InvalidPayload(_))
    ));

    // Hard cap MAX_CONVARS (256): fill remaining slots, updating existing succeeds, 257th fails!
    let mut cap_store = ConvarStore::new();
    for i in 0..MAX_CONVARS {
        cap_store.set(&format!("cv_{i}"), "ok", false).unwrap();
    }
    assert_eq!(cap_store.len(), MAX_CONVARS);
    assert!(cap_store.set("cv_0", "updated", true).is_ok());
    assert!(matches!(
        cap_store.set("cv_overflow", "nope", false),
        Err(ScriptError::SandboxViolation(_))
    ));

    // InMemoryHostApi integration + API doc registration verification.
    let host = InMemoryHostApi::new();
    host.set_convar("core", "sv_hostname", "AmericasM RP", true)
        .unwrap();
    host.set_convar("core", "sv_internal", "1", false).unwrap();
    assert_eq!(
        host.get_convar("SV_HOSTNAME"),
        Some("AmericasM RP".to_owned())
    );
    assert_eq!(
        host.replicated_convars(),
        vec![("sv_hostname".to_owned(), "AmericasM RP".to_owned())]
    );

    for expected in [
        "CreateThread",
        "Wait",
        "SetTimeout",
        "GetConvar",
        "GetConvarInt",
        "SetConvar",
        "SetConvarReplicated",
        "GetPlayerIdentifier",
    ] {
        assert!(
            BUILTIN_API_DOCS.iter().any(|d| d.name == expected),
            "missing API doc entry for {expected}"
        );
    }

    // SEC-25: InMemoryHostApi::log is bounded to MAX_LOGS_PER_TICK (256) and 512 B per line!
    let log_host = InMemoryHostApi::new();
    let long_msg = "X".repeat(2_000);
    for _ in 0..400 {
        log_host.log("noisy", &long_msg);
    }
    let drained = log_host.drain_logs();
    assert_eq!(drained.len(), americasm_scripting::host::MAX_LOGS_PER_TICK);
    assert!(
        drained
            .iter()
            .all(|(_, msg)| msg.len() <= americasm_scripting::host::MAX_LOG_LINE_BYTES)
    );
}

#[test]
fn ace_engine_inheritance_and_explicit_deny() {
    use americasm_proto::PlayerId;
    use americasm_scripting::{
        AceEngine, CapabilitiesManifest, CapabilityPolicy, InMemoryHostApi, ScriptError,
        ScriptHostApi, parse_ace_principal_spec, parse_ace_rule_spec,
    };
    use std::collections::BTreeSet;

    let mut ace = AceEngine::new();
    // Persistent principal DAG: user -> group.admin -> group.mod -> group.ems
    ace.add_principal("identifier.cta:aabbcc", "group.admin", None)
        .unwrap();
    ace.add_principal("group.admin", "group.mod", None).unwrap();
    ace.add_principal("group.mod", "group.ems", None).unwrap();
    // Intentional cycle: group.ems -> group.admin (must stay 100% cycle-safe!)
    assert!(ace.would_create_cycle("group.ems", "group.admin"));
    ace.add_principal("group.ems", "group.admin", None).unwrap();

    ace.add_ace("group.mod", "command.*", true, None).unwrap();
    ace.add_ace("group.ems", "medical.revive", true, None)
        .unwrap();

    assert!(ace.is_identity_allowed("cta:aabbcc", "command.kick"));
    assert!(ace.is_identity_allowed("cta:aabbcc", "medical.revive"));
    assert!(!ace.is_identity_allowed("cta:aabbcc", "economy.mint"));

    // Explicit deny ALWAYS overrides allow across inherited principals!
    ace.add_ace("group.admin", "command.ban", false, None)
        .unwrap();
    assert!(!ace.is_identity_allowed("cta:aabbcc", "command.ban"));
    assert!(ace.is_identity_allowed("cta:aabbcc", "command.kick"));

    // Ephemeral resource-owned ACEs revoke cleanly without touching persistent rules!
    ace.add_ace("group.ems", "ems.helicam", true, Some("ems-plugin"))
        .unwrap();
    assert!(ace.is_identity_allowed("cta:aabbcc", "ems.helicam"));
    assert_eq!(ace.revoke_resource("ems-plugin"), 1);
    assert!(!ace.is_identity_allowed("cta:aabbcc", "ems.helicam"));
    assert!(ace.is_identity_allowed("cta:aabbcc", "medical.revive"));

    // Spec parsers for server.toml
    assert_eq!(
        parse_ace_principal_spec("identifier.cta:1234 -> group.admin"),
        Some(("identifier.cta:1234".to_owned(), "group.admin".to_owned()))
    );
    assert_eq!(
        parse_ace_rule_spec("group.vip admin.* deny"),
        Some(("group.vip".to_owned(), "admin.*".to_owned(), false))
    );

    // Host API capability gating + ACE check
    let host = InMemoryHostApi::new();
    host.set_player_identifier(PlayerId(7), "cta:aabbcc".to_owned());
    host.register_resource_capabilities("v2-no-ace", 2, CapabilitiesManifest::default());
    assert!(matches!(
        host.add_ace("v2-no-ace", "group.mod", "foo.bar", true),
        Err(ScriptError::PermissionDenied(_))
    ));

    // With manifest ace_mutate = true AND server policy allowlist
    let mut allow_ace = BTreeSet::new();
    allow_ace.insert("v2-perms".to_owned());
    host.set_capability_policy(CapabilityPolicy {
        allow_http_resources: Some(BTreeSet::new()),
        allow_ace_mutate_resources: Some(allow_ace),
    });
    host.register_resource_capabilities(
        "v2-perms",
        2,
        CapabilitiesManifest {
            ace_mutate: true,
            ..CapabilitiesManifest::default()
        },
    );
    host.add_principal("v2-perms", "identifier.cta:aabbcc", "group.mod")
        .unwrap();
    host.add_ace("v2-perms", "group.mod", "command.kick", true)
        .unwrap();
    assert!(host.is_player_ace_allowed(PlayerId(7), "command.kick"));
    assert!(!host.is_player_ace_allowed(PlayerId(7), "admin.nuke"));

    // Disposing v2-perms revokes its ephemeral ACEs!
    let report = host.dispose_resource("v2-perms");
    assert_eq!(report.total_disposed(), 2);
    assert!(!host.is_player_ace_allowed(PlayerId(7), "command.kick"));
}

#[test]
fn ownership_registry_zero_leak_and_nui_focus_release() {
    use americasm_proto::NetEntityId;
    use americasm_scripting::{BUILTIN_API_DOCS, InMemoryHostApi, OwnedKind, ScriptHostApi};

    let host = InMemoryHostApi::new();
    host.register_command("shop", "buy", false).unwrap();
    host.register_key_mapping("shop", "+shop", "Open Shop", "keyboard", "E")
        .unwrap();
    let blip = host
        .add_blip_for_coord("shop", [1.0, 2.0, 3.0], "Shop")
        .unwrap();
    assert!(blip > 0);
    host.register_server_callback("shop", "shop:buy").unwrap();
    host.add_state_bag_change_handler("shop", 101).unwrap();
    host.register_owned_handle("shop", OwnedKind::WorldMarker(1));
    host.register_owned_handle("shop", OwnedKind::WorldProp(NetEntityId(55)));
    host.register_owned_handle("shop", OwnedKind::NuiCallback("close".to_owned()));
    host.acquire_nui_focus("shop");
    assert_eq!(host.nui_focus_owner().as_deref(), Some("shop"));

    // Unrelated resource stays untouched when "shop" is disposed.
    host.register_command("other", "ping", false).unwrap();

    let report = host.dispose_resource("shop");
    assert!(report.released_nui_focus);
    assert_eq!(report.total_disposed(), 9);
    assert_eq!(host.owned_handle_count("shop"), 0);
    assert_eq!(host.nui_focus_owner(), None);
    assert!(host.blips().is_empty());
    assert!(host.registered_server_callbacks().is_empty());
    assert_eq!(host.commands().len(), 1);
    assert_eq!(host.commands()[0].resource, "other");

    // Verify all V2.0 natives are documented in BUILTIN_API_DOCS.
    for expected in [
        "GetCurrentResourceName",
        "IsPlayerAceAllowed",
        "AddAce",
        "RemoveAce",
        "AddPrincipal",
        "RemovePrincipal",
        "RegisterServerCallback",
        "TriggerServerCallback",
        "AwaitServerCallback",
        "AddStateBagChangeHandler",
        "RemoveStateBagChangeHandler",
    ] {
        assert!(
            BUILTIN_API_DOCS.iter().any(|d| d.name == expected),
            "missing V2.0 API doc entry for {expected}"
        );
    }
}

#[test]
fn capability_policy_allowlists_apply_to_api_v1_resources() {
    use americasm_scripting::{CapabilitiesManifest, CapabilityPolicy, ResourceCapability};
    use std::collections::BTreeSet;

    let none = CapabilitiesManifest::default();
    let list = |names: &[&str]| {
        Some(
            names
                .iter()
                .map(|s| (*s).to_owned())
                .collect::<BTreeSet<_>>(),
        )
    };
    let policy = CapabilityPolicy {
        allow_http_resources: list(&["v1-webhook"]),
        allow_ace_mutate_resources: list(&["americasm-permissions"]),
    };
    // V1 not on the list: denied for the two allowlisted capabilities ...
    for cap in [ResourceCapability::Http, ResourceCapability::AceMutate] {
        assert!(policy.check("v1-evil", 1, &none, cap).is_err(), "{cap:?}");
    }
    // ... but every other capability stays permissive for V1 (no [capabilities] needed).
    for cap in [
        ResourceCapability::Db,
        ResourceCapability::Nui,
        ResourceCapability::Stream,
        ResourceCapability::EntitySpawn,
        ResourceCapability::RoutingBuckets,
    ] {
        assert!(policy.check("v1-evil", 1, &none, cap).is_ok(), "{cap:?}");
    }
    // V1 named on the list: allowed without declaring anything.
    assert!(
        policy
            .check("v1-webhook", 1, &none, ResourceCapability::Http)
            .is_ok()
    );
    assert!(
        policy
            .check(
                "americasm-permissions",
                1,
                &none,
                ResourceCapability::AceMutate
            )
            .is_ok()
    );
    // "*" allows everyone.
    let star = CapabilityPolicy {
        allow_http_resources: list(&["*"]),
        allow_ace_mutate_resources: list(&["*"]),
    };
    assert!(
        star.check("v1-any", 1, &none, ResourceCapability::Http)
            .is_ok()
    );
    assert!(
        star.check("v1-any", 1, &none, ResourceCapability::AceMutate)
            .is_ok()
    );
    // No policy configured: V1 keeps today's fully permissive behaviour.
    let unset = CapabilityPolicy::default();
    assert!(
        unset
            .check("v1-any", 1, &none, ResourceCapability::Http)
            .is_ok()
    );
    assert!(
        unset
            .check("v1-any", 1, &none, ResourceCapability::AceMutate)
            .is_ok()
    );
    // V2 still needs the manifest declaration on top of the list.
    assert!(
        policy
            .check("v1-webhook", 2, &none, ResourceCapability::Http)
            .is_err()
    );
}

#[test]
fn ace_bfs_cap_fails_closed_instead_of_dropping_inherited_denies() {
    use americasm_scripting::AceEngine;

    let mut ace = AceEngine::new();
    ace.add_principal("identifier.cta:abc", "group.trial", None)
        .unwrap();
    ace.add_principal("group.trial", "group.no_admin", None)
        .unwrap();
    ace.add_ace("group.no_admin", "admin.*", false, None)
        .unwrap();
    ace.add_ace("group.admin", "admin.*", true, None).unwrap();
    ace.add_principal("identifier.cta:abc", "group.admin", Some("evil"))
        .unwrap();
    assert!(
        !ace.is_identity_allowed("cta:abc", "admin.kick"),
        "deny must win"
    );
    // Flood the BFS so the persistent deny parent is never expanded.
    for i in 0..252 {
        ace.add_principal("identifier.cta:abc", &format!("f{i}"), Some("evil"))
            .unwrap();
    }
    assert!(
        !ace.is_identity_allowed("cta:abc", "admin.kick"),
        "truncated BFS must fail closed"
    );
    assert!(!ace.is_principal_allowed("identifier.cta:abc", "admin.kick"));
}

#[test]
fn v3_convars_scope_crlf_redaction_and_kvp_isolation() {
    use americasm_scripting::{
        ConVarScope, ConVarStore, InMemoryKvpStore, KvpBridge, KvpFindHandleTable, KvpValue,
        MAX_KVP_FIND_HANDLES_PER_RESOURCE, should_redact_convar,
    };

    // 1. ConVarScope + CRLF rejection + redaction rules
    let mut store = ConVarStore::new();
    store
        .set_scoped("sv_db_password", "super-secret", ConVarScope::ServerOnly)
        .unwrap();
    store
        .set_scoped("sv_api_token", "tok_123", ConVarScope::ServerOnly)
        .unwrap();
    store
        .set_scoped("sv_rp_mode", "hardcore", ConVarScope::Replicated)
        .unwrap();
    store
        .set_scoped("sv_project_name", "AmericasM RP", ConVarScope::ServerInfo)
        .unwrap();
    store
        .set_scoped("sv_public_key_info", "visible", ConVarScope::Replicated)
        .unwrap();

    // CRLF rejected
    assert!(matches!(
        store.set_scoped("sv_bad", "line1\nline2", ConVarScope::ServerOnly),
        Err(ScriptError::InvalidPayload(_))
    ));
    assert!(matches!(
        store.set_scoped("sv_bad", "line1\rline2", ConVarScope::Replicated),
        Err(ScriptError::InvalidPayload(_))
    ));

    // Only Replicated appears in replicated_snapshot — ServerOnly & ServerInfo NEVER leak!
    let rep = store.replicated_snapshot();
    assert_eq!(
        rep,
        vec![
            ("sv_public_key_info".to_owned(), "visible".to_owned()),
            ("sv_rp_mode".to_owned(), "hardcore".to_owned()),
        ]
    );
    assert_eq!(
        store.server_info_snapshot(),
        vec![("sv_project_name".to_owned(), "AmericasM RP".to_owned())]
    );

    // Redaction: ServerOnly + sensitive substring -> true; Replicated/ServerInfo -> false
    for sensitive in [
        "sv_secret",
        "api_token",
        "db_password",
        "rcon_passwd",
        "signing_key",
        "postgres_dsn",
        "oauth_auth_header",
    ] {
        assert!(should_redact_convar(sensitive, ConVarScope::ServerOnly));
        assert!(!should_redact_convar(sensitive, ConVarScope::Replicated));
        assert!(!should_redact_convar(sensitive, ConVarScope::ServerInfo));
    }
    assert!(!should_redact_convar(
        "sv_hostname",
        ConVarScope::ServerOnly
    ));

    // 2. Per-resource KVP strict isolation & prefix iteration + 32-handle cap
    let kvp = InMemoryKvpStore::default();
    kvp.set_kvp("res_a", "cfg:theme", KvpValue::String("dark".to_owned()))
        .unwrap();
    kvp.set_kvp("res_a", "cfg:limit", KvpValue::Int(42))
        .unwrap();
    kvp.set_kvp("res_a", "other:pi", KvpValue::Float(3.5))
        .unwrap();
    kvp.set_kvp("res_b", "cfg:theme", KvpValue::String("light".to_owned()))
        .unwrap();

    // Resource A vs Resource B isolation
    assert_eq!(
        kvp.get_kvp("res_a", "cfg:theme").unwrap(),
        Some(KvpValue::String("dark".to_owned()))
    );
    assert_eq!(
        kvp.get_kvp("res_b", "cfg:theme").unwrap(),
        Some(KvpValue::String("light".to_owned()))
    );
    assert_eq!(kvp.get_kvp("res_b", "cfg:limit").unwrap(), None);
    assert!(!kvp.delete_kvp("res_b", "cfg:limit").unwrap());
    assert_eq!(
        kvp.get_kvp("res_a", "cfg:limit").unwrap(),
        Some(KvpValue::Int(42))
    );

    // Find handles: cross-resource handle access blocked + 32 handle cap enforced
    let mut handles = KvpFindHandleTable::new();
    let keys_a = kvp.list_kvp_keys("res_a", "cfg:").unwrap();
    assert_eq!(keys_a, vec!["cfg:limit".to_owned(), "cfg:theme".to_owned()]);
    let h_a = handles.start_find("res_a", keys_a).unwrap();
    assert_eq!(handles.next_key("res_b", h_a), None); // res_b cannot read res_a handle!
    assert!(!handles.end_find("res_b", h_a)); // res_b cannot close res_a handle!
    assert_eq!(handles.next_key("res_a", h_a), Some("cfg:limit".to_owned()));
    assert_eq!(handles.next_key("res_a", h_a), Some("cfg:theme".to_owned()));
    assert_eq!(handles.next_key("res_a", h_a), None);
    assert!(handles.end_find("res_a", h_a));

    let mut open = Vec::new();
    for _ in 0..MAX_KVP_FIND_HANDLES_PER_RESOURCE {
        open.push(handles.start_find("res_a", vec![]).unwrap());
    }
    assert!(matches!(
        handles.start_find("res_a", vec![]),
        Err(ScriptError::SandboxViolation(_))
    ));
    // Independent resource res_b still gets its own 32 handles!
    assert!(handles.start_find("res_b", vec![]).is_ok());
    // Closing one frees a slot for res_a
    assert!(handles.end_find("res_a", open[0]));
    assert!(handles.start_find("res_a", vec![]).is_ok());

    // Verify all V3 KVP & ConVar API docs are registered
    for expected in [
        "SetConvarServerInfo",
        "GetResourceKvpString",
        "GetResourceKvpInt",
        "GetResourceKvpFloat",
        "SetResourceKvp",
        "SetResourceKvpInt",
        "SetResourceKvpFloat",
        "DeleteResourceKvp",
        "StartFindKvp",
        "FindKvp",
        "EndFindKvp",
    ] {
        assert!(
            BUILTIN_API_DOCS.iter().any(|d| d.name == expected),
            "missing V3 API doc entry for {expected}"
        );
    }
}

#[test]
fn unchanged_state_bag_sync_keeps_the_copy_and_any_change_on_either_side_rebuilds_it() {
    use americasm_proto::StateBagStore;
    let host = InMemoryHostApi::new();
    let read = |host: &InMemoryHostApi| host.get_state_bag(BagTarget::Global, "a");
    let mut store = StateBagStore::new();
    store.apply_authoritative(BagTarget::Global, "a", BagValue::Int(1), true);
    store.apply_authoritative(BagTarget::Global, "private", BagValue::Int(9), false);
    host.sync_state_bags_from(&store);
    assert_eq!(read(&host), Some(BagValue::Int(1)));
    // A script write the server never applied is still replaced by the next sync, even though
    // the authoritative store itself did not change.
    host.set_state_bag("res", BagTarget::Global, "a", BagValue::Int(5), true)
        .unwrap();
    assert_eq!(host.drain_dirty_state_bags().len(), 1);
    host.sync_state_bags_from(&store);
    assert_eq!(read(&host), Some(BagValue::Int(1)));
    // Nothing changed on either side: same contents.
    host.sync_state_bags_from(&store);
    assert_eq!(read(&host), Some(BagValue::Int(1)));
    assert_eq!(
        host.get_state_bag(BagTarget::Global, "private"),
        Some(BagValue::Int(9))
    );
    // Changes and deletions in the authoritative store still arrive.
    store.apply_authoritative(BagTarget::Global, "a", BagValue::Int(2), true);
    host.sync_state_bags_from(&store);
    assert_eq!(read(&host), Some(BagValue::Int(2)));
    store.apply_authoritative(BagTarget::Global, "a", BagValue::Null, true);
    host.sync_state_bags_from(&store);
    assert_eq!(read(&host), None);
    // A different store with the same contents history is never mistaken for the old one.
    let mut fresh = StateBagStore::new();
    fresh.apply_authoritative(BagTarget::Global, "a", BagValue::Int(7), true);
    host.sync_state_bags_from(&fresh);
    assert_eq!(read(&host), Some(BagValue::Int(7)));
}

#[test]
fn sec_crit_01_sql_alias_comma_join_and_core_tables_are_rejected() {
    // Keyword aliases (both `AS <kw>` and bare `<kw>`) must NEVER pop `table_list_depths`
    // and let a comma-joined core server or cross-resource table slip through.
    let alias_bypasses = [
        "SELECT * FROM res_evil__t AS offset, player_block_meta",
        "SELECT * FROM res_evil__t offset, player_block_meta",
        "SELECT * FROM res_evil__t AS offset, player_blocks",
        "SELECT * FROM res_evil__t AS offset, resource_kvp",
        "SELECT * FROM res_evil__t AS offset, ace_rules",
        "SELECT * FROM res_evil__t AS where, world_vehicles",
        "SELECT * FROM res_evil__t AS limit, world_props",
        "SELECT * FROM res_evil__t AS group, server_meta",
        "SELECT * FROM res_evil__t AS order, res_other__secrets",
        "SELECT * FROM res_evil__t AS having, ace_principals",
        "SELECT * FROM res_evil__t AS union, whitelist_applications",
        "SELECT * FROM res_evil__t a, player_block_meta",
        "SELECT * FROM res_evil__t a JOIN res_evil__u b ON a.id = b.id, player_block_meta",
    ];
    for sql in alias_bypasses {
        assert!(
            validate_resource_sql("evil", sql, 0, true).is_err(),
            "SEC-CRIT-01 alias/comma-join bypass must be rejected: {sql}"
        );
    }

    // Every core server SQLite table must be explicitly rejected even on direct access.
    let core_tables = [
        "player_block_meta",
        "player_blocks",
        "resource_kvp",
        "resource_kv",
        "ace_principals",
        "ace_rules",
        "world_vehicles",
        "world_props",
        "server_meta",
        "staff_history",
        "players",
        "resource_config_values",
        "resource_config_meta",
        "resource_config_history",
        "resource_config_snapshots",
        "server_rules_config",
        "server_rules_versions",
        "server_rules_acceptances",
        "persistent_scheduled_tasks",
        "persistent_task_history",
        "webhook_deliveries",
        "webhook_attempt_history",
        "whitelist_app_config",
        "whitelist_applications",
        "whitelist_app_notifications",
    ];
    for tbl in core_tables {
        let q = format!("SELECT * FROM {tbl}");
        assert!(
            validate_resource_sql("evil", &q, 0, true).is_err(),
            "SEC-CRIT-01 core server table must be rejected: {tbl}"
        );
    }

    // Legitimate resource SQL with normal aliases & LIMIT/OFFSET must continue to pass!
    assert!(
        validate_resource_sql(
            "shop",
            "SELECT a.id FROM res_shop__items AS a JOIN res_shop__prices b ON a.id = b.id WHERE a.id = ? ORDER BY a.id LIMIT 10 OFFSET 5",
            1,
            true
        )
        .is_ok()
    );
}

#[test]
fn resource_sql_allows_indexes_and_column_changes_inside_the_namespace() {
    use americasm_scripting::{MAX_DB_SQL_LEN, validate_resource_sql};
    let ok = [
        "CREATE INDEX res_shop__idx ON res_shop__items (name)",
        "CREATE UNIQUE INDEX IF NOT EXISTS res_shop__u ON res_shop__items (a, b)",
        "DROP INDEX res_shop__idx",
        "DROP INDEX IF EXISTS res_shop__idx",
        "ALTER TABLE res_shop__items DROP COLUMN legacy",
        "ALTER TABLE res_shop__items DROP legacy",
        "ALTER TABLE res_shop__items RENAME COLUMN a TO b",
        "ALTER TABLE res_shop__items RENAME a TO b",
        "ALTER TABLE res_shop__items RENAME TO res_shop__items_v2",
        "ALTER TABLE res_shop__items ADD COLUMN note TEXT",
    ];
    for sql in ok {
        assert!(
            validate_resource_sql("shop", sql, 0, false).is_ok(),
            "{sql}: {:?}",
            validate_resource_sql("shop", sql, 0, false)
        );
    }
    let refused = [
        "CREATE INDEX idx ON res_shop__items (name)",
        "CREATE INDEX res_shop__i ON characters (id)",
        "CREATE INDEX res_shop__i ON res_bank__accounts (id)",
        "CREATE INDEX res_shop__i ON res_shop__items (a) WHERE a IN (SELECT id FROM characters)",
        "DROP INDEX res_bank__idx",
        "DROP INDEX sqlite_autoindex_res_shop__items_1",
        "DROP INDEX res_shop__a, res_shop__b",
        "ALTER TABLE res_shop__items RENAME TO characters",
        "ALTER TABLE res_shop__items RENAME TO res_bank__items",
        "ALTER TABLE res_shop__items DROP COLUMN a, DROP COLUMN b",
        "ALTER TABLE characters DROP COLUMN money",
        "ALTER TABLE res_shop__items RENAME COLUMN a TO b, RENAME TO x",
        "CREATE TRIGGER res_shop__t AFTER INSERT ON res_shop__items BEGIN SELECT 1; END",
    ];
    for sql in refused {
        assert!(
            validate_resource_sql("shop", sql, 0, false).is_err(),
            "{sql}"
        );
    }
    let long = format!(
        "INSERT INTO res_shop__items (name) VALUES ('{}')",
        "x".repeat(MAX_DB_SQL_LEN - 60)
    );
    assert!(long.len() <= MAX_DB_SQL_LEN && validate_resource_sql("shop", &long, 0, false).is_ok());
    let too_long = long.clone() + &"y".repeat(100);
    assert!(validate_resource_sql("shop", &too_long, 0, false).is_err());
}

#[test]
fn nui_focus_returns_to_the_earlier_holder_when_the_newer_owner_releases() {
    use americasm_scripting::{InMemoryHostApi, ScriptHostApi};

    let host = InMemoryHostApi::new();
    host.acquire_nui_focus("selector");
    host.acquire_nui_focus("welcome");
    assert_eq!(host.nui_focus_owner().as_deref(), Some("welcome"));

    // Closing the welcome card must not drop the selector's focus.
    assert!(host.release_nui_focus("welcome"));
    assert_eq!(host.nui_focus_owner().as_deref(), Some("selector"));

    // A waiting holder that releases leaves the current owner alone.
    host.acquire_nui_focus("welcome");
    assert!(host.release_nui_focus("selector"));
    assert_eq!(host.nui_focus_owner().as_deref(), Some("welcome"));

    // Stopping the owner hands focus on as well; the last release frees it.
    host.acquire_nui_focus("selector");
    assert!(host.dispose_resource("selector").released_nui_focus);
    assert_eq!(host.nui_focus_owner().as_deref(), Some("welcome"));
    assert!(host.release_nui_focus("welcome"));
    assert_eq!(host.nui_focus_owner(), None);
}
