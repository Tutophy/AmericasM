//! Integration & edge-case tests for F01 (Universal Command Palette) and F03 (Notification Center).

use std::time::{Duration, Instant};

use americasm::command_palette::{
    ACTION_COMMAND_PALETTE, ArgKind, ArgSpec, CommandCatalog, CommandEntry, CommandMetadataPatch,
    CommandPaletteState, CommandScope, CompletionContext, ControllerButtonMask,
    ControllerNavAction, ControllerNavState, ExecutionError, MAX_COMMANDS_PER_RESOURCE,
    MAX_FAVORITE_COMMANDS, MAX_RECENT_COMMANDS, PaletteAction, PaletteFilterTab,
    PaletteHotkeyConfig, PalettePrefs, PermissionSnapshot, PlayerSuggestion,
    ServerCommandAuthorizer, suggest_for_chat_input,
};
use americasm::keybinds::KeybindRegistry;
use americasm::overlay_ui::palette::{
    PaletteOverlayInput, PaletteOverlayView, render_chat_autocomplete_popup,
};
use americasm::overlay_ui::{OverlayCanvas, OverlayCommand};
use americasm::pad_input::PadState;

fn sample_entry(resource: &str, name: &str, generation: u64) -> CommandEntry {
    CommandEntry::new(resource, name, generation)
        .with_scope(CommandScope::Server)
        .with_category("General")
        .with_description(format!("Run {name} from {resource}"))
        .with_usage(format!("/{name}"))
}

fn sample_tp_command(generation: u64) -> CommandEntry {
    CommandEntry::new("americasm-admin", "tp", generation)
        .with_scope(CommandScope::Server)
        .with_category("Admin")
        .with_description("Teleport a player to coordinates or another player")
        .with_usage("/tp <player> [mode]")
        .with_examples(vec![
            "/tp 12 bring".to_owned(),
            "/tp 4 goto".to_owned(),
        ])
        .with_aliases(vec!["teleport".to_owned(), "warp".to_owned()])
        .with_restricted(true)
        .with_args(vec![
            ArgSpec::required("player", ArgKind::PlayerId, "Target player ID"),
            ArgSpec::optional(
                "mode",
                ArgKind::Enum(vec!["goto".to_owned(), "bring".to_owned()]),
                "Teleport direction",
            ),
        ])
}

#[test]
fn f01_search_ranks_exact_prefix_favorite_recent_and_resource_filter() {
    let mut catalog = CommandCatalog::new();
    let g_econ = catalog.begin_resource_start("americasm-economy");
    catalog
        .register_command(
            CommandEntry::new("americasm-economy", "pay", g_econ)
                .with_description("Transfer cash to another player")
                .with_usage("/pay <player> <amount>")
                .with_category("Economy"),
        )
        .unwrap();
    catalog
        .register_command(
            CommandEntry::new("americasm-economy", "payout", g_econ)
                .with_description("Trigger faction payroll")
                .with_usage("/payout")
                .with_category("Economy"),
        )
        .unwrap();

    let g_veh = catalog.begin_resource_start("americasm-vehicles");
    catalog
        .register_command(
            CommandEntry::new("americasm-vehicles", "park", g_veh)
                .with_description("Store current vehicle; pay garage fee")
                .with_usage("/park")
                .with_category("Vehicles"),
        )
        .unwrap();

    let perms = PermissionSnapshot::player();
    let mut prefs = PalettePrefs::default();

    // Exact match beats prefix match beats description match.
    let res = catalog.search("pay", &perms, &prefs, PaletteFilterTab::All);
    let names: Vec<&str> = res.iter().map(|r| r.entry.name.as_str()).collect();
    assert_eq!(names, vec!["pay", "payout", "park"]);

    // Resource filter `@vehicles` narrows results strictly to matching resource.
    let res_filtered = catalog.search("@vehicles", &perms, &prefs, PaletteFilterTab::All);
    assert_eq!(res_filtered.len(), 1);
    assert_eq!(res_filtered[0].entry.name, "park");

    // Empty query puts Favorites first, then Recents, then remaining commands.
    prefs.toggle_favorite("americasm-vehicles", "park");
    prefs.record_recent("americasm-economy", "payout", "/payout", 100);
    let empty_res = catalog.search("", &perms, &prefs, PaletteFilterTab::All);
    assert_eq!(empty_res[0].entry.name, "park");
    assert_eq!(empty_res[1].entry.name, "payout");
    assert_eq!(empty_res[2].entry.name, "pay");
}

#[test]
fn f01_permission_visibility_and_revocation_hides_and_blocks_execution() {
    let mut catalog = CommandCatalog::new();
    let g_admin = catalog.begin_resource_start("americasm-admin");
    catalog.register_command(sample_tp_command(g_admin)).unwrap();
    catalog
        .register_command(sample_entry("americasm-admin", "help", g_admin))
        .unwrap();

    let mut palette = CommandPaletteState::new();
    palette.open();

    // Regular player cannot see restricted /tp.
    let player_perms = PermissionSnapshot::player();
    let results = palette.visible_results(&catalog, &player_perms);
    assert!(results.iter().all(|r| r.entry.name != "tp"));
    assert!(results.iter().any(|r| r.entry.name == "help"));

    // Granting specific ACE reveals /tp.
    let mut mod_perms = PermissionSnapshot::player();
    mod_perms.grant_ace("command.tp");
    let results_mod = palette.visible_results(&catalog, &mod_perms);
    assert!(results_mod.iter().any(|r| r.entry.name == "tp"));

    // Favorite & recently use /tp while permitted.
    assert!(palette.prefs.toggle_favorite("americasm-admin", "tp"));
    palette
        .prefs
        .record_recent("americasm-admin", "tp", "/tp 7 goto", 500);

    // Explicit deny overrides wildcard allow and even is_admin (fail-closed).
    let mut denied_admin = PermissionSnapshot::admin();
    denied_admin.deny_ace("command.tp");
    assert!(!denied_admin.can_use(&sample_tp_command(g_admin)));

    // Revoking permission while palette is open immediately hides /tp from All, Favorites, Recent.
    mod_perms.revoke_ace("command.tp");
    for tab in [
        PaletteFilterTab::All,
        PaletteFilterTab::Favorites,
        PaletteFilterTab::Recent,
    ] {
        palette.set_filter_tab(tab);
        let after_revoke = palette.visible_results(&catalog, &mod_perms);
        assert!(
            after_revoke.iter().all(|r| r.entry.name != "tp"),
            "revoked command leaked into {tab:?} tab"
        );
    }

    // Server-side re-validation rejects stale client execution request after permission revocation.
    let stale_client_perms = PermissionSnapshot::admin();
    palette.set_filter_tab(PaletteFilterTab::All);
    palette.set_query("/tp 7 goto");
    let exec_req = palette
        .build_execution_request(&catalog, &stale_client_perms)
        .expect("client with stale cache produced a request");

    let authorizer = ServerCommandAuthorizer::new(&catalog);
    let server_decision = authorizer.authorize_and_validate(&exec_req, &mod_perms);
    assert!(matches!(
        server_decision,
        Err(ExecutionError::PermissionDenied(_))
    ));
}

#[test]
fn f01_resource_start_stop_restart_and_stale_generation_rejection() {
    let mut catalog = CommandCatalog::new();
    let g1 = catalog.begin_resource_start("americasm-garage");
    assert_eq!(g1, 1);
    catalog
        .register_command(sample_entry("americasm-garage", "garage", g1))
        .unwrap();
    catalog
        .register_command(sample_entry("americasm-garage", "lock", g1))
        .unwrap();
    assert_eq!(catalog.len(), 2);

    // Build an execution request pinned to generation 1.
    let perms = PermissionSnapshot::player();
    let mut palette = CommandPaletteState::new();
    palette.open();
    palette.set_query("/garage");
    let g1_req = palette
        .build_execution_request(&catalog, &perms)
        .expect("gen 1 request");
    assert_eq!(g1_req.generation, g1);

    // Restart resource -> generation advances to 2 and gen 1 commands are purged.
    let g2 = catalog.on_resource_restart("americasm-garage");
    assert_eq!(g2, 2);
    assert_eq!(catalog.len(), 0);

    // Stale registration from generation 1 MUST be rejected.
    let stale_reg = catalog.register_command(sample_entry("americasm-garage", "oldcmd", g1));
    assert!(stale_reg.is_err());

    // Register generation 2 commands.
    catalog
        .register_command(sample_entry("americasm-garage", "garage", g2))
        .unwrap();
    assert_eq!(catalog.len(), 1);

    // Stale gen 1 execution request MUST be rejected by server authorizer.
    let authorizer = ServerCommandAuthorizer::new(&catalog);
    assert!(matches!(
        authorizer.authorize_and_validate(&g1_req, &perms),
        Err(ExecutionError::StaleResourceGeneration { .. })
    ));

    // Stopping resource removes all its commands automatically.
    catalog.on_resource_stop("americasm-garage");
    assert_eq!(catalog.len(), 0);
    assert!(
        palette
            .visible_results(&catalog, &perms)
            .is_empty()
    );
}

#[test]
fn f01_duplicate_commands_across_resources_preserve_both_and_disambiguate() {
    let mut catalog = CommandCatalog::new();
    let g_admin = catalog.begin_resource_start("americasm-admin");
    let g_ems = catalog.begin_resource_start("americasm-medical");

    catalog
        .register_command(
            CommandEntry::new("americasm-admin", "heal", g_admin)
                .with_description("Admin instant heal")
                .with_usage("/heal [player]"),
        )
        .unwrap();
    catalog
        .register_command(
            CommandEntry::new("americasm-medical", "heal", g_ems)
                .with_description("EMS bandage heal")
                .with_usage("/heal [player]"),
        )
        .unwrap();

    let perms = PermissionSnapshot::player();
    let prefs = PalettePrefs::default();
    let matches = catalog.search("heal", &perms, &prefs, PaletteFilterTab::All);
    assert_eq!(matches.len(), 2);
    assert!(matches.iter().all(|m| m.has_duplicate_name));

    // Qualified syntax `/resource:command` uniquely selects the intended resource.
    let mut palette = CommandPaletteState::new();
    palette.open();
    palette.set_query("/americasm-medical:heal");
    let req = palette
        .build_execution_request(&catalog, &perms)
        .expect("qualified duplicate command resolves");
    assert_eq!(req.resource, "americasm-medical");
    assert_eq!(req.command_name, "heal");

    // Stopping one resource leaves the other intact and clears its duplicate warning flag.
    catalog.on_resource_stop("americasm-admin");
    let remaining = catalog.search("heal", &perms, &prefs, PaletteFilterTab::All);
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].entry.resource, "americasm-medical");
    assert!(!remaining[0].has_duplicate_name);
}

#[test]
fn f01_argument_suggestions_autocomplete_and_invalid_argument_validation() {
    let mut catalog = CommandCatalog::new();
    let g_admin = catalog.begin_resource_start("americasm-admin");
    catalog.register_command(sample_tp_command(g_admin)).unwrap();
    catalog
        .register_command(
            CommandEntry::new("americasm-admin", "givecash", g_admin)
                .with_description("Grant cash to a player")
                .with_usage("/givecash <player> <amount> [notify]")
                .with_args(vec![
                    ArgSpec::required("player", ArgKind::PlayerId, "Player ID"),
                    ArgSpec::required("amount", ArgKind::Integer { min: Some(1), max: Some(1_000_000) }, "Dollar amount"),
                    ArgSpec::optional("notify", ArgKind::Bool, "Send notice"),
                ]),
        )
        .unwrap();

    let ctx = CompletionContext {
        players: vec![
            PlayerSuggestion { id: 12, name: "Alex Mercer".to_owned() },
            PlayerSuggestion { id: 24, name: "Morgan Vale".to_owned() },
        ],
        resources: vec!["americasm-admin".to_owned(), "americasm-core-ui".to_owned()],
    };

    let perms = PermissionSnapshot::admin();
    let mut palette = CommandPaletteState::new();
    palette.open();

    // Command name autocomplete via Tab.
    palette.set_query("t");
    assert!(palette.autocomplete_next(&catalog, &perms, &ctx));
    assert_eq!(palette.query(), "/tp ");

    // Player ID argument suggestions.
    let player_sugs = palette.argument_suggestions(&catalog, &perms, &ctx);
    assert_eq!(player_sugs.len(), 2);
    assert_eq!(player_sugs[0].insert_text, "12");

    // Tab inserts first player ID, then moving to second argument suggests enum options.
    assert!(palette.autocomplete_next(&catalog, &perms, &ctx));
    assert_eq!(palette.query(), "/tp 12 ");
    let mode_sugs = palette.argument_suggestions(&catalog, &perms, &ctx);
    let mode_vals: Vec<&str> = mode_sugs.iter().map(|s| s.insert_text.as_str()).collect();
    assert_eq!(mode_vals, vec!["goto", "bring"]);

    // Invalid arguments MUST fail validation with actionable errors:
    // 1. Missing required argument.
    palette.set_query("/tp");
    assert!(matches!(
        palette.build_execution_request(&catalog, &perms),
        Err(ExecutionError::InvalidArguments(_))
    ));
    // 2. Non-numeric player ID.
    palette.set_query("/tp not_a_number goto");
    assert!(matches!(
        palette.build_execution_request(&catalog, &perms),
        Err(ExecutionError::InvalidArguments(_))
    ));
    // 3. Invalid enum variant.
    palette.set_query("/tp 12 flyaway");
    assert!(matches!(
        palette.build_execution_request(&catalog, &perms),
        Err(ExecutionError::InvalidArguments(_))
    ));
    // 4. Integer out of range.
    palette.set_query("/givecash 12 -500");
    assert!(matches!(
        palette.build_execution_request(&catalog, &perms),
        Err(ExecutionError::InvalidArguments(_))
    ));
    // 5. Invalid boolean.
    palette.set_query("/givecash 12 250 maybe");
    assert!(matches!(
        palette.build_execution_request(&catalog, &perms),
        Err(ExecutionError::InvalidArguments(_))
    ));
    // 6. Valid invocation passes both client build and server re-validation.
    palette.set_query("/givecash 12 250 true");
    let req = palette
        .build_execution_request(&catalog, &perms)
        .expect("valid givecash");
    let auth = ServerCommandAuthorizer::new(&catalog);
    assert!(auth.authorize_and_validate(&req, &perms).is_ok());
}

#[test]
fn f01_recents_and_favorites_are_bounded_and_persist_round_trip() {
    let mut prefs = PalettePrefs::default();
    for i in 0..(MAX_RECENT_COMMANDS + 10) {
        prefs.record_recent("core", &format!("cmd{i}"), &format!("/cmd{i}"), i as u64);
    }
    assert_eq!(prefs.recent().len(), MAX_RECENT_COMMANDS);
    assert_eq!(prefs.recent()[0].command_name, format!("cmd{}", MAX_RECENT_COMMANDS + 9));

    for i in 0..(MAX_FAVORITE_COMMANDS + 5) {
        prefs.toggle_favorite("core", &format!("fav{i}"));
    }
    assert_eq!(prefs.favorites().len(), MAX_FAVORITE_COMMANDS);

    let json = prefs.to_json();
    let restored = PalettePrefs::from_json(&json);
    assert_eq!(restored.favorites(), prefs.favorites());
    assert_eq!(restored.recent().len(), prefs.recent().len());
    assert_eq!(restored.recent()[0].raw_line, prefs.recent()[0].raw_line);
}

#[test]
fn f01_keybind_registration_and_controller_navigation() {
    let mut keybinds = KeybindRegistry::new();
    keybinds
        .register_key_mapping("core", ACTION_COMMAND_PALETTE, "Open Command Palette", "F3")
        .unwrap();
    assert_eq!(keybinds.vk_for_action(ACTION_COMMAND_PALETTE), Some(0x72));

    let mut nav = ControllerNavState::new();
    let t0 = Instant::now();

    // Open chord (LB + Y) toggles palette open on rising edge.
    let chord_pad = PadState {
        buttons: ControllerButtonMask::LB | ControllerButtonMask::Y,
        axes: [0.0; 6],
    };
    assert_eq!(
        nav.poll(chord_pad, false, t0),
        Some(ControllerNavAction::TogglePalette)
    );
    // Holding chord does not re-trigger.
    assert_eq!(
        nav.poll(chord_pad, true, t0 + Duration::from_millis(50)),
        None
    );

    // Release chord, then D-Pad Down moves selection down.
    nav.poll(PadState::default(), true, t0 + Duration::from_millis(80));
    let down_pad = PadState {
        buttons: ControllerButtonMask::DPAD_DOWN,
        axes: [0.0; 6],
    };
    assert_eq!(
        nav.poll(down_pad, true, t0 + Duration::from_millis(120)),
        Some(ControllerNavAction::MoveDown)
    );
    // Holding D-Pad Down past repeat delay fires repeat step.
    assert_eq!(
        nav.poll(down_pad, true, t0 + Duration::from_millis(520)),
        Some(ControllerNavAction::MoveDown)
    );

    // A executes, X toggles favorite, B closes.
    nav.poll(PadState::default(), true, t0 + Duration::from_millis(560));
    assert_eq!(
        nav.poll(
            PadState {
                buttons: ControllerButtonMask::A,
                axes: [0.0; 6],
            },
            true,
            t0 + Duration::from_millis(600),
        ),
        Some(ControllerNavAction::Execute)
    );
    nav.poll(PadState::default(), true, t0 + Duration::from_millis(620));
    assert_eq!(
        nav.poll(
            PadState {
                buttons: ControllerButtonMask::X,
                axes: [0.0; 6],
            },
            true,
            t0 + Duration::from_millis(650),
        ),
        Some(ControllerNavAction::ToggleFavorite)
    );
    nav.poll(PadState::default(), true, t0 + Duration::from_millis(680));
    assert_eq!(
        nav.poll(
            PadState {
                buttons: ControllerButtonMask::B,
                axes: [0.0; 6],
            },
            true,
            t0 + Duration::from_millis(710),
        ),
        Some(ControllerNavAction::Close)
    );
}

#[test]
fn f01_builtin_dispatch_and_overlay_render_across_resolutions() {
    let mut catalog = CommandCatalog::with_builtins();
    let g_admin = catalog.begin_resource_start("americasm-admin");
    catalog.register_command(sample_tp_command(g_admin)).unwrap();

    let perms = PermissionSnapshot::admin();
    let ctx = CompletionContext::default();
    let mut palette = CommandPaletteState::new();
    palette.open();

    // Built-in `/photo` produces OverlayCommand::PhotoMode cleanly.
    palette.set_query("/photo");
    let action = palette
        .execute_current(&catalog, &perms, 1000)
        .expect("builtin photo executes");
    assert_eq!(action, PaletteAction::Overlay(OverlayCommand::PhotoMode));
    assert!(!palette.is_open());

    // Reopen and verify flat industrial rendering across 720p, 1080p, 1440p, 4K, 21:9, 32:9.
    palette.open();
    palette.set_query("tp");
    let mut view = PaletteOverlayView::new();
    for (w, h) in [
        (1280, 720),
        (1920, 1080),
        (2560, 1440),
        (3840, 2160),
        (3440, 1440),
        (5120, 1440),
    ] {
        let mut canvas = OverlayCanvas::new(w, h);
        let fp1 = view.render(&mut canvas, &palette, &catalog, &perms, &ctx);
        assert!(fp1 != 0, "palette must render non-empty fingerprint at {w}x{h}");
        assert!(
            canvas.pixels.iter().any(|&b| b != 0),
            "palette drew no pixels at {w}x{h}"
        );
        // Modal panel must stay bounded and centered inside the viewport (never stretched edge-to-edge on 32:9).
        let panel = view.panel_rect().expect("panel rect recorded");
        assert!(panel.x >= 0 && panel.y >= 0);
        assert!(panel.x + panel.w <= w as i32);
        assert!(panel.y + panel.h <= h as i32);
        assert!(panel.w <= 820, "ultrawide panel width should stay readable: got {}", panel.w);

        // Clicking the star icon on the first row toggles favorite cleanly.
        let star = view
            .first_star_rect()
            .expect("rendered command row must expose favorite star hit rect");
        let click_out = view.handle_input(
            &mut palette,
            &catalog,
            &perms,
            &ctx,
            PaletteOverlayInput::MouseClick {
                x: star.x + star.w / 2,
                y: star.y + star.h / 2,
            },
            2000,
        );
        assert!(click_out.consumed);
        assert!(palette.prefs.is_favorite("americasm-admin", "tp"));
        // Toggle back for next viewport iteration.
        palette.prefs.toggle_favorite("americasm-admin", "tp");
    }
}

#[test]
fn f01_hidden_restricted_duplicate_never_leaks_existence_to_regular_player() {
    let mut catalog = CommandCatalog::new();
    let g_admin = catalog.begin_resource_start("americasm-admin");
    let g_med = catalog.begin_resource_start("americasm-medical");

    catalog
        .register_command(
            CommandEntry::new("americasm-admin", "heal", g_admin)
                .with_restricted(true)
                .with_description("Admin force heal"),
        )
        .unwrap();
    catalog
        .register_command(
            CommandEntry::new("americasm-medical", "heal", g_med)
                .with_restricted(false)
                .with_description("Bandage self"),
        )
        .unwrap();

    // Non-admin sees ONLY americasm-medical:heal and MUST NOT see has_duplicate_name = true.
    let player = PermissionSnapshot::player();
    let prefs = PalettePrefs::default();
    let player_hits = catalog.search("heal", &player, &prefs, PaletteFilterTab::All);
    assert_eq!(player_hits.len(), 1);
    assert_eq!(player_hits[0].entry.resource, "americasm-medical");
    assert!(
        !player_hits[0].has_duplicate_name,
        "hidden restricted command must not leak via duplicate flag"
    );

    // Admin sees both and gets duplicate disambiguation.
    let admin = PermissionSnapshot::admin();
    let admin_hits = catalog.search("heal", &admin, &prefs, PaletteFilterTab::All);
    assert_eq!(admin_hits.len(), 2);
    assert!(admin_hits.iter().all(|h| h.has_duplicate_name));
}

#[test]
fn f01_metadata_patch_enriches_command_and_rejects_stale_generation() {
    let mut catalog = CommandCatalog::new();
    let g1 = catalog.begin_resource_start("americasm-economy");
    catalog
        .register_command(CommandEntry::new("americasm-economy", "pay", g1))
        .unwrap();

    catalog
        .apply_metadata(
            "americasm-economy",
            "pay",
            g1,
            CommandMetadataPatch {
                category: Some("Economy".to_owned()),
                description: Some("Send cash to another player".to_owned()),
                usage: Some("/pay <player> <amount>".to_owned()),
                examples: Some(vec!["/pay 12 500".to_owned()]),
                aliases: Some(vec!["transfer".to_owned()]),
                args: Some(vec![
                    ArgSpec::required("player", ArgKind::PlayerId, "Recipient"),
                    ArgSpec::required(
                        "amount",
                        ArgKind::Integer {
                            min: Some(1),
                            max: Some(100_000),
                        },
                        "Amount",
                    ),
                ]),
                required_ace: None,
            },
        )
        .unwrap();

    let updated = catalog.get("americasm-economy", "pay").unwrap();
    assert_eq!(updated.category, "Economy");
    assert_eq!(updated.description, "Send cash to another player");
    assert_eq!(updated.args.len(), 2);

    // Restart advances generation; stale g1 patch MUST fail.
    let g2 = catalog.on_resource_restart("americasm-economy");
    catalog
        .register_command(CommandEntry::new("americasm-economy", "pay", g2))
        .unwrap();
    assert!(
        catalog
            .apply_metadata(
                "americasm-economy",
                "pay",
                g1,
                CommandMetadataPatch {
                    description: Some("Stale patch".to_owned()),
                    ..CommandMetadataPatch::default()
                },
            )
            .is_err()
    );
}

#[test]
fn f01_hotkey_config_and_chat_autocomplete_integration() {
    let cfg = PaletteHotkeyConfig::default();
    assert!(cfg.matches_toggle_key(0x72, false, false, 0x72)); // F3
    assert!(cfg.matches_toggle_key(PaletteHotkeyConfig::VK_K, true, false, 0x72)); // Ctrl+K
    assert!(!cfg.matches_toggle_key(PaletteHotkeyConfig::VK_K, false, false, 0x72)); // bare K

    let mut catalog = CommandCatalog::with_builtins();
    let g_admin = catalog.begin_resource_start("americasm-admin");
    catalog.register_command(sample_tp_command(g_admin)).unwrap();

    let ctx = CompletionContext {
        players: vec![PlayerSuggestion {
            id: 9,
            name: "Sam Carter".to_owned(),
        }],
        resources: vec![],
    };
    let prefs = PalettePrefs::default();

    // Plain chat (without leading `/`) produces zero suggestions.
    assert!(
        suggest_for_chat_input(&catalog, &PermissionSnapshot::admin(), &prefs, &ctx, "hello", 5)
            .is_empty()
    );

    // Non-admin typing `/t` does NOT get restricted `/tp` in chat popup.
    let player_sugs =
        suggest_for_chat_input(&catalog, &PermissionSnapshot::player(), &prefs, &ctx, "/t", 5);
    assert!(player_sugs.iter().all(|s| !s.display.starts_with("/tp")));

    // Admin typing `/tp ` gets player ID suggestion in chat popup and renders flat UI cleanly.
    let admin = PermissionSnapshot::admin();
    let admin_sugs = suggest_for_chat_input(&catalog, &admin, &prefs, &ctx, "/tp ", 5);
    assert_eq!(admin_sugs.len(), 1);
    assert!(admin_sugs[0].is_argument);
    assert_eq!(admin_sugs[0].insert_text, "9");

    let mut canvas = OverlayCanvas::new(1280, 720);
    let h = render_chat_autocomplete_popup(
        &mut canvas,
        20,
        260,
        420,
        "/tp ",
        &catalog,
        &admin,
        &prefs,
        &ctx,
    );
    assert!(h > 0);
    assert!(canvas.pixels.iter().any(|&b| b != 0));
}

#[test]
fn f01_prefs_disk_persistence_respects_sp_isolation() {
    let base = std::env::temp_dir().join(format!(
        "americasm_f01_prefs_{}",
        std::process::id()
    ));
    let mp_dir = base.join("data-mp");
    let sp_dir = base.join("data");
    let _ = std::fs::remove_dir_all(&base);

    let mut prefs = PalettePrefs::default();
    prefs.toggle_favorite("americasm-admin", "tp");
    prefs.record_recent("core", "photo", "/photo", 12345);

    // Writing inside `<temp>/data-mp` succeeds and round-trips cleanly.
    prefs.save_to_dir(&mp_dir).expect("save to data-mp succeeds");
    let loaded = PalettePrefs::load_from_dir(&mp_dir);
    assert_eq!(loaded, prefs);

    // Attempting to write inside Singleplayer `<temp>/data` MUST be rejected by sp_isolation.
    assert!(
        prefs.save_to_dir(&sp_dir).is_err(),
        "sp_isolation must block writes into singleplayer data/"
    );

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn f01_overlay_interactions_dirty_skip_disconnect_and_resource_caps() {
    let mut catalog = CommandCatalog::with_builtins();
    let g_spam = catalog.begin_resource_start("spam-res");
    for i in 0..MAX_COMMANDS_PER_RESOURCE {
        catalog
            .register_command(sample_entry("spam-res", &format!("c{i}"), g_spam))
            .unwrap();
    }
    // Exceeding per-resource cap returns an error without panicking.
    assert!(
        catalog
            .register_command(sample_entry("spam-res", "overflow", g_spam))
            .is_err()
    );

    let perms = PermissionSnapshot::player();
    let ctx = CompletionContext::default();
    let mut palette = CommandPaletteState::new();
    let mut view = PaletteOverlayView::new();
    let mut canvas = OverlayCanvas::new(1, 1);
    canvas.resize_physical(1920, 1080);

    // Closed palette skips render with zero work.
    assert!(!view.render_if_dirty(&mut canvas, &palette, &catalog, &perms, &ctx, false));

    // Open -> first render dirty, second identical frame skipped.
    palette.open();
    assert!(view.render_if_dirty(&mut canvas, &palette, &catalog, &perms, &ctx, false));
    assert!(!view.render_if_dirty(&mut canvas, &palette, &catalog, &perms, &ctx, false));

    // Typing invalid command and pressing Enter keeps palette open with inline error.
    let _ = view.handle_input(
        &mut palette,
        &catalog,
        &perms,
        &ctx,
        PaletteOverlayInput::Paste("/nonexistent_xyz".to_owned()),
        10,
    );
    let enter = view.handle_input(
        &mut palette,
        &catalog,
        &perms,
        &ctx,
        PaletteOverlayInput::KeyDown {
            vk: 0x0D,
            ctrl: false,
            shift: false,
        },
        10,
    );
    assert!(enter.consumed && !enter.closed && enter.action.is_none());
    assert!(palette.last_error().is_some());
    assert!(view.render_if_dirty(&mut canvas, &palette, &catalog, &perms, &ctx, false));

    // Clicking outside panel closes palette cleanly.
    let outside = view.handle_input(
        &mut palette,
        &catalog,
        &perms,
        &ctx,
        PaletteOverlayInput::MouseClick { x: 2, y: 2 },
        11,
    );
    assert!(outside.consumed && outside.closed && !palette.is_open());

    // Disconnect clears session resource commands while keeping builtins intact.
    palette.on_disconnect();
    catalog.clear_session_commands();
    assert!(catalog.get("spam-res", "c0").is_none());
    assert!(catalog.get("core", "photo").is_some());
}

#[test]
fn f01_client_lua_palette_bridge_loads_and_tracks_lifecycle_in_real_lua_vm() {
    use std::collections::BTreeMap;

    use americasm_resources::{
        CapabilitiesManifest, ExportsManifest, FileKind, ImportsManifest, IndexedFile,
        NuiManifest, ResourceBundle, ResourceManifest, ResourceMeta, ScriptsManifest,
    };
    use americasm_script_lua::LuaScriptRuntime;
    use americasm_script_lua::sandbox::LuaSandboxConfig;
    use americasm_scripting::{InMemoryHostApi, ScriptEvent, ScriptRuntime, ScriptSide, ScriptValue};

    let root_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../resources/americasm-core-ui");
    let lua_path = root_dir.join("client/palette.lua");
    let bytes = std::fs::read(&lua_path).expect("read palette.lua");
    let blake3_hex = blake3::hash(&bytes).to_hex().to_string();

    let mut files = BTreeMap::new();
    files.insert(
        "client/palette.lua".to_owned(),
        IndexedFile {
            rel_path: "client/palette.lua".to_owned(),
            kind: FileKind::ClientScript,
            blake3_hex,
            size_bytes: bytes.len() as u64,
            disk_path: lua_path,
        },
    );

    let bundle = ResourceBundle {
        root_dir,
        manifest: ResourceManifest {
            resource: ResourceMeta {
                api_version: 2,
                name: "americasm-core-ui".to_owned(),
                version: "2.0.0".to_owned(),
                author: "AmericasM Core".to_owned(),
                description: "Command Palette Lua Bridge test".to_owned(),
                dependencies: vec![],
                provides: vec![],
            },
            capabilities: CapabilitiesManifest::default(),
            scripts: ScriptsManifest {
                shared: vec![],
                server: vec![],
                client: vec!["client/palette.lua".to_owned()],
            },
            nui: NuiManifest::default(),
            stream: Default::default(),
            exports: ExportsManifest::default(),
            imports: ImportsManifest::default(),
            ..ResourceManifest::default()
        },
        files,
        resolved_imports: BTreeMap::new(),
        compiled: None,
    };

    let host = InMemoryHostApi::new();
    let mut rt = LuaScriptRuntime::new(ScriptSide::Client, LuaSandboxConfig::default());
    rt.load_resource(&bundle, &host)
        .expect("palette.lua loads cleanly in Lua 5.4 sandbox");

    let commands = host.commands();
    assert!(commands.iter().any(|c| c.name == "palette"));
    assert!(
        !commands.iter().any(|c| c.name == "+am_command_palette"),
        "palette.lua must not register duplicate +am_command_palette hold command"
    );
    let binds = host.key_mappings();
    assert!(
        binds.is_empty(),
        "palette.lua must not duplicate core F3 RegisterKeyMapping: {binds:?}"
    );

    // Firing `cta:resource_stopped` emits `am:palette:resource_stopped` cleanup event.
    let _ = host.drain_outbound_events();
    rt.dispatch_event(
        &ScriptEvent {
            name: "cta:resource_stopped".to_owned(),
            source: None,
            args: vec![ScriptValue::Str("americasm-garage".to_owned())],
        },
        &host,
    )
    .expect("resource_stopped handler runs cleanly");
    let events = host.drain_outbound_events();
    assert!(events.iter().any(|ev| matches!(
        ev,
        americasm_scripting::OutboundEvent::Local { name, .. }
            if name == "am:palette:resource_stopped"
    )));
}

#[test]
fn f01_monotonic_generation_survives_stop_then_start_without_reusing_gen() {
    let mut catalog = CommandCatalog::new();
    let g1 = catalog.begin_resource_start("americasm-jobs");
    assert_eq!(g1, 1);
    catalog
        .register_command(sample_entry("americasm-jobs", "duty", g1))
        .unwrap();

    let perms = PermissionSnapshot::player();
    let mut palette = CommandPaletteState::new();
    palette.open();
    palette.set_query("/duty");
    let stale_req = palette
        .build_execution_request(&catalog, &perms)
        .expect("gen 1 request");

    // Stop resource -> late gen 1 registration MUST fail; execution MUST fail.
    catalog.on_resource_stop("americasm-jobs");
    assert!(
        catalog
            .register_command(sample_entry("americasm-jobs", "ghost", g1))
            .is_err()
    );
    assert!(matches!(
        ServerCommandAuthorizer::new(&catalog).authorize_and_validate(&stale_req, &perms),
        Err(ExecutionError::CommandNotFound(_))
    ));

    // Start resource again -> generation MUST be 2 (never 1!), so gen 1 request is STILL fenced!
    let g2 = catalog.begin_resource_start("americasm-jobs");
    assert_eq!(g2, 2);
    catalog
        .register_command(sample_entry("americasm-jobs", "duty", g2))
        .unwrap();
    assert!(matches!(
        ServerCommandAuthorizer::new(&catalog).authorize_and_validate(&stale_req, &perms),
        Err(ExecutionError::StaleResourceGeneration {
            expected: 2,
            got: 1,
            ..
        })
    ));
}

#[test]
fn f01_explicit_revoked_slash_command_never_falls_back_to_unrelated_fuzzy_match() {
    let mut catalog = CommandCatalog::new();
    let g = catalog.begin_resource_start("americasm-core");
    catalog.register_command(sample_tp_command(g)).unwrap();
    catalog
        .register_command(
            CommandEntry::new("americasm-core", "help", g)
                .with_description("Show tp and navigation help"),
        )
        .unwrap();

    let player = PermissionSnapshot::player();
    let mut palette = CommandPaletteState::new();
    palette.open();
    palette.set_query("/tp 12 goto");
    let res = palette.build_execution_request(&catalog, &player);
    assert!(
        matches!(res, Err(ExecutionError::PermissionDenied(_))),
        "explicit /tp must fail closed with PermissionDenied, never execute /help: got {res:?}"
    );
}

#[test]
fn f01_prefs_json_preserves_brackets_and_rejects_oversized_file() {
    let mut prefs = PalettePrefs::default();
    prefs.record_recent("americasm-chat", "note", "/note [alpha] [beta]", 42);
    prefs.record_recent("americasm-chat", "say", "/say hello", 43);
    let restored = PalettePrefs::from_json(&prefs.to_json());
    assert_eq!(restored.recent().len(), 2);
    assert_eq!(restored.recent()[1].raw_line, "/note [alpha] [beta]");

    // Oversized preferences file (> MAX_PREFS_FILE_BYTES) is safely ignored.
    let base = std::env::temp_dir().join(format!(
        "americasm_f01_oversized_{}",
        std::process::id()
    ));
    let mp_dir = base.join("data-mp");
    let _ = std::fs::create_dir_all(&mp_dir);
    let oversized_path = mp_dir.join(americasm::command_palette::PALETTE_PREFS_FILENAME);
    let junk = " ".repeat((americasm::command_palette::MAX_PREFS_FILE_BYTES as usize) + 1024);
    std::fs::write(&oversized_path, junk).unwrap();
    let loaded = PalettePrefs::load_from_dir(&mp_dir);
    assert!(loaded.favorites().is_empty() && loaded.recent().is_empty());
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn f01_live_overlay_input_opens_on_f3_and_ctrl_k_without_f2_conflict() {
    use americasm::overlay_input::{
        InputTracker, NuiInputGate, VK_CONTROL, VK_ESCAPE, VK_F3, WM_KEYDOWN, WM_KEYUP,
        process_window_message_with_nui,
    };
    use americasm::overlay_ui::{InWorldHudSnapshot, OverlayCanvas, StandaloneOverlayUi};
    use std::time::Instant;

    let mut ui = StandaloneOverlayUi::new("");
    ui.enter_world();
    let mut tracker = InputTracker::default();
    let now = Instant::now();
    let gate = NuiInputGate::default();

    // F2 (0x71) belongs to americasm-freeroam-template -> must NOT open or consume the palette.
    let res_f2 = process_window_message_with_nui(
        &mut ui,
        &mut tracker,
        gate,
        WM_KEYDOWN,
        0x71,
        0,
        None,
        (1280, 720),
        now,
        || None,
    );
    assert!(!res_f2.consumed, "F2 must remain free for freeroam menu");
    assert!(!ui.palette_state.is_open());

    // F3 opens the Command Palette and captures input.
    let res_f3 = process_window_message_with_nui(
        &mut ui,
        &mut tracker,
        gate,
        WM_KEYDOWN,
        VK_F3 as usize,
        0,
        None,
        (1280, 720),
        now,
        || None,
    );
    assert!(res_f3.consumed);
    assert!(ui.palette_state.is_open());
    assert!(ui.captures_input());

    // Live StandaloneOverlayUi renders the open palette onto the canvas.
    let mut canvas = OverlayCanvas::new(1280, 720);
    let hud = InWorldHudSnapshot::default();
    assert!(ui.render_if_dirty(&mut canvas, &hud, false));
    assert!(ui.palette_view.panel_rect().is_some());

    // Escape closes the palette cleanly.
    let res_esc = process_window_message_with_nui(
        &mut ui,
        &mut tracker,
        gate,
        WM_KEYDOWN,
        VK_ESCAPE as usize,
        0,
        None,
        (1280, 720),
        now,
        || None,
    );
    assert!(res_esc.consumed);
    assert!(!ui.palette_state.is_open());

    // Ctrl+K chord also opens the palette.
    let _ = process_window_message_with_nui(
        &mut ui,
        &mut tracker,
        gate,
        WM_KEYDOWN,
        VK_CONTROL as usize,
        0,
        None,
        (1280, 720),
        now,
        || None,
    );
    let res_k = process_window_message_with_nui(
        &mut ui,
        &mut tracker,
        gate,
        WM_KEYDOWN,
        PaletteHotkeyConfig::VK_K as usize,
        0,
        None,
        (1280, 720),
        now,
        || None,
    );
    let _ = process_window_message_with_nui(
        &mut ui,
        &mut tracker,
        gate,
        WM_KEYUP,
        VK_CONTROL as usize,
        0,
        None,
        (1280, 720),
        now,
        || None,
    );
    assert!(res_k.consumed);
    assert!(ui.palette_state.is_open());
}

#[test]
fn f01_highlighted_action_fails_closed_after_revocation_or_restart_and_preserves_resource_id() {
    use americasm::overlay_input::{
        InputTracker, NuiInputGate, VK_DOWN, VK_F3, VK_RETURN, WM_CHAR, WM_KEYDOWN,
        process_window_message_with_nui,
    };
    use americasm::overlay_ui::{OverlayCommand, StandaloneOverlayUi};
    use std::time::Instant;

    let mut ui = StandaloneOverlayUi::new("");
    ui.enter_world();
    ui.command_permissions = PermissionSnapshot::admin();

    let g_garage = ui.command_catalog.begin_resource_start("americasm-garage");
    ui.command_catalog
        .register_command(
            CommandEntry::new("americasm-garage", "spawn", g_garage)
                .with_scope(CommandScope::Server)
                .with_description("Spawn stored garage vehicle"),
        )
        .unwrap();

    let g_admin = ui.command_catalog.begin_resource_start("americasm-admin");
    ui.command_catalog
        .register_command(
            CommandEntry::new("americasm-admin", "spawn", g_admin)
                .with_scope(CommandScope::Server)
                .with_restricted(true)
                .with_description("Admin vehicle spawner"),
        )
        .unwrap();

    let mut tracker = InputTracker::default();
    let gate = NuiInputGate::default();
    let now = Instant::now();

    // Open palette via F3 and type "@americasm-admin" to focus admin:spawn.
    let _ = process_window_message_with_nui(
        &mut ui,
        &mut tracker,
        gate,
        WM_KEYDOWN,
        VK_F3 as usize,
        0,
        None,
        (1280, 720),
        now,
        || None,
    );
    for ch in "@americasm-admin".chars() {
        let _ = process_window_message_with_nui(
            &mut ui,
            &mut tracker,
            gate,
            WM_CHAR,
            ch as usize,
            0,
            None,
            (1280, 720),
            now,
            || None,
        );
    }
    // Highlight row explicitly via Down arrow (pins `(americasm-admin, spawn, gen 1)`).
    let _ = process_window_message_with_nui(
        &mut ui,
        &mut tracker,
        gate,
        WM_KEYDOWN,
        VK_DOWN as usize,
        0,
        None,
        (1280, 720),
        now,
        || None,
    );
    assert!(ui.palette_state.pinned_selection().is_some());

    // Revoke admin permission while highlighted -> pressing Enter MUST do nothing.
    ui.command_permissions = PermissionSnapshot::player();
    let res_revoked = process_window_message_with_nui(
        &mut ui,
        &mut tracker,
        gate,
        WM_KEYDOWN,
        VK_RETURN as usize,
        0,
        None,
        (1280, 720),
        now,
        || None,
    );
    assert!(res_revoked.consumed);
    assert!(
        res_revoked.command.is_none(),
        "revoked highlighted action must not execute"
    );
    assert!(ui.palette_state.is_open());
    assert!(ui.palette_state.last_error().is_some());

    // Restore admin permission, then restart americasm-admin -> stale gen 1 selection MUST do nothing.
    ui.command_permissions = PermissionSnapshot::admin();
    let g_admin_2 = ui.command_catalog.on_resource_restart("americasm-admin");
    ui.command_catalog
        .register_command(
            CommandEntry::new("americasm-admin", "spawn", g_admin_2)
                .with_scope(CommandScope::Server)
                .with_restricted(true)
                .with_description("Admin vehicle spawner"),
        )
        .unwrap();
    let res_stale = process_window_message_with_nui(
        &mut ui,
        &mut tracker,
        gate,
        WM_KEYDOWN,
        VK_RETURN as usize,
        0,
        None,
        (1280, 720),
        now,
        || None,
    );
    assert!(
        res_stale.command.is_none(),
        "restarted resource stale selection must not execute"
    );
    assert!(ui.palette_state.is_open());
    assert!(
        ui.palette_state
            .last_error()
            .is_some_and(|e| e.contains("restarted")),
        "expected stale generation error, got {:?}",
        ui.palette_state.last_error()
    );

    // Re-select fresh gen 2 entry via Down arrow -> executes ONCE with preserved resource identity.
    let _ = process_window_message_with_nui(
        &mut ui,
        &mut tracker,
        gate,
        WM_KEYDOWN,
        VK_DOWN as usize,
        0,
        None,
        (1280, 720),
        now,
        || None,
    );
    let res_ok = process_window_message_with_nui(
        &mut ui,
        &mut tracker,
        gate,
        WM_KEYDOWN,
        VK_RETURN as usize,
        0,
        None,
        (1280, 720),
        now,
        || None,
    );
    assert_eq!(
        res_ok.command,
        Some(OverlayCommand::SendChat(
            "/americasm-admin:spawn".to_owned()
        ))
    );
    assert!(!ui.palette_state.is_open());
    assert_eq!(ui.pending_palette_requests.len(), 1);
    assert_eq!(ui.pending_palette_requests[0].resource, "americasm-admin");
    assert_eq!(ui.pending_palette_requests[0].generation, g_admin_2);
}

#[test]
fn qa_p1_1_live_client_resource_commands_metadata_generation_and_palette_prefs_persist() {
    use americasm::client_resources::ClientResourceManager;
    use americasm::command_palette::PalettePrefs;
    use americasm::overlay_d3d12;
    use americasm::overlay_ui::StandaloneOverlayUi;
    use americasm_resources::ResourceBundle;

    let tmp = std::env::temp_dir().join(format!("americasm_qa_p1_1_prefs_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let res_dir = tmp.join("qa-garage");
    std::fs::create_dir_all(res_dir.join("client")).unwrap();
    std::fs::write(
        res_dir.join("resource.toml"),
        r#"[resource]
api_version = 2
name = "qa-garage"
version = "1.0.0"

[scripts]
client = ["client/main.lua"]
"#,
    )
    .unwrap();
    std::fs::write(
        res_dir.join("client/main.lua"),
        r#"
RegisterCommand("qa_garage_park", function() end, false)
TriggerEvent("am:palette:register_meta", {
    resource = "qa-garage",
    command = "qa_garage_park",
    category = "Vehicles",
    description = "Store current vehicle in garage",
    usage = "/qa_garage_park",
    aliases = { "qapark" },
})
"#,
    )
    .unwrap();

    // 1. Live client Lua resource RegisterCommand + RegisterCommandMetadata -> live CommandCatalog.
    let bundle = ResourceBundle::load_from_dir(&res_dir).expect("load qa-garage bundle");
    let mut mgr = ClientResourceManager::new();
    mgr.load_verified_bundle(bundle)
        .expect("start qa-garage bundle");

    let entry = overlay_d3d12::palette_command_entry("qa-garage", "qa_garage_park")
        .expect("live client resource command must sync into overlay_d3d12 command_catalog");
    assert_eq!(entry.description, "Store current vehicle in garage");
    assert_eq!(entry.category, "Vehicles");
    assert!(entry.aliases.iter().any(|a| a == "qapark"));

    mgr.unload_resource("qa-garage");
    assert!(
        overlay_d3d12::palette_command_entry("qa-garage", "qa_garage_park").is_none(),
        "unloading resource must remove its commands from live command_catalog"
    );

    // 2. PalettePrefs persists favorites/recents to <data-mp>\command_palette.json via configure_ui_storage_dir.
    let mp_dir = tmp.join("data-mp");
    std::fs::create_dir_all(&mp_dir).unwrap();

    let mut ui = StandaloneOverlayUi::new("");
    ui.configure_ui_storage_dir(&mp_dir);
    assert!(ui.palette_state.prefs.toggle_favorite("core", "photo"));
    ui.palette_state
        .prefs
        .record_recent("core", "photo", "/photo", 1_700_000_001);
    ui.save_palette_prefs();

    let reloaded = PalettePrefs::load_from_dir(&mp_dir);
    assert!(reloaded.is_favorite("core", "photo"));
    assert_eq!(reloaded.recent_rank("core", "photo"), Some(0));

    let mut ui2 = StandaloneOverlayUi::new("");
    ui2.configure_ui_storage_dir(&mp_dir);
    assert!(ui2.palette_state.prefs.is_favorite("core", "photo"));
    let _ = std::fs::remove_dir_all(&tmp);
}
