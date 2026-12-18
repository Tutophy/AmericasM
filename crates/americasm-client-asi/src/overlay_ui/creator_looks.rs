use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LookAction {
    Undo,
    Redo,
    Paste,
    Body,
    Clothes,
    Hair,
    Toggle,
    Copy,
    SaveOne,
    SaveTwo,
    SaveThree,
    LoadOne,
    LoadTwo,
    LoadThree,
}

// Resolve item hashes against the local catalogue. Preserve AM1 when no part is overridden.
fn encode(d: CreatorAppearanceDraft) -> String {
    let mut fields = vec![
        "AM1".to_owned(),
        d.ped_model.to_string(),
        d.hair_style.to_string(),
        d.hair_color.to_string(),
        d.beard_style.to_string(),
        d.top_texture.to_string(),
        d.top_drawable.to_string(),
        d.pants_drawable.to_string(),
        d.shoes_drawable.to_string(),
        d.accessories_drawable.to_string(),
        d.hat.to_string(),
        d.glasses.to_string(),
        d.undershirt.to_string(),
        d.outfit.to_string(),
    ];
    for value in [
        d.body_chest,
        d.body_belly,
        d.body_muscle,
        d.body_hip,
        d.body_shoulder,
    ] {
        fields.push(value.map_or_else(String::new, |v| v.to_string()));
    }
    let parts = crate::metaped_wardrobe::part_settings(&d.body_controls);
    if !parts.is_empty() {
        fields[0] = "AM2".to_owned();
        fields.push(americasm_proto::AppearanceSetting::list_to_text(&parts));
    }
    fields.join("|")
}

fn decode(code: &str) -> Option<CreatorAppearanceDraft> {
    let code = code.trim();
    if code.len() >= crate::overlay_input::MAX_CLIPBOARD_PASTE_LEN {
        return None;
    }
    let mut parts = code.split('|');
    let extended = match parts.next()? {
        "AM1" => false,
        "AM2" => true,
        _ => return None,
    };
    let mut draft = CreatorAppearanceDraft {
        ped_model: parts.next()?.parse().ok()?,
        hair_style: parts.next()?.parse().ok()?,
        hair_color: parts.next()?.parse().ok()?,
        beard_style: parts.next()?.parse().ok()?,
        top_texture: parts.next()?.parse().ok()?,
        top_drawable: parts.next()?.parse().ok()?,
        pants_drawable: parts.next()?.parse().ok()?,
        shoes_drawable: parts.next()?.parse().ok()?,
        accessories_drawable: parts.next()?.parse().ok()?,
        hat: parts.next()?.parse().ok()?,
        glasses: parts.next()?.parse().ok()?,
        undershirt: parts.next()?.parse().ok()?,
        outfit: parts.next()?.parse().ok()?,
        ..Default::default()
    };
    if is_creator_body(draft.ped_model) && draft.outfit != 0 {
        return None;
    }
    for field in [
        &mut draft.body_chest,
        &mut draft.body_belly,
        &mut draft.body_muscle,
        &mut draft.body_hip,
        &mut draft.body_shoulder,
    ] {
        let part = parts.next()?;
        if !part.is_empty() {
            let value = part.parse::<f32>().ok()?;
            if !(-0.5..=1.5).contains(&value) {
                return None;
            }
            *field = Some(value);
        }
    }
    if extended {
        let settings = americasm_proto::AppearanceSetting::list_from_text(parts.next()?)?;
        draft.body_controls = crate::metaped_wardrobe::body_parts(draft.ped_model, &settings);
        if settings.is_empty() || draft.body_controls.iter().flatten().count() != settings.len() {
            return None;
        }
    }
    parts.next().is_none().then_some(draft)
}

#[derive(Default)]
pub(super) struct LookBook {
    pub(super) open: bool,
    pub(super) status: &'static str,
    pub(super) directory: Option<std::path::PathBuf>,
    undo: Vec<CreatorAppearanceDraft>,
    redo: Vec<CreatorAppearanceDraft>,
}

impl LookBook {
    pub(super) fn reset_history(&mut self) {
        self.open = false;
        self.status = "";
        self.undo.clear();
        self.redo.clear();
    }

    fn path(&self, slot: u8) -> std::io::Result<std::path::PathBuf> {
        let dir = self
            .directory
            .as_ref()
            .ok_or_else(|| std::io::Error::other("No data-mp"))?;
        crate::sp_isolation::guard_mp_write_path_io(&dir.join(format!("creator-look-{slot}.txt")))
    }

    fn save(&self, slot: u8, code: &str) -> std::io::Result<()> {
        let path = self.path(slot)?;
        let tmp = crate::sp_isolation::guard_mp_write_path_io(&path.with_extension("tmp"))?;
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        std::fs::write(&tmp, code)?;
        std::fs::rename(tmp, path)
    }

    fn load(&self, slot: u8) -> std::io::Result<String> {
        use std::io::Read;
        let mut code = String::new();
        std::fs::File::open(self.path(slot)?)?
            .take(crate::overlay_input::MAX_CLIPBOARD_PASTE_LEN as u64)
            .read_to_string(&mut code)?;
        Ok(code)
    }
}

impl StandaloneOverlayUi {
    pub(super) fn record_look_change(&mut self, before: CreatorAppearanceDraft) {
        if self.creator_open && before != self.creator_appearance {
            if self.look_book.undo.len() == 32 {
                self.look_book.undo.remove(0);
            }
            self.look_book.undo.push(before);
            self.look_book.redo.clear();
        }
    }

    fn allowed_look(&self, model: u64) -> bool {
        is_creator_body(model)
            || (self.creator_game_characters
                && ped_model_info(model)
                    .is_some_and(|p| !self.creator_locked_groups.contains(&p.group)))
    }

    fn preview_look(&mut self, draft: CreatorAppearanceDraft) -> Option<OverlayCommand> {
        if draft.ped_model != self.creator_appearance.ped_model {
            self.set_creator_model(draft.ped_model);
        }
        self.creator_appearance = draft;
        self.creator_error = None;
        self.look_book.status = "Look applied";
        Some(OverlayCommand::PreviewCharacterAppearance(draft))
    }

    fn import_look(&mut self, code: &str, action: LookAction) -> Option<OverlayCommand> {
        self.look_book.status = "Invalid look code";
        let code = code.trim();
        let source = decode(code)?;
        if !self.allowed_look(source.ped_model) {
            self.look_book.status = "Character unavailable on this server";
            return None;
        }
        let before = self.creator_appearance;
        if action != LookAction::Paste && source.ped_model != before.ped_model {
            self.look_book.status = "Copy parts between matching models";
            return None;
        }
        // Reject out-of-range catalogue indices instead of silently clamping them.
        self.creator_appearance = source;
        self.sync_creator_wardrobe_hashes();
        let resolved = std::mem::replace(&mut self.creator_appearance, before);
        if encode(resolved) != code {
            return None;
        }
        let mut next = before;
        match action {
            LookAction::Hair => {
                next.hair_style = source.hair_style;
                next.hair_color = source.hair_color;
                next.beard_style = source.beard_style;
                next.top_texture = source.top_texture;
            }
            LookAction::Body => {
                next.body_chest = source.body_chest;
                next.body_belly = source.body_belly;
                next.body_muscle = source.body_muscle;
                next.body_hip = source.body_hip;
                next.body_shoulder = source.body_shoulder;
                next.body_controls = source.body_controls;
            }
            LookAction::Clothes => {
                next.top_drawable = source.top_drawable;
                next.pants_drawable = source.pants_drawable;
                next.shoes_drawable = source.shoes_drawable;
                next.accessories_drawable = source.accessories_drawable;
                next.hat = source.hat;
                next.glasses = source.glasses;
                next.undershirt = source.undershirt;
                next.outfit = source.outfit;
            }
            LookAction::Paste => next = resolved,
            _ => return None,
        }
        self.creator_appearance = next;
        self.sync_creator_wardrobe_hashes();
        let draft = std::mem::replace(&mut self.creator_appearance, before);
        let command = self.preview_look(draft);
        self.record_look_change(before);
        command
    }

    pub(super) fn handle_look(&mut self, action: LookAction) -> Option<OverlayCommand> {
        use LookAction::*;
        let current = self.creator_appearance;
        match action {
            Toggle => {
                self.creator_browse_open = false;
                self.creator_browse_focused = false;
                self.look_book.open = !self.look_book.open;
                self.look_book.status = "";
            }
            Undo | Redo => {
                let undo = action == Undo;
                self.look_book.status = if undo {
                    "Nothing to undo"
                } else {
                    "Nothing to redo"
                };
                let draft = if undo {
                    self.look_book.undo.last()
                } else {
                    self.look_book.redo.last()
                }
                .copied()?;
                if !self.allowed_look(draft.ped_model) {
                    self.look_book.status = "Character unavailable on this server";
                    return None;
                }
                if undo {
                    self.look_book.undo.pop();
                    self.look_book.redo.push(current);
                } else {
                    self.look_book.redo.pop();
                    self.look_book.undo.push(current);
                }
                return self.preview_look(draft);
            }
            Copy => {
                self.look_book.status =
                    if crate::overlay_input::write_clipboard_text(&encode(current)) {
                        "Look code copied"
                    } else {
                        "Clipboard unavailable"
                    };
            }
            Paste | Hair | Body | Clothes => {
                self.look_book.status = "Copy a look code first";
                return self.import_look(&crate::overlay_input::read_clipboard_text()?, action);
            }
            SaveOne | SaveTwo | SaveThree => {
                let slot = action as u8 - SaveOne as u8 + 1;
                self.look_book.status = if self.look_book.save(slot, &encode(current)).is_ok() {
                    "Look saved on this computer"
                } else {
                    "Could not save this look"
                };
            }
            LoadOne | LoadTwo | LoadThree => {
                let slot = action as u8 - LoadOne as u8 + 1;
                self.look_book.status = "Slot empty or unreadable";
                return self.import_look(&self.look_book.load(slot).ok()?, Paste);
            }
        }
        None
    }
}

impl StandaloneOverlayUi {
    pub(super) fn draw_look_book(&mut self, canvas: &mut OverlayCanvas, x: i32, y: i32, w: i32) {
        use LookAction::*;
        let font = OverlayFont::Outfit;
        canvas.draw_text_styled(x, y, "Looks", font, 20, 600, COL_TEXT_PRIMARY);
        self.ghost_button(
            canvas,
            HitRect::new(x + w - 76, y, 76, 28),
            "Back",
            HitAction::CreatorLook(Toggle),
        );
        let half = (w - 8) / 2;
        let mut row = |top, left, right| {
            for (offset, (label, action)) in [(0, left), (half + 8, right)] {
                self.ghost_button(
                    canvas,
                    HitRect::new(x + offset, y + top, half, 32),
                    label,
                    HitAction::CreatorLook(action),
                );
            }
        };
        row(44, ("Undo", Undo), ("Redo", Redo));
        row(96, ("Save 1", SaveOne), ("Load 1", LoadOne));
        row(136, ("Save 2", SaveTwo), ("Load 2", LoadTwo));
        row(176, ("Save 3", SaveThree), ("Load 3", LoadThree));
        row(228, ("Copy code", Copy), ("Paste look", Paste));
        row(268, ("Paste hair", Hair), ("Paste clothes", Clothes));
        self.ghost_button(
            canvas,
            HitRect::new(x, y + 308, w, 32),
            "Paste body",
            HitAction::CreatorLook(Body),
        );
        canvas.draw_text_clipped(
            x,
            y + 360,
            w,
            self.look_book.status,
            font,
            14,
            500,
            COL_TEXT_PRIMARY,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn click(ui: &mut StandaloneOverlayUi, action: HitAction) -> Option<OverlayCommand> {
        ui.hit_rects.clear();
        ui.hit_rects.push((HitRect::new(0, 0, 20, 20), action));
        ui.on_left_click(5, 5, Instant::now())
    }

    #[test]
    fn creator_look_panel_does_not_edit_or_submit_the_hidden_name() {
        let mut ui = StandaloneOverlayUi::new("");
        ui.screen = OverlayScreen::InWorld;
        ui.open_character_creator("Robin");
        ui.handle_look(LookAction::Toggle);
        ui.on_select_all();
        ui.on_paste("Sample");
        ui.on_backspace();
        assert_eq!(ui.creator_name, "Robin");
        assert!(ui.on_enter().is_none());
        ui.on_escape();
        assert!(!ui.look_book.open);
        assert!(ui.creator_open);
    }

    #[test]
    fn creator_look_slots_survive_reopening_and_isolate_overwrites() {
        let dir = std::env::temp_dir()
            .join(format!("creator-looks-{}", std::process::id()))
            .join("data-mp");
        let mut ui = StandaloneOverlayUi::new("");
        ui.configure_ui_storage_dir(&dir);
        ui.open_character_creator("Alex");
        ui.apply_default_starter_outfit();
        let first = ui.creator_appearance;
        ui.handle_look(LookAction::SaveOne);
        ui.handle_look(LookAction::SaveTwo);
        ui.step_creator_field(CreatorField::BodyBelly, 1);
        let second = ui.creator_appearance;
        ui.handle_look(LookAction::SaveTwo);
        let mut reopened = StandaloneOverlayUi::new("");
        reopened.configure_ui_storage_dir(&dir);
        reopened.open_character_creator("Robin");
        assert!(reopened.handle_look(LookAction::LoadTwo).is_some());
        assert_eq!(reopened.creator_appearance, second);
        assert!(reopened.handle_look(LookAction::LoadOne).is_some());
        assert_eq!(reopened.creator_appearance, first);
        for slot in 1..=2 {
            std::fs::remove_file(reopened.look_book.path(slot).unwrap()).unwrap();
        }
    }

    #[test]
    fn creator_body_settings_survive_copy_without_changing_old_codes() {
        let mut ui = StandaloneOverlayUi::new("");
        ui.open_character_creator("Robin");
        let original = encode(ui.creator_appearance);
        assert!(original.starts_with("AM1|"));
        let code = format!("{}|2:0,6:-300,9:1400", original.replacen("AM1", "AM2", 1));
        assert!(ui.import_look(&code, LookAction::Clothes).is_some());
        assert_eq!(encode(ui.creator_appearance), original);
        assert!(ui.import_look(&code, LookAction::Body).is_some());
        assert_eq!(encode(ui.creator_appearance), code);
        for invalid in [",9:100", ",10:0", ",256:1", ",1:1501"] {
            assert!(ui.import_look(&format!("{code}{invalid}"), LookAction::Paste).is_none());
            assert_eq!(encode(ui.creator_appearance), code);
        }
        assert!(ui.import_look(&original, LookAction::Paste).is_some());
        assert_eq!(encode(ui.creator_appearance), original);
    }

    #[test]
    fn creator_look_accepts_code_with_trailing_newline() {
        let mut ui = StandaloneOverlayUi::new("");
        ui.open_character_creator("Robin");
        ui.apply_default_starter_outfit();
        ui.creator_appearance.body_belly = Some(0.25);
        ui.sync_creator_wardrobe_hashes();
        let with_newline = format!("{}\n", encode(ui.creator_appearance));
        let mut other = StandaloneOverlayUi::new("");
        other.open_character_creator("Alex");
        assert!(other.import_look(&with_newline, LookAction::Paste).is_some());
        assert_eq!(other.creator_appearance, ui.creator_appearance);
        assert!(decode(&with_newline).is_some());
    }

    #[test]
    fn creator_look_round_trip_and_copy_only_the_requested_parts() {
        let mut ui = StandaloneOverlayUi::new("");
        ui.open_character_creator("Robin");
        ui.apply_default_starter_outfit();
        ui.creator_appearance.body_chest = Some(-0.25);
        ui.creator_appearance.body_hip = Some(1.5);
        ui.creator_appearance.hair_style = 1;
        ui.sync_creator_wardrobe_hashes();
        let saved = ui.creator_appearance;
        let code = encode(saved);
        assert!(!code.contains("Robin"));
        assert!(code.len() < crate::overlay_input::MAX_CLIPBOARD_PASTE_LEN);
        let mut other = StandaloneOverlayUi::new("");
        other.open_character_creator("Alex");
        let before = other.creator_appearance;
        assert!(other.import_look(&code, LookAction::Clothes).is_some());
        assert_eq!(other.creator_appearance.top_item_hash, saved.top_item_hash);
        assert_eq!(other.creator_appearance.hair_style, before.hair_style);
        assert_eq!(other.creator_appearance.body_chest, None);
        other.import_look(&code, LookAction::Body);
        assert_eq!(other.creator_appearance.body_chest, Some(-0.25));
        other.import_look(&code, LookAction::Hair);
        assert_eq!(other.creator_appearance, saved);
        other.creator_appearance = before;
        other.import_look(&code, LookAction::Paste);
        assert_eq!(other.creator_appearance, saved);
        assert_eq!(other.creator_name, "Alex");
    }

    #[test]
    fn creator_look_rejects_bad_codes_and_restricted_models_without_partial_edits() {
        let mut ui = StandaloneOverlayUi::new("");
        ui.open_character_creator("Alex");
        let start = ui.creator_appearance;
        let mut draft = start;
        draft.body_hip = Some(f32::NAN);
        let invalid = encode(draft);
        draft.body_hip = Some(1.51);
        let too_large = encode(draft);
        draft.body_hip = None;
        draft.top_drawable = u16::MAX;
        let bad_item = encode(draft);
        draft = start;
        draft.ped_model = PED_MODELS
            .iter()
            .find(|p| p.group == PedGroup::Police)
            .unwrap()
            .key;
        ui.set_creator_character_rules(true, vec![PedGroup::Police]);
        for code in [
            invalid,
            too_large,
            bad_item,
            encode(draft),
            encode(start) + "|extra",
            "X".repeat(300),
        ] {
            assert!(ui.import_look(&code, LookAction::Paste).is_none());
            assert_eq!(ui.creator_appearance, start);
        }
    }

    #[test]
    fn creator_look_undo_redo_and_branch_preserve_identity() {
        let mut ui = StandaloneOverlayUi::new("");
        ui.open_character_creator("Robin");
        let start = ui.creator_appearance;
        click(
            &mut ui,
            HitAction::CreatorAdjust(CreatorField::BodyChest, 1),
        );
        let edited = ui.creator_appearance;
        assert_ne!(edited, start);
        assert!(matches!(
            click(&mut ui, HitAction::CreatorLook(LookAction::Undo)),
            Some(OverlayCommand::PreviewCharacterAppearance(draft)) if draft == start
        ));
        click(&mut ui, HitAction::CreatorLook(LookAction::Redo));
        assert_eq!(ui.creator_appearance, edited);
        click(&mut ui, HitAction::CreatorLook(LookAction::Undo));
        click(
            &mut ui,
            HitAction::CreatorAdjust(CreatorField::BodyBelly, 1),
        );
        assert!(click(&mut ui, HitAction::CreatorLook(LookAction::Redo)).is_none());
        assert_ne!(ui.creator_appearance, edited);
        assert_eq!(ui.creator_name, "Robin");
    }
}
