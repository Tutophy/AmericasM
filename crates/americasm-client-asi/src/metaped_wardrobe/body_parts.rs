//! Character settings use stable indices. Only known controls can reach the game.
use super::{
    BODY_SLIDER_MAX, BODY_SLIDER_MIN, CTRL_BACK_MUSCLE, CTRL_BELLY_MUSCLE, CTRL_BICEPS,
    CTRL_CHEST_MUSCLE, CTRL_HIP_FAT_LESS, CTRL_HIP_FAT_MORE, CTRL_HIP_WIDTH, CTRL_SHOULDER_MUSCLE,
    CTRL_THIGH_MUSCLE, clamp_body_slider, is_player_base_model,
};
use americasm_proto::AppearanceSetting;

pub type BodyParts = [Option<i16>; 10];

// Settings 0..=4 are upper body, 5..=9 lower body. Keep this order across
// releases. Paired controls require clearing the opposite direction too.
pub(crate) const PARTS: [(&str, u32, Option<u32>); 10] = [
    ("Chest muscle", CTRL_CHEST_MUSCLE, None),
    ("Core", CTRL_BELLY_MUSCLE, None),
    ("Biceps", CTRL_BICEPS, None),
    ("Back", CTRL_BACK_MUSCLE, None),
    ("Shoulders", CTRL_SHOULDER_MUSCLE, None),
    ("Hip size", CTRL_HIP_FAT_MORE, Some(CTRL_HIP_FAT_LESS)),
    ("Hip width", CTRL_HIP_WIDTH, None),
    ("Seat", 0x5A50_2AE2, None),
    ("Thigh size", 0x525A_6395, Some(0x7636_CA63)),
    ("Thigh muscle", CTRL_THIGH_MUSCLE, None),
];

pub(crate) fn body_parts(model: u64, settings: &[AppearanceSetting]) -> BodyParts {
    let mut parts = BodyParts::default();
    if is_player_base_model(model) && AppearanceSetting::list_is_valid(settings) {
        for setting in settings {
            if let Some(part) = parts.get_mut(usize::from(setting.key)) {
                *part = i16::try_from(setting.value).ok();
            }
        }
    }
    parts
}

pub(crate) fn part_settings(parts: &BodyParts) -> Vec<AppearanceSetting> {
    (0u16..)
        .zip(parts)
        .filter_map(|(key, part)| {
            part.map(|value| AppearanceSetting {
                key,
                value: i32::from(value)
                    .clamp(AppearanceSetting::BODY_MIN, AppearanceSetting::BODY_MAX),
            })
        })
        .collect()
}

fn thousandths(v: Option<f32>) -> Option<i16> {
    v.and_then(clamp_body_slider)
        .map(|v| (v * 1000.0).round() as i16)
}

impl crate::overlay_ui::CreatorAppearanceDraft {
    // Older looks store hip and shoulder only in the draft. The three
    // other group controls already travel in legacy texture fields.
    pub(crate) fn body_settings(&self) -> Vec<AppearanceSetting> {
        if !is_player_base_model(self.ped_model) {
            return Vec::new();
        }
        let mut parts = self.body_controls;
        parts[4] = parts[4].or_else(|| thousandths(self.body_shoulder));
        for part in &mut parts[5..=6] {
            *part = part.or_else(|| thousandths(self.body_hip));
        }
        part_settings(&parts)
    }

    pub(crate) fn inherited_body_value(&self, key: usize) -> Option<i16> {
        thousandths(match key {
            0..=3 | 9 => self.body_muscle,
            4 => self.body_shoulder,
            5 | 6 => self.body_hip,
            _ => None,
        })
    }

    pub(crate) fn step_body_part(&mut self, key: usize, delta: i8) {
        if key >= self.body_controls.len() || !is_player_base_model(self.ped_model) {
            return;
        }
        let inherited = self.inherited_body_value(key);
        let value = self.body_controls[key].or(inherited).unwrap_or_default();
        let next = (i32::from(value) + i32::from(delta) * 100)
            .clamp(AppearanceSetting::BODY_MIN, AppearanceSetting::BODY_MAX);
        // Returning to the group setting lets future edits follow it again.
        self.body_controls[key] = (Some(next) != inherited.map(i32::from)).then_some(next as i16);
    }
}

pub(super) fn override_parts(pairs: &mut Vec<(u32, f32)>, parts: &BodyParts) {
    let mut set = |id, value| {
        if let Some(pair) = pairs.iter_mut().find(|p| p.0 == id) {
            pair.1 = value;
        } else {
            pairs.push((id, value));
        }
    };
    for ((_, more, less), part) in PARTS.into_iter().zip(parts) {
        let Some(value) = *part else { continue };
        let value = (f32::from(value) / 1000.0).clamp(BODY_SLIDER_MIN, BODY_SLIDER_MAX);
        if let Some(less) = less {
            set(more, value.max(0.0));
            set(less, (-value).max(0.0));
        } else {
            set(more, value);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::overlay_ui::{CreatorAppearanceDraft, DEFAULT_RP_PED_MODEL};

    #[test]
    fn creator_body_settings_inherit_group_clamp_and_clear_the_opposite_direction() {
        let mut d = CreatorAppearanceDraft {
            ped_model: DEFAULT_RP_PED_MODEL,
            body_muscle: Some(0.1),
            ..Default::default()
        };
        d.step_body_part(2, -1);
        assert_eq!(d.body_controls[2], Some(0));
        d.step_body_part(2, 1);
        assert_eq!(d.body_controls[2], None);
        d.step_body_part(8, i8::MIN);
        assert_eq!(d.body_controls[8], Some(-500));
        let mut pairs = Vec::new();
        override_parts(&mut pairs, &d.body_controls);
        assert_eq!(pairs, [(0x525A_6395, 0.0), (0x7636_CA63, 0.5)]);
        d.step_body_part(8, i8::MAX);
        override_parts(&mut pairs, &d.body_controls);
        assert_eq!(pairs, [(0x525A_6395, 1.5), (0x7636_CA63, 0.0)]);
    }

    #[test]
    fn creator_body_settings_refuse_unknown_models_and_invalid_lists() {
        let settings = [AppearanceSetting { key: 1, value: 500 }];
        assert_eq!(body_parts(0, &settings), BodyParts::default());
        assert_eq!(
            body_parts(DEFAULT_RP_PED_MODEL, &[settings[0], settings[0]]),
            BodyParts::default()
        );
        assert_eq!(body_parts(DEFAULT_RP_PED_MODEL, &settings)[1], Some(500));
    }
}
