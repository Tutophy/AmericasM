//! Clean-room RAGE9 MetaPed wardrobe catalog, non-blocking async streaming/direct-equip queue,
//! body-layer-guarded removal, and pointer-validated body-shape slider application.
//!
//! All engine addresses are supplied dynamically via [`ResolvedMetaPedWardrobe`] (zero hardcoded
//! RVAs). Every pointer dereference is guarded by [`is_plausible_user_ptr`] and
//! [`is_readable_range`] so invalid pointers or despawned peds can never crash the host process.

#![deny(unsafe_op_in_unsafe_fn)]

use std::collections::HashMap;
use std::ptr;

use crate::discovery::{ResolvedMetaPedWardrobe, is_readable_range};

mod body_parts;
pub use body_parts::BodyParts;
pub(crate) use body_parts::{PARTS, body_parts, part_settings};

// ---------------------------------------------------------------------------
// Clean-room RAGE9 hashing primitives (MurmurHash3_x64_128 low 64 & joaat32)
// ---------------------------------------------------------------------------

/// Computes the 64-bit RAGE9 model key (`MurmurHash3_x64_128` low 64 bits, seed 0) of an ASCII
/// model name (lowercased, no NUL terminator).
pub fn murmur3_x64_128_lo(name: &str) -> u64 {
    const C1: u64 = 0x87c3_7b91_1142_53d5;
    const C2: u64 = 0x4cf5_ad43_2745_937f;

    #[inline]
    fn fmix64(mut k: u64) -> u64 {
        k ^= k >> 33;
        k = k.wrapping_mul(0xff51_afd7_ed55_8ccd);
        k ^= k >> 33;
        k = k.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
        k ^ (k >> 33)
    }

    let bytes: Vec<u8> = name.bytes().map(|b| b.to_ascii_lowercase()).collect();
    let len = bytes.len();
    let nblocks = len / 16;

    let mut h1: u64 = 0;
    let mut h2: u64 = 0;

    for i in 0..nblocks {
        let base = i * 16;
        let mut k1 = u64::from_le_bytes(bytes[base..base + 8].try_into().unwrap_or([0; 8]));
        let mut k2 = u64::from_le_bytes(bytes[base + 8..base + 16].try_into().unwrap_or([0; 8]));

        k1 = k1.wrapping_mul(C1).rotate_left(31).wrapping_mul(C2);
        h1 ^= k1;
        h1 = h1
            .rotate_left(27)
            .wrapping_add(h2)
            .wrapping_mul(5)
            .wrapping_add(0x52dc_e729);

        k2 = k2.wrapping_mul(C2).rotate_left(33).wrapping_mul(C1);
        h2 ^= k2;
        h2 = h2
            .rotate_left(31)
            .wrapping_add(h1)
            .wrapping_mul(5)
            .wrapping_add(0x3849_5ab5);
    }

    let tail = &bytes[nblocks * 16..];
    let mut k1: u64 = 0;
    let mut k2: u64 = 0;

    for (idx, &b) in tail.iter().enumerate() {
        if idx >= 8 {
            k2 ^= u64::from(b) << ((idx - 8) * 8);
        } else {
            k1 ^= u64::from(b) << (idx * 8);
        }
    }
    if tail.len() > 8 {
        k2 = k2.wrapping_mul(C2).rotate_left(33).wrapping_mul(C1);
        h2 ^= k2;
    }
    if !tail.is_empty() {
        k1 = k1.wrapping_mul(C1).rotate_left(31).wrapping_mul(C2);
        h1 ^= k1;
    }

    h1 ^= len as u64;
    h2 ^= len as u64;
    h1 = h1.wrapping_add(h2);
    h2 = h2.wrapping_add(h1);
    h1 = fmix64(h1);
    h2 = fmix64(h2);
    h1.wrapping_add(h2)
}

/// Computes the lowercase 32-bit Jenkins One-At-A-Time (`joaat`) hash used by MetaPed categories
/// and wardrobe identifiers.
pub fn joaat(s: &str) -> u32 {
    let mut h: u32 = 0;
    for b in s.bytes() {
        h = h.wrapping_add(u32::from(b.to_ascii_lowercase()));
        h = h.wrapping_add(h.wrapping_shl(10));
        h ^= h >> 6;
    }
    h = h.wrapping_add(h.wrapping_shl(3));
    h ^= h >> 11;
    h.wrapping_add(h.wrapping_shl(15))
}

// ---------------------------------------------------------------------------
// Curated Clean-Room MetaPed Base Models (10) & Wardrobe Catalog (141 items)
// ---------------------------------------------------------------------------

/// Gender classification for MetaPed models and wardrobe items.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum WardrobeGender {
    Male,
    Female,
    Any,
}

impl WardrobeGender {
    /// Returns `true` if an item with gender `self` can be equipped on a ped of `ped_gender`.
    #[inline]
    pub const fn matches(self, ped_gender: Self) -> bool {
        matches!(
            (self, ped_gender),
            (Self::Any, _)
                | (_, Self::Any)
                | (Self::Male, Self::Male)
                | (Self::Female, Self::Female)
        )
    }

    /// Short display badge for UI labels.
    #[inline]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Male => "Male",
            Self::Female => "Female",
            Self::Any => "Any",
        }
    }
}

/// Customizable MetaPed base ped model entry.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct BaseMetaPedModel {
    pub model_name: &'static str,
    pub display_name: &'static str,
    pub gender: WardrobeGender,
    pub model_key: u64,
}

/// 10 verified customizable Male & Female base MetaPed models (starting with `ag_beu_player01_m_00`
/// and `ag_beu_player02_f_00`, followed by additional MP/story/ambient MetaPed bases).
pub const BASE_METAPED_MODELS: &[BaseMetaPedModel] = &[
    BaseMetaPedModel {
        model_name: "ag_beu_player01_m_00",
        display_name: "MP Male 01 (Customizable)",
        gender: WardrobeGender::Male,
        model_key: 0x682F_7549_0EDA_43FB,
    },
    BaseMetaPedModel {
        model_name: "ag_beu_player02_f_00",
        display_name: "MP Female 02 (Customizable)",
        gender: WardrobeGender::Female,
        model_key: 0xFAAF_CB17_DB44_46FE,
    },
    BaseMetaPedModel {
        model_name: "ag_beu_player03_m_00",
        display_name: "MP Male 03 (Customizable)",
        gender: WardrobeGender::Male,
        model_key: 0x0439_4769_D393_0D70,
    },
    BaseMetaPedModel {
        model_name: "ag_tss_player01_m_00",
        display_name: "TSS Male 01 (Customizable)",
        gender: WardrobeGender::Male,
        model_key: 0x16B3_17AF_C9C8_EF3E,
    },
    BaseMetaPedModel {
        model_name: "ag_tss_player02_f_00",
        display_name: "TSS Female 02 (Customizable)",
        gender: WardrobeGender::Female,
        model_key: 0x7993_ED5C_A897_8529,
    },
    BaseMetaPedModel {
        model_name: "player_story000_00",
        display_name: "Story Protagonist Base",
        // The engine's default look for this base is the female protagonist body; male items
        // clip through it and beards are rejected at build time.
        gender: WardrobeGender::Female,
        model_key: 0x6B13_B6B4_3F95_9856,
    },
    BaseMetaPedModel {
        model_name: "a_m_m_aa_corporate_formal_mixed_high_00",
        display_name: "Corporate Male (MetaPed)",
        gender: WardrobeGender::Male,
        model_key: 0x37E4_6824_DE00_01A9,
    },
    BaseMetaPedModel {
        model_name: "a_m_m_aa_bigshot_beachpop_mixed_high_00",
        display_name: "Beach Casual Male (MetaPed)",
        gender: WardrobeGender::Male,
        model_key: 0x32ED_CFD0_1740_03E8,
    },
    BaseMetaPedModel {
        model_name: "a_f_m_aa_corporate_formal_mixed_high_00",
        display_name: "Corporate Female (MetaPed)",
        gender: WardrobeGender::Female,
        model_key: 0x05FE_32FB_3876_D61D,
    },
    BaseMetaPedModel {
        model_name: "a_f_m_aa_touristhigh_mixed_mixed_high_00",
        display_name: "Casual Female (MetaPed)",
        gender: WardrobeGender::Female,
        model_key: 0x7CA6_31FE_DD1F_9B70,
    },
];

/// Returns the catalog gender for a known `model_key`, defaulting to [`WardrobeGender::Any`].
pub fn model_gender(model_key: u64) -> WardrobeGender {
    BASE_METAPED_MODELS
        .iter()
        .find(|m| m.model_key == model_key)
        .map(|m| m.gender)
        // A game character: its gender from the character catalog.
        .or_else(|| {
            americasm_proto::ped_catalog::ped_model_info(model_key).map(|info| {
                if info.female {
                    WardrobeGender::Female
                } else {
                    WardrobeGender::Male
                }
            })
        })
        .unwrap_or(WardrobeGender::Any)
}

/// Wardrobe slot category in the Character Creator and direct-equip catalog.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum WardrobeSlot {
    Hair,
    FacialHair,
    Eyebrows,
    HairColor,
    Top,
    Pants,
    Shoes,
    Accessory,
}

/// Single verified 32-bit RAGE9 MetaPed wardrobe item.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct WardrobeItem {
    pub hash: u32,
    pub gender: WardrobeGender,
    pub slot: WardrobeSlot,
    pub sub_category: &'static str,
    pub display_name: &'static str,
}

/// All 141 curated MetaPed wardrobe items across Hair (13 male, 16 female), Facial Hair (16),
/// Eyebrows (8 male, 8 female), Hair Color (16), Tops/Jackets (16), Pants (16), Shoes (16), and
/// Hats/Glasses/Accessories (16). Hair, beard and brows genders and categories were checked
/// against the live item table.
pub const WARDROBE_CATALOG: &[WardrobeItem] = &[
    // --- Hair (13 Male, 16 Female; gender from each item's engine `pedtype` tag) ---
    WardrobeItem {
        hash: 0xFBBF_3287,
        gender: WardrobeGender::Male,
        slot: WardrobeSlot::Hair,
        sub_category: "Hairstyles",
        display_name: "Angular Lines Buzz Cut",
    },
    WardrobeItem {
        hash: 0x0AD3_D798,
        gender: WardrobeGender::Male,
        slot: WardrobeSlot::Hair,
        sub_category: "Hairstyles",
        display_name: "Aqua Blue Twinkle Buzz Cut",
    },
    WardrobeItem {
        hash: 0x8EFB_448A,
        gender: WardrobeGender::Male,
        slot: WardrobeSlot::Hair,
        sub_category: "Hairstyles",
        display_name: "Backswept Mullet",
    },
    WardrobeItem {
        hash: 0x3CF0_7332,
        gender: WardrobeGender::Male,
        slot: WardrobeSlot::Hair,
        sub_category: "Hairstyles",
        display_name: "Backswept Spiky",
    },
    WardrobeItem {
        hash: 0x935C_3E48,
        gender: WardrobeGender::Female,
        slot: WardrobeSlot::Hair,
        sub_category: "Hairstyles",
        display_name: "Beachy Waves",
    },
    WardrobeItem {
        hash: 0x1037_C777,
        gender: WardrobeGender::Male,
        slot: WardrobeSlot::Hair,
        sub_category: "Hairstyles",
        display_name: "Beaded Cornrows Fade",
    },
    WardrobeItem {
        hash: 0x69D7_CBBD,
        gender: WardrobeGender::Female,
        slot: WardrobeSlot::Hair,
        sub_category: "Hairstyles",
        display_name: "Black Ear Web Buzz Cut",
    },
    WardrobeItem {
        hash: 0x9A1F_F76A,
        gender: WardrobeGender::Male,
        slot: WardrobeSlot::Hair,
        sub_category: "Hairstyles",
        display_name: "Black Parallel Bars Faux Hawk",
    },
    WardrobeItem {
        hash: 0xE6A5_5669,
        gender: WardrobeGender::Male,
        slot: WardrobeSlot::Hair,
        sub_category: "Hairstyles",
        display_name: "Black Web Fade & Mohawk",
    },
    WardrobeItem {
        hash: 0xAB8F_7BDD,
        gender: WardrobeGender::Male,
        slot: WardrobeSlot::Hair,
        sub_category: "Hairstyles",
        display_name: "Black Web Faux Hawk",
    },
    WardrobeItem {
        hash: 0x29C6_BDA7,
        gender: WardrobeGender::Male,
        slot: WardrobeSlot::Hair,
        sub_category: "Hairstyles",
        display_name: "Black-Blonde Ombre Web Skullet",
    },
    WardrobeItem {
        hash: 0x3F0A_22D4,
        gender: WardrobeGender::Male,
        slot: WardrobeSlot::Hair,
        sub_category: "Hairstyles",
        display_name: "Bleached Cobra Faux Hawk",
    },
    WardrobeItem {
        hash: 0x7C47_AE26,
        gender: WardrobeGender::Male,
        slot: WardrobeSlot::Hair,
        sub_category: "Hairstyles",
        display_name: "Bleached Flames Buzz Cut",
    },
    WardrobeItem {
        hash: 0x685F_13E9,
        gender: WardrobeGender::Male,
        slot: WardrobeSlot::Hair,
        sub_category: "Hairstyles",
        display_name: "Bleached Geo Diamond Faux Hawk",
    },
    WardrobeItem {
        hash: 0xFBE0_74E4,
        gender: WardrobeGender::Female,
        slot: WardrobeSlot::Hair,
        sub_category: "Hairstyles",
        display_name: "90s Beachy Waves",
    },
    WardrobeItem {
        hash: 0xB54C_9127,
        gender: WardrobeGender::Male,
        slot: WardrobeSlot::Hair,
        sub_category: "Hairstyles",
        display_name: "90s Preppy",
    },
    WardrobeItem {
        hash: 0x017A_E5F6,
        gender: WardrobeGender::Female,
        slot: WardrobeSlot::Hair,
        sub_category: "Hairstyles",
        display_name: "Hairstyle F01",
    },
    WardrobeItem {
        hash: 0x0181_8E56,
        gender: WardrobeGender::Female,
        slot: WardrobeSlot::Hair,
        sub_category: "Hairstyles",
        display_name: "Hairstyle F02",
    },
    WardrobeItem {
        hash: 0x03D8_69F2,
        gender: WardrobeGender::Female,
        slot: WardrobeSlot::Hair,
        sub_category: "Hairstyles",
        display_name: "Hairstyle F03",
    },
    WardrobeItem {
        hash: 0x0508_5AC3,
        gender: WardrobeGender::Female,
        slot: WardrobeSlot::Hair,
        sub_category: "Hairstyles",
        display_name: "Hairstyle F04",
    },
    WardrobeItem {
        hash: 0x05A9_7B43,
        gender: WardrobeGender::Female,
        slot: WardrobeSlot::Hair,
        sub_category: "Hairstyles",
        display_name: "Hairstyle F05",
    },
    WardrobeItem {
        hash: 0x069B_1DCB,
        gender: WardrobeGender::Female,
        slot: WardrobeSlot::Hair,
        sub_category: "Hairstyles",
        display_name: "Hairstyle F06",
    },
    WardrobeItem {
        hash: 0x0C59_358C,
        gender: WardrobeGender::Female,
        slot: WardrobeSlot::Hair,
        sub_category: "Hairstyles",
        display_name: "Hairstyle F07",
    },
    WardrobeItem {
        hash: 0x1CFE_4697,
        gender: WardrobeGender::Female,
        slot: WardrobeSlot::Hair,
        sub_category: "Hairstyles",
        display_name: "Hairstyle F08",
    },
    WardrobeItem {
        hash: 0x2BA6_5CE3,
        gender: WardrobeGender::Female,
        slot: WardrobeSlot::Hair,
        sub_category: "Hairstyles",
        display_name: "Hairstyle F09",
    },
    WardrobeItem {
        hash: 0x39D7_BC5D,
        gender: WardrobeGender::Female,
        slot: WardrobeSlot::Hair,
        sub_category: "Hairstyles",
        display_name: "Hairstyle F10",
    },
    WardrobeItem {
        hash: 0x3AE3_11A7,
        gender: WardrobeGender::Female,
        slot: WardrobeSlot::Hair,
        sub_category: "Hairstyles",
        display_name: "Hairstyle F11",
    },
    WardrobeItem {
        hash: 0x408E_B235,
        gender: WardrobeGender::Female,
        slot: WardrobeSlot::Hair,
        sub_category: "Hairstyles",
        display_name: "Hairstyle F12",
    },
    WardrobeItem {
        hash: 0x4804_6A85,
        gender: WardrobeGender::Female,
        slot: WardrobeSlot::Hair,
        sub_category: "Hairstyles",
        display_name: "Hairstyle F13",
    },
    // --- Facial Hair / Beard (16 items, Male; one plain wearable `beard` leaf per style group) ---
    WardrobeItem {
        hash: 0xBD52_7351,
        gender: WardrobeGender::Male,
        slot: WardrobeSlot::FacialHair,
        sub_category: "Facial Hair",
        display_name: "Beard 01",
    },
    WardrobeItem {
        hash: 0x70BD_621E,
        gender: WardrobeGender::Male,
        slot: WardrobeSlot::FacialHair,
        sub_category: "Facial Hair",
        display_name: "Beard 02",
    },
    WardrobeItem {
        hash: 0x046E_B6DA,
        gender: WardrobeGender::Male,
        slot: WardrobeSlot::FacialHair,
        sub_category: "Facial Hair",
        display_name: "Beard 03",
    },
    WardrobeItem {
        hash: 0x7B5B_5658,
        gender: WardrobeGender::Male,
        slot: WardrobeSlot::FacialHair,
        sub_category: "Facial Hair",
        display_name: "Beard 04",
    },
    WardrobeItem {
        hash: 0x1ADA_C792,
        gender: WardrobeGender::Male,
        slot: WardrobeSlot::FacialHair,
        sub_category: "Facial Hair",
        display_name: "Beard 05",
    },
    WardrobeItem {
        hash: 0xF50E_97A8,
        gender: WardrobeGender::Male,
        slot: WardrobeSlot::FacialHair,
        sub_category: "Facial Hair",
        display_name: "Beard 06",
    },
    WardrobeItem {
        hash: 0x77C1_F232,
        gender: WardrobeGender::Male,
        slot: WardrobeSlot::FacialHair,
        sub_category: "Facial Hair",
        display_name: "Beard 07",
    },
    WardrobeItem {
        hash: 0x0AC7_65DD,
        gender: WardrobeGender::Male,
        slot: WardrobeSlot::FacialHair,
        sub_category: "Facial Hair",
        display_name: "Beard 08",
    },
    WardrobeItem {
        hash: 0xA5D7_A767,
        gender: WardrobeGender::Male,
        slot: WardrobeSlot::FacialHair,
        sub_category: "Facial Hair",
        display_name: "Beard 09",
    },
    WardrobeItem {
        hash: 0xEAC6_DD23,
        gender: WardrobeGender::Male,
        slot: WardrobeSlot::FacialHair,
        sub_category: "Facial Hair",
        display_name: "Beard 10",
    },
    WardrobeItem {
        hash: 0x9CE0_FB76,
        gender: WardrobeGender::Male,
        slot: WardrobeSlot::FacialHair,
        sub_category: "Facial Hair",
        display_name: "Beard 11",
    },
    WardrobeItem {
        hash: 0xF3B1_C4C8,
        gender: WardrobeGender::Male,
        slot: WardrobeSlot::FacialHair,
        sub_category: "Facial Hair",
        display_name: "Beard 12",
    },
    WardrobeItem {
        hash: 0x5FEE_E44B,
        gender: WardrobeGender::Male,
        slot: WardrobeSlot::FacialHair,
        sub_category: "Facial Hair",
        display_name: "Beard 13",
    },
    WardrobeItem {
        hash: 0xA279_3F3A,
        gender: WardrobeGender::Male,
        slot: WardrobeSlot::FacialHair,
        sub_category: "Facial Hair",
        display_name: "Beard 14",
    },
    WardrobeItem {
        hash: 0x6BFB_DC1A,
        gender: WardrobeGender::Male,
        slot: WardrobeSlot::FacialHair,
        sub_category: "Facial Hair",
        display_name: "Beard 15",
    },
    WardrobeItem {
        hash: 0xE809_AECD,
        gender: WardrobeGender::Male,
        slot: WardrobeSlot::FacialHair,
        sub_category: "Facial Hair",
        display_name: "Beard 16",
    },
    // --- Eyebrows (8 Male, 8 Female; real `brows` items) ---
    WardrobeItem {
        hash: 0x025F_155A,
        gender: WardrobeGender::Male,
        slot: WardrobeSlot::Eyebrows,
        sub_category: "Eyebrows",
        display_name: "Brows 01",
    },
    WardrobeItem {
        hash: 0x53C3_5519,
        gender: WardrobeGender::Male,
        slot: WardrobeSlot::Eyebrows,
        sub_category: "Eyebrows",
        display_name: "Brows 02",
    },
    WardrobeItem {
        hash: 0x02EE_6C2E,
        gender: WardrobeGender::Male,
        slot: WardrobeSlot::Eyebrows,
        sub_category: "Eyebrows",
        display_name: "Brows 03",
    },
    WardrobeItem {
        hash: 0x934D_0DDF,
        gender: WardrobeGender::Male,
        slot: WardrobeSlot::Eyebrows,
        sub_category: "Eyebrows",
        display_name: "Brows 04",
    },
    WardrobeItem {
        hash: 0x2665_157E,
        gender: WardrobeGender::Male,
        slot: WardrobeSlot::Eyebrows,
        sub_category: "Eyebrows",
        display_name: "Brows 05",
    },
    WardrobeItem {
        hash: 0x95CA_904F,
        gender: WardrobeGender::Male,
        slot: WardrobeSlot::Eyebrows,
        sub_category: "Eyebrows",
        display_name: "Brows 06",
    },
    WardrobeItem {
        hash: 0x4C63_28D1,
        gender: WardrobeGender::Male,
        slot: WardrobeSlot::Eyebrows,
        sub_category: "Eyebrows",
        display_name: "Brows 07",
    },
    WardrobeItem {
        hash: 0x9CB5_CB2D,
        gender: WardrobeGender::Male,
        slot: WardrobeSlot::Eyebrows,
        sub_category: "Eyebrows",
        display_name: "Brows 08",
    },
    WardrobeItem {
        hash: 0x1188_6F47,
        gender: WardrobeGender::Female,
        slot: WardrobeSlot::Eyebrows,
        sub_category: "Eyebrows",
        display_name: "Brows 01",
    },
    WardrobeItem {
        hash: 0x24C9_4593,
        gender: WardrobeGender::Female,
        slot: WardrobeSlot::Eyebrows,
        sub_category: "Eyebrows",
        display_name: "Brows 02",
    },
    WardrobeItem {
        hash: 0x2E50_B2E8,
        gender: WardrobeGender::Female,
        slot: WardrobeSlot::Eyebrows,
        sub_category: "Eyebrows",
        display_name: "Brows 03",
    },
    WardrobeItem {
        hash: 0x6132_0ED3,
        gender: WardrobeGender::Female,
        slot: WardrobeSlot::Eyebrows,
        sub_category: "Eyebrows",
        display_name: "Brows 04",
    },
    WardrobeItem {
        hash: 0x20EA_FFA6,
        gender: WardrobeGender::Female,
        slot: WardrobeSlot::Eyebrows,
        sub_category: "Eyebrows",
        display_name: "Brows 05",
    },
    WardrobeItem {
        hash: 0x2679_D2CA,
        gender: WardrobeGender::Female,
        slot: WardrobeSlot::Eyebrows,
        sub_category: "Eyebrows",
        display_name: "Brows 06",
    },
    WardrobeItem {
        hash: 0xAACA_11B0,
        gender: WardrobeGender::Female,
        slot: WardrobeSlot::Eyebrows,
        sub_category: "Eyebrows",
        display_name: "Brows 07",
    },
    WardrobeItem {
        hash: 0x32E6_191C,
        gender: WardrobeGender::Female,
        slot: WardrobeSlot::Eyebrows,
        sub_category: "Eyebrows",
        display_name: "Brows 08",
    },
    // --- Hair Color (16 named `haircolor` items, both genders; equipped after the hairstyle) ---
    WardrobeItem {
        hash: 0x0900_2D44,
        gender: WardrobeGender::Any,
        slot: WardrobeSlot::HairColor,
        sub_category: "Hair Color",
        display_name: "Jet Black",
    },
    WardrobeItem {
        hash: 0x474B_29D9,
        gender: WardrobeGender::Any,
        slot: WardrobeSlot::HairColor,
        sub_category: "Hair Color",
        display_name: "Off Black",
    },
    WardrobeItem {
        hash: 0xCA00_E972,
        gender: WardrobeGender::Any,
        slot: WardrobeSlot::HairColor,
        sub_category: "Hair Color",
        display_name: "Dark Brown",
    },
    WardrobeItem {
        hash: 0x02F4_5B60,
        gender: WardrobeGender::Any,
        slot: WardrobeSlot::HairColor,
        sub_category: "Hair Color",
        display_name: "Chestnut Brown",
    },
    WardrobeItem {
        hash: 0xFC48_B3FD,
        gender: WardrobeGender::Any,
        slot: WardrobeSlot::HairColor,
        sub_category: "Hair Color",
        display_name: "Light Brown",
    },
    WardrobeItem {
        hash: 0x0285_1771,
        gender: WardrobeGender::Any,
        slot: WardrobeSlot::HairColor,
        sub_category: "Hair Color",
        display_name: "Copper Brown",
    },
    WardrobeItem {
        hash: 0x6FCE_18C7,
        gender: WardrobeGender::Any,
        slot: WardrobeSlot::HairColor,
        sub_category: "Hair Color",
        display_name: "Intense Red",
    },
    WardrobeItem {
        hash: 0x1264_7B3D,
        gender: WardrobeGender::Any,
        slot: WardrobeSlot::HairColor,
        sub_category: "Hair Color",
        display_name: "Strawberry Blonde",
    },
    WardrobeItem {
        hash: 0xA215_192A,
        gender: WardrobeGender::Any,
        slot: WardrobeSlot::HairColor,
        sub_category: "Hair Color",
        display_name: "Dark Blonde",
    },
    WardrobeItem {
        hash: 0x69E7_9DAA,
        gender: WardrobeGender::Any,
        slot: WardrobeSlot::HairColor,
        sub_category: "Hair Color",
        display_name: "Golden Blonde",
    },
    WardrobeItem {
        hash: 0x1866_1102,
        gender: WardrobeGender::Any,
        slot: WardrobeSlot::HairColor,
        sub_category: "Hair Color",
        display_name: "Light Blonde",
    },
    WardrobeItem {
        hash: 0x6B5D_21DE,
        gender: WardrobeGender::Any,
        slot: WardrobeSlot::HairColor,
        sub_category: "Hair Color",
        display_name: "Platinum Blonde",
    },
    WardrobeItem {
        hash: 0x88F3_B695,
        gender: WardrobeGender::Any,
        slot: WardrobeSlot::HairColor,
        sub_category: "Hair Color",
        display_name: "Bright Pink",
    },
    WardrobeItem {
        hash: 0x338D_8B6A,
        gender: WardrobeGender::Any,
        slot: WardrobeSlot::HairColor,
        sub_category: "Hair Color",
        display_name: "Denim Blue",
    },
    WardrobeItem {
        hash: 0xCAB3_FBD3,
        gender: WardrobeGender::Any,
        slot: WardrobeSlot::HairColor,
        sub_category: "Hair Color",
        display_name: "Green",
    },
    WardrobeItem {
        hash: 0x0E56_6BDA,
        gender: WardrobeGender::Any,
        slot: WardrobeSlot::HairColor,
        sub_category: "Hair Color",
        display_name: "Lilac",
    },
    // --- Tops & Jackets (16 items: 8 Male, 8 Female) ---
    WardrobeItem {
        hash: 0xC04C_0DEC,
        gender: WardrobeGender::Male,
        slot: WardrobeSlot::Top,
        sub_category: "T-Shirts & Tops",
        display_name: "247 Big Chug T-Shirt (Light Pink)",
    },
    WardrobeItem {
        hash: 0xCF26_ABA1,
        gender: WardrobeGender::Male,
        slot: WardrobeSlot::Top,
        sub_category: "T-Shirts & Tops",
        display_name: "247 Chuggernaut T-Shirt (White)",
    },
    WardrobeItem {
        hash: 0x2468_B0C7,
        gender: WardrobeGender::Male,
        slot: WardrobeSlot::Top,
        sub_category: "Hoodies",
        display_name: "777 Hoodie (Black)",
    },
    WardrobeItem {
        hash: 0xA810_36B8,
        gender: WardrobeGender::Male,
        slot: WardrobeSlot::Top,
        sub_category: "Hoodies",
        display_name: "Abuse Hoodie (Off-White)",
    },
    WardrobeItem {
        hash: 0xD1D1_E5C2,
        gender: WardrobeGender::Male,
        slot: WardrobeSlot::Top,
        sub_category: "Hoodies",
        display_name: "Basic Zipped Hoodie (Dark Blue)",
    },
    WardrobeItem {
        hash: 0x0C6B_C76F,
        gender: WardrobeGender::Male,
        slot: WardrobeSlot::Top,
        sub_category: "Jackets & Coats",
        display_name: "Adorn Bomber Jacket (Black, Beige & Red)",
    },
    WardrobeItem {
        hash: 0xCC33_0494,
        gender: WardrobeGender::Male,
        slot: WardrobeSlot::Top,
        sub_category: "Jackets & Coats",
        display_name: "AES Bomber Jacket (Black)",
    },
    WardrobeItem {
        hash: 0x0A9E_B194,
        gender: WardrobeGender::Male,
        slot: WardrobeSlot::Top,
        sub_category: "Jackets & Coats",
        display_name: "Benefactor Denim Jacket (Dark Faded Indigo)",
    },
    WardrobeItem {
        hash: 0xC289_6A70,
        gender: WardrobeGender::Female,
        slot: WardrobeSlot::Top,
        sub_category: "T-Shirts & Tops",
        display_name: "247 Big Chug T-Shirt (Light Pink)",
    },
    WardrobeItem {
        hash: 0x7B58_5C0F,
        gender: WardrobeGender::Female,
        slot: WardrobeSlot::Top,
        sub_category: "T-Shirts & Tops",
        display_name: "247 Chuggernaut T-Shirt (White)",
    },
    WardrobeItem {
        hash: 0x7ED8_F429,
        gender: WardrobeGender::Female,
        slot: WardrobeSlot::Top,
        sub_category: "Hoodies",
        display_name: "Baddie Cropped Hoodie (Light Gray Heather Melange)",
    },
    WardrobeItem {
        hash: 0xF183_CFBF,
        gender: WardrobeGender::Female,
        slot: WardrobeSlot::Top,
        sub_category: "Hoodies",
        display_name: "Baddie Zipped Hoodie (Cornflower Blue)",
    },
    WardrobeItem {
        hash: 0x1BE2_FD88,
        gender: WardrobeGender::Female,
        slot: WardrobeSlot::Top,
        sub_category: "Hoodies",
        display_name: "Basic Zipped Hoodie (Gray Heather Melange)",
    },
    WardrobeItem {
        hash: 0x315C_9C28,
        gender: WardrobeGender::Female,
        slot: WardrobeSlot::Top,
        sub_category: "Jackets & Coats",
        display_name: "Andy's Biker Jacket (Black Distressed Leather)",
    },
    WardrobeItem {
        hash: 0xBD12_0A32,
        gender: WardrobeGender::Female,
        slot: WardrobeSlot::Top,
        sub_category: "Jackets & Coats",
        display_name: "Anna Rex Frayed Jacket (Medium Faded Indigo)",
    },
    WardrobeItem {
        hash: 0x397A_0304,
        gender: WardrobeGender::Female,
        slot: WardrobeSlot::Top,
        sub_category: "Jackets & Coats",
        display_name: "Baddie Cropped Denim Jacket (Light Faded Black)",
    },
    // --- Pants (16 items: 8 Male, 8 Female) ---
    WardrobeItem {
        hash: 0x9D58_B3A0,
        gender: WardrobeGender::Male,
        slot: WardrobeSlot::Pants,
        sub_category: "Pants",
        display_name: "AAA Track Pants (Black)",
    },
    WardrobeItem {
        hash: 0x0A2F_89BC,
        gender: WardrobeGender::Male,
        slot: WardrobeSlot::Pants,
        sub_category: "Pants",
        display_name: "Bigness Popper Joggers (Dark Blue & Cinnamon)",
    },
    WardrobeItem {
        hash: 0x239B_E3CC,
        gender: WardrobeGender::Male,
        slot: WardrobeSlot::Pants,
        sub_category: "Pants",
        display_name: "Classic Joggers (Black)",
    },
    WardrobeItem {
        hash: 0x9189_88BB,
        gender: WardrobeGender::Male,
        slot: WardrobeSlot::Pants,
        sub_category: "Pants",
        display_name: "Cuffed Joggers (Black)",
    },
    WardrobeItem {
        hash: 0x3177_DB2B,
        gender: WardrobeGender::Male,
        slot: WardrobeSlot::Pants,
        sub_category: "Pants",
        display_name: "Cuffed Sweatpants (Dark Blue)",
    },
    WardrobeItem {
        hash: 0x1B3B_55D9,
        gender: WardrobeGender::Male,
        slot: WardrobeSlot::Pants,
        sub_category: "Pants",
        display_name: "Distressed Leather Jeans (Black)",
    },
    WardrobeItem {
        hash: 0x6FA7_2E98,
        gender: WardrobeGender::Male,
        slot: WardrobeSlot::Pants,
        sub_category: "Pants",
        display_name: "Distressed Regular Fit Jeans (Dark Sand Wash)",
    },
    WardrobeItem {
        hash: 0x22E2_568E,
        gender: WardrobeGender::Male,
        slot: WardrobeSlot::Pants,
        sub_category: "Pants",
        display_name: "Distressed Slim Fit Jeans (Raw Indigo)",
    },
    WardrobeItem {
        hash: 0x0161_CA1E,
        gender: WardrobeGender::Female,
        slot: WardrobeSlot::Pants,
        sub_category: "Pants",
        display_name: "Adorn Baggy Jeans (Light Gray Wash Paisley)",
    },
    WardrobeItem {
        hash: 0x97B2_9BB9,
        gender: WardrobeGender::Female,
        slot: WardrobeSlot::Pants,
        sub_category: "Pants",
        display_name: "Baggy Cargo Jeans (Light Faded Indigo & Silver)",
    },
    WardrobeItem {
        hash: 0xE088_AD64,
        gender: WardrobeGender::Female,
        slot: WardrobeSlot::Pants,
        sub_category: "Pants",
        display_name: "Baggy Cargos (Black)",
    },
    WardrobeItem {
        hash: 0x0FB3_0FE7,
        gender: WardrobeGender::Female,
        slot: WardrobeSlot::Pants,
        sub_category: "Pants",
        display_name: "Baggy Jeans (Black Leather)",
    },
    WardrobeItem {
        hash: 0xD4FE_0A26,
        gender: WardrobeGender::Female,
        slot: WardrobeSlot::Pants,
        sub_category: "Pants",
        display_name: "Bigness Popper Joggers (Dark Blue & Cinnamon)",
    },
    WardrobeItem {
        hash: 0xF1C8_56BD,
        gender: WardrobeGender::Female,
        slot: WardrobeSlot::Pants,
        sub_category: "Pants",
        display_name: "Broker Joggers (Light Gray Heather Melange)",
    },
    WardrobeItem {
        hash: 0x0527_B547,
        gender: WardrobeGender::Female,
        slot: WardrobeSlot::Pants,
        sub_category: "Pants",
        display_name: "Cuffed Joggers (Black)",
    },
    WardrobeItem {
        hash: 0x9983_4301,
        gender: WardrobeGender::Female,
        slot: WardrobeSlot::Pants,
        sub_category: "Pants",
        display_name: "Cuffed Sweatpants (Dark Gray Heather Melange)",
    },
    // --- Shoes (16 items: 8 Male, 8 Female) ---
    WardrobeItem {
        hash: 0x32ED_DEE1,
        gender: WardrobeGender::Male,
        slot: WardrobeSlot::Shoes,
        sub_category: "Shoes",
        display_name: "Aged Eris Rook 1 High (Navy & White)",
    },
    WardrobeItem {
        hash: 0xB4C7_E277,
        gender: WardrobeGender::Male,
        slot: WardrobeSlot::Shoes,
        sub_category: "Shoes",
        display_name: "Ankle Cushion Logger Boots (Black)",
    },
    WardrobeItem {
        hash: 0xC736_956B,
        gender: WardrobeGender::Male,
        slot: WardrobeSlot::Shoes,
        sub_category: "Shoes",
        display_name: "Basic Cross Trainers (Beige & Red)",
    },
    WardrobeItem {
        hash: 0x7A64_625A,
        gender: WardrobeGender::Male,
        slot: WardrobeSlot::Shoes,
        sub_category: "Shoes",
        display_name: "Basic Slides (Black & White Checked)",
    },
    WardrobeItem {
        hash: 0x8CDE_9F61,
        gender: WardrobeGender::Male,
        slot: WardrobeSlot::Shoes,
        sub_category: "Shoes",
        display_name: "Basketball Low Tops (Black & White)",
    },
    WardrobeItem {
        hash: 0xAA78_111C,
        gender: WardrobeGender::Male,
        slot: WardrobeSlot::Shoes,
        sub_category: "Shoes",
        display_name: "Bocadillos Flip Flops (Yellow & Blue)",
    },
    WardrobeItem {
        hash: 0x3DBB_2BBA,
        gender: WardrobeGender::Male,
        slot: WardrobeSlot::Shoes,
        sub_category: "Shoes",
        display_name: "Canvas High Tops (Brown & Green Tiger Camo)",
    },
    WardrobeItem {
        hash: 0x3EC9_2954,
        gender: WardrobeGender::Male,
        slot: WardrobeSlot::Shoes,
        sub_category: "Shoes",
        display_name: "Canvas Low Tops (Almond)",
    },
    WardrobeItem {
        hash: 0x402A_97EB,
        gender: WardrobeGender::Female,
        slot: WardrobeSlot::Shoes,
        sub_category: "Shoes",
        display_name: "Aged Eris Rook 1 High (Blue & White)",
    },
    WardrobeItem {
        hash: 0xAF3B_792A,
        gender: WardrobeGender::Female,
        slot: WardrobeSlot::Shoes,
        sub_category: "Shoes",
        display_name: "Ankle Cushion Logger Boots (Black Leather)",
    },
    WardrobeItem {
        hash: 0xABDD_BA20,
        gender: WardrobeGender::Female,
        slot: WardrobeSlot::Shoes,
        sub_category: "Shoes",
        display_name: "Ankle Strap Stilettos (Black Diamante)",
    },
    WardrobeItem {
        hash: 0xD59D_86AE,
        gender: WardrobeGender::Female,
        slot: WardrobeSlot::Shoes,
        sub_category: "Shoes",
        display_name: "Ankle Work Boots (Black)",
    },
    WardrobeItem {
        hash: 0x6752_9CC3,
        gender: WardrobeGender::Female,
        slot: WardrobeSlot::Shoes,
        sub_category: "Shoes",
        display_name: "Ballet Flats (Black Mesh)",
    },
    WardrobeItem {
        hash: 0xFCB8_2413,
        gender: WardrobeGender::Female,
        slot: WardrobeSlot::Shoes,
        sub_category: "Shoes",
        display_name: "Basic Cross Trainers (Beige & Red)",
    },
    WardrobeItem {
        hash: 0xB3F2_6C1D,
        gender: WardrobeGender::Female,
        slot: WardrobeSlot::Shoes,
        sub_category: "Shoes",
        display_name: "Basic Slides (Black & White Paisley)",
    },
    WardrobeItem {
        hash: 0x43AC_F15D,
        gender: WardrobeGender::Female,
        slot: WardrobeSlot::Shoes,
        sub_category: "Shoes",
        display_name: "Basketball Low Tops (Almond & White)",
    },
    // --- Hats, Glasses & Accessories (16 items: 8 Male, 8 Female) ---
    WardrobeItem {
        hash: 0xED84_3525,
        gender: WardrobeGender::Male,
        slot: WardrobeSlot::Accessory,
        sub_category: "Hats & Caps",
        display_name: "'J' Baseball Cap (Vibrant Magenta)",
    },
    WardrobeItem {
        hash: 0x35D3_D400,
        gender: WardrobeGender::Male,
        slot: WardrobeSlot::Accessory,
        sub_category: "Hats & Caps",
        display_name: "Adorn Tied Bandana (Black Paisley)",
    },
    WardrobeItem {
        hash: 0xA71F_3E5D,
        gender: WardrobeGender::Male,
        slot: WardrobeSlot::Accessory,
        sub_category: "Hats & Caps",
        display_name: "Aimtru Boonie Hat (Black)",
    },
    WardrobeItem {
        hash: 0x6E2A_9DB7,
        gender: WardrobeGender::Female,
        slot: WardrobeSlot::Accessory,
        sub_category: "Hats & Caps",
        display_name: "'L' Baseball Cap (Light Teal)",
    },
    WardrobeItem {
        hash: 0x09E2_13DE,
        gender: WardrobeGender::Female,
        slot: WardrobeSlot::Accessory,
        sub_category: "Hats & Caps",
        display_name: "Aimtru Boonie Hat (Black)",
    },
    WardrobeItem {
        hash: 0x49E1_B68A,
        gender: WardrobeGender::Female,
        slot: WardrobeSlot::Accessory,
        sub_category: "Hats & Caps",
        display_name: "Akedo Bucket Hat (Retro Pixelated)",
    },
    WardrobeItem {
        hash: 0x614A_7A58,
        gender: WardrobeGender::Male,
        slot: WardrobeSlot::Accessory,
        sub_category: "Glasses",
        display_name: "Browline Shades (Black)",
    },
    WardrobeItem {
        hash: 0x063F_058E,
        gender: WardrobeGender::Male,
        slot: WardrobeSlot::Accessory,
        sub_category: "Glasses",
        display_name: "Classic Aviators (Gold & Purple)",
    },
    WardrobeItem {
        hash: 0x4DE8_A2C7,
        gender: WardrobeGender::Male,
        slot: WardrobeSlot::Accessory,
        sub_category: "Glasses",
        display_name: "Curved Wrap Shades (Black)",
    },
    WardrobeItem {
        hash: 0xAA43_93DC,
        gender: WardrobeGender::Female,
        slot: WardrobeSlot::Accessory,
        sub_category: "Glasses",
        display_name: "Butterfly Shades (Black)",
    },
    WardrobeItem {
        hash: 0x25AC_7B5A,
        gender: WardrobeGender::Female,
        slot: WardrobeSlot::Accessory,
        sub_category: "Glasses",
        display_name: "Cat Eye Shades (Black)",
    },
    WardrobeItem {
        hash: 0xE9B9_82D4,
        gender: WardrobeGender::Female,
        slot: WardrobeSlot::Accessory,
        sub_category: "Glasses",
        display_name: "Donnie's Aviators (Gold & Yellow)",
    },
    WardrobeItem {
        hash: 0x0EB4_140C,
        gender: WardrobeGender::Male,
        slot: WardrobeSlot::Accessory,
        sub_category: "Necklaces & Chains",
        display_name: "Chunky Curb Chain (Platinum)",
    },
    WardrobeItem {
        hash: 0x7394_658E,
        gender: WardrobeGender::Male,
        slot: WardrobeSlot::Accessory,
        sub_category: "Necklaces & Chains",
        display_name: "Classic Cuban Chain (Gold)",
    },
    WardrobeItem {
        hash: 0x2C07_2DCD,
        gender: WardrobeGender::Female,
        slot: WardrobeSlot::Accessory,
        sub_category: "Necklaces & Chains",
        display_name: "Bead Choker (Monochrome)",
    },
    WardrobeItem {
        hash: 0x4472_1EF4,
        gender: WardrobeGender::Female,
        slot: WardrobeSlot::Accessory,
        sub_category: "Necklaces & Chains",
        display_name: "Beaded Choker (Black & Teal)",
    },
];

/// The curated catalog, then every other wearable from the game's own catalog.
fn all_items() -> impl Iterator<Item = &'static WardrobeItem> {
    WARDROBE_CATALOG
        .iter()
        .chain(crate::wardrobe_full::FULL_WARDROBE.iter())
}

/// Catalog pieces that never appear on the body when worn, with the body they fail on, found by
/// the full wardrobe sweep on 2026-12-11 (every item of every category, men and women, each
/// tried again with a 3 s wait). The Creator's arrows step over them for that body. They keep
/// their place in the list: looks are saved and sent to other players as list positions, so
/// taking them out would change every saved look after them and differ from older clients.
pub const NEVER_SHOWS: &[(u32, WardrobeGender)] = &[
    (0xAF9C_28A3, WardrobeGender::Male), // Diamond Stripe Shirt (Black & White)
    (0x640D_1186, WardrobeGender::Male), // Diamond Stripe Shirt (Deep Green & Bright Teal)
    (0x7A7E_3E68, WardrobeGender::Male), // Diamond Stripe Shirt (Icy Blue & Eggplant)
    (0x7AA0_7ADB, WardrobeGender::Male), // Loose Fit (Black)
    (0x7578_5A08, WardrobeGender::Male), // Slim Fit Long Sleeve Shirt (Sandstone Linen)
    (0x39D7_BC5D, WardrobeGender::Female), // Hairstyle F10
    (0x24C9_4593, WardrobeGender::Female), // Brows 02
];

/// True when `hash` never shows on a `gender` body.
pub fn never_shows_on(hash: u32, gender: WardrobeGender) -> bool {
    NEVER_SHOWS
        .iter()
        .any(|&(h, g)| h == hash && (g == gender || g == WardrobeGender::Any))
}

/// Items offered to a `gender` body in the Creator and stores: the catalog without
/// [`NEVER_SHOWS`].
fn listed_items(_gender: WardrobeGender) -> impl Iterator<Item = &'static WardrobeItem> {
    all_items()
}

/// The Creator's next choice for `slot` from position `cur` (0 = none, then 1-based), moving by
/// `delta` and wrapping at `max_inclusive`, stepping over pieces that never show on `gender`.
pub fn step_skipping_never_shows(
    slot: WardrobeSlot,
    gender: WardrobeGender,
    cur: u16,
    delta: i8,
    max_inclusive: u16,
) -> u16 {
    let span = i32::from(max_inclusive) + 1;
    let step = if delta < 0 { -1 } else { 1 };
    let mut next = (i32::from(cur) + i32::from(delta)).rem_euclid(span);
    for _ in 0..NEVER_SHOWS.len() {
        let hidden = next > 0
            && item_at_slot_and_gender(slot, gender, next as usize - 1)
                .is_some_and(|it| never_shows_on(it.hash, gender));
        if !hidden {
            break;
        }
        next = (next + step).rem_euclid(span);
    }
    next as u16
}

/// Returns all verified wardrobe items matching `slot` and `gender`.
pub fn items_for_slot_and_gender(
    slot: WardrobeSlot,
    gender: WardrobeGender,
) -> Vec<&'static WardrobeItem> {
    listed_items(gender)
        .filter(|item| item.slot == slot && item.gender.matches(gender))
        .collect()
}

/// Counts verified wardrobe items matching `slot` and `gender` without allocating.
pub fn count_for_slot_and_gender(slot: WardrobeSlot, gender: WardrobeGender) -> usize {
    listed_items(gender)
        .filter(|item| item.slot == slot && item.gender.matches(gender))
        .count()
}

/// Returns the `index`-th item (0-based) for `(slot, gender)` without allocating.
pub fn item_at_slot_and_gender(
    slot: WardrobeSlot,
    gender: WardrobeGender,
    index: usize,
) -> Option<&'static WardrobeItem> {
    listed_items(gender)
        .filter(|item| item.slot == slot && item.gender.matches(gender))
        .nth(index)
}

/// Accessory groups with their own Creator and store slot, worn together with the accessory.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum AccessoryGroup {
    /// "Hats & Caps".
    Hat,
    /// "Glasses".
    Glasses,
}

impl AccessoryGroup {
    pub const fn sub_category(self) -> &'static str {
        match self {
            Self::Hat => "Hats & Caps",
            Self::Glasses => "Glasses",
        }
    }
}

/// True for accessories that have their own slot (hats and glasses), which the plain
/// Accessory slot skips.
pub fn is_grouped_accessory(item: &WardrobeItem) -> bool {
    item.slot == WardrobeSlot::Accessory
        && (item.sub_category == AccessoryGroup::Hat.sub_category()
            || item.sub_category == AccessoryGroup::Glasses.sub_category())
}

fn group_items(
    group: AccessoryGroup,
    gender: WardrobeGender,
) -> impl Iterator<Item = &'static WardrobeItem> {
    listed_items(gender).filter(move |item| {
        item.slot == WardrobeSlot::Accessory
            && item.sub_category == group.sub_category()
            && item.gender.matches(gender)
    })
}

/// Number of hats (or glasses) for `gender`.
pub fn count_for_group_and_gender(group: AccessoryGroup, gender: WardrobeGender) -> usize {
    group_items(group, gender).count()
}

/// The `index`-th hat (or glasses), 0-based, for `gender`.
pub fn item_at_group_and_gender(
    group: AccessoryGroup,
    gender: WardrobeGender,
    index: usize,
) -> Option<&'static WardrobeItem> {
    group_items(group, gender).nth(index)
}

/// Next Accessory slot index (1-based, 0 = none) from `cur` in `delta`'s direction that is
/// not a hat or glasses (those have their own slots). Wraps through 0 (none).
pub fn step_plain_accessory(cur: u16, delta: i8, gender: WardrobeGender) -> u16 {
    let items = items_for_slot_and_gender(WardrobeSlot::Accessory, gender);
    let span = items.len() as i32 + 1;
    let step = if delta < 0 { -1 } else { 1 };
    let mut idx = i32::from(cur);
    for _ in 0..span {
        idx = (idx + step).rem_euclid(span);
        if idx == 0 || !is_grouped_accessory(items[(idx - 1) as usize]) {
            return idx as u16;
        }
    }
    0
}

/// T-shirts a player can wear under an open top (jackets, vests, cropped tops), in catalog
/// order: plain T-shirts only, so the undershirt never fights the outer top for its layer.
fn undershirt_items(gender: WardrobeGender) -> Vec<&'static WardrobeItem> {
    let mut seen = std::collections::HashSet::new();
    listed_items(gender)
        .filter(|it| {
            it.slot == WardrobeSlot::Top
                && it.gender.matches(gender)
                && it.sub_category == "T-Shirts & Tops"
                && it.display_name.contains("T-Shirt")
                && !it.display_name.contains("Crop")
                && seen.insert(it.hash)
        })
        .collect()
}

/// Number of undershirt choices for `gender` (index 0, the plain T-shirt, not counted).
pub fn undershirt_count(gender: WardrobeGender) -> usize {
    undershirt_items(gender).len()
}

/// Undershirt for the 1-based choice `idx` (0 = the plain T-shirt of [`undershirt_for`]).
pub fn undershirt_at(gender: WardrobeGender, idx: u16) -> u32 {
    if idx == 0 {
        return undershirt_for(gender);
    }
    undershirt_items(gender)
        .get(usize::from(idx) - 1)
        .map_or_else(|| undershirt_for(gender), |it| it.hash)
}

/// Item worn when a character leaves hair, pants or shoes on "Default". The base preset's own
/// piece is not the same on every client (a respawned ped gets another variation), so "Default"
/// must name a real item for everyone to see the same character.
pub fn default_item_for(slot: WardrobeSlot, gender: WardrobeGender) -> u32 {
    match (slot, gender) {
        (WardrobeSlot::Hair, WardrobeGender::Female) => 0x935C_3E48, // Beachy Waves
        (WardrobeSlot::Hair, _) => 0xB54C_9127,                      // 90s Preppy
        (WardrobeSlot::Pants | WardrobeSlot::Shoes, _) => {
            item_at_slot_and_gender(slot, gender, 0).map_or(0, |it| it.hash)
        }
        _ => 0,
    }
}

/// Looks up a catalog item by its 32-bit RAGE9 wardrobe item hash.
pub fn find_item_by_hash(hash: u32) -> Option<&'static WardrobeItem> {
    if hash == 0 {
        return None;
    }
    all_items().find(|item| item.hash == hash)
}

/// Returns a display label that is unique within `(item.gender, item.slot)` across the full
/// catalog (`WARDROBE_CATALOG` + `FULL_WARDROBE`). When two distinct hashes share an identical
/// engine display name, appends `" (Variant N)"` in deterministic catalog order so Creator menus
/// never show indistinguishable entries.
pub fn disambiguated_display_name(item: &WardrobeItem) -> String {
    let mut matches = all_items().filter(|other| {
        other.gender == item.gender
            && other.slot == item.slot
            && other.display_name == item.display_name
    });
    let mut count = 0usize;
    let mut ordinal = 0usize;
    for other in &mut matches {
        count += 1;
        if other.hash == item.hash {
            ordinal = count;
        }
    }
    if count > 1 && ordinal > 0 {
        format!("{} (Variant {ordinal})", item.display_name)
    } else {
        item.display_name.to_owned()
    }
}

/// Audits the combined wardrobe catalog for `(gender, slot, display_name)` groups backed by more
/// than one distinct item hash.
pub fn duplicate_display_labels() -> Vec<(WardrobeGender, WardrobeSlot, &'static str, Vec<u32>)> {
    let mut groups: HashMap<(WardrobeGender, WardrobeSlot, &'static str), Vec<u32>> =
        HashMap::new();
    for item in all_items() {
        groups
            .entry((item.gender, item.slot, item.display_name))
            .or_default()
            .push(item.hash);
    }
    let mut out: Vec<_> = groups
        .into_iter()
        .filter(|(_, hashes)| hashes.len() > 1)
        .map(|((g, s, name), hashes)| (g, s, name, hashes))
        .collect();
    out.sort_by_key(|(g, s, name, _)| (format!("{g:?}"), format!("{s:?}"), *name));
    out
}

// ---------------------------------------------------------------------------
// Protected Base Body Categories & Body-Shape Control IDs
// ---------------------------------------------------------------------------

pub const CAT_BASETOPS: u32 = 0x3459_6CE1;
pub const CAT_BASEBOTTOMS: u32 = 0x4E34_7DC1;
pub const CAT_BODYUPPERS: u32 = 0x3817_131D;
pub const CAT_BODYLOWERS: u32 = 0x4492_5BFD;
pub const CAT_FULLBODY: u32 = 0xAC82_AD6B;
pub const CAT_HEADS: u32 = 0x378A_D10C;
pub const CAT_EYES: u32 = 0xEA24_B45E;
pub const CAT_TEETH: u32 = 0x96ED_AE5C;
pub const CAT_SKINTONE: u32 = 0x2B7F_9BC8;
pub const CAT_BEARD: u32 = 0x44D2_709F;
pub const CAT_BEARDCOLOR: u32 = 0x435C_1AA9;

/// Beard colour item (category `beardcolor`, targets `beard`) for a chosen hair colour item.
/// A beard draws nothing without a colour item, and the clean-shaven base preset wears none, so
/// every beard is equipped together with one of these.
pub fn beard_color_for_hair_color(hair_color_hash: u32) -> u32 {
    match hair_color_hash {
        0x0900_2D44 => 0x14CE_A566, // Jet Black
        0x474B_29D9 => 0x922B_201D, // Off Black -> Intense Jet Black
        0xCA00_E972 => 0x3C48_1C27, // Dark Brown -> Dark Brown Variegated
        _ => 0x83AA_2AEA,           // Dark Chestnut Brown
    }
}

/// Puts the beard colour matching `hair_color` right after `beard` in an equip list.
pub fn pair_beard_color(items: &mut Vec<u32>, beard: u32, hair_color: u32) {
    if beard == 0 {
        return;
    }
    let color = beard_color_for_hair_color(hair_color);
    if items.contains(&color) {
        return;
    }
    let at = items
        .iter()
        .position(|&h| h == beard)
        .map_or(items.len(), |i| i + 1);
    items.insert(at, color);
}

/// Base skin/body categories that must NEVER be removed by wardrobe clear/strip operations.
pub const PROTECTED_BODY_CATEGORIES: &[u32] = &[
    CAT_BASETOPS,
    CAT_BASEBOTTOMS,
    CAT_BODYUPPERS,
    CAT_BODYLOWERS,
    CAT_FULLBODY,
    CAT_HEADS,
    CAT_EYES,
    CAT_TEETH,
    CAT_SKINTONE,
];

/// Non-covering accessory categories safe to clear even if a ped lacks `basetops`/`basebottoms`.
/// Computed from RAGE9 MetaPed category names so random NPC hats, sunglasses, gloves, chains,
/// masks, and watches are cleanly stripped for a plain uniform Character Creator canvas.
pub const SAFE_ACCESSORY_ONLY_CATEGORIES: &[u32] = &[
    0x9925_C067, // hats
    0xB8F8_D0AE, // bandanas
    0xD49A_5421, // shades (sunglasses; the category the base presets wear)
    0x05CB_9F45, // glasses
    0x05E4_7CA6, // eyewear
    0x284F_1925, // necklaces
    0x5FC2_9285, // neckwear
    0x7505_EF42, // masks
    0xEABE_0032, // gloves
    0x7FE8_4E9E, // watches
    0x1B2A_E76C, // piercings
    0x864B_03AE, // hair (as worn on MP player bases; safe to clear/swap)
    0x44D2_709F, // beard (as worn on MP player bases; safe to clear/swap)
    0x435C_1AA9, // beardcolor (only colours the beard)
];

/// Outer clothing layers of the random base outfit a MetaPed player base spawns with
/// (jackets, overshirts and similar; the names are not in the binary as strings). Observed
/// worn on `ag_beu_player01_m_00` next to the Creator's own top/pants/shoes; stripping them
/// was verified in game to leave the head, face and body intact.
pub const BASE_OUTFIT_LAYER_CATEGORIES: &[u32] = &[
    0x089B_9D09,
    0x0AFC_53C1,
    0x0FB7_213C,
    0x2E3F_F261,
    0x69DA_BB8B,
    0xD37F_7931,
    0xE232_C2D2,
    0xF87B_A513,
    // The female base (`ag_tss_player02_f_00`) has a single preset, and it wears a body armour
    // vest, arm guards and a belt in these four layers. Stripping them was verified in game to
    // leave the body, arms and the preset T-shirt intact.
    0x2385_8DCE,
    0xF8BB_65BE,
    0xBF71_8B3A,
    0x83BC_550A,
];

/// Plain T-shirt worn under every top that is not itself a T-shirt (open jackets, cropped
/// hoodies), so no top ever leaves the chest or belly bare.
pub fn undershirt_for(gender: WardrobeGender) -> u32 {
    match gender {
        WardrobeGender::Female => 0x7B58_5C0F,
        _ => 0xCF26_ABA1,
    }
}

/// Layering for a chosen top: the undershirt to put on first (if the top needs one) and every
/// other catalog top to take off, so tops replace each other instead of stacking and clipping.
/// `top == 0` ("Default Top") wears just the plain T-shirt: the male preset has no shirt of its
/// own once its outer layers are stripped.
pub fn top_layering(top: u32, gender: WardrobeGender) -> (Option<u32>, Vec<u32>) {
    top_layering_with(top, 0, gender)
}

/// Whether `top` leaves the chest or belly open, so an undershirt shows under it. "Default
/// Top" (0) is the undershirt alone.
pub fn top_shows_undershirt(top: u32) -> bool {
    if top == 0 {
        return true;
    }
    // Open jackets and cropped tops show the chest or belly; closed hoodies do not (a shirt
    // under them only pokes through).
    find_item_by_hash(top)
        .filter(|it| it.slot == WardrobeSlot::Top)
        .is_some_and(|item| {
            matches!(item.sub_category, "Jackets & Coats" | "Vests & Gilets")
                || item.display_name.contains("Cropped")
        })
}

/// [`top_layering`] with the player's own undershirt (`under_choice`, 0 = the plain T-shirt).
pub fn top_layering_with(
    top: u32,
    under_choice: u32,
    gender: WardrobeGender,
) -> (Option<u32>, Vec<u32>) {
    if top != 0 && find_item_by_hash(top).is_none_or(|it| it.slot != WardrobeSlot::Top) {
        return (None, Vec::new());
    }
    let under = top_shows_undershirt(top).then(|| {
        if under_choice != 0 && under_choice != top {
            under_choice
        } else {
            undershirt_for(gender)
        }
    });
    let removals = all_items()
        .filter(|it| it.slot == WardrobeSlot::Top && it.hash != top && Some(it.hash) != under)
        .map(|it| it.hash)
        .collect();
    (under, removals)
}

/// Accessory categories only: what comes off a game character before its chosen hat, glasses
/// or accessory goes on. Never a clothing layer, so the character keeps its outfit (seen on
/// 2026-12-14: glasses on Andrea took her tank top off with the wider player-body list).
pub fn accessory_strip_categories() -> Vec<u32> {
    ACCESSORY_STRIP_NAMES.into_iter().map(joaat).collect()
}

const ACCESSORY_STRIP_NAMES: [&str; 15] = [
    "hats",
    "headwear",
    "shades",
    "bandanas",
    "glasses",
    "eyewear",
    "neckwear",
    "necklaces",
    "masks",
    "gloves",
    "earrings",
    "watches",
    "wristwear",
    "bags",
    "piercings",
];

/// Random accessory categories stripped on Creator open when no accessory is selected so every
/// player starts from the exact same clean plain character (no random hats/sunglasses/gloves/chains).
pub fn plain_starter_strip_categories() -> Vec<u32> {
    ACCESSORY_STRIP_NAMES
        .into_iter()
        .chain([
            "tanktops",
            // Starter pieces of the other player bodies, seen live on 2026-12-11: Male 2
            // (`ag_beu_player03_m_00`) wears a camo jacket over every top, and Male 3
            // (`ag_tss_player01_m_00`) a moustache that stayed under every Facial Hair pick. A chosen
            // jacket or moustache is put back on after this pass.
            "jackets",
            "mustache",
        ])
        .map(joaat)
        .chain(BASE_OUTFIT_LAYER_CATEGORIES.iter().copied())
        .collect()
}

/// Overlay gear category names (bags, backpacks, holsters, pouches, etc.) that layer on top of
/// worn clothing and must be applied with `keep_existing = true` so the ped's underlying outfit
/// is preserved instead of replaced.
pub const OVERLAY_GEAR_CATEGORIES: &[&str] = &[
    "bags",
    "backpacks",
    "dufflebags",
    "parachutes",
    "holsters",
    "holstersshoulder",
    "satchels",
    "pouches",
    "gear",
];

/// Returns `true` if `category` is an overlay bag/gear category that must keep existing worn
/// clothing when equipped.
pub fn is_overlay_gear_category(category: &str) -> bool {
    let lower = category.trim().to_ascii_lowercase();
    OVERLAY_GEAR_CATEGORIES
        .iter()
        .any(|&cat| cat == lower || format!("alt{cat}") == lower || format!("proxy{cat}") == lower)
}

/// Flags controlling how an outfit asset or extra wearable piece is applied to a ped.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct OutfitApplyFlags {
    /// Preserve existing dressed clothing while layering this piece on top. Must be `true` for
    /// overlay bags/gear so adding a stash bag does not strip the ped's clothes.
    pub keep_existing: bool,
    /// Rebuild head-piece attachment through the outfit collection (beards/head-bound items).
    pub rebuild_head_binding: bool,
}

impl OutfitApplyFlags {
    /// Standard single-item replacement flags.
    pub const REPLACE_SLOT: Self = Self {
        keep_existing: false,
        rebuild_head_binding: false,
    };

    /// Overlay bag/gear flags (`keep_existing = true`) that layer on top of existing clothing.
    pub const OVERLAY_KEEP_EXISTING: Self = Self {
        keep_existing: true,
        rebuild_head_binding: false,
    };
}

/// Computes safe apply flags for a MetaPed category name.
pub fn outfit_apply_flags_for_category(category: &str) -> OutfitApplyFlags {
    if is_overlay_gear_category(category) {
        OutfitApplyFlags::OVERLAY_KEEP_EXISTING
    } else {
        OutfitApplyFlags::REPLACE_SLOT
    }
}

/// Computes safe apply flags for a catalog item hash.
pub fn outfit_apply_flags_for_item(item_hash: u32) -> OutfitApplyFlags {
    if item_hash == 0 {
        return OutfitApplyFlags::REPLACE_SLOT;
    }
    if let Some(item) = find_item_by_hash(item_hash) {
        if item.slot == WardrobeSlot::FacialHair {
            return OutfitApplyFlags {
                keep_existing: true,
                rebuild_head_binding: true,
            };
        }
        let lower = item.display_name.to_ascii_lowercase();
        let sub_lower = item.sub_category.to_ascii_lowercase();
        let is_bag_or_gear = is_overlay_gear_category(&sub_lower)
            || lower.contains("bag")
            || lower.contains("backpack")
            || lower.contains("duffle")
            || lower.contains("duffel")
            || lower.contains("satchel")
            || lower.contains("holster")
            || lower.contains("pouch")
            || lower.contains("parachute");
        if is_bag_or_gear {
            return OutfitApplyFlags::OVERLAY_KEEP_EXISTING;
        }
    }
    OutfitApplyFlags::REPLACE_SLOT
}

/// Starter strip categories with overlay bag protection: when `preserve_overlay_gear` is `true`,
/// `"bags"` is omitted so an equipped overlay bag/gear item is not stripped off.
pub fn strip_categories_preserving_overlay_gear(preserve_overlay_gear: bool) -> Vec<u32> {
    strip_list_preserving_overlay_gear(plain_starter_strip_categories(), preserve_overlay_gear)
}

/// [`accessory_strip_categories`] with the same overlay-bag protection, for game characters.
pub fn accessory_strip_preserving_overlay_gear(preserve_overlay_gear: bool) -> Vec<u32> {
    strip_list_preserving_overlay_gear(accessory_strip_categories(), preserve_overlay_gear)
}

fn strip_list_preserving_overlay_gear(mut cats: Vec<u32>, preserve_overlay_gear: bool) -> Vec<u32> {
    if preserve_overlay_gear {
        let bags_hash = joaat("bags");
        cats.retain(|&c| c != bags_hash);
    }
    cats
}

/// Category hashes for `names` with the `alt` and `proxy` variant of each (the game keeps all
/// three for every clothing category).
fn category_variants(names: &[&str]) -> Vec<u32> {
    names
        .iter()
        .flat_map(|n| {
            [
                joaat(n),
                joaat(&format!("alt{n}")),
                joaat(&format!("proxy{n}")),
            ]
        })
        .collect()
}

/// A game character's own upper-body clothing: taken off when the player picks a top, so its
/// jacket, hoodie, vest or harness does not stay over the chosen top (seen on 2026-12-11: a
/// hoodie hid the chosen T-shirt, a police harness sat over it).
pub fn npc_upper_categories() -> Vec<u32> {
    let mut cats = category_variants(&[
        "shirts",
        "tshirts",
        "tanktops",
        "sweatshirts",
        "hoodies",
        "jackets",
        "coats",
        "vests",
        "gilets",
        "armortorso",
        "armorarm",
        "suspenders",
        "aprons",
        "holstersshoulder",
    ]);
    // Unnamed category of the police chest rig (`s_m_m_dirtycops_01`), seen on 2026-12-11
    // staying over the chosen top.
    cats.push(0x6283_5DE4);
    cats
}

/// A game character's own legwear: taken off when the player picks pants.
pub fn npc_lower_categories() -> Vec<u32> {
    let mut cats = category_variants(&["pants", "shorts", "skirts", "armorleg", "holstersleg"]);
    // Unnamed categories of the police duty belt and the gear on it, seen on 2026-12-11 on every
    // police model, staying over the chosen pants.
    cats.extend([0xCB93_90D3, 0xF964_BFB7]);
    cats
}

/// A game character's own dress, costume or one-piece: taken off only when the player picks both
/// a top and pants, so the legs or chest are never left bare.
pub fn npc_full_body_categories() -> Vec<u32> {
    category_variants(&["dress", "costume", "cycling"])
}

/// A game character's own footwear: taken off when the player picks shoes.
pub fn npc_feet_categories() -> Vec<u32> {
    category_variants(&["shoes", "boots"])
}

/// Returns `true` if `cat` is a protected base body/skin category that must never be removed.
#[inline]
pub fn is_protected_body_category(cat: u32) -> bool {
    PROTECTED_BODY_CATEGORIES.contains(&cat)
}

/// Returns `true` if the ped currently wears base body layers (`basetops`+`basebottoms` or
/// `bodyuppers`+`bodylowers`), meaning outer clothing can be safely stripped without hollow gaps.
pub fn has_base_body_layers(worn_categories: &[u32]) -> bool {
    let has_base_pair =
        worn_categories.contains(&CAT_BASETOPS) && worn_categories.contains(&CAT_BASEBOTTOMS);
    let has_body_pair =
        worn_categories.contains(&CAT_BODYUPPERS) && worn_categories.contains(&CAT_BODYLOWERS);
    has_base_pair || has_body_pair
}

/// Filters `requested` category hashes through the critical body-layer guard:
/// - Never includes any [`PROTECTED_BODY_CATEGORIES`].
/// - If the ped lacks both `basetops`+`basebottoms` and `bodyuppers`+`bodylowers`, only allows
///   known accessory categories so outer garments are never stripped into an invisible torso/legs.
pub fn filter_safe_remove_categories(requested: &[u32], worn_categories: &[u32]) -> Vec<u32> {
    let can_strip_covering = has_base_body_layers(worn_categories);
    let plain_acc = plain_starter_strip_categories();
    let mut out = Vec::with_capacity(requested.len());
    for &cat in requested {
        if cat == 0 || is_protected_body_category(cat) {
            continue;
        }
        if !can_strip_covering
            && !SAFE_ACCESSORY_ONLY_CATEGORIES.contains(&cat)
            && !plain_acc.contains(&cat)
        {
            continue;
        }
        if !out.contains(&cat) {
            out.push(cat);
        }
    }
    out
}

/// Body-shape parameter store control IDs (`type == 0x2DEEFADD`).
pub const CTRL_CHEST_FAT_MORE: u32 = 0xFBC1_8785;
pub const CTRL_CHEST_FAT_LESS: u32 = 0x4716_4EB7;
pub const CTRL_CHEST_MUSCLE: u32 = 0xF8CA_1901;
pub const CTRL_BELLY_FAT_MORE: u32 = 0xEFC8_58C0;
pub const CTRL_BELLY_FAT_LESS: u32 = 0x74A5_940E;
pub const CTRL_BELLY_MUSCLE: u32 = 0x860A_629A;
pub const CTRL_HIP_FAT_MORE: u32 = 0x0978_BF99;
pub const CTRL_HIP_FAT_LESS: u32 = 0x596B_89F1;
pub const CTRL_HIP_WIDTH: u32 = 0x6C83_D62B;
pub const CTRL_THIGH_MUSCLE: u32 = 0x9E37_DC2E;
pub const CTRL_SHOULDER_MUSCLE: u32 = 0xAB82_DA7B;
pub const CTRL_BICEPS: u32 = 0xC0FD_5915;
pub const CTRL_BACK_MUSCLE: u32 = 0x083E_8443;

/// Safe minimum and maximum range for `body_set_control_param`.
pub const BODY_SLIDER_MIN: f32 = -0.5;
pub const BODY_SLIDER_MAX: f32 = 1.5;

/// Clamps a body-shape slider to `[-0.5, 1.5]`, returning `None` for NaN/Inf.
#[inline]
pub fn clamp_body_slider(v: f32) -> Option<f32> {
    v.is_finite()
        .then(|| v.clamp(BODY_SLIDER_MIN, BODY_SLIDER_MAX))
}

/// Encodes an optional body-shape morph float (`[-0.5, +1.5]` in 0.1 steps) into a compact `u8`
/// (`0` = default/`None`, `1..=21` = `-0.5..=+1.5`) for zero-breakage multiplayer & SQLite sync.
pub fn encode_body_slider_u8(v: Option<f32>) -> u8 {
    let Some(clamped) = v.and_then(clamp_body_slider) else {
        return 0;
    };
    if clamped.abs() < 0.01 {
        return 0;
    }
    let step = ((clamped - BODY_SLIDER_MIN) * 10.0).round() as i32;
    (step.clamp(0, 20) + 1) as u8
}

/// Decodes a compact `u8` encoded by [`encode_body_slider_u8`] back into an optional `[-0.5, +1.5]` float.
pub fn decode_body_slider_u8(raw: u8) -> Option<f32> {
    if raw == 0 || raw > 21 {
        return None;
    }
    let val = (((i32::from(raw) - 1) as f32) * 0.1 + BODY_SLIDER_MIN) * 10.0;
    let rounded = val.round() / 10.0;
    if rounded.abs() < 0.01 {
        None
    } else {
        Some(rounded.clamp(BODY_SLIDER_MIN, BODY_SLIDER_MAX))
    }
}

/// Optional body-shape morph sliders (`[-0.5, 1.5]`, `None` = unchanged).
#[derive(Copy, Clone, Debug, Default, PartialEq)]
pub struct BodyShapeSliders {
    pub chest: Option<f32>,
    pub belly: Option<f32>,
    pub muscle: Option<f32>,
    pub hip: Option<f32>,
    pub shoulder: Option<f32>,
    pub parts: BodyParts,
}

impl BodyShapeSliders {
    /// Returns `true` if at least one finite slider is requested.
    pub fn has_any(&self) -> bool {
        self.chest.and_then(clamp_body_slider).is_some()
            || self.belly.and_then(clamp_body_slider).is_some()
            || self.muscle.and_then(clamp_body_slider).is_some()
            || self.hip.and_then(clamp_body_slider).is_some()
            || self.shoulder.and_then(clamp_body_slider).is_some()
            || self.parts.iter().any(Option::is_some)
    }

    /// Expands the high-level sliders into `(control_id, clamped_value)` pairs for
    /// `body_set_control_param`.
    pub fn to_control_pairs(&self) -> Vec<(u32, f32)> {
        let mut pairs = Vec::with_capacity(10);
        if let Some(v) = self.chest.and_then(clamp_body_slider) {
            if v >= 0.0 {
                pairs.push((CTRL_CHEST_FAT_MORE, v));
                pairs.push((CTRL_CHEST_FAT_LESS, 0.0));
            } else {
                pairs.push((CTRL_CHEST_FAT_MORE, 0.0));
                pairs.push((CTRL_CHEST_FAT_LESS, -v));
            }
        }
        if let Some(v) = self.belly.and_then(clamp_body_slider) {
            if v >= 0.0 {
                pairs.push((CTRL_BELLY_FAT_MORE, v));
                pairs.push((CTRL_BELLY_FAT_LESS, 0.0));
            } else {
                pairs.push((CTRL_BELLY_FAT_MORE, 0.0));
                pairs.push((CTRL_BELLY_FAT_LESS, -v));
            }
        }
        if let Some(v) = self.muscle.and_then(clamp_body_slider) {
            pairs.push((CTRL_CHEST_MUSCLE, v));
            pairs.push((CTRL_BELLY_MUSCLE, v));
            pairs.push((CTRL_BICEPS, v));
            pairs.push((CTRL_BACK_MUSCLE, v));
            pairs.push((CTRL_THIGH_MUSCLE, v));
        }
        if let Some(v) = self.hip.and_then(clamp_body_slider) {
            if v >= 0.0 {
                pairs.push((CTRL_HIP_FAT_MORE, v));
                pairs.push((CTRL_HIP_FAT_LESS, 0.0));
            } else {
                pairs.push((CTRL_HIP_FAT_MORE, 0.0));
                pairs.push((CTRL_HIP_FAT_LESS, -v));
            }
            pairs.push((CTRL_HIP_WIDTH, v));
        }
        if let Some(v) = self.shoulder.and_then(clamp_body_slider) {
            pairs.push((CTRL_SHOULDER_MUSCLE, v));
        }
        body_parts::override_parts(&mut pairs, &self.parts);
        pairs
    }
}

// ---------------------------------------------------------------------------
// ABI Structs (16-byte aligned Key & Pos4, 32-byte zeroed Delegate)
// ---------------------------------------------------------------------------

/// 16-byte aligned MetaPed 12-byte asset key buffer.
#[repr(C, align(16))]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct AlignedKey16 {
    pub bytes: [u8; 16],
}

/// 16-byte aligned 4-float position vector required by `metaped_request_asset` (`vmovaps`).
#[repr(C, align(16))]
#[derive(Copy, Clone, Debug, Default)]
pub struct AlignedPos4 {
    pub xyzw: [f32; 4],
}

impl AlignedPos4 {
    #[inline]
    pub const fn from_xyz(pos: [f32; 3]) -> Self {
        Self {
            xyzw: [pos[0], pos[1], pos[2], 0.0],
        }
    }
}

/// Zeroed 32-byte RAGE9 delegate (`{ ctx, invoke, copy, destroy }`).
#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct RageDelegate {
    pub ctx: usize,
    pub invoke: usize,
    pub copy: usize,
    pub destroy: usize,
}

/// Category hash slice passed to `metaped_remove_categories`.
#[repr(C)]
#[derive(Copy, Clone, Debug)]
struct CategorySlice {
    ptr: *const u32,
    count: u32,
    pad: u32,
}

/// Worn component descriptor read safely from `CMetaPed`.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct WornComponent {
    pub item_hash: u32,
    pub category_hash: u32,
}

// ---------------------------------------------------------------------------
// Pointer Validation & Safe Engine Helpers
// ---------------------------------------------------------------------------

const MIN_USER_PTR: usize = 0x0000_0000_0001_0000;
const MAX_USER_PTR: usize = 0x0000_7FFF_FFFF_0000;

const PED_MODEL_INFO_OFF: usize = 0x20;
const PED_ECS_HANDLE_OFF: usize = 0x9C;
const MODEL_INFO_GENDER_HASH_OFF: usize = 0x264;
const GENDER_MALE_HASH: u32 = 0xF6A7_0676;

const METAPED_BODY_ENTRY_COUNT_OFF: usize = 0x154;
const METAPED_BODY_LIST_PTR_OFF: usize = 0x158;
const METAPED_BODY_ENTRY_KIND_OFF: usize = 0x184;
const METAPED_COMP_COUNT_OFF: usize = 0x160;
const METAPED_COMP_BLOCKS_OFF: usize = 0x168;
const METAPED_MAX_COMPONENTS: usize = 512;

/// Default RAGE9 ped outfit body-kind value used when a ped's clothing component (`0x07`) has
/// zero body entries or an uninitialized/sentinel (`0xFF`) first-entry kind byte.
pub const DEFAULT_OUTFIT_BODY_KIND: u8 = 2;

/// Safe body-key metadata extracted from a ped's clothing component (`0x07`).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct OutfitBodyKey {
    /// Resolved body kind byte (always valid; falls back to [`DEFAULT_OUTFIT_BODY_KIND`] = 2).
    pub body_kind: u8,
    /// Ped gender derived from `CBaseModelInfo`.
    pub gender: WardrobeGender,
    /// Raw body entry count at `CMetaPed + 0x154`.
    pub body_entries: u32,
    /// Raw equipped item count at `CMetaPed + 0x160`.
    pub equipped_items: u32,
}

/// Resolves a safe [`OutfitBodyKey`] from raw component fields, guaranteeing a valid fallback
/// body kind (`2`) whenever the ped has no body entries, unreadable list storage, or a sentinel
/// `0xFF` entry kind.
pub const fn resolve_safe_outfit_body_key(
    body_entries: u32,
    first_entry_kind: Option<u8>,
    equipped_items: u32,
    gender: WardrobeGender,
) -> OutfitBodyKey {
    let body_kind = if body_entries == 0 {
        DEFAULT_OUTFIT_BODY_KIND
    } else {
        match first_entry_kind {
            Some(kind) if kind != 0xFF => kind,
            _ => DEFAULT_OUTFIT_BODY_KIND,
        }
    };
    OutfitBodyKey {
        body_kind,
        gender,
        body_entries,
        equipped_items,
    }
}

/// Safely reads a ped's clothing body key from `CMetaPed` (component `0x07`) via
/// `resolved.ped_comp_variation_get`. Every pointer dereference is guarded by
/// [`is_plausible_user_ptr`] and [`is_readable_range`]; missing body entries safely fall back
/// to [`DEFAULT_OUTFIT_BODY_KIND`] (`2`).
pub fn read_ped_clothing_body_key(
    base: usize,
    resolved: &ResolvedMetaPedWardrobe,
    ped_ptr: usize,
) -> Option<OutfitBodyKey> {
    let (ecs_handle, gender_bit) = read_ped_ecs_and_gender(ped_ptr)?;
    let gender = if gender_bit == 0 {
        WardrobeGender::Male
    } else {
        WardrobeGender::Female
    };
    let get_meta_addr = resolve_fn_addr(base, resolved.ped_comp_variation_get)?;
    type GetMetaPedFn = unsafe extern "C" fn(u32) -> usize;
    // SAFETY: `get_meta_addr` resolved from verified AOB and verified readable.
    let get_meta: GetMetaPedFn = unsafe { std::mem::transmute(get_meta_addr) };
    // SAFETY: `ecs_handle` read from validated `CPed*`.
    let meta = unsafe { get_meta(ecs_handle) };
    if !is_plausible_user_ptr(meta) || !is_readable_range(meta, METAPED_COMP_COUNT_OFF + 4) {
        return None;
    }
    // SAFETY: `meta + 0x154..0x164` verified readable.
    let (body_entries, body_list_ptr, equipped_items) = unsafe {
        (
            ptr::read_unaligned((meta + METAPED_BODY_ENTRY_COUNT_OFF) as *const u32),
            ptr::read_unaligned((meta + METAPED_BODY_LIST_PTR_OFF) as *const usize),
            ptr::read_unaligned((meta + METAPED_COMP_COUNT_OFF) as *const u32),
        )
    };
    let first_entry_kind = if body_entries > 0
        && is_plausible_user_ptr(body_list_ptr)
        && is_readable_range(body_list_ptr, METAPED_BODY_ENTRY_KIND_OFF + 1)
    {
        // SAFETY: `body_list_ptr + 0x184` verified readable.
        Some(unsafe {
            ptr::read_unaligned((body_list_ptr + METAPED_BODY_ENTRY_KIND_OFF) as *const u8)
        })
    } else {
        None
    };
    Some(resolve_safe_outfit_body_key(
        body_entries,
        first_entry_kind,
        equipped_items,
        gender,
    ))
}

/// Returns `true` if `addr` is inside the canonical Windows x64 user-space range.
#[inline]
pub const fn is_plausible_user_ptr(addr: usize) -> bool {
    addr >= MIN_USER_PTR && addr < MAX_USER_PTR
}

/// Resolves a function pointer `base + rva` and verifies the target prologue is readable.
#[inline]
fn resolve_fn_addr(base: usize, rva: Option<usize>) -> Option<usize> {
    let addr = base.checked_add(rva?)?;
    (is_plausible_user_ptr(addr) && is_readable_range(addr, 16)).then_some(addr)
}

/// Safely reads `(ecs_handle, gender_bit)` from a live `CPed*`, returning `None` if `ped_ptr` or
/// its `CBaseModelInfo*` is invalid or unreadable.
pub fn read_ped_ecs_and_gender(ped_ptr: usize) -> Option<(u32, u32)> {
    if !is_plausible_user_ptr(ped_ptr) || !is_readable_range(ped_ptr, PED_ECS_HANDLE_OFF + 4) {
        return None;
    }
    // SAFETY: `is_readable_range(ped_ptr, 0xA0)` verified committed readable memory.
    let (model_info, ecs_handle) = unsafe {
        let mi = ptr::read_unaligned((ped_ptr + PED_MODEL_INFO_OFF) as *const usize);
        let ecs = ptr::read_unaligned((ped_ptr + PED_ECS_HANDLE_OFF) as *const u32);
        (mi, ecs)
    };
    if !is_plausible_user_ptr(model_info)
        || !is_readable_range(model_info, MODEL_INFO_GENDER_HASH_OFF + 4)
    {
        return None;
    }
    // SAFETY: `is_readable_range(model_info, 0x268)` verified committed readable memory.
    let gender_hash =
        unsafe { ptr::read_unaligned((model_info + MODEL_INFO_GENDER_HASH_OFF) as *const u32) };
    let gender_bit = u32::from(gender_hash != 0 && gender_hash != GENDER_MALE_HASH);
    Some((ecs_handle, gender_bit))
}

/// Safely inspects all currently worn `CMetaPed` components on `ped_ptr`.
pub fn inspect_worn_components(
    base: usize,
    resolved: &ResolvedMetaPedWardrobe,
    ped_ptr: usize,
) -> Vec<WornComponent> {
    let Some((ecs_handle, _)) = read_ped_ecs_and_gender(ped_ptr) else {
        return Vec::new();
    };
    let Some(get_meta_addr) = resolve_fn_addr(base, resolved.ped_comp_variation_get) else {
        return Vec::new();
    };
    type GetMetaPedFn = unsafe extern "C" fn(u32) -> usize;
    // SAFETY: `get_meta_addr` resolved from verified AOB and verified readable.
    let get_meta: GetMetaPedFn = unsafe { std::mem::transmute(get_meta_addr) };
    // SAFETY: `ecs_handle` read from validated `CPed*`.
    let meta = unsafe { get_meta(ecs_handle) };
    if !is_plausible_user_ptr(meta) || !is_readable_range(meta, METAPED_COMP_BLOCKS_OFF + 8) {
        return Vec::new();
    }
    // SAFETY: `meta + 0x160` verified readable.
    let raw_count = unsafe { ptr::read_unaligned((meta + METAPED_COMP_COUNT_OFF) as *const u32) };
    let count = (raw_count as usize).min(METAPED_MAX_COMPONENTS);
    if count == 0 {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let block_slot = meta + METAPED_COMP_BLOCKS_OFF + (i / 3) * 8;
        if !is_readable_range(block_slot, 8) {
            break;
        }
        // SAFETY: `block_slot` verified readable.
        let block = unsafe { ptr::read_unaligned(block_slot as *const usize) };
        if !is_plausible_user_ptr(block) {
            continue;
        }
        let entry = block + (i % 3) * 0x28;
        if !is_readable_range(entry, 0x10) {
            continue;
        }
        // SAFETY: `entry` verified readable.
        let def = unsafe { ptr::read_unaligned(entry as *const usize) };
        if !is_plausible_user_ptr(def) || !is_readable_range(def, 0x58) {
            continue;
        }
        // SAFETY: `def + 0x50..0x58` verified readable.
        let (item_hash, category_hash) = unsafe {
            (
                ptr::read_unaligned((def + 0x50) as *const u32),
                ptr::read_unaligned((def + 0x54) as *const u32),
            )
        };
        if item_hash != 0 {
            out.push(WornComponent {
                item_hash,
                category_hash,
            });
        }
    }
    out
}

/// Every worn component's 0x28-byte entry as `category:item:hex(entry+8..+0x28)`, for tracing
/// what changes on a piece that was not touched (the shoe tint shift seen on 2026-12-11).
pub fn dump_worn_entries(
    base: usize,
    resolved: &ResolvedMetaPedWardrobe,
    ped_ptr: usize,
) -> String {
    let Some((ecs_handle, _)) = read_ped_ecs_and_gender(ped_ptr) else {
        return String::new();
    };
    let Some(get_meta_addr) = resolve_fn_addr(base, resolved.ped_comp_variation_get) else {
        return String::new();
    };
    type GetMetaPedFn = unsafe extern "C" fn(u32) -> usize;
    // SAFETY: `get_meta_addr` resolved from verified AOB and verified readable.
    let get_meta: GetMetaPedFn = unsafe { std::mem::transmute(get_meta_addr) };
    // SAFETY: `ecs_handle` read from validated `CPed*`.
    let meta = unsafe { get_meta(ecs_handle) };
    if !is_plausible_user_ptr(meta) || !is_readable_range(meta, METAPED_COMP_BLOCKS_OFF + 8) {
        return String::new();
    }
    // SAFETY: `meta + 0x160` verified readable.
    let raw_count = unsafe { ptr::read_unaligned((meta + METAPED_COMP_COUNT_OFF) as *const u32) };
    let count = (raw_count as usize).min(METAPED_MAX_COMPONENTS);
    let mut parts = Vec::with_capacity(count);
    for i in 0..count {
        let block_slot = meta + METAPED_COMP_BLOCKS_OFF + (i / 3) * 8;
        if !is_readable_range(block_slot, 8) {
            break;
        }
        // SAFETY: `block_slot` verified readable.
        let block = unsafe { ptr::read_unaligned(block_slot as *const usize) };
        let entry = block + (i % 3) * 0x28;
        if !is_plausible_user_ptr(block) || !is_readable_range(entry, 0x28) {
            continue;
        }
        let mut bytes = [0u8; 0x28];
        // SAFETY: `entry..entry + 0x28` verified readable.
        unsafe { ptr::copy_nonoverlapping(entry as *const u8, bytes.as_mut_ptr(), 0x28) };
        let def = usize::from_le_bytes(bytes[..8].try_into().unwrap_or_default());
        let (item, cat) = if is_plausible_user_ptr(def) && is_readable_range(def, 0x58) {
            // SAFETY: `def + 0x50..0x58` verified readable.
            unsafe {
                (
                    ptr::read_unaligned((def + 0x50) as *const u32),
                    ptr::read_unaligned((def + 0x54) as *const u32),
                )
            }
        } else {
            (0, 0)
        };
        let hex: String = bytes[8..].iter().map(|b| format!("{b:02x}")).collect();
        parts.push(format!("{cat:08x}:{item:08x}:{hex}"));
    }
    parts.join(",")
}

/// Safely removes a single wardrobe item by hash, refusing to remove protected base body layers.
pub fn remove_item_guarded(
    base: usize,
    resolved: &ResolvedMetaPedWardrobe,
    ped_ptr: usize,
    item_hash: u32,
) -> bool {
    if item_hash == 0 {
        return false;
    }
    let Some((ecs_handle, _)) = read_ped_ecs_and_gender(ped_ptr) else {
        return false;
    };
    let Some(remove_addr) = resolve_fn_addr(base, resolved.metaped_remove_item) else {
        return false;
    };
    let worn = inspect_worn_components(base, resolved, ped_ptr);
    // Only take off what is actually worn (callers pass whole catalog slots).
    let Some(comp) = worn.iter().find(|c| c.item_hash == item_hash) else {
        return false;
    };
    if is_protected_body_category(comp.category_hash) {
        return false;
    }
    type RemoveItemFn = unsafe extern "C" fn(u32, u32, u8);
    // SAFETY: `remove_addr` resolved from verified AOB and verified readable.
    let remove_fn: RemoveItemFn = unsafe { std::mem::transmute(remove_addr) };
    // SAFETY: `ecs_handle` read from validated `CPed*`, protected body layers already guarded.
    unsafe { remove_fn(ecs_handle, item_hash, 0) };
    true
}

/// Safely removes a set of wardrobe categories after filtering through the base body-layer guard.
pub fn remove_categories_guarded(
    base: usize,
    resolved: &ResolvedMetaPedWardrobe,
    ped_ptr: usize,
    categories: &[u32],
) -> usize {
    if categories.is_empty() || read_ped_ecs_and_gender(ped_ptr).is_none() {
        return 0;
    }
    let Some(remove_cats_addr) = resolve_fn_addr(base, resolved.metaped_remove_categories) else {
        return 0;
    };
    let worn_cats: Vec<u32> = inspect_worn_components(base, resolved, ped_ptr)
        .into_iter()
        .map(|c| c.category_hash)
        .collect();
    let safe_cats = filter_safe_remove_categories(categories, &worn_cats);
    if safe_cats.is_empty() {
        return 0;
    }
    let slice = CategorySlice {
        ptr: safe_cats.as_ptr(),
        count: safe_cats.len() as u32,
        pad: 0,
    };
    type RemoveCatsFn = unsafe extern "C" fn(usize, *const CategorySlice, *mut u8, u32);
    // SAFETY: `remove_cats_addr` resolved from verified AOB and verified readable.
    let remove_cats: RemoveCatsFn = unsafe { std::mem::transmute(remove_cats_addr) };
    // SAFETY: `ped_ptr` validated readable, `safe_cats` lives across the call, protected categories excluded.
    unsafe { remove_cats(ped_ptr, &slice, ptr::null_mut(), 0x1D) };
    safe_cats.len()
}

/// Safely resolves the body-shape parameter store pointer for `ped_ptr` using the 3 ECS component
/// type bytes (`g_body_comp_type1/2/3`) and `body_entity_from_ecs_id`.
fn resolve_body_param_store(
    base: usize,
    resolved: &ResolvedMetaPedWardrobe,
    ped_ptr: usize,
) -> Option<usize> {
    let (ecs_handle, _) = read_ped_ecs_and_gender(ped_ptr)?;
    let ent_from_ecs_addr = resolve_fn_addr(base, resolved.body_entity_from_ecs_id)?;
    let t1_addr = base.checked_add(resolved.g_body_comp_type1?)?;
    let t2_addr = base.checked_add(resolved.g_body_comp_type2?)?;
    let t3_addr = base.checked_add(resolved.g_body_comp_type3?)?;
    if !is_readable_range(t1_addr, 1)
        || !is_readable_range(t2_addr, 1)
        || !is_readable_range(t3_addr, 1)
    {
        return None;
    }
    // SAFETY: all 3 global component type byte addresses verified readable.
    let (t1, t2, t3) = unsafe {
        (
            ptr::read_unaligned(t1_addr as *const u8),
            ptr::read_unaligned(t2_addr as *const u8),
            ptr::read_unaligned(t3_addr as *const u8),
        )
    };

    type BodyEntFromEcsFn = unsafe extern "C" fn(u32) -> usize;
    // SAFETY: `ent_from_ecs_addr` resolved from verified AOB and verified readable.
    let body_ent_fn: BodyEntFromEcsFn = unsafe { std::mem::transmute(ent_from_ecs_addr) };
    // SAFETY: `ecs_handle` read from validated `CPed*`.
    let ent = unsafe { body_ent_fn(ecs_handle) };

    fn comp_lookup(obj: usize, ty: u8) -> Option<usize> {
        if !is_plausible_user_ptr(obj) {
            return None;
        }
        let table_off = 0x18usize.checked_add(usize::from(ty) * 6)?;
        if !is_readable_range(obj.checked_add(table_off)?, 6) {
            return None;
        }
        for k in 0..6usize {
            // SAFETY: `[obj + table_off, obj + table_off + 6)` verified readable.
            let slot = unsafe { ptr::read_unaligned((obj + table_off + k) as *const u8) };
            if slot != 0x1E {
                let ptr_addr = obj.checked_add(0xA0usize + usize::from(slot) * 8)?;
                if !is_readable_range(ptr_addr, 8) {
                    return None;
                }
                // SAFETY: `ptr_addr` verified readable.
                let comp = unsafe { ptr::read_unaligned(ptr_addr as *const usize) };
                return is_plausible_user_ptr(comp).then_some(comp);
            }
        }
        None
    }

    let x = comp_lookup(ent, t3)?;
    if !is_readable_range(x.checked_add(8)?, 8) {
        return None;
    }
    // SAFETY: `x + 8` verified readable.
    let obj = unsafe { ptr::read_unaligned((x + 8) as *const usize) };
    let a = comp_lookup(obj, t1)?;
    if !is_readable_range(a.checked_add(0x18)?, 8) {
        return None;
    }
    // SAFETY: `a + 0x18` verified readable.
    let c = unsafe { ptr::read_unaligned((a + 0x18) as *const usize) };
    if !is_plausible_user_ptr(c) {
        return None;
    }
    let idx_addr = c.checked_add(0xC0usize + usize::from(t2))?;
    if !is_readable_range(idx_addr, 1) {
        return None;
    }
    // SAFETY: `idx_addr` verified readable.
    let idx = unsafe { ptr::read_unaligned(idx_addr as *const u8) };
    if idx == 0xFF {
        return None;
    }
    let store_slot = c.checked_add(0x10usize + usize::from(idx) * 8)?;
    if !is_readable_range(store_slot, 8) {
        return None;
    }
    // SAFETY: `store_slot` verified readable.
    let store = unsafe { ptr::read_unaligned(store_slot as *const usize) };
    if !is_plausible_user_ptr(store) || !is_readable_range(store, 0xF0) {
        return None;
    }
    Some(store)
}

/// Safely applies body-shape sliders to `ped_ptr` via `body_set_control_param`.
/// Returns the number of controls applied (`0` if symbols/store are unavailable or ped invalid).
pub fn apply_body_shape_sliders(
    base: usize,
    resolved: &ResolvedMetaPedWardrobe,
    ped_ptr: usize,
    sliders: &BodyShapeSliders,
) -> usize {
    let pairs = sliders.to_control_pairs();
    if pairs.is_empty() {
        return 0;
    }
    let Some(set_param_addr) = resolve_fn_addr(base, resolved.body_set_control_param) else {
        return 0;
    };
    let Some(store) = resolve_body_param_store(base, resolved, ped_ptr) else {
        return 0;
    };
    type SetControlParamFn = unsafe extern "C" fn(usize, u32, f32);
    // SAFETY: `set_param_addr` resolved from verified AOB and verified readable.
    let set_param: SetControlParamFn = unsafe { std::mem::transmute(set_param_addr) };
    for &(ctrl_id, value) in &pairs {
        // SAFETY: `store` validated readable across the entire ECS chain, `value` clamped finite.
        unsafe { set_param(store, ctrl_id, value) };
    }
    pairs.len()
}

/// Engine head-size body control (`gcheadscale`, head only; its sibling `0x5EBEBBE7` also
/// stretches the neck). Negative values shrink the head, positive values grow it (checked live
/// from -0.4 to 0.7 on 2026-12-10).
pub const CTRL_HEAD_SCALE: u32 = 0x9C97_8205;
/// Head size for player bases: stock (`0.0`), picked from side-by-side shots of -0.4 to
/// 0.7 next to Jason and Lucia bots (2026-12-10). The old `0.2` made heads bigger. Still written
/// on every spawn so a value left from tuning never sticks.
/// Fixed on purpose: never a Creator slider, and no age control (no child-like characters).
pub const PLAYER_HEAD_SCALE: f32 = 0.0;

/// Live head-size override set by the tuning file (`f32` bits; `u32::MAX` = none).
static HEAD_SCALE_OVERRIDE: std::sync::atomic::AtomicU32 =
    std::sync::atomic::AtomicU32::new(u32::MAX);

/// A head-size value from text: finite and within what still looks like a person.
pub fn parse_head_scale(raw: &str) -> Option<f32> {
    let v: f32 = raw.trim().parse().ok()?;
    (v.is_finite() && (-0.5..=0.8).contains(&v)).then_some(v)
}

/// The head size for player bases: the tuning file's value, else `AMERICASM_HEAD_SCALE`, else
/// [`PLAYER_HEAD_SCALE`].
pub fn player_head_scale() -> f32 {
    let bits = HEAD_SCALE_OVERRIDE.load(std::sync::atomic::Ordering::Relaxed);
    if bits != u32::MAX {
        return f32::from_bits(bits);
    }
    static ENV: std::sync::OnceLock<Option<f32>> = std::sync::OnceLock::new();
    ENV.get_or_init(|| {
        std::env::var("AMERICASM_HEAD_SCALE")
            .ok()
            .and_then(|v| parse_head_scale(&v))
    })
    .unwrap_or(PLAYER_HEAD_SCALE)
}

/// Logs the first write of each (ped, value) pair and each ped whose head could not be set.
fn log_head_scale_once(ped_ptr: usize, value: Option<f32>) {
    static SEEN: std::sync::Mutex<Vec<(usize, u32)>> = std::sync::Mutex::new(Vec::new());
    let key = (ped_ptr, value.map_or(u32::MAX, f32::to_bits));
    let Ok(mut seen) = SEEN.lock() else {
        return;
    };
    if seen.contains(&key) {
        return;
    }
    if seen.len() >= 32 {
        seen.remove(0);
    }
    seen.push(key);
    let detail = match value {
        Some(v) => format!("ped=0x{ped_ptr:x} value={v:.2} written=true"),
        None => format!("ped=0x{ped_ptr:x} written=false (no body control store)"),
    };
    crate::diag_log::log("player_head_scale", &detail);
}

/// Writes [`player_head_scale`] to `ped_ptr`'s head-size control. Returns `true` if written.
pub fn apply_player_head_scale(
    base: usize,
    resolved: &ResolvedMetaPedWardrobe,
    ped_ptr: usize,
) -> bool {
    let Some(set_param_addr) = resolve_fn_addr(base, resolved.body_set_control_param) else {
        return false;
    };
    let Some(store) = resolve_body_param_store(base, resolved, ped_ptr) else {
        log_head_scale_once(ped_ptr, None);
        return false;
    };
    let value = player_head_scale();
    type SetControlParamFn = unsafe extern "C" fn(usize, u32, f32);
    // SAFETY: `set_param_addr` resolved from verified AOB and verified readable.
    let set_param: SetControlParamFn = unsafe { std::mem::transmute(set_param_addr) };
    // SAFETY: `store` validated readable across the entire ECS chain; value clamped finite.
    unsafe { set_param(store, CTRL_HEAD_SCALE, value) };
    log_head_scale_once(ped_ptr, Some(value));
    true
}

/// With `AMERICASM_HEAD_SCALE_FILE=<path>` (tuning only): once a second, reads the head size from
/// that file and holds it on the local player base, so sizes can be compared without a restart.
pub fn tick_head_scale_tuning(
    base: usize,
    resolved: &ResolvedMetaPedWardrobe,
    local_ped: usize,
    now: std::time::Instant,
) {
    static LAST: std::sync::Mutex<Option<std::time::Instant>> = std::sync::Mutex::new(None);
    let Some(path) = std::env::var_os("AMERICASM_HEAD_SCALE_FILE") else {
        return;
    };
    let Ok(mut last) = LAST.try_lock() else {
        return;
    };
    if last.is_some_and(|t| now.saturating_duration_since(t) < std::time::Duration::from_secs(1)) {
        return;
    }
    *last = Some(now);
    if let Some(v) = std::fs::read_to_string(&path)
        .ok()
        .and_then(|s| parse_head_scale(&s))
    {
        let old = HEAD_SCALE_OVERRIDE.swap(v.to_bits(), std::sync::atomic::Ordering::Relaxed);
        if old != v.to_bits() {
            crate::diag_log::log("head_scale_tuning", &format!("value={v:.2}"));
        }
    }
    apply_player_head_scale(base, resolved, local_ped);
}

// ---------------------------------------------------------------------------
// Non-Blocking Async Streaming & Direct-Equip Queue (`MetaPedWardrobeManager`)
// ---------------------------------------------------------------------------

/// High-level wardrobe + body-shape application request for a local or remote ped.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct WardrobeRequest {
    /// Non-zero 32-bit RAGE9 MetaPed wardrobe item hashes to stream & equip.
    pub items: Vec<u32>,
    /// Optional 32-bit item hashes to remove safely before equipping.
    pub remove_items: Vec<u32>,
    /// Optional category hashes to clear safely (body-layer-guarded) before equipping.
    pub remove_categories: Vec<u32>,
    /// Optional body-shape sliders (`chest`, `belly`, `muscle`, `hip`, `shoulder`).
    pub body_shape: BodyShapeSliders,
    /// Set [`PLAYER_HEAD_SCALE`] (only for the freemode player bases, never story or NPC peds).
    pub player_head: bool,
}

/// The two freemode bases the Creator offers; only these get [`PLAYER_HEAD_SCALE`].
pub fn is_player_base_model(model: u64) -> bool {
    crate::overlay_ui::RP_PED_PRESETS
        .iter()
        .any(|&(_, m)| m == model)
}

impl WardrobeRequest {
    /// Builds a [`WardrobeRequest`] from a Character Creator [`crate::overlay_ui::CreatorAppearanceDraft`].
    pub fn from_draft(draft: &crate::overlay_ui::CreatorAppearanceDraft) -> Self {
        let mut items = Vec::with_capacity(8);
        for hash in [
            draft.hair_item_hash,
            draft.hair_color_item_hash,
            draft.beard_item_hash,
            draft.eyebrows_item_hash,
            draft.top_item_hash,
            draft.pants_item_hash,
            draft.shoes_item_hash,
            draft.accessory_item_hash,
            draft.hat_item_hash,
            draft.glasses_item_hash,
        ] {
            if hash != 0 && !items.contains(&hash) {
                items.push(hash);
            }
        }
        pair_beard_color(
            &mut items,
            draft.beard_item_hash,
            draft.hair_color_item_hash,
        );
        let remove_categories = if draft.beard_item_hash == 0 {
            vec![CAT_BEARD, CAT_BEARDCOLOR]
        } else {
            Vec::new()
        };
        Self {
            items,
            remove_items: Vec::new(),
            remove_categories,
            body_shape: BodyShapeSliders {
                chest: draft.body_chest.and_then(clamp_body_slider),
                belly: draft.body_belly.and_then(clamp_body_slider),
                muscle: draft.body_muscle.and_then(clamp_body_slider),
                hip: draft.body_hip.and_then(clamp_body_slider),
                shoulder: draft.body_shoulder.and_then(clamp_body_slider),
                parts: body_parts(draft.ped_model, &draft.body_settings()),
            },
            player_head: is_player_base_model(draft.ped_model),
        }
    }

    /// Returns `true` if the request contains no items, removals, or body-shape sliders.
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
            && self.remove_items.is_empty()
            && self.remove_categories.is_empty()
            && !self.body_shape.has_any()
            && !self.player_head
    }
}

/// Summary counters returned by [`MetaPedWardrobeManager::tick`].
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct WardrobeTickStats {
    pub requested: usize,
    pub equipped: usize,
    pub body_applied: usize,
    pub expired: usize,
    pub active_peds: usize,
}

#[derive(Clone, Debug)]
enum ItemState {
    PendingBuild,
    Streaming {
        key: AlignedKey16,
        ticks_waited: u16,
    },
    ReadyToEquip {
        key: AlignedKey16,
        retries: u8,
    },
    Done,
}

#[derive(Clone, Debug)]
struct QueuedItem {
    item_hash: u32,
    state: ItemState,
}

#[derive(Clone, Debug)]
struct PedWardrobeJob {
    ped_ptr: usize,
    pos: [f32; 3],
    removals_done: bool,
    remove_items: Vec<u32>,
    remove_categories: Vec<u32>,
    items: Vec<QueuedItem>,
    body_shape: BodyShapeSliders,
    body_done: bool,
    player_head: bool,
    queued_at: std::time::Instant,
    repasses_done: usize,
    /// Earliest time the job touches the ped (v10.19): a ped dressed in its first 750 ms stays
    /// bare.
    start_at: std::time::Instant,
    /// Worn-list read-back (v10.19, vimp item 5): when the items last settled, the passes done,
    /// how many items were missing at the last one, and whether it is over.
    settled_at: Option<std::time::Instant>,
    readback_passes: u8,
    readback_missing: Option<usize>,
    readback_done: bool,
    /// Beard and beard colour items: after they are on, the look is rebuilt through the outfit
    /// collection so the beard binds to the head (3.0.0).
    head_pieces: Vec<u32>,
    head_rebind_pending: bool,
    head_rebind_tries: u8,
}

/// Outfit-collection rebuild attempts per job before giving up.
const HEAD_REBIND_MAX_TRIES: u8 = 3;

/// A ped dressed sooner than this after it was created stays bare (vimp, item 5).
pub const FRESH_PED_DRESS_DELAY: std::time::Duration = std::time::Duration::from_millis(750);
/// How long after the items are on the worn list is read back, and the most re-dress passes.
const READBACK_AFTER: std::time::Duration = std::time::Duration::from_millis(1500);
const READBACK_MAX_PASSES: u8 = 4;

/// What a worn-list read-back does next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReadbackStep {
    /// Everything asked for is worn.
    Done,
    /// Put the missing items on again.
    Redress,
    /// Out of passes, or the last pass did not help: leave it.
    GiveUp,
}

/// `missing` items are not worn after `passes` re-dress passes; `last_missing` were missing at
/// the last one. A pass is repeated only while it helps.
fn readback_step(missing: usize, passes: u8, last_missing: Option<usize>) -> ReadbackStep {
    if missing == 0 {
        ReadbackStep::Done
    } else if passes >= READBACK_MAX_PASSES || last_missing.is_some_and(|n| missing >= n) {
        ReadbackStep::GiveUp
    } else {
        ReadbackStep::Redress
    }
}

/// The job's items that are not on the worn list.
fn missing_items(items: &[QueuedItem], worn: &[WornComponent]) -> Vec<u32> {
    items
        .iter()
        .map(|i| i.item_hash)
        .filter(|h| !worn.iter().any(|c| c.item_hash == *h))
        .collect()
}

/// A freshly spawned ped (a remote player, or the local player after a respawn) attaches its
/// preset outfit pieces (cap, beard, gloves) while it streams in, after the first removal pass
/// has already run. Removals run again at these ages so the saved look wins.
const REMOVAL_REPASS_AT: [std::time::Duration; 2] = [
    std::time::Duration::from_millis(1500),
    std::time::Duration::from_secs(5),
];

/// How long after a wardrobe change the head size and body sliders are set again every tick.
const BODY_HOLD: std::time::Duration = std::time::Duration::from_secs(6);

/// Diff between two snapshots of worn MetaPed components (e.g., before and after a top change).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct WornComponentDiff {
    pub added: Vec<WornComponent>,
    pub removed: Vec<WornComponent>,
    pub retained: Vec<WornComponent>,
}

/// Computes which components were added, removed, or retained between `before` and `after`.
pub fn diff_worn_components(before: &[WornComponent], after: &[WornComponent]) -> WornComponentDiff {
    let added = after
        .iter()
        .copied()
        .filter(|c| !before.contains(c))
        .collect();
    let removed = before
        .iter()
        .copied()
        .filter(|c| !after.contains(c))
        .collect();
    let retained = after
        .iter()
        .copied()
        .filter(|c| before.contains(c))
        .collect();
    WornComponentDiff {
        added,
        removed,
        retained,
    }
}

/// Returns only the requested item hashes that were present in `before` (or required in
/// `requested`) and disappeared in `after` (for example, lower garments unexpectedly cleared by
/// the host when changing a top), so only host-reset dependencies are reapplied.
pub fn dropped_requested_items(
    requested: &[u32],
    before: &[WornComponent],
    after: &[WornComponent],
) -> Vec<u32> {
    requested
        .iter()
        .copied()
        .filter(|&h| {
            h != 0
                && before.iter().any(|c| c.item_hash == h)
                && !after.iter().any(|c| c.item_hash == h)
        })
        .collect()
}

/// `remove_categories` minus every category that holds one of `items` on the ped right now.
/// If `worn` is empty while `items` is non-empty (readback unavailable), returns empty so a
/// removal repass never blindly strips categories holding requested items.
fn repass_categories(
    remove_categories: &[u32],
    items: &[QueuedItem],
    worn: &[WornComponent],
) -> Vec<u32> {
    if worn.is_empty() && !items.is_empty() {
        return Vec::new();
    }
    let keep: Vec<u32> = worn
        .iter()
        .filter(|c| items.iter().any(|i| i.item_hash == c.item_hash))
        .map(|c| c.category_hash)
        .collect();
    remove_categories
        .iter()
        .copied()
        .filter(|c| !keep.contains(c))
        .collect()
}

/// Rebuilds the ped's look through the outfit collection with the job's beard pieces inserted.
fn rebind_head_pieces(
    base: usize,
    resolved: &ResolvedMetaPedWardrobe,
    ped_key: u64,
    job: &mut PedWardrobeJob,
) {
    let Some(fns) = crate::outfit_collection::OutfitCollectionFns::resolve(base, resolved) else {
        crate::diag_log::log(
            "beard_rebind",
            &format!("ped={ped_key} skipped=missing_signatures"),
        );
        job.head_rebind_pending = false;
        return;
    };
    if read_ped_ecs_and_gender(job.ped_ptr).is_none() {
        job.head_rebind_pending = false;
        return;
    }
    // SAFETY: tick runs on the main script thread; the ped was validated just above.
    let (outcome, accepted) = unsafe {
        crate::outfit_collection::apply_catalog_pieces(&fns, job.ped_ptr, &job.head_pieces)
    };
    job.head_rebind_tries = job.head_rebind_tries.saturating_add(1);
    let done = outcome == crate::outfit_collection::OutfitApply::Applied
        || job.head_rebind_tries >= HEAD_REBIND_MAX_TRIES;
    if done {
        job.head_rebind_pending = false;
        // The rebuild resets the body controls: set them again after it.
        job.body_done = !job.body_shape.has_any() && !job.player_head;
    }
    crate::diag_log::log(
        "beard_rebind",
        &format!(
            "ped={ped_key} pieces=[{}] inserted={accepted} outcome={outcome:?} try={}",
            job.head_pieces
                .iter()
                .map(|h| format!("{h:08X}"))
                .collect::<Vec<_>>()
                .join(","),
            job.head_rebind_tries
        ),
    );
}

/// Entries of the game's clothing-asset list left free for the game's own characters. Every new
/// piece loaded takes an entry the game keeps for the rest of the session, and a full list stops
/// the game with an assert: seen live on 2026-12-11 after about 1,200 different pieces (list of
/// 1,300; it did not shrink after 90 s idle or a body change). Near the limit new pieces are
/// skipped (the character keeps what it wears) instead.
const ASSET_POOL_RESERVE: u32 = 100;

/// Live count and capacity of the game's clothing-asset entry list, when its global resolved.
pub fn asset_pool_usage(base: usize, resolved: &ResolvedMetaPedWardrobe) -> Option<(u32, u32)> {
    const CAPACITY_OFF: usize = 0x0C;
    const LIVE_OFF: usize = 0x10;
    let global = base.checked_add(resolved.metaped_asset_entry_pool?)?;
    if !is_readable_range(global, 8) {
        return None;
    }
    // SAFETY: `is_readable_range` verified 8 committed readable bytes.
    let pool = unsafe { (global as *const usize).read_unaligned() };
    if !is_plausible_user_ptr(pool) || !is_readable_range(pool, LIVE_OFF + 4) {
        return None;
    }
    // SAFETY: `is_readable_range` verified the header bytes read below.
    let (cap, live) = unsafe {
        (
            ((pool + CAPACITY_OFF) as *const u32).read_unaligned(),
            ((pool + LIVE_OFF) as *const i32).read_unaligned(),
        )
    };
    (cap > 0 && cap <= 1 << 17).then(|| (live.max(0) as u32, cap))
}

/// Whether one more piece may be loaded without running the game's list (`live` of `cap`) full.
pub const fn asset_pool_has_room(live: u32, cap: u32) -> bool {
    live.saturating_add(ASSET_POOL_RESERVE) < cap
}

/// Logged once on the first wardrobe tick: whether the clothing-asset list resolved.
static POOL_INFO_LOGGED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// Logged once on the first release of held asset requests.
static RELEASE_LOGGED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// Logged once when the game's clothing-asset list is near full.
static POOL_FULL_LOGGED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Maximum ticks to wait for a single MetaPed asset to stream before expiring it cleanly.
const MAX_STREAM_WAIT_TICKS: u16 = 180;
/// Maximum busy-queue retries for `metaped_direct_equip_item`.
const MAX_EQUIP_RETRIES: u8 = 16;

/// Non-blocking per-ped MetaPed streaming, direct-equip, guarded removal, and body-shape manager.
///
/// Designed for both the local player (`ped_key = 0`) and remote multiplayer peds
/// (`ped_key = player_id as u64` or entity key). Never holds dangling engine callbacks or blocks
/// the game thread.
#[derive(Debug, Default)]
pub struct MetaPedWardrobeManager {
    jobs: HashMap<u64, PedWardrobeJob>,
    /// One (ped key, body address) per job that equipped at least one piece this tick.
    equipped_peds: Vec<(u64, usize)>,
    /// Asset requests this manager made, released once [`REQUEST_HOLD`] has passed.
    held_requests: Vec<(AlignedKey16, std::time::Instant)>,
}

/// How long an asset request is kept before it is released. Longer than the stream wait and the
/// equip retries together, so the piece is on (the ped then holds the asset itself) or given up.
const REQUEST_HOLD: std::time::Duration = std::time::Duration::from_secs(10);

/// Requests in `held` (requested at the paired instant) that are due for release at `now`;
/// they are taken out of `held`.
fn take_due_requests(
    held: &mut Vec<(AlignedKey16, std::time::Instant)>,
    now: std::time::Instant,
) -> Vec<AlignedKey16> {
    let mut due = Vec::new();
    held.retain(|(key, at)| {
        let release = now.saturating_duration_since(*at) >= REQUEST_HOLD;
        if release {
            due.push(*key);
        }
        !release
    });
    due
}

impl MetaPedWardrobeManager {
    /// Creates an empty wardrobe manager.
    pub fn new() -> Self {
        Self {
            jobs: HashMap::new(),
            equipped_peds: Vec::new(),
            held_requests: Vec::new(),
        }
    }

    /// Releases the asset requests that are due, so the game can free their entries.
    fn release_due_requests(&mut self, base: usize, resolved: &ResolvedMetaPedWardrobe) {
        if self.held_requests.is_empty() {
            return;
        }
        let Some(release_addr) = resolve_fn_addr(base, resolved.metaped_release_asset) else {
            // No release on this build: keep nothing, the pool guard still applies.
            self.held_requests.clear();
            return;
        };
        let due = take_due_requests(&mut self.held_requests, std::time::Instant::now());
        if due.is_empty() {
            return;
        }
        let release_fn: unsafe extern "C" fn(*const u8) =
            // SAFETY: `release_addr` resolved from a verified AOB and verified readable.
            unsafe { std::mem::transmute(release_addr) };
        for key in &due {
            // SAFETY: `key` is the 16-byte aligned key this manager passed to the request.
            unsafe { release_fn(key.bytes.as_ptr()) };
        }
        if !RELEASE_LOGGED.swap(true, std::sync::atomic::Ordering::Relaxed) {
            crate::diag_log::log(
                "metaped_release",
                &format!(
                    "released={} held={} pool={:?}",
                    due.len(),
                    self.held_requests.len(),
                    asset_pool_usage(base, resolved)
                ),
            );
        }
    }

    /// Returns the number of peds with active wardrobe jobs.
    pub fn pending_count(&self) -> usize {
        self.jobs.len()
    }

    /// Cancels and removes any queued wardrobe work for `ped_key` (e.g., on remote ped despawn).
    pub fn cancel_ped(&mut self, ped_key: u64) {
        self.jobs.remove(&ped_key);
    }

    /// Clears all queued wardrobe jobs.
    pub fn clear(&mut self) {
        self.jobs.clear();
        self.equipped_peds.clear();
    }

    /// The jobs that rebuilt a skeleton in the most recent tick.
    pub(crate) fn equipped_peds(&self) -> &[(u64, usize)] {
        &self.equipped_peds
    }

    /// Queues (or replaces) a non-blocking wardrobe & body-shape application for `ped_key`.
    pub fn queue_ped_wardrobe(
        &mut self,
        ped_key: u64,
        ped_ptr: usize,
        pos: [f32; 3],
        req: &WardrobeRequest,
    ) {
        self.queue_ped_wardrobe_from(ped_key, ped_ptr, pos, req, std::time::Instant::now());
    }

    /// [`Self::queue_ped_wardrobe`] that starts no sooner than `start_at` (a fresh ped).
    pub fn queue_ped_wardrobe_from(
        &mut self,
        ped_key: u64,
        ped_ptr: usize,
        pos: [f32; 3],
        req: &WardrobeRequest,
        start_at: std::time::Instant,
    ) {
        if !is_plausible_user_ptr(ped_ptr) || req.is_empty() {
            self.jobs.remove(&ped_key);
            return;
        }
        let mut items = Vec::with_capacity(req.items.len());
        for &hash in &req.items {
            if hash != 0 && !items.iter().any(|q: &QueuedItem| q.item_hash == hash) {
                items.push(QueuedItem {
                    item_hash: hash,
                    state: ItemState::PendingBuild,
                });
            }
        }
        let remove_items: Vec<u32> = req
            .remove_items
            .iter()
            .copied()
            .filter(|&h| h != 0)
            .collect();
        let remove_categories: Vec<u32> = req
            .remove_categories
            .iter()
            .copied()
            .filter(|&c| c != 0 && !is_protected_body_category(c))
            .collect();
        let body_done = !req.body_shape.has_any() && !req.player_head;
        let head_pieces = crate::outfit_collection::head_bound_pieces(&req.items);
        let removals_done = remove_items.is_empty() && remove_categories.is_empty();
        if items.is_empty() && body_done && removals_done {
            self.jobs.remove(&ped_key);
            return;
        }
        self.jobs.insert(
            ped_key,
            PedWardrobeJob {
                ped_ptr,
                pos,
                removals_done,
                remove_items,
                remove_categories,
                items,
                body_shape: req.body_shape,
                body_done,
                player_head: req.player_head,
                queued_at: std::time::Instant::now(),
                repasses_done: 0,
                start_at,
                settled_at: None,
                readback_passes: 0,
                readback_missing: None,
                readback_done: false,
                head_rebind_pending: !head_pieces.is_empty(),
                head_pieces,
                head_rebind_tries: 0,
            },
        );
    }

    /// Advances all queued ped wardrobe jobs by one non-blocking game tick.
    ///
    /// - Validates every `ped_ptr` via [`read_ped_ecs_and_gender`] before touching engine state.
    /// - Evicts jobs whose `ped_ptr` became unreadable/despawned without ever dereferencing stale memory.
    /// - Streams assets via `metaped_build_var12_item` (`pack=0`, `key[10]=0x0F`),
    ///   `metaped_is_asset_resident`, and `metaped_request_asset` (with 16-byte aligned `pos4`
    ///   and zeroed 32-byte delegates).
    /// - Equips resident assets via `metaped_direct_equip_item(ped, key, 1, 0, ...)`.
    /// - Applies guarded removals and `body_set_control_param` body-shape sliders safely.
    pub fn tick(&mut self, base: usize, resolved: &ResolvedMetaPedWardrobe) -> WardrobeTickStats {
        self.equipped_peds.clear();
        let mut stats = WardrobeTickStats::default();
        if base == 0 {
            return stats;
        }
        self.release_due_requests(base, resolved);
        if self.jobs.is_empty() {
            return stats;
        }

        let build_addr = resolve_fn_addr(base, resolved.metaped_build_var12_item);
        let resident_addr = resolve_fn_addr(base, resolved.metaped_is_asset_resident);
        let request_addr = resolve_fn_addr(base, resolved.metaped_request_asset);
        let equip_addr = resolve_fn_addr(base, resolved.metaped_direct_equip_item);
        let can_equip = build_addr.is_some()
            && resident_addr.is_some()
            && request_addr.is_some()
            && equip_addr.is_some();

        let mut finished_keys = Vec::new();
        if !POOL_INFO_LOGGED.swap(true, std::sync::atomic::Ordering::Relaxed) {
            let usage = asset_pool_usage(base, resolved);
            crate::diag_log::log(
                "metaped_pool",
                &format!(
                    "resolved={} usage={usage:?}",
                    resolved.metaped_asset_entry_pool.is_some()
                ),
            );
        }

        for (&ped_key, job) in &mut self.jobs {
            // Re-validate ped pointer on every tick before touching any engine function.
            let Some((_ecs, gender_bit)) = read_ped_ecs_and_gender(job.ped_ptr) else {
                stats.expired += 1;
                finished_keys.push(ped_key);
                continue;
            };
            if std::time::Instant::now() < job.start_at {
                continue;
            }

            // 1. Body-layer-guarded removals (once per job).
            if !job.removals_done {
                for &item_hash in &job.remove_items {
                    if !job.items.iter().any(|q| q.item_hash == item_hash) {
                        let _ = remove_item_guarded(base, resolved, job.ped_ptr, item_hash);
                    }
                }
                if !job.remove_categories.is_empty() {
                    let worn = inspect_worn_components(base, resolved, job.ped_ptr);
                    let cats = if worn.is_empty() {
                        job.remove_categories.clone()
                    } else {
                        repass_categories(&job.remove_categories, &job.items, &worn)
                    };
                    let _ = remove_categories_guarded(base, resolved, job.ped_ptr, &cats);
                }
                job.removals_done = true;
            }

            let equipped_before = stats.equipped;
            // 2. Non-blocking async streaming + direct equip for each wardrobe item.
            if can_equip {
                let build_fn: unsafe extern "C" fn(*mut u8, u32, u32, u32) -> *mut u8 =
                    // SAFETY: `build_addr` resolved from verified AOB and verified readable.
                    unsafe { std::mem::transmute(build_addr.unwrap_or(0)) };
                let is_resident_fn: unsafe extern "C" fn(*const u8) -> u8 =
                    // SAFETY: `resident_addr` resolved from verified AOB and verified readable.
                    unsafe { std::mem::transmute(resident_addr.unwrap_or(0)) };
                let request_fn: unsafe extern "C" fn(
                    *mut u8,
                    *const u8,
                    u32,
                    *const AlignedPos4,
                    *const RageDelegate,
                    *const RageDelegate,
                ) =
                    // SAFETY: `request_addr` resolved from verified AOB and verified readable.
                    unsafe { std::mem::transmute(request_addr.unwrap_or(0)) };
                let direct_equip_fn: unsafe extern "C" fn(
                    usize,
                    *const u8,
                    u32,
                    u64,
                    *const RageDelegate,
                    *const RageDelegate,
                ) -> u8 =
                    // SAFETY: `equip_addr` resolved from verified AOB and verified readable.
                    unsafe { std::mem::transmute(equip_addr.unwrap_or(0)) };

                let pos4 = AlignedPos4::from_xyz(job.pos);
                let empty_d0 = RageDelegate::default();
                let empty_d1 = RageDelegate::default();

                for item in &mut job.items {
                    match &mut item.state {
                        ItemState::PendingBuild => {
                            let mut key = AlignedKey16::default();
                            // SAFETY: `key` is 16-byte aligned; `pack=0` resolves default pack.
                            unsafe {
                                build_fn(key.bytes.as_mut_ptr(), item.item_hash, gender_bit, 0);
                            }
                            let built_hash = u32::from_le_bytes([
                                key.bytes[0],
                                key.bytes[1],
                                key.bytes[2],
                                key.bytes[3],
                            ]);
                            if built_hash != item.item_hash {
                                // Retry with opposite gender bit for unisex hair/eyebrow items whose
                                // default pack variant may only register under gender=0 or gender=1.
                                let alt_gender = u32::from(gender_bit == 0);
                                let mut alt_key = AlignedKey16::default();
                                unsafe {
                                    build_fn(
                                        alt_key.bytes.as_mut_ptr(),
                                        item.item_hash,
                                        alt_gender,
                                        0,
                                    );
                                }
                                let alt_hash = u32::from_le_bytes([
                                    alt_key.bytes[0],
                                    alt_key.bytes[1],
                                    alt_key.bytes[2],
                                    alt_key.bytes[3],
                                ]);
                                if alt_hash == item.item_hash {
                                    key = alt_key;
                                } else {
                                    crate::diag_log::log(
                                        "metaped_item_reject",
                                        &format!(
                                            "stage=build hash=0x{:08x} gender={gender_bit} built=0x{built_hash:08x}",
                                            item.item_hash
                                        ),
                                    );
                                    item.state = ItemState::Done;
                                    stats.expired += 1;
                                    continue;
                                }
                            }
                            // Request all LODs matching the game's StreamAndEquipItem.
                            key.bytes[10] = 0x0F;

                            // SAFETY: `key` is valid 16-byte aligned asset key.
                            let resident = unsafe { is_resident_fn(key.bytes.as_ptr()) } != 0;
                            let pool_full = !resident
                                && asset_pool_usage(base, resolved)
                                    .is_some_and(|(live, cap)| !asset_pool_has_room(live, cap));
                            if resident {
                                item.state = ItemState::ReadyToEquip { key, retries: 0 };
                            } else if pool_full {
                                if !POOL_FULL_LOGGED
                                    .swap(true, std::sync::atomic::Ordering::Relaxed)
                                {
                                    let (live, cap) =
                                        asset_pool_usage(base, resolved).unwrap_or_default();
                                    crate::diag_log::log(
                                        "metaped_pool_full",
                                        &format!(
                                            "live={live} cap={cap} skipped=0x{:08x} (new pieces are not loaded until restart)",
                                            item.item_hash
                                        ),
                                    );
                                }
                                item.state = ItemState::Done;
                                stats.expired += 1;
                            } else {
                                let mut out_key = AlignedKey16::default();
                                // SAFETY: `out_key`, `key`, `pos4` are 16-byte aligned; delegates zeroed.
                                unsafe {
                                    request_fn(
                                        out_key.bytes.as_mut_ptr(),
                                        key.bytes.as_ptr(),
                                        0,
                                        &pos4,
                                        &empty_d0,
                                        &empty_d1,
                                    );
                                }
                                if out_key.bytes[..12] == key.bytes[..12] {
                                    stats.requested += 1;
                                    self.held_requests.push((key, std::time::Instant::now()));
                                    item.state = ItemState::Streaming {
                                        key,
                                        ticks_waited: 0,
                                    };
                                } else {
                                    // Engine rejected asset request — do not stall.
                                    item.state = ItemState::Done;
                                    stats.expired += 1;
                                }
                            }
                        }
                        ItemState::Streaming { key, ticks_waited } => {
                            // SAFETY: `key` is valid 16-byte aligned asset key.
                            let resident = unsafe { is_resident_fn(key.bytes.as_ptr()) } != 0;
                            if resident {
                                let ready_key = *key;
                                item.state = ItemState::ReadyToEquip {
                                    key: ready_key,
                                    retries: 0,
                                };
                            } else {
                                *ticks_waited = ticks_waited.saturating_add(1);
                                if *ticks_waited >= MAX_STREAM_WAIT_TICKS {
                                    item.state = ItemState::Done;
                                    stats.expired += 1;
                                }
                            }
                        }
                        ItemState::ReadyToEquip { key, retries } => {
                            // Re-verify ped pointer immediately before direct equip.
                            if read_ped_ecs_and_gender(job.ped_ptr).is_none() {
                                item.state = ItemState::Done;
                                stats.expired += 1;
                                continue;
                            }
                            // SAFETY: `job.ped_ptr` validated readable, `key` resident & aligned,
                            // mode=1 (item), stamp=0, zeroed delegates.
                            let ok = unsafe {
                                direct_equip_fn(
                                    job.ped_ptr,
                                    key.bytes.as_ptr(),
                                    1,
                                    0,
                                    &empty_d0,
                                    &empty_d1,
                                )
                            };
                            if ok != 0 {
                                item.state = ItemState::Done;
                                stats.equipped += 1;
                            } else {
                                *retries = retries.saturating_add(1);
                                if *retries >= MAX_EQUIP_RETRIES {
                                    item.state = ItemState::Done;
                                    stats.expired += 1;
                                }
                            }
                        }
                        ItemState::Done => {}
                    }
                }
            } else {
                // Direct-equip symbols absent on this build: mark items done cleanly.
                for item in &mut job.items {
                    item.state = ItemState::Done;
                }
            }

            if stats.equipped > equipped_before {
                self.equipped_peds.push((ped_key, job.ped_ptr));
            }

            // 2b. Beards: rebuild the look through the outfit collection once the beard and its
            // colour are on, so the beard binds to the head piece (a single-item equip leaves it
            // floating where the ped stood, or not drawn at all).
            let items_settled = job.items.iter().all(|i| matches!(i.state, ItemState::Done));
            if job.head_rebind_pending && items_settled {
                rebind_head_pieces(base, resolved, ped_key, job);
            }

            // The removal pass rebuilds the look with the base's stock head size, which is bigger
            // than the player head size, and an item that has to stream in arrives frames later:
            // hold the head and body on every tick until then. Seen live on 2026-12-11 as the head
            // growing for about 150 ms whenever a new hair style was picked in the Creator.
            if job.removals_done && !job.body_done {
                if job.player_head {
                    apply_player_head_scale(base, resolved, job.ped_ptr);
                }
                if job.body_shape.has_any() {
                    let _ = apply_body_shape_sliders(base, resolved, job.ped_ptr, &job.body_shape);
                }
            }
            // 3. Body-shape sliders (applied once per job via pointer-validated store), after
            // every item is on: equipping an item (hair above all) resets the head size, and so
            // does the beard rebuild.
            if !job.body_done && job.removals_done && items_settled && !job.head_rebind_pending {
                if job.player_head {
                    apply_player_head_scale(base, resolved, job.ped_ptr);
                }
                let applied =
                    apply_body_shape_sliders(base, resolved, job.ped_ptr, &job.body_shape);
                stats.body_applied += applied;
                job.body_done = true;
            }

            let all_items_done = job.items.iter().all(|i| matches!(i.state, ItemState::Done));
            if job.removals_done && job.body_done && all_items_done {
                let has_removals =
                    !job.remove_items.is_empty() || !job.remove_categories.is_empty();
                let has_body = job.player_head || job.body_shape.has_any();
                let age = job.queued_at.elapsed();
                let removal_due = has_removals
                    && REMOVAL_REPASS_AT
                        .get(job.repasses_done)
                        .is_some_and(|&due| age >= due);
                if removal_due {
                    for &item_hash in &job.remove_items {
                        if !job.items.iter().any(|q| q.item_hash == item_hash) {
                            let _ = remove_item_guarded(base, resolved, job.ped_ptr, item_hash);
                        }
                    }
                    // Never strip a category that holds one of the items this job put on.
                    let worn = inspect_worn_components(base, resolved, job.ped_ptr);
                    let cats = repass_categories(&job.remove_categories, &job.items, &worn);
                    let _ = remove_categories_guarded(base, resolved, job.ped_ptr, &cats);
                    job.repasses_done += 1;
                }
                // Items still streaming in reset the body controls, at any frame: hold them every
                // tick for a while, so the head never shows at the stock size.
                let body_hold = has_body && age < BODY_HOLD;
                if body_hold || (has_body && removal_due) {
                    if job.player_head {
                        apply_player_head_scale(base, resolved, job.ped_ptr);
                    }
                    let _ = apply_body_shape_sliders(base, resolved, job.ped_ptr, &job.body_shape);
                }
                // Read the worn list back and put on again what did not stay on (a body that was
                // not ready, a preset piece that replaced it), while that helps.
                let now = std::time::Instant::now();
                let settled = *job.settled_at.get_or_insert(now);
                if !job.readback_done
                    && !job.items.is_empty()
                    && now.saturating_duration_since(settled) >= READBACK_AFTER
                {
                    let worn = inspect_worn_components(base, resolved, job.ped_ptr);
                    let missing = missing_items(&job.items, &worn);
                    let step = if worn.is_empty() {
                        // The list could not be read: nothing to compare with.
                        ReadbackStep::GiveUp
                    } else {
                        readback_step(missing.len(), job.readback_passes, job.readback_missing)
                    };
                    if step != ReadbackStep::Done || job.readback_passes > 0 {
                        crate::diag_log::log(
                            "wardrobe_readback",
                            &format!(
                                "ped={ped_key} pass={} worn={} items={} missing={} [{}] {:?}",
                                job.readback_passes,
                                worn.len(),
                                job.items.len(),
                                missing.len(),
                                missing
                                    .iter()
                                    .take(6)
                                    .map(|h| format!("{h:08X}"))
                                    .collect::<Vec<_>>()
                                    .join(","),
                                step
                            ),
                        );
                    }
                    match step {
                        ReadbackStep::Done | ReadbackStep::GiveUp => job.readback_done = true,
                        ReadbackStep::Redress => {
                            for item in &mut job.items {
                                if missing.contains(&item.item_hash) {
                                    item.state = ItemState::PendingBuild;
                                }
                            }
                            if missing.iter().any(|h| job.head_pieces.contains(h)) {
                                job.head_rebind_pending = true;
                                job.head_rebind_tries = 0;
                            }
                            job.readback_passes += 1;
                            job.readback_missing = Some(missing.len());
                            job.settled_at = None;
                            // Equipping resets the head size and body sliders: set them again.
                            job.body_done = !has_body;
                        }
                    }
                }
                let readback_pending = !job.readback_done && !job.items.is_empty();
                let removals_pending = has_removals && job.repasses_done < REMOVAL_REPASS_AT.len();
                if !removals_pending && !body_hold && !readback_pending {
                    finished_keys.push(ped_key);
                }
            }
        }

        for k in finished_keys {
            self.jobs.remove(&k);
        }
        stats.active_peds = self.jobs.len();
        stats
    }
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    #[test]
    fn npc_region_categories_hash_known_names() {
        let upper = super::npc_upper_categories();
        assert!(upper.contains(&0x3F50_F104)); // tanktops
        assert!(upper.contains(&0x70D4_BE6A)); // hoodies
        assert!(upper.contains(&0x53D3_02D9)); // proxyjackets
        assert!(upper.contains(&0xF8BB_65BE)); // armortorso
        assert!(super::npc_lower_categories().contains(&0x1D4C_528A)); // pants
        assert!(super::npc_full_body_categories().contains(&0xE067_789F)); // dress
        assert!(super::npc_feet_categories().contains(&0x777E_C6EF)); // boots
        for cat in super::npc_upper_categories() {
            assert!(!super::is_protected_body_category(cat));
        }
    }

    use super::*;
    use std::collections::HashMap;

    /// Earrings and piercings come after every older Accessory piece, so the list positions that
    /// saved looks and older clients use do not move, and the Creator's arrows reach them.
    #[test]
    fn earrings_follow_every_older_accessory_and_are_reachable() {
        for gender in [WardrobeGender::Male, WardrobeGender::Female] {
            let acc = items_for_slot_and_gender(WardrobeSlot::Accessory, gender);
            let first = acc
                .iter()
                .position(|i| i.sub_category == "Earrings & Piercings")
                .expect("earrings for both bodies");
            assert!(
                acc[first..]
                    .iter()
                    .all(|i| i.sub_category == "Earrings & Piercings")
            );
            assert!(acc.iter().all(|i| !i.display_name.is_empty()));
            // Stepping back from "None" lands on the last earring, not a hat or glasses.
            let last = step_plain_accessory(0, -1, gender);
            assert_eq!(usize::from(last), acc.len());
            assert!(!is_grouped_accessory(acc[acc.len() - 1]));
        }
        // They share the game's `piercings` category, which every accessory pick strips first,
        // so a new earring replaces the old one on player bodies and game characters alike.
        assert!(plain_starter_strip_categories().contains(&joaat("piercings")));
        assert!(accessory_strip_categories().contains(&joaat("piercings")));
        let mut hashes = std::collections::HashSet::new();
        assert!(all_items().all(|i| hashes.insert((i.hash, i.gender))));
    }

    #[test]
    fn player_heads_never_grow_and_tuning_values_stay_sane() {
        // Positive grows the head (live check): the player value is stock or smaller.
        let value = std::hint::black_box(PLAYER_HEAD_SCALE);
        assert!((-0.5..=0.0).contains(&value));
        assert_eq!(parse_head_scale(" -0.25 "), Some(-0.25));
        assert_eq!(parse_head_scale("2"), None);
        assert_eq!(parse_head_scale("nan"), None);
    }

    #[test]
    fn the_worn_list_read_back_redresses_only_while_it_helps() {
        assert_eq!(readback_step(0, 0, None), ReadbackStep::Done);
        assert_eq!(readback_step(3, 0, None), ReadbackStep::Redress);
        // The last pass put two of three on: try again.
        assert_eq!(readback_step(1, 1, Some(3)), ReadbackStep::Redress);
        // No better than last time: leave it.
        assert_eq!(readback_step(1, 2, Some(1)), ReadbackStep::GiveUp);
        assert_eq!(readback_step(2, 1, Some(1)), ReadbackStep::GiveUp);
        // Out of passes.
        assert_eq!(
            readback_step(1, READBACK_MAX_PASSES, Some(2)),
            ReadbackStep::GiveUp
        );
        assert_eq!(
            readback_step(0, READBACK_MAX_PASSES, Some(2)),
            ReadbackStep::Done
        );
    }

    #[test]
    fn items_not_on_the_worn_list_are_missing() {
        let items: Vec<QueuedItem> = [0xA1, 0xB2, 0xC3]
            .into_iter()
            .map(|item_hash| QueuedItem {
                item_hash,
                state: ItemState::Done,
            })
            .collect();
        let worn = [
            WornComponent {
                item_hash: 0xB2,
                category_hash: 7,
            },
            WornComponent {
                item_hash: 0xFF,
                category_hash: 8,
            },
        ];
        assert_eq!(missing_items(&items, &worn), vec![0xA1, 0xC3]);
        assert!(missing_items(&items[1..2], &worn).is_empty());
    }

    #[test]
    fn base_metaped_model_hashes_match_murmur3_x64_128_lo() {
        assert_eq!(BASE_METAPED_MODELS.len(), 10);
        assert_eq!(BASE_METAPED_MODELS[0].model_name, "ag_beu_player01_m_00");
        assert_eq!(BASE_METAPED_MODELS[1].model_name, "ag_beu_player02_f_00");
        for model in BASE_METAPED_MODELS {
            assert_eq!(
                murmur3_x64_128_lo(model.model_name),
                model.model_key,
                "hash mismatch for {}",
                model.model_name
            );
        }
        // Extra spec verification anchors:
        assert_eq!(murmur3_x64_128_lo("coquette4"), 0x96F7_9E5E_3405_B7E9);
        assert_eq!(murmur3_x64_128_lo("tempesta"), 0xC5DF_EB18_0225_A12A);
        assert_eq!(joaat("skintone"), CAT_SKINTONE);
        assert_eq!(joaat("basetops"), CAT_BASETOPS);
        assert_eq!(joaat("basebottoms"), CAT_BASEBOTTOMS);
    }

    #[test]
    fn wardrobe_catalog_has_141_unique_items_and_gender_filtering_works() {
        assert_eq!(WARDROBE_CATALOG.len(), 141);
        assert_eq!(
            count_for_slot_and_gender(WardrobeSlot::Hair, WardrobeGender::Male),
            13
        );
        assert_eq!(
            count_for_slot_and_gender(WardrobeSlot::Hair, WardrobeGender::Female),
            16
        );
        assert_eq!(
            count_for_slot_and_gender(WardrobeSlot::FacialHair, WardrobeGender::Male),
            16
        );
        assert_eq!(
            count_for_slot_and_gender(WardrobeSlot::FacialHair, WardrobeGender::Female),
            0
        );
        assert_eq!(
            count_for_slot_and_gender(WardrobeSlot::Eyebrows, WardrobeGender::Male),
            8
        );
        assert_eq!(
            count_for_slot_and_gender(WardrobeSlot::Eyebrows, WardrobeGender::Female),
            8
        );
        assert_eq!(
            count_for_slot_and_gender(WardrobeSlot::HairColor, WardrobeGender::Any),
            16
        );
        // Clothes: the 8 curated items first, then the game's full list for that gender.
        for (slot, male, female) in [
            (WardrobeSlot::Top, 948, 792),
            (WardrobeSlot::Pants, 352, 382),
            (WardrobeSlot::Shoes, 451, 433),
            // Earrings & Piercings add 13 men's and 38 women's pieces at the end.
            (WardrobeSlot::Accessory, 473, 495),
        ] {
            assert_eq!(count_for_slot_and_gender(slot, WardrobeGender::Male), male);
            assert_eq!(
                count_for_slot_and_gender(slot, WardrobeGender::Female),
                female
            );
            for gender in [WardrobeGender::Male, WardrobeGender::Female] {
                let curated = WARDROBE_CATALOG
                    .iter()
                    .filter(|it| it.slot == slot && it.gender.matches(gender));
                for (i, it) in curated.enumerate() {
                    assert_eq!(item_at_slot_and_gender(slot, gender, i), Some(it));
                }
            }
        }
        let mut hashes: Vec<u32> = all_items().map(|it| it.hash).collect();
        let n = hashes.len();
        hashes.sort_unstable();
        hashes.dedup();
        assert_eq!(hashes.len(), n, "every wardrobe hash is listed once");
    }
    #[test]
    fn body_layer_guard_never_removes_protected_categories() {
        let req = [
            CAT_BASETOPS,
            CAT_HEADS,
            CAT_SKINTONE,
            0x1234_5678,
            SAFE_ACCESSORY_ONLY_CATEGORIES[0],
        ];
        // Without base body layers: only accessories are allowed.
        let filtered_no_base = filter_safe_remove_categories(&req, &[0x1234_5678]);
        assert_eq!(filtered_no_base, vec![SAFE_ACCESSORY_ONLY_CATEGORIES[0]]);

        // With basetops + basebottoms: non-protected outer clothes allowed, protected still blocked.
        let filtered_with_base =
            filter_safe_remove_categories(&req, &[CAT_BASETOPS, CAT_BASEBOTTOMS]);
        assert_eq!(
            filtered_with_base,
            vec![0x1234_5678, SAFE_ACCESSORY_ONLY_CATEGORIES[0]]
        );
    }

    #[test]
    fn body_shape_sliders_clamp_safely_and_reject_non_finite() {
        let s = BodyShapeSliders {
            chest: Some(2.5),
            belly: Some(-1.2),
            muscle: Some(f32::NAN),
            hip: Some(0.4),
            shoulder: Some(f32::INFINITY),
            ..Default::default()
        };
        let pairs = s.to_control_pairs();
        assert!(pairs.contains(&(CTRL_CHEST_FAT_MORE, 1.5)));
        assert!(pairs.contains(&(CTRL_BELLY_FAT_LESS, 0.5)));
        assert!(pairs.contains(&(CTRL_HIP_WIDTH, 0.4)));
        assert!(!pairs.iter().any(|&(id, _)| id == CTRL_SHOULDER_MUSCLE));
        assert!(!pairs.iter().any(|&(id, _)| id == CTRL_BICEPS));
    }

    #[test]
    fn manager_safely_evicts_unreadable_or_null_ped_pointers_without_crashing() {
        let mut mgr = MetaPedWardrobeManager::new();
        let req = WardrobeRequest {
            items: vec![0xFBBF_3287, 0xC04C_0DEC],
            ..WardrobeRequest::default()
        };
        // Null pointer rejected upfront.
        mgr.queue_ped_wardrobe(1, 0, [0.0; 3], &req);
        assert_eq!(mgr.pending_count(), 0);

        // Plausible but unmapped address is queued, then safely evicted on tick without crashing.
        mgr.queue_ped_wardrobe(2, 0x0000_0000_1234_0000, [10.0, 20.0, 30.0], &req);
        assert_eq!(mgr.pending_count(), 1);
        let stats = mgr.tick(0x0000_7FF7_0000_0000, &ResolvedMetaPedWardrobe::default());
        assert_eq!(stats.expired, 1);
        assert_eq!(stats.active_peds, 0);
        assert_eq!(mgr.pending_count(), 0);
    }

    #[test]
    fn resolved_metaped_wardrobe_resolves_all_29_symbols() {
        let names = [
            "model_info_from_hash",
            "ped_pool",
            "ped_comp_variation_get",
            "metaped_build_var12_item",
            "resolve_ped_from_ref",
            "metaped_remove_categories",
            "metaped_remove_item",
            "metaped_is_asset_resident",
            "metaped_request_asset",
            "metaped_direct_equip_item",
            "metaped_stream_and_equip_item",
            "metaped_outfit_record",
            "metaped_default_look",
            "look_inv_new",
            "look_inv_attach",
            "look_inv_fill",
            "look_inv_build_async",
            "look_inv_on_built",
            "look_inv_on_failed",
            "body_entity_from_ecs_id",
            "body_set_control_param",
            "g_body_comp_type1",
            "g_body_comp_type2",
            "g_body_comp_type3",
            "skel_get_bone_index",
            "skel_update_object_matrices",
            "skel_pose_from_anim_frame",
            "skel_get_bone_world_pos",
            "skel_get_bone_world_rot",
        ];
        let mut map = HashMap::new();
        for (i, name) in names.iter().enumerate() {
            map.insert((*name).to_owned(), 0x1000 + i * 0x10);
        }
        let resolved = ResolvedMetaPedWardrobe::from_symbol_map(&map);
        assert_eq!(resolved.resolved_count(), 29);
        assert!(resolved.has_direct_equip_pipeline());
        assert!(resolved.has_remove_pipeline());
        assert!(resolved.has_body_shape_pipeline());
    }

    #[test]
    fn alignment_and_size_invariants_match_rage9_abi() {
        assert_eq!(std::mem::align_of::<AlignedKey16>(), 16);
        assert_eq!(std::mem::size_of::<AlignedKey16>(), 16);
        assert_eq!(std::mem::align_of::<AlignedPos4>(), 16);
        assert_eq!(std::mem::size_of::<AlignedPos4>(), 16);
        assert_eq!(std::mem::size_of::<RageDelegate>(), 32);
    }

    #[test]
    fn character_creator_emits_real_wardrobe_hashes_and_filters_by_gender() {
        use crate::overlay_ui::{
            CreatorField, DEFAULT_RP_PED_MODEL, HitAction, InWorldHudSnapshot, OverlayCanvas,
            OverlayCommand, RP_PED_PRESETS, StandaloneOverlayUi,
        };
        use std::time::Instant;

        assert_eq!(DEFAULT_RP_PED_MODEL, 0x682F_7549_0EDA_43FB);
        assert_eq!(RP_PED_PRESETS.len(), 4);
        assert_eq!(RP_PED_PRESETS[3].1, 0x7993_ED5C_A897_8529);

        let mut ui = StandaloneOverlayUi::new("https://americasm.tech");
        let mut canvas = OverlayCanvas::new(1280, 720);
        let hud = InWorldHudSnapshot::default();
        ui.enter_world();
        ui.open_character_creator("Vance");
        ui.render(&mut canvas, &hud);

        let click_action = |ui: &mut StandaloneOverlayUi,
                            canvas: &mut OverlayCanvas,
                            target: HitAction|
         -> Option<OverlayCommand> {
            // The Creator shows one tab at a time: open the tab that has the control.
            let mut found = None;
            for tab in 0..4u8 {
                ui.creator_tab = tab;
                ui.render(canvas, &hud);
                found = ui.hit_rects.iter().find_map(|&(r, a)| (a == target).then_some(r));
                if found.is_some() {
                    break;
                }
            }
            let rect = found.expect("expected hit rect for creator control");
            ui.on_left_click(rect.x + rect.w / 2, rect.y + rect.h / 2, Instant::now())
        };

        // Step Hair, Facial Hair, Top, Pants, Shoes, Accessory, and Body Muscle on Male 01.
        for field in [
            CreatorField::HairStyle,
            CreatorField::BeardStyle,
            CreatorField::TopStyle,
            CreatorField::PantsStyle,
            CreatorField::ShoesStyle,
            CreatorField::AccStyle,
            CreatorField::HatStyle,
            CreatorField::GlassesStyle,
            CreatorField::UnderStyle,
            CreatorField::BodyMuscle,
        ] {
            let cmd = click_action(&mut ui, &mut canvas, HitAction::CreatorAdjust(field, 1));
            assert!(matches!(
                cmd,
                Some(OverlayCommand::PreviewCharacterAppearance(_))
            ));
        }

        let male_draft = ui.creator_appearance;
        assert_eq!(male_draft.hair_item_hash, 0xFBBF_3287);
        assert_eq!(male_draft.beard_item_hash, 0xBD52_7351);
        assert_eq!(male_draft.top_item_hash, 0xC04C_0DEC);
        assert_eq!(male_draft.pants_item_hash, 0x9D58_B3A0);
        assert_eq!(male_draft.shoes_item_hash, 0x32ED_DEE1);
        // Hats and glasses have their own slots; the accessory skips them.
        assert_eq!(male_draft.hat_item_hash, 0xED84_3525);
        assert_eq!(
            find_item_by_hash(male_draft.glasses_item_hash).map(|i| i.sub_category),
            Some("Glasses")
        );
        let acc = find_item_by_hash(male_draft.accessory_item_hash).expect("accessory item");
        assert!(!is_grouped_accessory(acc));
        assert_eq!(male_draft.undershirt, 1);
        assert_eq!(
            male_draft.undershirt_item_hash,
            undershirt_at(WardrobeGender::Male, 1)
        );
        assert_eq!(male_draft.body_muscle, Some(0.1));

        let req = WardrobeRequest::from_draft(&male_draft);
        // The beard is followed by its colour (no hair colour picked: the fallback colour).
        assert_eq!(req.items.len(), 9);
        assert!(req.items.contains(&0xED84_3525));
        let beard_at = req.items.iter().position(|&h| h == 0xBD52_7351).unwrap();
        assert_eq!(req.items[beard_at + 1], 0x83AA_2AEA);
        assert!(req.remove_categories.is_empty());
        assert_eq!(req.body_shape.muscle, Some(0.1));

        // Back from Male 1 wraps to Female (`ag_tss_player02_f_00`, last of the player bodies
        // on a server without game characters): beard resets to 0, clothing re-syncs to Female
        // items.
        ui.set_creator_character_rules(false, Vec::new());
        let next = click_action(&mut ui, &mut canvas, HitAction::CreatorPrevModel);
        assert!(matches!(
            next,
            Some(OverlayCommand::PreviewCharacterAppearance(d)) if d.ped_model == 0x7993_ED5C_A897_8529
        ));
        let fem_draft = ui.creator_appearance;
        assert_eq!(fem_draft.beard_style, 0);
        assert_eq!(fem_draft.beard_item_hash, 0);
        let fem_req = WardrobeRequest::from_draft(&fem_draft);
        assert!(!fem_req.items.contains(&0x83AA_2AEA));
        assert_eq!(fem_req.remove_categories, vec![CAT_BEARD, CAT_BEARDCOLOR]);
        assert_eq!(fem_draft.top_item_hash, 0xC289_6A70);
        assert_eq!(fem_draft.pants_item_hash, 0x0161_CA1E);
        assert_eq!(fem_draft.shoes_item_hash, 0x402A_97EB);
        let fem_acc = find_item_by_hash(fem_draft.accessory_item_hash).expect("female accessory");
        assert!(fem_acc.gender.matches(WardrobeGender::Female) && !is_grouped_accessory(fem_acc));
        let fem_hat = find_item_by_hash(fem_draft.hat_item_hash).expect("female hat");
        assert_eq!(fem_hat.sub_category, "Hats & Caps");
        assert!(fem_hat.gender.matches(WardrobeGender::Female));
    }

    #[test]
    fn equipped_bodies_are_reported_once_and_only_after_a_successful_item() {
        unsafe extern "C" fn build(out: *mut u8, _: u32, _: u32, _: u32) -> *mut u8 {
            out
        }
        unsafe extern "C" fn resident(_: *const u8) -> u8 {
            1
        }
        unsafe extern "C" fn request(
            _: *mut u8,
            _: *const u8,
            _: u32,
            _: *const AlignedPos4,
            _: *const RageDelegate,
            _: *const RageDelegate,
        ) {
        }
        unsafe extern "C" fn equip(
            _: usize,
            key: *const u8,
            _: u32,
            _: u64,
            _: *const RageDelegate,
            _: *const RageDelegate,
        ) -> u8 {
            // SAFETY: the manager passes a 16-byte asset key from the live job.
            unsafe { *key }
        }
        let build = build as *const () as usize;
        let resident = resident as *const () as usize;
        let request = request as *const () as usize;
        let equip = equip as *const () as usize;
        let base = build.min(resident).min(request).min(equip);
        let resolved = ResolvedMetaPedWardrobe {
            metaped_build_var12_item: Some(build - base),
            metaped_is_asset_resident: Some(resident - base),
            metaped_request_asset: Some(request - base),
            metaped_direct_equip_item: Some(equip - base),
            ..Default::default()
        };
        let mut manager = MetaPedWardrobeManager::new();
        let info = [0u8; MODEL_INFO_GENDER_HASH_OFF + 4];
        let mut ped = [[0u8; 256]; 2];
        for (i, body) in ped.iter_mut().enumerate() {
            body[PED_MODEL_INFO_OFF..PED_MODEL_INFO_OFF + size_of::<usize>()]
                .copy_from_slice(&(info.as_ptr() as usize).to_ne_bytes());
            let id = (i + 2) as u64;
            let req = WardrobeRequest {
                items: vec![1, 2],
                ..Default::default()
            };
            manager.queue_ped_wardrobe(id, body.as_ptr() as usize, [0.; 3], &req);
            for item in &mut manager.jobs.get_mut(&id).unwrap().items {
                let mut key = AlignedKey16::default();
                key.bytes[0] = u8::from(i == 0);
                item.state = ItemState::ReadyToEquip { key, retries: 0 };
            }
        }
        assert_eq!(manager.tick(base, &resolved).equipped, 2);
        assert_eq!(manager.equipped_peds(), &[(2, ped[0].as_ptr() as usize)]);
        assert_eq!(manager.tick(base, &resolved).equipped, 0);
        assert!(manager.equipped_peds().is_empty());
        std::hint::black_box((&ped, &info));
    }

    #[test]
    fn asset_requests_are_released_after_the_hold() {
        let t0 = std::time::Instant::now();
        let mut a = AlignedKey16::default();
        a.bytes[0] = 1;
        let mut b = AlignedKey16::default();
        b.bytes[0] = 2;
        let mut held = vec![(a, t0), (b, t0 + std::time::Duration::from_secs(5))];
        assert!(take_due_requests(&mut held, t0 + std::time::Duration::from_secs(9)).is_empty());
        let due = take_due_requests(&mut held, t0 + REQUEST_HOLD);
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].bytes[0], 1);
        assert_eq!(held.len(), 1);
        let due = take_due_requests(&mut held, t0 + REQUEST_HOLD * 2);
        assert_eq!(due.len(), 1);
        assert!(held.is_empty());
    }

    #[test]
    fn the_creator_steps_over_pieces_that_never_show_and_positions_stay() {
        for &(hash, gender) in NEVER_SHOWS {
            let item = find_item_by_hash(hash).expect("hidden piece is still a known item");
            let n = count_for_slot_and_gender(item.slot, gender);
            let at = (0..n)
                .find(|&k| {
                    item_at_slot_and_gender(item.slot, gender, k).is_some_and(|i| i.hash == hash)
                })
                .expect("hidden piece keeps its place in the list");
            // From the piece before it, the arrows land past it, both ways.
            let pos = at as u16 + 1;
            let fwd = step_skipping_never_shows(item.slot, gender, pos - 1, 1, n as u16);
            let back = step_skipping_never_shows(item.slot, gender, pos + 1, -1, n as u16);
            for p in [fwd, back] {
                assert_ne!(p, pos, "{hash:08X} offered");
                assert!(
                    p == 0
                        || !never_shows_on(
                            item_at_slot_and_gender(item.slot, gender, p as usize - 1)
                                .unwrap()
                                .hash,
                            gender
                        )
                );
            }
        }
        assert!(!never_shows_on(
            default_item_for(WardrobeSlot::Hair, WardrobeGender::Female),
            WardrobeGender::Female
        ));
    }

    #[test]
    fn new_pieces_stop_loading_before_the_games_asset_list_is_full() {
        assert!(asset_pool_has_room(84, 1300));
        assert!(asset_pool_has_room(1199, 1300));
        assert!(!asset_pool_has_room(1200, 1300));
        assert!(!asset_pool_has_room(1300, 1300));
        assert!(!asset_pool_has_room(u32::MAX, 1300));
    }

    #[test]
    fn the_chosen_undershirt_goes_under_open_tops_only() {
        let male = WardrobeGender::Male;
        assert!(undershirt_count(male) > 100 && undershirt_count(WardrobeGender::Female) > 100);
        assert_eq!(undershirt_at(male, 0), undershirt_for(male));
        let tee = undershirt_at(male, 5);
        let tee_item = find_item_by_hash(tee).expect("undershirt item");
        assert!(tee_item.display_name.contains("T-Shirt") && tee_item.gender.matches(male));
        // Past the end falls back to the plain T-shirt.
        assert_eq!(undershirt_at(male, u16::MAX), undershirt_for(male));

        let jacket = all_items()
            .find(|it| it.gender.matches(male) && it.sub_category == "Jackets & Coats")
            .expect("male jacket")
            .hash;
        let (under, off) = top_layering_with(jacket, tee, male);
        assert_eq!(under, Some(tee));
        assert!(!off.contains(&tee) && !off.contains(&jacket));
        // Nothing chosen: the plain T-shirt, as before.
        assert_eq!(
            top_layering_with(jacket, 0, male).0,
            Some(undershirt_for(male))
        );
        // A closed hoodie hides it, so nothing goes under.
        let hoodie = all_items()
            .find(|it| it.gender.matches(male) && it.sub_category == "Hoodies")
            .expect("male hoodie")
            .hash;
        assert!(!top_shows_undershirt(hoodie));
        assert_eq!(top_layering_with(hoodie, tee, male).0, None);
        // "Default Top" is the undershirt on its own.
        assert_eq!(top_layering_with(0, tee, male).0, Some(tee));
    }

    #[test]
    fn only_the_freemode_bases_get_the_player_head_size() {
        assert!(is_player_base_model(0x682F_7549_0EDA_43FB));
        assert!(is_player_base_model(0x7993_ED5C_A897_8529));
        assert!(is_player_base_model(0x0439_4769_D393_0D70));
        assert!(is_player_base_model(0x16B3_17AF_C9C8_EF3E));
        assert!(!is_player_base_model(0xFBF1_DAE4_1545_B75D)); // Jason
        assert!(!is_player_base_model(0x6B13_B6B4_3F95_9856)); // Lucia
    }

    #[test]
    fn default_hair_pants_and_shoes_name_real_items_for_each_gender() {
        for gender in [WardrobeGender::Male, WardrobeGender::Female] {
            for slot in [WardrobeSlot::Hair, WardrobeSlot::Pants, WardrobeSlot::Shoes] {
                let item = find_item_by_hash(default_item_for(slot, gender))
                    .unwrap_or_else(|| panic!("{slot:?} {gender:?} has no default"));
                assert_eq!(item.slot, slot);
                assert!(item.gender.matches(gender));
            }
        }
        assert_eq!(
            default_item_for(WardrobeSlot::Accessory, WardrobeGender::Male),
            0
        );
    }

    #[test]
    fn late_removal_pass_keeps_the_categories_of_equipped_items() {
        let items = vec![QueuedItem {
            item_hash: 0xAAAA_0001,
            state: ItemState::Done,
        }];
        let worn = [
            WornComponent {
                item_hash: 0xAAAA_0001,
                category_hash: 0x0FB7_213C,
            },
            WornComponent {
                item_hash: 0xBBBB_0002,
                category_hash: 0x1111_1111,
            },
        ];
        let cats = repass_categories(&[0x0FB7_213C, 0x1111_1111], &items, &worn);
        assert_eq!(cats, vec![0x1111_1111]);
    }

    #[test]
    fn tops_replace_each_other_and_open_tops_get_an_undershirt() {
        // Cropped hoodie on the female body: T-shirt underneath, every other top comes off.
        let (under, off) = top_layering(0x7ED8_F429, WardrobeGender::Female);
        assert_eq!(under, Some(0x7B58_5C0F));
        assert!(!off.contains(&0x7ED8_F429) && !off.contains(&0x7B58_5C0F));
        assert!(off.contains(&0xCF26_ABA1) && off.contains(&0xF183_CFBF));
        // A T-shirt needs nothing under it and replaces the undershirt too.
        let (under, off) = top_layering(0xC04C_0DEC, WardrobeGender::Male);
        assert_eq!(under, None);
        assert!(off.contains(&0xCF26_ABA1) && !off.contains(&0xC04C_0DEC));
        // A closed hoodie gets no undershirt (it would poke through).
        assert_eq!(top_layering(0xF183_CFBF, WardrobeGender::Female).0, None);
        // "Default Top" is the plain T-shirt alone (never a bare chest); non-top hashes change
        // nothing.
        let (under, off) = top_layering(0, WardrobeGender::Male);
        assert_eq!(under, Some(0xCF26_ABA1));
        assert!(off.contains(&0x0A9E_B194) && !off.contains(&0xCF26_ABA1));
        assert_eq!(
            top_layering(0x9D58_B3A0, WardrobeGender::Male),
            (None, Vec::new())
        );
        // The female armour layers are part of the always-stripped preset layers.
        assert!(BASE_OUTFIT_LAYER_CATEGORIES.contains(&0x2385_8DCE));
    }

    #[test]
    fn creator_body_settings_override_only_the_selected_controls_after_rejoin() {
        let saved = americasm_proto::CharacterAppearance {
            ped_model: crate::overlay_ui::DEFAULT_RP_PED_MODEL,
            pants_texture: encode_body_slider_u8(Some(0.5)),
            settings: americasm_proto::AppearanceSetting::list_from_text(
                "0:300,2:0,5:-200,6:100,7:600,8:-400,9:800,35:1000,256:2",
            )
            .unwrap(),
            ..Default::default()
        };
        let app = crate::world_sync::parse_appearance_state_bag_json(&saved.to_state_bag_json())
            .expect("replicated Creator appearance");
        assert_eq!(app.settings, saved.settings);
        let pairs = crate::world_sync::parsed_appearance_to_wardrobe_request(&app)
            .body_shape
            .to_control_pairs();
        for expected in [
            (CTRL_CHEST_MUSCLE, 0.3),
            (CTRL_BELLY_MUSCLE, 0.5),
            (CTRL_BICEPS, 0.0),
            (CTRL_BACK_MUSCLE, 0.5),
            (CTRL_HIP_FAT_MORE, 0.0),
            (CTRL_HIP_FAT_LESS, 0.2),
            (CTRL_HIP_WIDTH, 0.1),
            (0x5A50_2AE2, 0.6),
            (0x525A_6395, 0.0),
            (0x7636_CA63, 0.4),
            (CTRL_THIGH_MUSCLE, 0.8),
        ] {
            assert!(pairs.contains(&expected), "missing {expected:?} in {pairs:?}");
        }
        assert_eq!(pairs.len(), 11, "no duplicates or unverified control ids");
    }

    #[test]
    fn creator_body_settings_alone_schedule_the_same_controls_for_preview_and_rejoin() {
        for &(_, ped_model) in crate::overlay_ui::RP_PED_PRESETS {
            let mut draft = crate::overlay_ui::CreatorAppearanceDraft {
                ped_model,
                ..Default::default()
            };
            draft.step_body_part(7, 3);
            let preview = WardrobeRequest::from_draft(&draft);
            assert!(preview.body_shape.has_any());
            assert_eq!(preview.body_shape.to_control_pairs(), [(0x5A50_2AE2, 0.3)]);
            let saved = americasm_proto::CharacterAppearance {
                ped_model,
                settings: draft.body_settings(),
                ..Default::default()
            };
            let parsed = crate::world_sync::parse_appearance_state_bag_json(
                &saved.to_state_bag_json(),
            )
            .unwrap();
            let remote = crate::world_sync::parsed_appearance_to_wardrobe_request(&parsed);
            assert_eq!(remote.body_shape, preview.body_shape);
        }
    }

    #[test]
    fn body_slider_u8_codec_roundtrips_all_steps_and_state_bag_sync() {
        assert_eq!(encode_body_slider_u8(None), 0);
        assert_eq!(encode_body_slider_u8(Some(0.0)), 0);
        assert_eq!(decode_body_slider_u8(0), None);
        assert_eq!(decode_body_slider_u8(99), None);

        for step in -5..=15 {
            let v = (step as f32) * 0.1;
            let enc = encode_body_slider_u8(Some(v));
            let dec = decode_body_slider_u8(enc);
            if step == 0 {
                assert_eq!(enc, 0);
                assert_eq!(dec, None);
            } else {
                let got = dec.expect("non-zero step decodes");
                assert!((got - v).abs() < 1e-5, "step={step} v={v} got={got}");
            }
        }

        // Verify full StateBag -> ParsedAppearance -> WardrobeRequest multiplayer body morph sync.
        let parsed = crate::world_sync::ParsedAppearance {
            pants_texture: encode_body_slider_u8(Some(0.4)),
            shoes_texture: encode_body_slider_u8(Some(0.3)),
            accessories_texture: encode_body_slider_u8(Some(-0.2)),
            ..Default::default()
        };
        let req = crate::world_sync::parsed_appearance_to_wardrobe_request(&parsed);
        assert_eq!(req.body_shape.muscle, Some(0.4));
        assert_eq!(req.body_shape.chest, Some(0.3));
        assert_eq!(req.body_shape.belly, Some(-0.2));
    }

    #[test]
    fn u17_repass_categories_never_strips_blindly_when_worn_readback_is_empty() {
        let items = vec![QueuedItem {
            item_hash: 0x239B_E3CC, // Classic Joggers (Black)
            state: ItemState::Done,
        }];
        let cats = repass_categories(&[0x0FB7_213C, 0x83BC_550A], &items, &[]);
        assert!(
            cats.is_empty(),
            "empty worn readback with active requested items must not strip categories blindly: {cats:x?}"
        );
    }

    #[test]
    fn u17_wardrobe_catalog_pants_and_jogger_labels_match_spec_and_have_unique_hashes() {
        // Every item hash across WARDROBE_CATALOG + FULL_WARDROBE must be unique.
        let mut seen_hashes = std::collections::HashSet::new();
        for item in all_items() {
            assert!(
                seen_hashes.insert(item.hash),
                "duplicate wardrobe hash 0x{:08X} ({})",
                item.hash,
                item.display_name
            );
        }
        // Within WARDROBE_CATALOG, (gender, slot, display_name) must be unique.
        let mut seen_curated = std::collections::HashSet::new();
        for item in WARDROBE_CATALOG {
            assert!(
                seen_curated.insert((item.gender, item.slot, item.display_name)),
                "duplicate curated label {:?} {:?} {:?}",
                item.gender,
                item.slot,
                item.display_name
            );
        }
        // Verify audited black jogger hashes & spec-accurate color descriptions.
        assert_eq!(
            find_item_by_hash(0x239B_E3CC).map(|i| (i.gender, i.display_name)),
            Some((WardrobeGender::Male, "Classic Joggers (Black)"))
        );
        assert_eq!(
            find_item_by_hash(0x9189_88BB).map(|i| (i.gender, i.display_name)),
            Some((WardrobeGender::Male, "Cuffed Joggers (Black)"))
        );
        assert_eq!(
            find_item_by_hash(0x0527_B547).map(|i| (i.gender, i.display_name)),
            Some((WardrobeGender::Female, "Cuffed Joggers (Black)"))
        );
        assert_eq!(
            find_item_by_hash(0x0A2F_89BC).map(|i| i.display_name),
            Some("Bigness Popper Joggers (Dark Blue & Cinnamon)")
        );
        assert_eq!(
            find_item_by_hash(0xD4FE_0A26).map(|i| i.display_name),
            Some("Bigness Popper Joggers (Dark Blue & Cinnamon)")
        );
        assert_eq!(
            find_item_by_hash(0x6FA7_2E98).map(|i| i.display_name),
            Some("Distressed Regular Fit Jeans (Dark Sand Wash)")
        );
        assert_eq!(
            find_item_by_hash(0x3DBB_2BBA).map(|i| i.display_name),
            Some("Canvas High Tops (Brown & Green Tiger Camo)")
        );
        assert_eq!(
            find_item_by_hash(0xAF3B_792A).map(|i| i.display_name),
            Some("Ankle Cushion Logger Boots (Black Leather)")
        );
    }

    #[test]
    fn u17_disambiguated_labels_are_unique_across_full_catalog() {
        let dups = duplicate_display_labels();
        assert!(
            dups.iter().any(|(g, s, name, hashes)| {
                *g == WardrobeGender::Male
                    && *s == WardrobeSlot::Pants
                    && *name == "Classic Joggers (Gray Heather Melange)"
                    && hashes.len() == 2
            }),
            "audit should detect duplicate full-catalog jogger label"
        );
        let a = find_item_by_hash(0x3DF2_B50D).expect("first gray classic joggers");
        let b = find_item_by_hash(0xF3C3_3AF1).expect("second gray classic joggers");
        assert_eq!(
            disambiguated_display_name(a),
            "Classic Joggers (Gray Heather Melange) (Variant 1)"
        );
        assert_eq!(
            disambiguated_display_name(b),
            "Classic Joggers (Gray Heather Melange) (Variant 2)"
        );
        // Unique items keep their exact original label without any suffix.
        let black_classic = find_item_by_hash(0x239B_E3CC).expect("black classic joggers");
        assert_eq!(
            disambiguated_display_name(black_classic),
            "Classic Joggers (Black)"
        );
        // Every (gender, slot, disambiguated_display_name) across the entire 4,352-item catalog is unique.
        let mut seen = std::collections::HashSet::new();
        for item in all_items() {
            let label = disambiguated_display_name(item);
            assert!(
                seen.insert((item.gender, item.slot, label.clone())),
                "collision after disambiguation for {:?} {:?} {label}",
                item.gender,
                item.slot
            );
        }
    }

    #[test]
    fn u17_component_diff_detects_dropped_lower_garment_after_top_change() {
        let top_old = WornComponent {
            item_hash: 0xC04C_0DEC,
            category_hash: 0x1001,
        };
        let top_new = WornComponent {
            item_hash: 0xCF26_ABA1,
            category_hash: 0x1001,
        };
        let pants = WornComponent {
            item_hash: 0x239B_E3CC,
            category_hash: 0x1D4C_528A,
        };
        let shoes = WornComponent {
            item_hash: 0x32ED_DEE1,
            category_hash: 0x2002,
        };
        let before = [top_old, pants, shoes];
        // Suppose host cleared pants unexpectedly when swapping top_old -> top_new, while shoes stayed.
        let after = [top_new, shoes];
        let diff = diff_worn_components(&before, &after);
        assert_eq!(diff.added, vec![top_new]);
        assert_eq!(diff.removed, vec![top_old, pants]);
        assert_eq!(diff.retained, vec![shoes]);

        let requested = [top_new.item_hash, pants.item_hash, shoes.item_hash];
        assert_eq!(
            dropped_requested_items(&requested, &before, &after),
            vec![pants.item_hash],
            "only host-dropped requested dependency (pants) should be reapplied; intact shoes stay untouched"
        );
    }

    #[test]
    fn v3_safe_outfit_body_key_falls_back_to_default_kind_when_missing_or_sentinel() {
        let empty = resolve_safe_outfit_body_key(0, None, 12, WardrobeGender::Male);
        assert_eq!(empty.body_kind, DEFAULT_OUTFIT_BODY_KIND);
        assert_eq!(empty.body_kind, 2);
        assert_eq!(empty.gender, WardrobeGender::Male);
        assert_eq!(empty.equipped_items, 12);

        let sentinel = resolve_safe_outfit_body_key(1, Some(0xFF), 8, WardrobeGender::Female);
        assert_eq!(sentinel.body_kind, DEFAULT_OUTFIT_BODY_KIND);

        let unreadable = resolve_safe_outfit_body_key(2, None, 4, WardrobeGender::Male);
        assert_eq!(unreadable.body_kind, DEFAULT_OUTFIT_BODY_KIND);

        let valid = resolve_safe_outfit_body_key(1, Some(1), 15, WardrobeGender::Female);
        assert_eq!(valid.body_kind, 1);
        assert_eq!(valid.body_entries, 1);
        assert_eq!(valid.equipped_items, 15);
    }

    #[test]
    fn v3_overlay_bag_and_gear_flags_set_keep_existing_and_preserve_strip_categories() {
        assert!(is_overlay_gear_category("bags"));
        assert!(is_overlay_gear_category("Backpacks"));
        assert!(is_overlay_gear_category("altbags"));
        assert!(is_overlay_gear_category("proxyholstersshoulder"));
        assert!(!is_overlay_gear_category("jackets"));
        assert!(!is_overlay_gear_category("pants"));

        let bag_flags = outfit_apply_flags_for_category("bags");
        assert!(
            bag_flags.keep_existing,
            "overlay bags must keep existing worn clothing"
        );
        assert!(!bag_flags.rebuild_head_binding);

        let shirt_flags = outfit_apply_flags_for_category("shirts");
        assert!(!shirt_flags.keep_existing);

        let strip_default = strip_categories_preserving_overlay_gear(false);
        assert!(strip_default.contains(&joaat("bags")));

        let strip_preserving = strip_categories_preserving_overlay_gear(true);
        assert!(
            !strip_preserving.contains(&joaat("bags")),
            "bags category must not be stripped when overlay gear is equipped"
        );
        assert!(strip_preserving.contains(&joaat("hats")));
    }
}
