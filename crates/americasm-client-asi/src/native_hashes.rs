//! Verified RAGE9 64-bit script native hashes and typed argument marshaling helpers.
//!
//! Calling-convention invariants on RAGE9 x86-64:
//! - Entity & request handles are 16-byte GUIDs (`[u64; 2]`), pushed as **two** 64-bit arg slots.
//! - `Vec3` values are 16-byte padded `{ x, y, z, pad }`, pushed as **two** 64-bit arg slots.
//! - Headings are in **radians**.
//! - Vehicle body/engine health values are normalized **`0.0..=1.0`** floats.

use crate::native_invoker::{NativeCallArgs, NativeGuid, NativeVec3};

// =============================================================================
// 1. Entity & Transform Natives
// =============================================================================

pub const DOES_ENTITY_EXIST: u64 = 0xD1F0_E988_2BD4_2914;
pub const GET_ENTITY_MODEL: u64 = 0x6DEF_2C9A_2589_560C;
pub const SET_ENTITY_COORDS: u64 = 0xF9F5_FD94_F97B_C258;
pub const SET_ENTITY_COORDS_NO_OFFSET: u64 = 0x53E2_5C7A_DC65_CCAE;
pub const SET_ENTITY_HEADING: u64 = 0xBA3B_9AE4_30D4_63F9;
pub const SET_ENTITY_VELOCITY: u64 = 0x9169_2E90_E366_4484;
pub const SET_ENTITY_ANGULAR_VELOCITY: u64 = 0x6C02_4422_F1CA_C1EA;
pub const FREEZE_ENTITY_POSITION: u64 = 0x294E_68AB_8261_0485;
pub const SET_ENTITY_AS_MISSION_ENTITY: u64 = 0xF7D1_A791_23E6_3D77;
pub const SET_ENTITY_NO_COLLISION_ENTITY: u64 = 0x7DDC_3C72_1FC8_40F9;
pub const SET_ENTITY_CAN_BE_DAMAGED: u64 = 0x46F1_79E0_F2F9_2ADD;
pub const GET_ENTITY_CAN_BE_DAMAGED: u64 = 0x0D0F_FA02_8A20_618C;
pub const SET_ENTITY_INVINCIBLE: u64 = 0x3BD9_0347_5A3C_78C9;
pub const SET_ENTITY_CAN_BE_DAMAGED_BY_RELATIONSHIP_GROUP: u64 = 0x79B6_1FEA_F10E_504E;
pub const HAS_ENTITY_BEEN_DAMAGED_BY_ENTITY: u64 = 0xEEBC_5379_8491_8413;
pub const CLEAR_ENTITY_LAST_DAMAGE_ENTITY: u64 = 0xB231_02F0_44E6_5382;

// =============================================================================
// 2. Vehicle Condition, Damage, Doors, Tyres & Windows (14 Core + Extras)
// =============================================================================

pub const IS_VEHICLE_DOOR_FULLY_OPEN: u64 = 0xC385_6EF8_851E_6EEB;
pub const IS_VEHICLE_DOOR_DAMAGED: u64 = 0xFD52_CBFD_1686_44A9;
pub const SET_VEHICLE_DOOR_OPEN: u64 = 0x5B98_DBED_AAF3_1C6D;
pub const SET_VEHICLE_DOOR_SHUT: u64 = 0xE02F_15F6_95C3_DB46;
pub const SET_VEHICLE_DOOR_BROKEN: u64 = 0x5E39_287F_6999_30DF;
pub const IS_VEHICLE_TYRE_BURST: u64 = 0x0522_993D_5719_2214;
pub const SET_VEHICLE_TYRE_BURST: u64 = 0x7EBE_F0D1_E7E8_8C8D;
pub const IS_VEHICLE_WINDOW_INTACT: u64 = 0xC1FA_4ED3_F186_EF59;
pub const REMOVE_VEHICLE_WINDOW: u64 = 0xEA0D_220E_8BA0_EA5D;
pub const GET_VEHICLE_BODY_HEALTH: u64 = 0x81CC_3E91_BDEE_C47A;
pub const GET_VEHICLE_ENGINE_HEALTH: u64 = 0xBC4D_DF7E_6F24_0053;
pub const SET_VEHICLE_BODY_HEALTH: u64 = 0x0D73_985F_AA33_551B;
pub const SET_VEHICLE_ENGINE_HEALTH: u64 = 0x74B9_AB10_7423_A466;
pub const SET_VEHICLE_FIXED: u64 = 0x562E_51A9_867E_ED7D;
pub const SET_VEHICLE_TYRE_FIXED: u64 = 0xE96D_F8FD_94B9_3678;
/// `SET_VEHICLE_LIGHTS(vehicle, mode)`: 0 normal, 1 always off, 2 always on.
pub const SET_VEHICLE_LIGHTS: u64 = 0x6AD3_5182_9D60_F5F1;
/// `SET_VEHICLE_FULLBEAM(vehicle, on)`.
pub const SET_VEHICLE_FULLBEAM: u64 = 0x9408_EC23_8C9C_66B2;
/// `SET_VEHICLE_INDICATOR_LIGHTS(vehicle, turn_signal, on)`: signal 0 right, 1 left.
pub const SET_VEHICLE_INDICATOR_LIGHTS: u64 = 0x1561_A233_A564_614A;
/// `SET_EMERGENCY_VEHICLE_SIREN_STATE(vehicle, on)`.
pub const SET_EMERGENCY_VEHICLE_SIREN_STATE: u64 = 0x23E8_2748_BCEE_97B8;
/// `IS_VEHICLE_SIREN_ON(vehicle)`.
pub const IS_VEHICLE_SIREN_ON: u64 = 0x2BD8_340A_7E06_12F6;
pub const SMASH_VEHICLE_WINDOW: u64 = 0x6E20_D1C3_6CF3_23AE;
pub const SET_VEHICLE_DOORS_LOCKED: u64 = 0xF8A2_AA26_6908_7595;
pub const IS_VEHICLE_ALARM_ACTIVATED: u64 = 0xBADB_A0A6_2170_658B;
pub const GET_VEHICLE_PETROL_TANK_HEALTH: u64 = 0x92AF_6741_E1A5_64CA;
pub const SET_VEHICLE_PETROL_TANK_HEALTH: u64 = 0x1C41_36B3_954D_6E71;
pub const SET_VEHICLE_DIRT_LEVEL: u64 = 0x116E_A2F5_8A73_CB9F;
pub const IS_ENTITY_DEAD: u64 = 0x18AF_B445_82A4_E077;
pub const IS_VEHICLE_IN_BURNOUT: u64 = 0x03F9_F3B7_C0AF_D657;
pub const SET_VEHICLE_BURNOUT: u64 = 0x59D3_075D_3CDA_5945;
pub const EXPLODE_VEHICLE: u64 = 0x13A8_9628_8A23_1261;
pub const IS_EXPLOSION_IN_SPHERE: u64 = 0x27D3_446F_29D2_27B9;
pub const IS_EXPLOSION_IN_AREA: u64 = 0xEC5D_A52C_7C6E_45BC;
pub const ADD_EXPLOSION: u64 = 0x6256_DACF_8290_A709;

// =============================================================================
// 3. Vehicle Control, Seating & Appearance Customization
// =============================================================================

pub const APPLY_VEHICLE_PRESET_BY_HASH: u64 = 0x6641_A3E9_5C5A_9BCF;
pub const ADD_VEHICLE_CUSTOM_ITEM: u64 = 0xF8D9_720A_B963_3C40;
pub const REMOVE_VEHICLE_CUSTOM_ITEM: u64 = 0xBAF4_5734_DD93_7C4E;
pub const GET_VEHICLE_CUSTOMIZATION_VALUE_BY_KEY: u64 = 0x5F92_5840_40AF_FA8B;
pub const SET_VEHICLE_ENGINE_ON: u64 = 0x3465_D187_49B3_05EB;
pub const SET_VEHICLE_HANDBRAKE: u64 = 0x3B16_68EF_6E41_AE51;
pub const GET_VEHICLE_MAX_PASSENGERS: u64 = 0xEA19_D1F9_563A_A0E3;
pub const IS_VEHICLE_SEAT_FREE: u64 = 0x355B_131B_1FAD_3E4E;
pub const SET_PED_INTO_VEHICLE: u64 = 0x61E3_F9C2_08A4_F29D;
pub const TASK_ENTER_VEHICLE: u64 = 0xB92F_6357_3DF1_AF55;
pub const TASK_LEAVE_VEHICLE: u64 = 0x44C8_8ED0_1F49_E127;
pub const GET_VEHICLE_PED_IS_ENTERING: u64 = 0x27C8_5A03_06D9_6E51;
pub const GET_SEAT_PED_IS_TRYING_TO_ENTER: u64 = 0x29BE_432D_90B3_7A53;
pub const GET_SEAT_PED_IS_USING: u64 = 0xDDD5_FF1A_B189_34A8;

// =============================================================================
// 4. Ped, Player, PvP, Relationships & Ragdoll
// =============================================================================

pub const PLAYER_PED_ID: u64 = 0x6471_F11F_F69D_8A77;
pub const GET_PLAYER_PED: u64 = 0x2DFE_46C8_D8A0_DAA1;
pub const SET_PED_CAN_RAGDOLL: u64 = 0xA95A_B1D5_4ED7_C88F;
pub const SET_PED_CAN_RAGDOLL_FROM_PLAYER_IMPACT: u64 = 0x16F5_45DA_2066_C11A;
pub const IS_PED_RAGDOLL: u64 = 0xA7E3_A4AA_B81B_1688;
pub const IS_PED_RELOADING: u64 = 0x739B_A6AE_DB4E_FF39;
pub const MAKE_PED_RELOAD: u64 = 0x0081_04EC_861E_1AEE;
pub const IS_PED_FRIENDLY_WITH: u64 = 0x3FC6_097E_2684_3D85;
pub const GET_RELATIONSHIP_BETWEEN_PEDS: u64 = 0xF150_8EDE_145A_52C5;
pub const SET_RELATIONSHIP_BETWEEN_GROUPS: u64 = 0xC8A5_C852_40DA_1476;
pub const GET_PED_RELATIONSHIP_GROUP_HASH: u64 = 0x9D26_A0FB_8242_2FB7;
pub const SET_PED_CONFIG_FLAG: u64 = 0x40BE_3B9C_E6EC_01B3;
pub const FORCE_PED_DEATH: u64 = 0xA2BA_CC75_E317_8AAF;
pub const GET_PED_MAX_ARMOUR_IN_SLOT: u64 = 0x9B2B_5774_6024_69A3;
pub const SET_PED_ARMOUR_IN_SLOT: u64 = 0xC335_7AF4_A6E5_DEC9;
pub const SET_PED_MOVE_RATE_OVERRIDE: u64 = 0x5AF5_C62E_F7A4_07F0;
pub const RESET_PED_MOVE_RATE_OVERRIDE: u64 = 0xA61F_8F08_4BE6_748A;
pub const RESET_PED_STAMINA: u64 = 0x38FC_39F2_C9AE_C500;
pub const IS_PED_JUMPING: u64 = 0xFF5F_4068_3125_43A6;
pub const IS_PED_CLIMBING: u64 = 0xB740_19DC_AC17_34B0;
pub const IS_PED_VAULTING: u64 = 0x0A8C_F4A1_EE83_8F2E;
pub const IS_PED_DUCKING: u64 = 0x4A3A_1814_99F7_9EF6;
pub const IS_PED_GETTING_UP: u64 = 0x0D0F_F113_D58B_1E2A;
pub const WAS_PED_KNOCKED_OUT: u64 = 0x1531_12DE_9E89_808C;
pub const IS_PED_FATALLY_INJURED: u64 = 0xA912_A57F_27C6_BAF8;
pub const IS_PED_IN_WRITHE: u64 = 0xD918_29BF_2149_2ADE;
pub const IS_PED_IN_COMBAT: u64 = 0x9959_D871_B7A6_0E03;
pub const IS_PED_IN_MELEE_COMBAT: u64 = 0xE152_AEA6_B1DF_64D3;
pub const IS_PED_STILL: u64 = 0x1070_FE7F_53D6_DAC1;
pub const IS_PED_WALKING: u64 = 0xD464_F8E5_21B3_E7B4;
pub const IS_PED_RUNNING: u64 = 0xE890_D75D_3AD7_9003;

// =============================================================================
// 5. Weapons, Aiming & Ballistics
// =============================================================================

pub const HIDE_PED_WEAPONS: u64 = 0x21C3_9C13_0333_7791;
pub const REMOVE_ALL_PED_WEAPONS: u64 = 0xF25D_F915_FA38_C5F3;
pub const SET_PED_CURRENT_WEAPON_VISIBLE: u64 = 0x0212_658F_F8DA_5B33;
pub const SET_CURRENT_PED_WEAPON: u64 = 0xAB68_83F3_5209_6D4D;
pub const IS_PED_CURRENT_WEAPON_HOLSTERED: u64 = 0x272E_FAD1_4226_3DCA;
pub const SET_PED_INFINITE_AMMO_CLIP: u64 = 0x4943_58BE_0455_E1F9;
pub const REFILL_AMMO_IN_CURRENT_PED_WEAPON: u64 = 0x543F_AA0B_F5D5_4848;
pub const SET_PED_CHANCE_OF_FIRING_BLANKS: u64 = 0x6DD4_FCE4_5896_28AC;
pub const IS_PED_SHOOTING: u64 = 0x32F8_0E5E_CB9E_97D7;
pub const IS_PLAYER_FREE_AIMING: u64 = 0xB41E_3162_6C90_6982;
pub const GET_ENTITY_PLAYER_IS_FREE_AIMING_AT: u64 = 0xF47C_F152_597E_83EE;
pub const SET_PLAYER_SIMULATE_AIMING: u64 = 0x7E33_202D_1FBB_8210;
pub const SET_PLAYER_FORCED_AIM: u64 = 0x514D_02F0_2A03_3E99;
pub const IS_AIM_CAM_ACTIVE: u64 = 0x46F6_1F88_9670_BA90;
pub const SHOOT_SINGLE_BULLET_IGNORE_ENTITY: u64 = 0xF485_D074_1C58_8BD1;
pub const TASK_GO_TO_COORD_WHILE_AIMING_AT_COORD: u64 = 0xC7A4_753F_EECE_A54C;
pub const TASK_FORCE_FIRE_AT_ENTITY_WHILE_AIMING: u64 = 0xCE08_AD99_DBE9_13D0;

// =============================================================================
// 6. Tasks & Scenarios
// =============================================================================

pub const GET_IS_TASK_ACTIVE: u64 = 0x3855_BEAA_4F89_FCCE;
pub const CLEAR_PED_TASKS: u64 = 0xE950_0D32_1E10_C3ED;
pub const CLEAR_PED_TASKS_IMMEDIATELY: u64 = 0x8A09_47B3_918C_D635;
pub const TASK_STAND_STILL: u64 = 0x126C_E6A6_6E64_1EC1;
pub const TASK_COMBAT_PED: u64 = 0xF845_3B7B_0E99_1B7B;
pub const TASK_FLEE_PED: u64 = 0x9202_8316_02BA_E8A5;
pub const TASK_TURN_PED_TO_FACE_ENTITY: u64 = 0xEEAC_AC53_A52D_C2BF;
pub const TASK_JUMP: u64 = 0xFB1F_984E_F51B_F79E;
pub const TASK_CLIMB: u64 = 0xBCAE_ED0E_7626_033D;
pub const TASK_DUCK: u64 = 0x6794_53DC_5EB4_A040;
pub const TASK_KNOCKED_OUT: u64 = 0xF5B6_A5D7_06FB_D80F;
pub const TASK_COWER: u64 = 0x716F_71EA_C14E_0161;
pub const TASK_HANDS_UP: u64 = 0x8658_06EF_0D15_4CE6;
pub const TASK_INTIMIDATED: u64 = 0xE88E_5D77_6CC5_33E5;
pub const TASK_START_SCENARIO_IN_PLACE_HASH: u64 = 0xEDD6_EAB0_ADB4_ABC9;

// =============================================================================
// 7. World Clock, Weather, Population & Wanted
// =============================================================================

pub const SET_CLOCK_TIME: u64 = 0x04D2_1127_C5AD_3A60;
pub const GET_CLOCK_HOURS: u64 = 0x3D4E_6E66_37D3_0DF7;
pub const GET_CLOCK_MINUTES: u64 = 0x47DC_2440_B1E9_DDCE;
pub const GET_CURR_WEATHER_STATE: u64 = 0xCBD0_EB0D_F539_864D;
pub const SET_CURR_WEATHER_STATE: u64 = 0x5E21_92A2_05C1_C357;
pub const SET_VEHICLE_DENSITY_MULTIPLIER_THIS_FRAME: u64 = 0x03D8_4ECC_9F9C_8B14;
pub const SET_RANDOM_VEHICLE_DENSITY_MULTIPLIER_THIS_FRAME: u64 = 0x6F1E_15F3_E06E_2BBB;
pub const SET_PED_DENSITY_MULTIPLIER_THIS_FRAME: u64 = 0x20E1_0293_D13A_DD21;
pub const SET_SCENARIO_PED_DENSITY_MULTIPLIER_THIS_FRAME: u64 = 0x5E3F_C767_85AA_9EBC;
pub const SET_AMBIENT_PED_DENSITY_MULTIPLIER_THIS_FRAME: u64 = 0x1DF5_91DA_54F2_AAC0;
pub const BLOCK_AMBIENT_EVENTS_THIS_FRAME: u64 = 0xBB7A_09AC_66EE_0B5D;
pub const GET_PLAYER_WANTED_LEVEL: u64 = 0xF674_0262_543A_CD06;
pub const RAISE_PLAYER_WANTED_LEVEL: u64 = 0x88C9_7E5E_37D8_2C5F;
pub const CLEAR_PLAYER_WANTED_LEVEL: u64 = 0x6D73_8559_B1B4_6693;
pub const SET_MAX_WANTED_LEVEL: u64 = 0x11DC_91E6_D75B_42D3;
pub const GET_MAX_WANTED_LEVEL: u64 = 0x1D48_67B5_2FB3_052E;

// =============================================================================
// 8. World Objects, Loot, Camera & Waypoint
// =============================================================================

pub const HAS_OBJECT_BEEN_BROKEN: u64 = 0xB633_BC1D_7540_48F3;
pub const GET_OBJECT_FRAGMENT_DAMAGE_HEALTH: u64 = 0x6472_FA69_4904_02F8;
pub const IS_ENTITY_FULLY_LOOTED: u64 = 0xFD17_A8A9_721B_E166;
pub const SET_ENTITY_FULLY_LOOTED: u64 = 0x7001_6772_9430_A0C2;
pub const DAMAGE_OBJECT_FRAGMENT_BY_INDEX: u64 = 0x4064_66F5_5553_0CC3;
pub const BREAK_ENTITY_GLASS: u64 = 0x091C_F70C_D19B_72E9;
pub const BREAK_ALL_OBJECT_FRAGMENT_BONES: u64 = 0xBE5A_A490_7B9D_41DC;
pub const SET_GAMEPLAY_CAM_WORLD_HEADING: u64 = 0x224E_1DBA_852E_7778;
pub const GET_GAMEPLAY_CAM_RELATIVE_HEADING: u64 = 0xFB76_6755_3B54_0AC9;
pub const SET_NEW_WAYPOINT: u64 = 0x43D5_F41A_ED04_7FF0;

/// Complete catalog of verified RAGE9 natives defined in this module (for boot diagnostics & tests).
pub const KNOWN_NATIVE_CATALOG: &[(&str, u64)] = &[
    // Entity & Transform (16)
    ("DOES_ENTITY_EXIST", DOES_ENTITY_EXIST),
    ("GET_ENTITY_MODEL", GET_ENTITY_MODEL),
    ("SET_ENTITY_COORDS", SET_ENTITY_COORDS),
    ("SET_ENTITY_COORDS_NO_OFFSET", SET_ENTITY_COORDS_NO_OFFSET),
    ("SET_ENTITY_HEADING", SET_ENTITY_HEADING),
    ("SET_ENTITY_VELOCITY", SET_ENTITY_VELOCITY),
    ("SET_ENTITY_ANGULAR_VELOCITY", SET_ENTITY_ANGULAR_VELOCITY),
    ("FREEZE_ENTITY_POSITION", FREEZE_ENTITY_POSITION),
    ("SET_ENTITY_AS_MISSION_ENTITY", SET_ENTITY_AS_MISSION_ENTITY),
    (
        "SET_ENTITY_NO_COLLISION_ENTITY",
        SET_ENTITY_NO_COLLISION_ENTITY,
    ),
    ("SET_ENTITY_CAN_BE_DAMAGED", SET_ENTITY_CAN_BE_DAMAGED),
    ("GET_ENTITY_CAN_BE_DAMAGED", GET_ENTITY_CAN_BE_DAMAGED),
    ("SET_ENTITY_INVINCIBLE", SET_ENTITY_INVINCIBLE),
    (
        "SET_ENTITY_CAN_BE_DAMAGED_BY_RELATIONSHIP_GROUP",
        SET_ENTITY_CAN_BE_DAMAGED_BY_RELATIONSHIP_GROUP,
    ),
    (
        "HAS_ENTITY_BEEN_DAMAGED_BY_ENTITY",
        HAS_ENTITY_BEEN_DAMAGED_BY_ENTITY,
    ),
    (
        "CLEAR_ENTITY_LAST_DAMAGE_ENTITY",
        CLEAR_ENTITY_LAST_DAMAGE_ENTITY,
    ),
    // Vehicle Condition & Damage (18)
    ("IS_VEHICLE_DOOR_FULLY_OPEN", IS_VEHICLE_DOOR_FULLY_OPEN),
    ("IS_VEHICLE_DOOR_DAMAGED", IS_VEHICLE_DOOR_DAMAGED),
    ("SET_VEHICLE_DOOR_OPEN", SET_VEHICLE_DOOR_OPEN),
    ("SET_VEHICLE_DOOR_SHUT", SET_VEHICLE_DOOR_SHUT),
    ("SET_VEHICLE_DOOR_BROKEN", SET_VEHICLE_DOOR_BROKEN),
    ("IS_VEHICLE_TYRE_BURST", IS_VEHICLE_TYRE_BURST),
    ("SET_VEHICLE_TYRE_BURST", SET_VEHICLE_TYRE_BURST),
    ("IS_VEHICLE_WINDOW_INTACT", IS_VEHICLE_WINDOW_INTACT),
    ("REMOVE_VEHICLE_WINDOW", REMOVE_VEHICLE_WINDOW),
    ("GET_VEHICLE_BODY_HEALTH", GET_VEHICLE_BODY_HEALTH),
    ("GET_VEHICLE_ENGINE_HEALTH", GET_VEHICLE_ENGINE_HEALTH),
    ("SET_VEHICLE_BODY_HEALTH", SET_VEHICLE_BODY_HEALTH),
    ("SET_VEHICLE_ENGINE_HEALTH", SET_VEHICLE_ENGINE_HEALTH),
    ("SET_VEHICLE_FIXED", SET_VEHICLE_FIXED),
    ("SET_VEHICLE_TYRE_FIXED", SET_VEHICLE_TYRE_FIXED),
    ("SMASH_VEHICLE_WINDOW", SMASH_VEHICLE_WINDOW),
    ("SET_VEHICLE_DOORS_LOCKED", SET_VEHICLE_DOORS_LOCKED),
    ("IS_VEHICLE_ALARM_ACTIVATED", IS_VEHICLE_ALARM_ACTIVATED),
    (
        "GET_VEHICLE_PETROL_TANK_HEALTH",
        GET_VEHICLE_PETROL_TANK_HEALTH,
    ),
    (
        "SET_VEHICLE_PETROL_TANK_HEALTH",
        SET_VEHICLE_PETROL_TANK_HEALTH,
    ),
    ("SET_VEHICLE_DIRT_LEVEL", SET_VEHICLE_DIRT_LEVEL),
    ("IS_ENTITY_DEAD", IS_ENTITY_DEAD),
    ("IS_VEHICLE_IN_BURNOUT", IS_VEHICLE_IN_BURNOUT),
    ("SET_VEHICLE_BURNOUT", SET_VEHICLE_BURNOUT),
    ("EXPLODE_VEHICLE", EXPLODE_VEHICLE),
    ("IS_EXPLOSION_IN_SPHERE", IS_EXPLOSION_IN_SPHERE),
    ("IS_EXPLOSION_IN_AREA", IS_EXPLOSION_IN_AREA),
    ("ADD_EXPLOSION", ADD_EXPLOSION),
    // Vehicle Control, Seating & Customization (14)
    ("APPLY_VEHICLE_PRESET_BY_HASH", APPLY_VEHICLE_PRESET_BY_HASH),
    ("ADD_VEHICLE_CUSTOM_ITEM", ADD_VEHICLE_CUSTOM_ITEM),
    ("REMOVE_VEHICLE_CUSTOM_ITEM", REMOVE_VEHICLE_CUSTOM_ITEM),
    (
        "GET_VEHICLE_CUSTOMIZATION_VALUE_BY_KEY",
        GET_VEHICLE_CUSTOMIZATION_VALUE_BY_KEY,
    ),
    ("SET_VEHICLE_ENGINE_ON", SET_VEHICLE_ENGINE_ON),
    ("SET_VEHICLE_HANDBRAKE", SET_VEHICLE_HANDBRAKE),
    ("GET_VEHICLE_MAX_PASSENGERS", GET_VEHICLE_MAX_PASSENGERS),
    ("IS_VEHICLE_SEAT_FREE", IS_VEHICLE_SEAT_FREE),
    ("SET_PED_INTO_VEHICLE", SET_PED_INTO_VEHICLE),
    ("TASK_ENTER_VEHICLE", TASK_ENTER_VEHICLE),
    ("TASK_LEAVE_VEHICLE", TASK_LEAVE_VEHICLE),
    ("GET_VEHICLE_PED_IS_ENTERING", GET_VEHICLE_PED_IS_ENTERING),
    (
        "GET_SEAT_PED_IS_TRYING_TO_ENTER",
        GET_SEAT_PED_IS_TRYING_TO_ENTER,
    ),
    ("GET_SEAT_PED_IS_USING", GET_SEAT_PED_IS_USING),
    // Ped, Player, PvP & Ragdoll (29)
    ("PLAYER_PED_ID", PLAYER_PED_ID),
    ("GET_PLAYER_PED", GET_PLAYER_PED),
    ("SET_PED_CAN_RAGDOLL", SET_PED_CAN_RAGDOLL),
    (
        "SET_PED_CAN_RAGDOLL_FROM_PLAYER_IMPACT",
        SET_PED_CAN_RAGDOLL_FROM_PLAYER_IMPACT,
    ),
    ("IS_PED_RAGDOLL", IS_PED_RAGDOLL),
    ("IS_PED_RELOADING", IS_PED_RELOADING),
    ("MAKE_PED_RELOAD", MAKE_PED_RELOAD),
    ("IS_PED_FRIENDLY_WITH", IS_PED_FRIENDLY_WITH),
    (
        "GET_RELATIONSHIP_BETWEEN_PEDS",
        GET_RELATIONSHIP_BETWEEN_PEDS,
    ),
    (
        "SET_RELATIONSHIP_BETWEEN_GROUPS",
        SET_RELATIONSHIP_BETWEEN_GROUPS,
    ),
    (
        "GET_PED_RELATIONSHIP_GROUP_HASH",
        GET_PED_RELATIONSHIP_GROUP_HASH,
    ),
    ("SET_PED_CONFIG_FLAG", SET_PED_CONFIG_FLAG),
    ("FORCE_PED_DEATH", FORCE_PED_DEATH),
    ("GET_PED_MAX_ARMOUR_IN_SLOT", GET_PED_MAX_ARMOUR_IN_SLOT),
    ("SET_PED_ARMOUR_IN_SLOT", SET_PED_ARMOUR_IN_SLOT),
    ("SET_PED_MOVE_RATE_OVERRIDE", SET_PED_MOVE_RATE_OVERRIDE),
    ("RESET_PED_MOVE_RATE_OVERRIDE", RESET_PED_MOVE_RATE_OVERRIDE),
    ("RESET_PED_STAMINA", RESET_PED_STAMINA),
    ("IS_PED_JUMPING", IS_PED_JUMPING),
    ("IS_PED_CLIMBING", IS_PED_CLIMBING),
    ("IS_PED_VAULTING", IS_PED_VAULTING),
    ("IS_PED_DUCKING", IS_PED_DUCKING),
    ("IS_PED_GETTING_UP", IS_PED_GETTING_UP),
    ("WAS_PED_KNOCKED_OUT", WAS_PED_KNOCKED_OUT),
    ("IS_PED_FATALLY_INJURED", IS_PED_FATALLY_INJURED),
    ("IS_PED_IN_WRITHE", IS_PED_IN_WRITHE),
    ("IS_PED_IN_COMBAT", IS_PED_IN_COMBAT),
    ("IS_PED_IN_MELEE_COMBAT", IS_PED_IN_MELEE_COMBAT),
    ("IS_PED_STILL", IS_PED_STILL),
    ("IS_PED_WALKING", IS_PED_WALKING),
    ("IS_PED_RUNNING", IS_PED_RUNNING),
    // Weapons, Aiming & Ballistics (16)
    ("HIDE_PED_WEAPONS", HIDE_PED_WEAPONS),
    ("REMOVE_ALL_PED_WEAPONS", REMOVE_ALL_PED_WEAPONS),
    (
        "SET_PED_CURRENT_WEAPON_VISIBLE",
        SET_PED_CURRENT_WEAPON_VISIBLE,
    ),
    ("SET_CURRENT_PED_WEAPON", SET_CURRENT_PED_WEAPON),
    (
        "IS_PED_CURRENT_WEAPON_HOLSTERED",
        IS_PED_CURRENT_WEAPON_HOLSTERED,
    ),
    ("SET_PED_INFINITE_AMMO_CLIP", SET_PED_INFINITE_AMMO_CLIP),
    (
        "REFILL_AMMO_IN_CURRENT_PED_WEAPON",
        REFILL_AMMO_IN_CURRENT_PED_WEAPON,
    ),
    (
        "SET_PED_CHANCE_OF_FIRING_BLANKS",
        SET_PED_CHANCE_OF_FIRING_BLANKS,
    ),
    ("IS_PED_SHOOTING", IS_PED_SHOOTING),
    ("IS_PLAYER_FREE_AIMING", IS_PLAYER_FREE_AIMING),
    (
        "GET_ENTITY_PLAYER_IS_FREE_AIMING_AT",
        GET_ENTITY_PLAYER_IS_FREE_AIMING_AT,
    ),
    ("SET_PLAYER_SIMULATE_AIMING", SET_PLAYER_SIMULATE_AIMING),
    ("SET_PLAYER_FORCED_AIM", SET_PLAYER_FORCED_AIM),
    ("IS_AIM_CAM_ACTIVE", IS_AIM_CAM_ACTIVE),
    (
        "SHOOT_SINGLE_BULLET_IGNORE_ENTITY",
        SHOOT_SINGLE_BULLET_IGNORE_ENTITY,
    ),
    (
        "TASK_GO_TO_COORD_WHILE_AIMING_AT_COORD",
        TASK_GO_TO_COORD_WHILE_AIMING_AT_COORD,
    ),
    (
        "TASK_FORCE_FIRE_AT_ENTITY_WHILE_AIMING",
        TASK_FORCE_FIRE_AT_ENTITY_WHILE_AIMING,
    ),
    // Tasks & Scenarios (15)
    ("GET_IS_TASK_ACTIVE", GET_IS_TASK_ACTIVE),
    ("CLEAR_PED_TASKS", CLEAR_PED_TASKS),
    ("CLEAR_PED_TASKS_IMMEDIATELY", CLEAR_PED_TASKS_IMMEDIATELY),
    ("TASK_STAND_STILL", TASK_STAND_STILL),
    ("TASK_COMBAT_PED", TASK_COMBAT_PED),
    ("TASK_FLEE_PED", TASK_FLEE_PED),
    ("TASK_TURN_PED_TO_FACE_ENTITY", TASK_TURN_PED_TO_FACE_ENTITY),
    ("TASK_JUMP", TASK_JUMP),
    ("TASK_CLIMB", TASK_CLIMB),
    ("TASK_DUCK", TASK_DUCK),
    ("TASK_KNOCKED_OUT", TASK_KNOCKED_OUT),
    ("TASK_COWER", TASK_COWER),
    ("TASK_HANDS_UP", TASK_HANDS_UP),
    ("TASK_INTIMIDATED", TASK_INTIMIDATED),
    (
        "TASK_START_SCENARIO_IN_PLACE_HASH",
        TASK_START_SCENARIO_IN_PLACE_HASH,
    ),
    // World Clock, Weather, Population & Wanted (16)
    ("SET_CLOCK_TIME", SET_CLOCK_TIME),
    ("GET_CLOCK_HOURS", GET_CLOCK_HOURS),
    ("GET_CLOCK_MINUTES", GET_CLOCK_MINUTES),
    ("GET_CURR_WEATHER_STATE", GET_CURR_WEATHER_STATE),
    ("SET_CURR_WEATHER_STATE", SET_CURR_WEATHER_STATE),
    (
        "SET_VEHICLE_DENSITY_MULTIPLIER_THIS_FRAME",
        SET_VEHICLE_DENSITY_MULTIPLIER_THIS_FRAME,
    ),
    (
        "SET_RANDOM_VEHICLE_DENSITY_MULTIPLIER_THIS_FRAME",
        SET_RANDOM_VEHICLE_DENSITY_MULTIPLIER_THIS_FRAME,
    ),
    (
        "SET_PED_DENSITY_MULTIPLIER_THIS_FRAME",
        SET_PED_DENSITY_MULTIPLIER_THIS_FRAME,
    ),
    (
        "SET_SCENARIO_PED_DENSITY_MULTIPLIER_THIS_FRAME",
        SET_SCENARIO_PED_DENSITY_MULTIPLIER_THIS_FRAME,
    ),
    (
        "SET_AMBIENT_PED_DENSITY_MULTIPLIER_THIS_FRAME",
        SET_AMBIENT_PED_DENSITY_MULTIPLIER_THIS_FRAME,
    ),
    (
        "BLOCK_AMBIENT_EVENTS_THIS_FRAME",
        BLOCK_AMBIENT_EVENTS_THIS_FRAME,
    ),
    ("GET_PLAYER_WANTED_LEVEL", GET_PLAYER_WANTED_LEVEL),
    ("RAISE_PLAYER_WANTED_LEVEL", RAISE_PLAYER_WANTED_LEVEL),
    ("CLEAR_PLAYER_WANTED_LEVEL", CLEAR_PLAYER_WANTED_LEVEL),
    ("SET_MAX_WANTED_LEVEL", SET_MAX_WANTED_LEVEL),
    ("GET_MAX_WANTED_LEVEL", GET_MAX_WANTED_LEVEL),
    // World Objects, Loot, Camera & Waypoint (10)
    ("HAS_OBJECT_BEEN_BROKEN", HAS_OBJECT_BEEN_BROKEN),
    (
        "GET_OBJECT_FRAGMENT_DAMAGE_HEALTH",
        GET_OBJECT_FRAGMENT_DAMAGE_HEALTH,
    ),
    ("IS_ENTITY_FULLY_LOOTED", IS_ENTITY_FULLY_LOOTED),
    ("SET_ENTITY_FULLY_LOOTED", SET_ENTITY_FULLY_LOOTED),
    (
        "DAMAGE_OBJECT_FRAGMENT_BY_INDEX",
        DAMAGE_OBJECT_FRAGMENT_BY_INDEX,
    ),
    ("BREAK_ENTITY_GLASS", BREAK_ENTITY_GLASS),
    (
        "BREAK_ALL_OBJECT_FRAGMENT_BONES",
        BREAK_ALL_OBJECT_FRAGMENT_BONES,
    ),
    (
        "SET_GAMEPLAY_CAM_WORLD_HEADING",
        SET_GAMEPLAY_CAM_WORLD_HEADING,
    ),
    (
        "GET_GAMEPLAY_CAM_RELATIVE_HEADING",
        GET_GAMEPLAY_CAM_RELATIVE_HEADING,
    ),
    ("SET_NEW_WAYPOINT", SET_NEW_WAYPOINT),
];

// =============================================================================
// Typed Argument Builders (RAGE9 16-Byte GUID & 16-Byte Vec3 Marshaling)
// =============================================================================

/// Builds args for `SET_ENTITY_HEADING(entity, heading_rad)`.
pub fn args_set_entity_heading_rad(entity: NativeGuid, heading_rad: f32) -> NativeCallArgs {
    let mut a = NativeCallArgs::new();
    a.push_guid(entity).push_heading_rad(heading_rad);
    a
}

/// Builds args for `SET_ENTITY_ANGULAR_VELOCITY(entity, omega_vec3)`.
pub fn args_set_entity_angular_velocity(entity: NativeGuid, omega: NativeVec3) -> NativeCallArgs {
    let mut a = NativeCallArgs::new();
    a.push_guid(entity).push_vec3(omega);
    a
}

/// Builds args for `SET_VEHICLE_ENGINE_ON(veh, on, instantly, disable_auto_start)`.
pub fn args_set_vehicle_engine_on(
    veh: NativeGuid,
    on: bool,
    instantly: bool,
    disable_auto_start: bool,
) -> NativeCallArgs {
    let mut a = NativeCallArgs::new();
    a.push_guid(veh)
        .push_bool(on)
        .push_bool(instantly)
        .push_bool(disable_auto_start);
    a
}

/// Builds args for `SET_VEHICLE_HANDBRAKE(veh, enabled)`.
pub fn args_set_vehicle_handbrake(veh: NativeGuid, enabled: bool) -> NativeCallArgs {
    let mut a = NativeCallArgs::new();
    a.push_guid(veh).push_bool(enabled);
    a
}

/// Builds args for `GET_VEHICLE_MAX_PASSENGERS(veh) -> i32`.
pub fn args_get_vehicle_max_passengers(veh: NativeGuid) -> NativeCallArgs {
    let mut a = NativeCallArgs::with_returns(1);
    a.push_guid(veh);
    a
}

/// Lock status for [`args_set_vehicle_doors_locked`]: anyone may open the doors.
pub const VEHICLE_LOCK_UNLOCKED: i32 = 1;
/// Lock status for [`args_set_vehicle_doors_locked`]: the doors stay shut.
pub const VEHICLE_LOCK_LOCKED: i32 = 2;

/// Builds args for `SET_VEHICLE_DOORS_LOCKED(veh, lock_status)`.
pub fn args_set_vehicle_doors_locked(veh: NativeGuid, locked: bool) -> NativeCallArgs {
    let mut a = NativeCallArgs::new();
    a.push_guid(veh).push_i32(if locked {
        VEHICLE_LOCK_LOCKED
    } else {
        VEHICLE_LOCK_UNLOCKED
    });
    a
}

/// Builds args for `IS_VEHICLE_SEAT_FREE(veh, seat_index) -> bool`.
pub fn args_is_vehicle_seat_free(veh: NativeGuid, seat_index: i32) -> NativeCallArgs {
    let mut a = NativeCallArgs::with_returns(1);
    a.push_guid(veh).push_i32(seat_index);
    a
}

/// Builds args for `SET_PED_INTO_VEHICLE(ped, veh, seat_index)`.
pub fn args_set_ped_into_vehicle(
    ped: NativeGuid,
    veh: NativeGuid,
    seat_index: i32,
) -> NativeCallArgs {
    let mut a = NativeCallArgs::new();
    a.push_guid(ped).push_guid(veh).push_i32(seat_index);
    a
}

/// The car health natives' scale, learned from what the getters return (issue #143).
/// `0`: not seen yet (taken as `0.0..=1.0`), `1`: `0.0..=1.0`, `2`: `0.0..=1000.0`.
static VEHICLE_HEALTH_SCALE: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

/// A getter's raw value above this can only come from the `0..=1000` scale.
const VEHICLE_HEALTH_THOUSAND_MIN: f32 = 1.5;

/// The scale one raw getter value shows: `Some(true)` for `0..=1000`, `Some(false)` for a
/// whole car on `0..=1`, `None` when the value can't tell (a hurt car reads the same on both).
pub fn vehicle_health_scale_of(raw: f32) -> Option<bool> {
    if !raw.is_finite() {
        None
    } else if raw > VEHICLE_HEALTH_THOUSAND_MIN {
        Some(true)
    } else if (raw - 1.0).abs() < 1e-4 {
        Some(false)
    } else {
        None
    }
}

/// Notes a raw `GET_VEHICLE_*_HEALTH` value. Returns the scale when this value is the first to
/// show it (`true`: `0..=1000`). The `0..=1000` scale, once seen, is kept.
pub fn note_vehicle_health_raw(raw: f32) -> Option<bool> {
    use std::sync::atomic::Ordering;
    let thousand = vehicle_health_scale_of(raw)?;
    let want = if thousand { 2 } else { 1 };
    let prev = VEHICLE_HEALTH_SCALE.load(Ordering::Relaxed);
    if prev == 2 || prev == want {
        return None;
    }
    VEHICLE_HEALTH_SCALE.store(want, Ordering::Relaxed);
    Some(thousand)
}

/// True once a getter has shown the `0..=1000` scale.
pub fn vehicle_health_is_thousand_scale() -> bool {
    VEHICLE_HEALTH_SCALE.load(std::sync::atomic::Ordering::Relaxed) == 2
}

/// The value a car health setter takes for `health_01` (`0.0..=1.0`, clamped; not finite is
/// whole) on the given scale. A `0..=1` value given to a `0..=1000` setter leaves the car at
/// about 0: its engine then burns out in seconds (issue #143).
pub fn vehicle_health_native_value(health_01: f32, thousand: bool) -> f32 {
    let h = if health_01.is_finite() {
        health_01.clamp(0.0, 1.0)
    } else {
        1.0
    };
    if thousand { h * 1000.0 } else { h }
}

/// Builds args for `SET_VEHICLE_BODY_HEALTH` / `SET_VEHICLE_ENGINE_HEALTH` /
/// `SET_VEHICLE_PETROL_TANK_HEALTH` (`health_01` clamped `0.0..=1.0`, then put on the scale the
/// getters have shown).
pub fn args_set_vehicle_health_01(veh: NativeGuid, health_01: f32) -> NativeCallArgs {
    let h = vehicle_health_native_value(health_01, vehicle_health_is_thousand_scale());
    let mut a = NativeCallArgs::new();
    a.push_guid(veh).push_f32(h);
    a
}

/// Builds args for `GET_VEHICLE_BODY_HEALTH` / `GET_VEHICLE_ENGINE_HEALTH` (`-> f32` in `0.0..=1.0`).
pub fn args_get_vehicle_health_01(veh: NativeGuid) -> NativeCallArgs {
    let mut a = NativeCallArgs::with_returns(1);
    a.push_guid(veh);
    a
}

/// Builds args for `IS_VEHICLE_DOOR_FULLY_OPEN` / `IS_VEHICLE_DOOR_DAMAGED` (`-> bool`).
pub fn args_is_vehicle_door_query(veh: NativeGuid, door_idx: i32) -> NativeCallArgs {
    let mut a = NativeCallArgs::with_returns(1);
    a.push_guid(veh).push_i32(door_idx);
    a
}

/// Builds args for `IS_VEHICLE_TYRE_BURST(veh, wheel_idx, completely) -> bool`.
pub fn args_is_vehicle_tyre_burst(
    veh: NativeGuid,
    wheel_idx: i32,
    completely: bool,
) -> NativeCallArgs {
    let mut a = NativeCallArgs::with_returns(1);
    a.push_guid(veh).push_i32(wheel_idx).push_bool(completely);
    a
}

/// Builds args for `IS_VEHICLE_WINDOW_INTACT(veh, window_idx) -> bool`.
pub fn args_is_vehicle_window_intact(veh: NativeGuid, window_idx: i32) -> NativeCallArgs {
    let mut a = NativeCallArgs::with_returns(1);
    a.push_guid(veh).push_i32(window_idx);
    a
}

/// Builds args for `SET_VEHICLE_FIXED(veh)`.
pub fn args_set_vehicle_fixed(veh: NativeGuid) -> NativeCallArgs {
    let mut a = NativeCallArgs::new();
    a.push_guid(veh);
    a
}

/// Builds args for `SET_VEHICLE_TYRE_FIXED(veh, wheel_idx)`.
pub fn args_set_vehicle_tyre_fixed(veh: NativeGuid, wheel_idx: i32) -> NativeCallArgs {
    let mut a = NativeCallArgs::new();
    a.push_guid(veh).push_i32(wheel_idx);
    a
}

/// Builds args for `SMASH_VEHICLE_WINDOW(veh, window_idx)`.
pub fn args_smash_vehicle_window(veh: NativeGuid, window_idx: i32) -> NativeCallArgs {
    let mut a = NativeCallArgs::new();
    a.push_guid(veh).push_i32(window_idx);
    a
}

/// Builds args for `SET_ENTITY_INVINCIBLE(entity, invincible)`.
pub fn args_set_entity_invincible(entity: NativeGuid, invincible: bool) -> NativeCallArgs {
    let mut a = NativeCallArgs::new();
    a.push_guid(entity).push_bool(invincible);
    a
}

/// Builds args for `SET_RELATIONSHIP_BETWEEN_GROUPS(relation, group1, group2)`.
pub fn args_set_relationship_between_groups(
    relation: i32,
    group1: u32,
    group2: u32,
) -> NativeCallArgs {
    let mut a = NativeCallArgs::new();
    a.push_i32(relation).push_u32(group1).push_u32(group2);
    a
}

/// Builds args for `SET_VEHICLE_DOOR_OPEN(veh, door_idx, loose, instantly)`.
pub fn args_set_vehicle_door_open(
    veh: NativeGuid,
    door_idx: i32,
    loose: bool,
    instantly: bool,
) -> NativeCallArgs {
    let mut a = NativeCallArgs::new();
    a.push_guid(veh)
        .push_i32(door_idx)
        .push_bool(loose)
        .push_bool(instantly);
    a
}

/// Builds args for `SET_VEHICLE_DOOR_SHUT(veh, door_idx, instantly)`.
pub fn args_set_vehicle_door_shut(
    veh: NativeGuid,
    door_idx: i32,
    instantly: bool,
) -> NativeCallArgs {
    let mut a = NativeCallArgs::new();
    a.push_guid(veh).push_i32(door_idx).push_bool(instantly);
    a
}

/// Builds args for `SET_VEHICLE_DOOR_BROKEN(veh, door_idx, delete_door)`.
pub fn args_set_vehicle_door_broken(
    veh: NativeGuid,
    door_idx: i32,
    delete_door: bool,
) -> NativeCallArgs {
    let mut a = NativeCallArgs::new();
    a.push_guid(veh).push_i32(door_idx).push_bool(delete_door);
    a
}

/// Builds args for `SET_VEHICLE_TYRE_BURST(veh, wheel_idx, on_rim, damage)`.
pub fn args_set_vehicle_tyre_burst(
    veh: NativeGuid,
    wheel_idx: i32,
    on_rim: bool,
    damage: f32,
) -> NativeCallArgs {
    let mut a = NativeCallArgs::new();
    a.push_guid(veh)
        .push_i32(wheel_idx)
        .push_bool(on_rim)
        .push_f32(damage);
    a
}

/// Builds args for `SET_VEHICLE_DIRT_LEVEL(veh, level)` (`level` in the native's own scale).
pub fn args_set_vehicle_dirt_level(veh: NativeGuid, level: f32) -> NativeCallArgs {
    let l = if level.is_finite() {
        level.max(0.0)
    } else {
        0.0
    };
    let mut a = NativeCallArgs::new();
    a.push_guid(veh).push_f32(l);
    a
}

/// Builds args for a one-entity query such as `IS_ENTITY_DEAD` or `IS_VEHICLE_IN_BURNOUT` (`-> bool`).
pub fn args_entity_query(entity: NativeGuid) -> NativeCallArgs {
    let mut a = NativeCallArgs::with_returns(1);
    a.push_guid(entity);
    a
}

/// Builds args for `SET_VEHICLE_BURNOUT(veh, on)`.
pub fn args_set_vehicle_burnout(veh: NativeGuid, on: bool) -> NativeCallArgs {
    let mut a = NativeCallArgs::new();
    a.push_guid(veh).push_bool(on);
    a
}

/// Builds args for `EXPLODE_VEHICLE(veh, audible, invisible, culprit)` with no culprit.
pub fn args_explode_vehicle(veh: NativeGuid, audible: bool, invisible: bool) -> NativeCallArgs {
    let mut a = NativeCallArgs::new();
    a.push_guid(veh)
        .push_bool(audible)
        .push_bool(invisible)
        .push_guid(NativeGuid::NULL);
    a
}

/// Builds args for `IS_EXPLOSION_IN_SPHERE(kind, centre, radius) -> bool` (`kind` `-1`: any).
pub fn args_is_explosion_in_sphere(kind: i32, centre: NativeVec3, radius: f32) -> NativeCallArgs {
    let mut a = NativeCallArgs::with_returns(1);
    a.push_i32(kind).push_vec3(centre).push_f32(radius);
    a
}

/// Builds args for `IS_EXPLOSION_IN_AREA(kind, min, max) -> bool` (`kind` `-1`: any).
pub fn args_is_explosion_in_area(kind: i32, min: NativeVec3, max: NativeVec3) -> NativeCallArgs {
    let mut a = NativeCallArgs::with_returns(1);
    a.push_i32(kind).push_vec3(min).push_vec3(max);
    a
}

/// Builds args for `ADD_EXPLOSION(pos, kind, damage_scale, audible, invisible, cam_shake)`.
pub fn args_add_explosion(
    pos: NativeVec3,
    kind: i32,
    damage_scale: f32,
    audible: bool,
    invisible: bool,
    cam_shake: f32,
) -> NativeCallArgs {
    let mut a = NativeCallArgs::new();
    a.push_vec3(pos)
        .push_i32(kind)
        .push_f32(damage_scale)
        .push_bool(audible)
        .push_bool(invisible)
        .push_f32(cam_shake);
    a
}

/// Builds args for `REMOVE_VEHICLE_WINDOW(veh, window_idx)`.
pub fn args_remove_vehicle_window(veh: NativeGuid, window_idx: i32) -> NativeCallArgs {
    let mut a = NativeCallArgs::new();
    a.push_guid(veh).push_i32(window_idx);
    a
}

/// Builds args for `APPLY_VEHICLE_PRESET_BY_HASH`, `ADD_VEHICLE_CUSTOM_ITEM`, or `REMOVE_VEHICLE_CUSTOM_ITEM`.
pub fn args_vehicle_hash_op(veh: NativeGuid, item_or_preset_hash: u32) -> NativeCallArgs {
    let mut a = NativeCallArgs::new();
    a.push_guid(veh).push_u32(item_or_preset_hash);
    a
}

/// Builds args for `SET_ENTITY_CAN_BE_DAMAGED(entity, can_be_damaged)`.
pub fn args_set_entity_can_be_damaged(entity: NativeGuid, can_be_damaged: bool) -> NativeCallArgs {
    let mut a = NativeCallArgs::new();
    a.push_guid(entity).push_bool(can_be_damaged);
    a
}

/// Builds args for `SET_PED_CAN_RAGDOLL(ped, enabled)`.
pub fn args_set_ped_can_ragdoll(ped: NativeGuid, enabled: bool) -> NativeCallArgs {
    let mut a = NativeCallArgs::new();
    a.push_guid(ped).push_bool(enabled);
    a
}

/// Builds args for `FORCE_PED_DEATH(ped)`.
pub fn args_force_ped_death(ped: NativeGuid) -> NativeCallArgs {
    let mut a = NativeCallArgs::new();
    a.push_guid(ped);
    a
}

/// Builds args for `HAS_ENTITY_BEEN_DAMAGED_BY_ENTITY(entity, damager, p2) -> bool`.
pub fn args_has_entity_been_damaged_by_entity(
    entity: NativeGuid,
    damager: NativeGuid,
) -> NativeCallArgs {
    let mut a = NativeCallArgs::with_returns(1);
    a.push_guid(entity).push_guid(damager).push_bool(true);
    a
}

/// Builds args for `CLEAR_ENTITY_LAST_DAMAGE_ENTITY(entity)`.
pub fn args_clear_entity_last_damage_entity(entity: NativeGuid) -> NativeCallArgs {
    let mut a = NativeCallArgs::new();
    a.push_guid(entity);
    a
}

/// Builds args for `SET_PED_DENSITY_MULTIPLIER_THIS_FRAME` /
/// `SET_AMBIENT_PED_DENSITY_MULTIPLIER_THIS_FRAME` /
/// `SET_SCENARIO_PED_DENSITY_MULTIPLIER_THIS_FRAME` (`multiplier` clamped `0.0..=1.0`).
pub fn args_set_density_multiplier(multiplier: f32) -> NativeCallArgs {
    let m = if multiplier.is_finite() {
        multiplier.clamp(0.0, 1.0)
    } else {
        1.0
    };
    let mut a = NativeCallArgs::new();
    a.push_f32(m);
    a
}

/// Builds args for `HIDE_PED_WEAPONS(ped, mode, instantly)` (mode `2`, instantly `true` holsters cleanly).
pub fn args_hide_ped_weapons(ped: NativeGuid, mode: i32, instantly: bool) -> NativeCallArgs {
    let mut a = NativeCallArgs::new();
    a.push_guid(ped).push_i32(mode).push_bool(instantly);
    a
}

/// Builds args for `REMOVE_ALL_PED_WEAPONS(ped, dead_flag)`.
pub fn args_remove_all_ped_weapons(ped: NativeGuid, dead_flag: bool) -> NativeCallArgs {
    let mut a = NativeCallArgs::new();
    a.push_guid(ped).push_bool(dead_flag);
    a
}

/// Builds args for `SET_CLOCK_TIME(hour, minute, second, force)`.
pub fn args_set_clock_time(hour: i32, minute: i32, second: i32, force: bool) -> NativeCallArgs {
    let mut a = NativeCallArgs::new();
    a.push_i32(hour.rem_euclid(24))
        .push_i32(minute.rem_euclid(60))
        .push_i32(second.rem_euclid(60))
        .push_bool(force);
    a
}

/// Builds args for `SET_CURR_WEATHER_STATE(weather_a, weather_b, blend_01)`.
pub fn args_set_curr_weather_state(
    weather_a: u32,
    weather_b: u32,
    blend_01: f32,
) -> NativeCallArgs {
    let mut a = NativeCallArgs::new();
    a.push_u32(weather_a)
        .push_u32(weather_b)
        .push_f32(if blend_01.is_finite() {
            blend_01.clamp(0.0, 1.0)
        } else {
            0.0
        });
    a
}

/// Builds args for `SHOOT_SINGLE_BULLET_IGNORE_ENTITY`.
#[allow(clippy::too_many_arguments)]
pub fn args_shoot_single_bullet_ignore_entity(
    from: NativeVec3,
    to: NativeVec3,
    damage: i32,
    weapon_hash: u32,
    owner: NativeGuid,
    audible: bool,
    speed: f32,
    invisible: bool,
    ignore1: NativeGuid,
    ignore2: NativeGuid,
) -> NativeCallArgs {
    let mut a = NativeCallArgs::new();
    a.push_vec3(from)
        .push_vec3(to)
        .push_i32(damage)
        .push_bool(true)
        .push_u32(weapon_hash)
        .push_guid(owner)
        .push_bool(audible)
        .push_f32(speed)
        .push_bool(invisible)
        .push_guid(ignore1)
        .push_guid(ignore2);
    a
}

/// Builds args for `DAMAGE_OBJECT_FRAGMENT_BY_INDEX(obj, frag_idx)`.
pub fn args_damage_object_fragment(obj: NativeGuid, frag_idx: i32) -> NativeCallArgs {
    let mut a = NativeCallArgs::new();
    a.push_guid(obj).push_i32(frag_idx);
    a
}

/// Builds args for `SET_ENTITY_FULLY_LOOTED(entity, looted)`.
pub fn args_set_entity_fully_looted(entity: NativeGuid, looted: bool) -> NativeCallArgs {
    let mut a = NativeCallArgs::new();
    a.push_guid(entity).push_bool(looted);
    a
}

/// Builds args for `BREAK_ENTITY_GLASS(entity, pos, radius, dir, force, mode, silent)`.
pub fn args_break_entity_glass(
    entity: NativeGuid,
    pos: NativeVec3,
    radius: f32,
    dir: NativeVec3,
    force: f32,
    mode: i32,
    silent: bool,
) -> NativeCallArgs {
    let mut a = NativeCallArgs::new();
    a.push_guid(entity)
        .push_vec3(pos)
        .push_f32(radius)
        .push_vec3(dir)
        .push_f32(force)
        .push_i32(mode)
        .push_bool(silent);
    a
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn native_catalog_has_80_plus_unique_nonzero_hashes() {
        assert!(
            KNOWN_NATIVE_CATALOG.len() >= 80,
            "expected >= 80 verified RAGE9 natives, got {}",
            KNOWN_NATIVE_CATALOG.len()
        );
        let mut seen_hashes = HashSet::new();
        let mut seen_names = HashSet::new();
        for &(name, hash) in KNOWN_NATIVE_CATALOG {
            assert_ne!(hash, 0, "native {name} must not have hash 0");
            assert!(
                seen_names.insert(name),
                "duplicate native name in catalog: {name}"
            );
            assert!(
                seen_hashes.insert(hash),
                "duplicate native hash 0x{hash:016x} for {name}"
            );
        }
    }

    #[test]
    fn typed_arg_builders_marshal_rage9_guid_vec3_and_radians() {
        let ped = NativeGuid([0x1122_3344_5566_7788, 0x99AA_BBCC_DDEE_FF00]);
        let veh = NativeGuid([0xAAAA_BBBB_CCCC_DDDD, 0x1234_5678_9ABC_DEF0]);

        let seat_args = args_set_ped_into_vehicle(ped, veh, -1);
        assert_eq!(seat_args.len(), 5, "2 GUIDs (4 slots) + 1 seat slot = 5");
        assert_eq!(seat_args.as_slice()[0], ped.0[0]);
        assert_eq!(seat_args.as_slice()[1], ped.0[1]);
        assert_eq!(seat_args.as_slice()[2], veh.0[0]);
        assert_eq!(seat_args.as_slice()[3], veh.0[1]);
        assert_eq!(seat_args.as_slice()[4] as i32, -1);

        let ang = args_set_entity_angular_velocity(veh, NativeVec3::new(1.5, -2.25, 0.75));
        assert_eq!(ang.len(), 4, "1 GUID (2 slots) + 1 Vec3 (2 slots) = 4");
        let unpacked = NativeVec3::from_slots(ang.as_slice()[2], ang.as_slice()[3]);
        assert!((unpacked.x - 1.5).abs() < 1e-6);
        assert!((unpacked.y + 2.25).abs() < 1e-6);
        assert!((unpacked.z - 0.75).abs() < 1e-6);

        let hdg = args_set_entity_heading_rad(ped, std::f32::consts::FRAC_PI_2);
        assert_eq!(hdg.len(), 3);
        let rad = f32::from_bits(hdg.as_slice()[2] as u32);
        assert!((rad - std::f32::consts::FRAC_PI_2).abs() < 1e-6);

        let hp = args_set_vehicle_health_01(veh, 1.5);
        assert_eq!(f32::from_bits(hp.as_slice()[2] as u32), 1.0);
        let hp_nan = args_set_vehicle_health_01(veh, f32::NAN);
        assert_eq!(f32::from_bits(hp_nan.as_slice()[2] as u32), 1.0);

        assert_eq!(vehicle_health_native_value(0.6, false), 0.6);
        assert_eq!(vehicle_health_native_value(0.6, true), 600.0);
        assert_eq!(vehicle_health_native_value(1.5, true), 1000.0);
        assert_eq!(vehicle_health_native_value(f32::NAN, true), 1000.0);
        assert_eq!(vehicle_health_scale_of(1000.0), Some(true));
        assert_eq!(vehicle_health_scale_of(640.0), Some(true));
        assert_eq!(vehicle_health_scale_of(1.0), Some(false));
        assert_eq!(vehicle_health_scale_of(0.6), None);
        assert_eq!(vehicle_health_scale_of(f32::NAN), None);

        let bullet = args_shoot_single_bullet_ignore_entity(
            NativeVec3::new(1.0, 2.0, 3.0),
            NativeVec3::new(10.0, 20.0, 30.0),
            0,
            0x1234_5678,
            ped,
            true,
            500.0,
            false,
            ped,
            NativeGuid::NULL,
        );
        assert!(!bullet.is_overflowed());
        assert_eq!(bullet.len(), 16);

        let dens = args_set_density_multiplier(0.35);
        assert_eq!(dens.len(), 1);
        assert!((f32::from_bits(dens.as_slice()[0] as u32) - 0.35).abs() < 1e-6);
        let dens_nan = args_set_density_multiplier(f32::NAN);
        assert_eq!(f32::from_bits(dens_nan.as_slice()[0] as u32), 1.0);
    }
}
