//! 3D positional audio & encrypted voice engine with real 48 kHz Opus (FEC/PLC) and Windows WASAPI:
//! - Inverse-distance proximity attenuation & constant-power stereo panning
//!   (`Whisper` 3 m / `Normal` 12 m / `Shout` 30 m) + multi-frequency radio channels.
//! - Real RFC 6716 [`OpusVoiceCodec`] (`48 kHz` mono, `20 ms` = 960-sample frames, built-in
//!   in-band FEC and PLC) as [`DefaultVoiceCodec`], alongside backwards-compatible
//!   [`ImaAdpcmCodec`] and [`Pcm16Codec`].
//! - Wait-free, lock-free [`SpscPcmRing`] bridging live Windows WASAPI mic/speaker streams
//!   ([`WasapiBackend`]) and the multiplayer tick ([`LiveAudioEngine`]) with graceful headless fallback.
//! - 60 ms [`JitterBuffer`] with out-of-order reassembly, in-band FEC peek, and PLC concealment.

#![deny(unsafe_op_in_unsafe_fn)]

pub mod audio_stream;
pub mod codec;
pub mod dsp;
pub mod engine;
pub mod jitter;
pub mod opus;
pub mod ring;
pub mod script_sound;
pub mod spatial;
pub mod tuning;
pub mod wasapi;

use thiserror::Error;

/// Audio session GUID of AmericasM's own output streams (voice chat and script sounds), as
/// passed to `IAudioClient::Initialize`. The game's sound stays in the process's default session,
/// so per-session volume can tell the two apart: a session identifier that contains this GUID
/// (`{6F1B2D0C-...}`) is ours.
pub const AUX_AUDIO_SESSION_GUID: u128 = 0x6f1b2d0c_5a3e_4c71_9b8d_2e4f6a7c8d90;

/// [`AUX_AUDIO_SESSION_GUID`] in registry form, upper case, as session identifiers spell it.
pub const AUX_AUDIO_SESSION_GUID_STR: &str = "6F1B2D0C-5A3E-4C71-9B8D-2E4F6A7C8D90";

pub use codec::{
    CODEC_IMA_ADPCM, CODEC_OPUS, CODEC_PCM16, ImaAdpcmCodec, Pcm16Codec, VOICE_FRAME_MS,
    VOICE_FRAME_SAMPLES, VOICE_SAMPLE_RATE_HZ, VadGate, VoiceCodec, compute_rms_db,
};
pub use dsp::{
    AcousticOcclusionFilter, CabinAcousticResponse, CabinAcousticState, CameraListenerPose,
    DSP_DEFAULT_SAMPLE_RATE_HZ, EnergyZcrVad, HEAD_SHADOW_OPEN_HZ, HEAD_SHADOW_SHADOWED_HZ,
    HeadShadowFilter, MAX_ITD_SECONDS, MAX_PLAYER_VOLUME_GAIN, NoiseGate, OCCLUSION_CLOSED_HZ,
    OCCLUSION_OPEN_AIR_HZ, PlayerVoiceOverride, RADIO_HPF_HZ, RADIO_LPF_HZ, RadioChannelInput,
    RadioDspConfig, RadioDspProcessor, SpatialHrtfParams, SpatialVoiceMixer, SpatialVoiceProcessor,
    SpeakerSpatializer3D, VoiceAcousticMode, VoiceZoneModifier, compute_rms_f32, compute_zcr_f32,
    generate_ptt_squelch_chirp,
};
pub use engine::{
    DEFAULT_CAPTURE_RING_SAMPLES, DEFAULT_PLAYBACK_RING_SAMPLES, LiveAudioConfig, LiveAudioEngine,
    LiveAudioStatus, MAX_CONCURRENT_SPEAKERS, VoiceTxMode,
};
pub use jitter::{DEFAULT_JITTER_TARGET_FRAMES, JitterBuffer, JitterPlayout, MAX_JITTER_FRAMES};
pub use opus::{
    DefaultVoiceCodec, OPUS_DEFAULT_BITRATE_BPS, OPUS_DEFAULT_COMPLEXITY,
    OPUS_DEFAULT_EXPECTED_LOSS_PERC, OPUS_FRAME_MS, OPUS_FRAME_SAMPLES, OPUS_MAX_PACKET_BYTES,
    OPUS_SAMPLE_RATE_HZ, OpusVoiceCodec, create_codec_for_id,
};
pub use ring::SpscPcmRing;
pub use spatial::{
    ListenerPose, RADIO_GAIN, SpatialMix, accumulate_stereo_mix_f32, apply_stereo_mix,
    compute_spatial_mix, finalize_stereo_mix_i16, inverse_distance_gain,
};
pub use wasapi::{AudioBackendMode, AudioStreamState, WasapiBackend, device_names};

/// Errors returned by voice encoding, decoding, or framing.
#[derive(Debug, Error, Eq, PartialEq)]
pub enum VoiceError {
    #[error("invalid PCM frame length (expected {expected} samples, got {got})")]
    InvalidFrameLength { expected: usize, got: usize },
    #[error("corrupted or truncated compressed voice packet: {0}")]
    InvalidPacket(String),
    #[error("unsupported voice codec id {0}")]
    UnsupportedCodec(u8),
}
