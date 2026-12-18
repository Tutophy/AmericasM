//! Sounds that resource scripts play for one player (`PlayPlayerSound`, `PlayAudioStream`).
//!
//! Files are decoded once (`.wav` PCM/float, `.ogg` Vorbis) into 48 kHz stereo and mixed on a
//! small pump thread into their own output stream, apart from the game's sound, so a script can
//! quiet the game and still be heard. Streams (internet radio, long music files) are decoded
//! while they play, see [`crate::audio_stream`]. Each sound has a volume and a left and right
//! gain, which the client sets from where the sound is in the world.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use crate::audio_stream::{PRIME_SAMPLES, StreamEvent, StreamFeed, StreamSource, run_decoder};
use crate::ring::SpscPcmRing;
use crate::wasapi::{AudioBackendMode, WasapiBackend};

/// Output rate of every decoded sound.
pub const SCRIPT_SOUND_RATE_HZ: u32 = 48_000;
/// Largest sound file a script may play.
pub const MAX_SCRIPT_SOUND_FILE_BYTES: u64 = 16 * 1024 * 1024;
/// Longest decoded sound kept (three minutes); longer files are cut there.
pub const MAX_SCRIPT_SOUND_SECONDS: u32 = 180;
/// Most sounds playing at once; a new one past this ends the oldest.
pub const MAX_SCRIPT_VOICES: usize = 16;
/// Most streams playing at once (each holds a download); a new one past this ends the oldest.
pub const MAX_SCRIPT_STREAMS: usize = 8;
/// Frames a left or right gain takes to move all the way (50 ms), so moving sounds never click.
const PLACE_SLEW_FRAMES: f32 = SCRIPT_SOUND_RATE_HZ as f32 / 20.0;
/// Fade used when a sound is stopped, so it never clicks.
const STOP_FADE_FRAMES: u32 = SCRIPT_SOUND_RATE_HZ / 50;
/// Audio kept queued for the output stream.
const TARGET_BUFFER_FRAMES: usize = (SCRIPT_SOUND_RATE_HZ as usize) * 80 / 1000;
const PUMP_FRAMES: usize = (SCRIPT_SOUND_RATE_HZ as usize) / 100;

const MAX_DECODED_SAMPLES: usize = (SCRIPT_SOUND_RATE_HZ * MAX_SCRIPT_SOUND_SECONDS * 2) as usize;

/// A decoded sound: interleaved stereo, 48 kHz.
pub type SoundPcm = Arc<[i16]>;

fn read_u16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn read_u32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

/// Turns interleaved samples of `channels` at `rate` into 48 kHz stereo (first two channels;
/// mono is copied to both sides), linear interpolation.
fn to_stereo_48k(samples: &[i16], channels: usize, rate: u32) -> Vec<i16> {
    let frames = samples.len() / channels.max(1);
    if frames == 0 || rate == 0 {
        return Vec::new();
    }
    let frame = |i: usize| -> (f32, f32) {
        let i = i.min(frames - 1) * channels;
        let l = f32::from(samples[i]);
        let r = if channels > 1 {
            f32::from(samples[i + 1])
        } else {
            l
        };
        (l, r)
    };
    let out_frames = ((frames as u64 * u64::from(SCRIPT_SOUND_RATE_HZ)) / u64::from(rate))
        .min((MAX_DECODED_SAMPLES / 2) as u64) as usize;
    let step = f64::from(rate) / f64::from(SCRIPT_SOUND_RATE_HZ);
    let mut out = Vec::with_capacity(out_frames * 2);
    for n in 0..out_frames {
        let src = n as f64 * step;
        let i = src as usize;
        let t = (src - i as f64) as f32;
        let (l0, r0) = frame(i);
        let (l1, r1) = frame(i + 1);
        out.push((l0 + (l1 - l0) * t).round() as i16);
        out.push((r0 + (r1 - r0) * t).round() as i16);
    }
    out
}

/// Decodes a RIFF WAVE file (PCM 8/16/24/32-bit or 32-bit float).
pub fn decode_wav(bytes: &[u8]) -> Result<Vec<i16>, String> {
    if bytes.get(0..4) != Some(b"RIFF") || bytes.get(8..12) != Some(b"WAVE") {
        return Err("not a WAVE file".to_owned());
    }
    let mut at = 12usize;
    let mut fmt: Option<(u16, usize, u32, u16)> = None;
    while at + 8 <= bytes.len() {
        let id = &bytes[at..at + 4];
        let len = read_u32(bytes, at + 4).ok_or("bad chunk")? as usize;
        let body = at + 8;
        let end = body.saturating_add(len).min(bytes.len());
        if id == b"fmt " {
            let mut tag = read_u16(bytes, body).ok_or("bad fmt")?;
            let channels = usize::from(read_u16(bytes, body + 2).ok_or("bad fmt")?);
            let rate = read_u32(bytes, body + 4).ok_or("bad fmt")?;
            let bits = read_u16(bytes, body + 14).ok_or("bad fmt")?;
            if tag == 0xFFFE {
                // WAVE_FORMAT_EXTENSIBLE: the sub-format GUID starts with the real tag.
                tag = read_u16(bytes, body + 24).ok_or("bad fmt")?;
            }
            fmt = Some((tag, channels, rate, bits));
        } else if id == b"data" {
            let (tag, channels, rate, bits) = fmt.ok_or("data before fmt")?;
            if channels == 0 || channels > 8 || !(8_000..=192_000).contains(&rate) {
                return Err("unsupported channel count or rate".to_owned());
            }
            let data = &bytes[body..end];
            let samples: Vec<i16> = match (tag, bits) {
                (1, 8) => data.iter().map(|&b| (i16::from(b) - 128) << 8).collect(),
                (1, 16) => data
                    .chunks_exact(2)
                    .map(|c| i16::from_le_bytes([c[0], c[1]]))
                    .collect(),
                (1, 24) => data
                    .chunks_exact(3)
                    .map(|c| i16::from_le_bytes([c[1], c[2]]))
                    .collect(),
                (1, 32) => data
                    .chunks_exact(4)
                    .map(|c| i16::from_le_bytes([c[2], c[3]]))
                    .collect(),
                (3, 32) => data
                    .chunks_exact(4)
                    .map(|c| {
                        let v = f32::from_le_bytes([c[0], c[1], c[2], c[3]]);
                        let v = if v.is_finite() { v.clamp(-1.0, 1.0) } else { 0.0 };
                        (v * 32_767.0) as i16
                    })
                    .collect(),
                _ => return Err(format!("unsupported WAVE format {tag}/{bits}-bit")),
            };
            return Ok(to_stereo_48k(&samples, channels, rate));
        }
        at = body.saturating_add(len + (len & 1));
    }
    Err("no audio data".to_owned())
}

/// Decodes an Ogg Vorbis file.
pub fn decode_ogg(bytes: &[u8]) -> Result<Vec<i16>, String> {
    let mut reader = lewton::inside_ogg::OggStreamReader::new(std::io::Cursor::new(bytes))
        .map_err(|e| format!("bad Ogg Vorbis file: {e}"))?;
    let channels = usize::from(reader.ident_hdr.audio_channels);
    let rate = reader.ident_hdr.audio_sample_rate;
    if channels == 0 || !(8_000..=192_000).contains(&rate) {
        return Err("unsupported channel count or rate".to_owned());
    }
    let max_src = (u64::from(rate) * u64::from(MAX_SCRIPT_SOUND_SECONDS)) as usize * channels;
    let mut samples: Vec<i16> = Vec::new();
    loop {
        match reader.read_dec_packet_itl() {
            Ok(Some(packet)) => {
                samples.extend_from_slice(&packet);
                if samples.len() >= max_src {
                    samples.truncate(max_src);
                    break;
                }
            }
            Ok(None) => break,
            Err(e) => {
                if samples.is_empty() {
                    return Err(format!("bad Ogg Vorbis stream: {e}"));
                }
                break;
            }
        }
    }
    Ok(to_stereo_48k(&samples, channels, rate))
}

/// Decodes a sound file by its extension (`.ogg` or `.wav`).
pub fn decode_sound(file_name: &str, bytes: &[u8]) -> Result<SoundPcm, String> {
    if bytes.len() as u64 > MAX_SCRIPT_SOUND_FILE_BYTES {
        return Err("sound file is larger than 16 MiB".to_owned());
    }
    // Downloaded resource files sit in the cache under content-hash names without an extension,
    // so the file's own header decides when the name does not.
    let lower = file_name.to_ascii_lowercase();
    let pcm = if lower.ends_with(".ogg") || (!lower.ends_with(".wav") && bytes.starts_with(b"OggS")) {
        decode_ogg(bytes)?
    } else if lower.ends_with(".wav") || (!lower.ends_with(".ogg") && bytes.starts_with(b"RIFF")) {
        decode_wav(bytes)?
    } else {
        return Err("only .ogg and .wav sounds can be played".to_owned());
    };
    if pcm.is_empty() {
        return Err("sound has no audio".to_owned());
    }
    Ok(Arc::from(pcm))
}

/// Where a voice's audio comes from.
#[derive(Clone, Debug)]
enum VoiceAudio {
    Pcm(SoundPcm),
    /// Decoded while it plays. `primed` once enough is buffered; it goes back to buffering
    /// when the feed runs dry.
    Stream { feed: Arc<StreamFeed>, primed: bool },
}

#[derive(Clone, Debug)]
struct Voice {
    resource: String,
    sound_id: u32,
    audio: VoiceAudio,
    frame: usize,
    gain: f32,
    /// Left and right gain from the sound's place (1, 1 when it has none).
    place: [f32; 2],
    /// The gains in use, moving towards `place`.
    place_now: [f32; 2],
    looped: bool,
    fade_in_frames: u32,
    faded_in: u32,
    /// Frames left of the stop fade, once stopping.
    stopping: Option<u32>,
}

impl Voice {
    fn new(resource: &str, sound_id: u32, audio: VoiceAudio, volume: f32, fade_in_secs: f32) -> Self {
        let fade = if fade_in_secs.is_finite() {
            (fade_in_secs.clamp(0.0, 30.0) * SCRIPT_SOUND_RATE_HZ as f32) as u32
        } else {
            0
        };
        Self {
            resource: resource.to_owned(),
            sound_id,
            audio,
            frame: 0,
            gain: unit_gain(volume),
            place: [1.0; 2],
            place_now: [1.0; 2],
            looped: false,
            fade_in_frames: fade,
            faded_in: 0,
            stopping: None,
        }
    }

    fn is(&self, resource: &str, sound_id: u32) -> bool {
        self.resource == resource && self.sound_id == sound_id
    }

    fn is_stream(&self) -> bool {
        matches!(self.audio, VoiceAudio::Stream { .. })
    }

    /// Whether the voice is done and can go.
    fn finished(&self) -> bool {
        if self.stopping == Some(0) {
            return true;
        }
        match &self.audio {
            VoiceAudio::Pcm(pcm) => {
                let total = pcm.len() / 2;
                total == 0 || (!self.looped && self.frame >= total)
            }
            VoiceAudio::Stream { feed, .. } => feed.drained(),
        }
    }

    /// Ends the voice's decoder, if it has one.
    fn release(&self) {
        if let VoiceAudio::Stream { feed, .. } = &self.audio {
            feed.cancel();
        }
    }

    /// The next frame's gains (volume, fades and place), or `None` once the stop fade is over.
    fn frame_gains(&mut self) -> Option<[f32; 2]> {
        let mut g = self.gain;
        if self.faded_in < self.fade_in_frames {
            g *= self.faded_in as f32 / self.fade_in_frames as f32;
            self.faded_in += 1;
        }
        if let Some(left) = self.stopping.as_mut() {
            if *left == 0 {
                return None;
            }
            g *= *left as f32 / STOP_FADE_FRAMES as f32;
            *left -= 1;
        }
        let step = 1.0 / PLACE_SLEW_FRAMES;
        for (now, want) in self.place_now.iter_mut().zip(self.place) {
            *now += (want - *now).clamp(-step, step);
        }
        Some([g * self.place_now[0], g * self.place_now[1]])
    }
}

/// A volume as a gain: `0.0..=1.0`, anything else full.
fn unit_gain(volume: f32) -> f32 {
    if volume.is_finite() {
        volume.clamp(0.0, 1.0)
    } else {
        1.0
    }
}

/// Mixes the playing sounds; no output device, so it can be tested anywhere.
#[derive(Debug, Default)]
pub struct ScriptSoundMixer {
    voices: Vec<Voice>,
    /// Sounds asked for whose file is still being decoded; a stop removes them so a late
    /// decode never starts a sound that was already stopped.
    pending: Vec<(String, u32)>,
}

impl ScriptSoundMixer {
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of sounds still playing (stopping ones included).
    pub fn playing(&self) -> usize {
        self.voices.len()
    }

    /// Whether `resource` has sound `sound_id` playing.
    pub fn is_playing(&self, resource: &str, sound_id: u32) -> bool {
        self.voices
            .iter()
            .any(|v| v.is(resource, sound_id) && v.stopping.is_none())
    }

    /// Removes the voices `drop` picks, ending their decoders.
    fn remove_where(&mut self, mut drop: impl FnMut(&Voice) -> bool) {
        self.voices.retain(|v| {
            let gone = drop(v);
            if gone {
                v.release();
            }
            !gone
        });
    }

    fn add(&mut self, voice: Voice) {
        let (resource, sound_id) = (voice.resource.clone(), voice.sound_id);
        self.remove_where(|v| v.is(&resource, sound_id));
        let streams = self.voices.iter().filter(|v| v.is_stream()).count();
        if voice.is_stream()
            && streams >= MAX_SCRIPT_STREAMS
            && let Some(i) = self.voices.iter().position(Voice::is_stream)
        {
            self.voices.remove(i).release();
        }
        if self.voices.len() >= MAX_SCRIPT_VOICES {
            self.voices.remove(0).release();
        }
        self.voices.push(voice);
    }

    /// Starts a sound. The same id from the same resource replaces the old one.
    pub fn play(
        &mut self,
        resource: &str,
        sound_id: u32,
        pcm: SoundPcm,
        volume: f32,
        looped: bool,
        fade_in_secs: f32,
    ) {
        let mut voice = Voice::new(resource, sound_id, VoiceAudio::Pcm(pcm), volume, fade_in_secs);
        voice.looped = looped;
        self.add(voice);
    }

    /// Starts a stream fed by a decoder. The same id from the same resource replaces the old
    /// sound; a stream past [`MAX_SCRIPT_STREAMS`] ends the oldest stream.
    pub fn play_stream(
        &mut self,
        resource: &str,
        sound_id: u32,
        feed: Arc<StreamFeed>,
        volume: f32,
        fade_in_secs: f32,
    ) {
        let audio = VoiceAudio::Stream {
            feed,
            primed: false,
        };
        self.add(Voice::new(resource, sound_id, audio, volume, fade_in_secs));
    }

    /// Changes a playing sound's volume (`0.0..=1.0`).
    pub fn set_volume(&mut self, resource: &str, sound_id: u32, volume: f32) {
        for v in self.voices.iter_mut().filter(|v| v.is(resource, sound_id)) {
            v.gain = unit_gain(volume);
        }
    }

    /// Sets a playing sound's left and right gain from its place (`[1.0, 1.0]`: no place).
    pub fn set_place(&mut self, resource: &str, sound_id: u32, place: [f32; 2]) {
        for v in self.voices.iter_mut().filter(|v| v.is(resource, sound_id)) {
            v.place = place.map(unit_gain);
        }
    }

    /// Notes that `sound_id` will start once decoded.
    pub fn expect(&mut self, resource: &str, sound_id: u32) {
        self.pending
            .retain(|(r, id)| !(r == resource && *id == sound_id));
        if self.pending.len() >= 64 {
            self.pending.remove(0);
        }
        self.pending.push((resource.to_owned(), sound_id));
    }

    /// Takes a pending sound off the list; `false` when it was stopped meanwhile.
    pub fn take_expected(&mut self, resource: &str, sound_id: u32) -> bool {
        let before = self.pending.len();
        self.pending
            .retain(|(r, id)| !(r == resource && *id == sound_id));
        self.pending.len() != before
    }

    /// Fades out one sound.
    pub fn stop(&mut self, resource: &str, sound_id: u32) {
        self.pending
            .retain(|(r, id)| !(r == resource && *id == sound_id));
        for v in &mut self.voices {
            if v.is(resource, sound_id) && v.stopping.is_none() {
                v.stopping = Some(STOP_FADE_FRAMES);
                v.release();
            }
        }
    }

    /// Fades out every sound of `resource`.
    pub fn stop_resource(&mut self, resource: &str) {
        self.pending.retain(|(r, _)| r != resource);
        for v in &mut self.voices {
            if v.resource == resource && v.stopping.is_none() {
                v.stopping = Some(STOP_FADE_FRAMES);
                v.release();
            }
        }
    }

    /// Ends every sound at once (disconnect).
    pub fn clear(&mut self) {
        self.remove_where(|_| true);
        self.pending.clear();
    }

    /// Mixes the next `out.len() / 2` stereo frames into `out` (overwriting it).
    pub fn mix(&mut self, out: &mut [i16]) {
        let frames = out.len() / 2;
        let mut acc = vec![0f32; frames * 2];
        let mut chunk = Vec::new();
        for v in &mut self.voices {
            match v.audio.clone() {
                VoiceAudio::Pcm(pcm) => {
                    let total = pcm.len() / 2;
                    for f in 0..frames {
                        if total == 0 {
                            break;
                        }
                        if v.frame >= total {
                            if v.looped {
                                v.frame = 0;
                            } else {
                                break;
                            }
                        }
                        let Some([gl, gr]) = v.frame_gains() else {
                            break;
                        };
                        acc[f * 2] += f32::from(pcm[v.frame * 2]) * gl;
                        acc[f * 2 + 1] += f32::from(pcm[v.frame * 2 + 1]) * gr;
                        v.frame += 1;
                    }
                }
                VoiceAudio::Stream { feed, primed } => {
                    let ready = primed || feed.buffered() >= PRIME_SAMPLES || feed.finished();
                    if !ready {
                        if v.stopping.is_some() {
                            // Nothing to fade out yet: done at once.
                            v.stopping = Some(0);
                        }
                        continue;
                    }
                    chunk.clear();
                    chunk.resize(frames * 2, 0);
                    let got = feed.take(&mut chunk) / 2;
                    // Ran dry while the decoder still works: gather again before playing on.
                    let primed = got == frames || feed.finished();
                    v.audio = VoiceAudio::Stream {
                        feed: Arc::clone(&feed),
                        primed,
                    };
                    for f in 0..got {
                        let Some([gl, gr]) = v.frame_gains() else {
                            break;
                        };
                        acc[f * 2] += f32::from(chunk[f * 2]) * gl;
                        acc[f * 2 + 1] += f32::from(chunk[f * 2 + 1]) * gr;
                    }
                }
            }
        }
        self.remove_where(Voice::finished);
        for (o, a) in out.iter_mut().zip(acc) {
            *o = a.clamp(-32_768.0, 32_767.0) as i16;
        }
    }
}

/// Plays mixed script sounds on their own output stream. Opens the device on the first sound
/// and keeps it until dropped.
pub struct ScriptSoundPlayer {
    mixer: Arc<Mutex<ScriptSoundMixer>>,
    /// Decoded files by path, size and modification time, so a repeated sound decodes once.
    cache: Arc<Mutex<Vec<(CacheKey, SoundPcm)>>>,
    started: Option<(WasapiBackend, Arc<AtomicBool>, JoinHandle<()>)>,
    headless: bool,
}

impl ScriptSoundPlayer {
    /// `headless` never touches an audio device (tests, voice disabled builds).
    pub fn new(headless: bool) -> Self {
        Self {
            mixer: Arc::new(Mutex::new(ScriptSoundMixer::new())),
            cache: Arc::new(Mutex::new(Vec::new())),
            started: None,
            headless,
        }
    }

    fn mixer(&self) -> std::sync::MutexGuard<'_, ScriptSoundMixer> {
        self.mixer.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn ensure_started(&mut self) {
        if self.started.is_some() || self.headless {
            return;
        }
        let ring = Arc::new(SpscPcmRing::new(TARGET_BUFFER_FRAMES * 2 * 4));
        let backend =
            WasapiBackend::start_playback_only(AudioBackendMode::AutoWasapi, Arc::clone(&ring));
        let stop = Arc::new(AtomicBool::new(false));
        let stop_pump = Arc::clone(&stop);
        let mixer = Arc::clone(&self.mixer);
        let Ok(pump) = std::thread::Builder::new()
            .name("americasm-script-sound".to_owned())
            .spawn(move || {
                let mut chunk = vec![0i16; PUMP_FRAMES * 2];
                while !stop_pump.load(Ordering::Acquire) {
                    while ring.available() < TARGET_BUFFER_FRAMES * 2
                        && ring.free_space() >= chunk.len()
                    {
                        mixer
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .mix(&mut chunk);
                        ring.push_slice(&chunk);
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
            })
        else {
            return;
        };
        self.started = Some((backend, stop, pump));
    }

    pub fn play(
        &mut self,
        resource: &str,
        sound_id: u32,
        pcm: SoundPcm,
        volume: f32,
        looped: bool,
        fade_in_secs: f32,
    ) {
        self.ensure_started();
        self.mixer()
            .play(resource, sound_id, pcm, volume, looped, fade_in_secs);
    }

    /// Reads and decodes `path` off the game thread, then plays it unless it was stopped in
    /// the meantime. Errors go to `on_error` (from the decode thread).
    #[allow(clippy::too_many_arguments)]
    pub fn play_file(
        &mut self,
        resource: &str,
        sound_id: u32,
        path: std::path::PathBuf,
        volume: f32,
        looped: bool,
        fade_in_secs: f32,
        on_error: impl FnOnce(String) + Send + 'static,
    ) {
        self.ensure_started();
        self.mixer().expect(resource, sound_id);
        let mixer = Arc::clone(&self.mixer);
        let cache = Arc::clone(&self.cache);
        let res = resource.to_owned();
        let spawned = std::thread::Builder::new()
            .name("americasm-sound-decode".to_owned())
            .spawn(move || {
                let pcm = match load_cached(&cache, &path) {
                    Ok(pcm) => pcm,
                    Err(e) => {
                        mixer
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .take_expected(&res, sound_id);
                        on_error(e);
                        return;
                    }
                };
                let mut m = mixer.lock().unwrap_or_else(|e| e.into_inner());
                if m.take_expected(&res, sound_id) {
                    m.play(&res, sound_id, pcm, volume, looped, fade_in_secs);
                }
            });
        if spawned.is_err() {
            self.mixer().take_expected(resource, sound_id);
        }
    }

    /// Plays `source` while it decodes on its own thread. `on_event` hears when it starts,
    /// ends or fails (from that thread); never after the sound was stopped or replaced.
    pub fn play_stream(
        &mut self,
        resource: &str,
        sound_id: u32,
        source: StreamSource,
        volume: f32,
        fade_in_secs: f32,
        on_event: impl Fn(StreamEvent) + Send + Sync + 'static,
    ) {
        self.ensure_started();
        let feed = Arc::new(StreamFeed::new());
        let decoder_feed = Arc::clone(&feed);
        let spawned = std::thread::Builder::new()
            .name("americasm-audio-stream".to_owned())
            .spawn(move || {
                run_decoder(&source, &decoder_feed, &|ev| {
                    if !decoder_feed.is_cancelled() {
                        on_event(ev);
                    }
                });
            });
        if spawned.is_ok() {
            self.mixer()
                .play_stream(resource, sound_id, feed, volume, fade_in_secs);
        }
    }

    pub fn set_volume(&mut self, resource: &str, sound_id: u32, volume: f32) {
        self.mixer().set_volume(resource, sound_id, volume);
    }

    pub fn set_place(&mut self, resource: &str, sound_id: u32, place: [f32; 2]) {
        self.mixer().set_place(resource, sound_id, place);
    }

    pub fn is_playing(&self, resource: &str, sound_id: u32) -> bool {
        self.mixer().is_playing(resource, sound_id)
    }

    pub fn stop(&mut self, resource: &str, sound_id: u32) {
        self.mixer().stop(resource, sound_id);
    }

    pub fn stop_resource(&mut self, resource: &str) {
        self.mixer().stop_resource(resource);
    }

    pub fn clear(&mut self) {
        self.mixer().clear();
    }

    pub fn playing(&self) -> usize {
        self.mixer().playing()
    }
}

type CacheKey = (std::path::PathBuf, u64, Option<std::time::SystemTime>);

/// Most decoded files kept.
const MAX_CACHED_SOUNDS: usize = 8;

fn load_cached(
    cache: &Mutex<Vec<(CacheKey, SoundPcm)>>,
    path: &std::path::Path,
) -> Result<SoundPcm, String> {
    let meta = std::fs::metadata(path).map_err(|e| format!("sound file missing: {e}"))?;
    if meta.len() > MAX_SCRIPT_SOUND_FILE_BYTES {
        return Err("sound file is larger than 16 MiB".to_owned());
    }
    let key: CacheKey = (path.to_path_buf(), meta.len(), meta.modified().ok());
    if let Some((_, pcm)) = cache
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .find(|(k, _)| *k == key)
    {
        return Ok(Arc::clone(pcm));
    }
    let bytes = std::fs::read(path).map_err(|e| format!("cannot read sound file: {e}"))?;
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let pcm = decode_sound(&name, &bytes)?;
    let mut c = cache.lock().unwrap_or_else(|e| e.into_inner());
    if c.len() >= MAX_CACHED_SOUNDS {
        c.remove(0);
    }
    c.push((key, Arc::clone(&pcm)));
    Ok(pcm)
}

impl Drop for ScriptSoundPlayer {
    fn drop(&mut self) {
        if let Some((mut backend, stop, pump)) = self.started.take() {
            stop.store(true, Ordering::Release);
            let _ = pump.join();
            backend.shutdown();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wav(channels: u16, rate: u32, samples: &[i16]) -> Vec<u8> {
        let data_len = (samples.len() * 2) as u32;
        let mut b = Vec::new();
        b.extend_from_slice(b"RIFF");
        b.extend_from_slice(&(36 + data_len).to_le_bytes());
        b.extend_from_slice(b"WAVEfmt ");
        b.extend_from_slice(&16u32.to_le_bytes());
        b.extend_from_slice(&1u16.to_le_bytes());
        b.extend_from_slice(&channels.to_le_bytes());
        b.extend_from_slice(&rate.to_le_bytes());
        b.extend_from_slice(&(rate * u32::from(channels) * 2).to_le_bytes());
        b.extend_from_slice(&(channels * 2).to_le_bytes());
        b.extend_from_slice(&16u16.to_le_bytes());
        b.extend_from_slice(b"data");
        b.extend_from_slice(&data_len.to_le_bytes());
        for s in samples {
            b.extend_from_slice(&s.to_le_bytes());
        }
        b
    }

    #[test]
    fn wav_mono_24k_becomes_48k_stereo() {
        let pcm = decode_sound("a.WAV", &wav(1, 24_000, &[1000; 2400])).unwrap();
        assert_eq!(pcm.len(), 4800 * 2);
        assert!(pcm.iter().all(|&s| s == 1000));
        let stereo = decode_sound("b.wav", &wav(2, 48_000, &[5, -5, 5, -5])).unwrap();
        assert_eq!(&stereo[..], &[5, -5, 5, -5]);
    }

    #[test]
    fn bad_files_are_refused() {
        assert!(decode_sound("a.mp3", b"ID3").is_err());
        // A cache file named by its content hash plays by its header.
        assert!(decode_sound("3f9a0c", &wav(1, 24_000, &[1000; 2400])).is_ok());
        assert!(decode_sound("3f9a0c", b"ID3").is_err());
        assert!(decode_sound("a.wav", b"RIFF....WAVE").is_err());
        assert!(decode_sound("a.ogg", b"not ogg at all").is_err());
        assert!(decode_sound("a.wav", &wav(1, 4_000, &[1; 10])).is_err());
    }

    #[test]
    fn mixer_plays_loops_fades_and_stops() {
        let pcm: SoundPcm = Arc::from(vec![1000i16; 200]); // 100 frames
        let mut m = ScriptSoundMixer::new();
        m.play("city", 1, Arc::clone(&pcm), 0.5, false, 0.0);
        let mut out = vec![0i16; 2 * 60];
        m.mix(&mut out);
        assert!(out.iter().all(|&s| s == 500));
        m.mix(&mut out);
        assert_eq!(out[2 * 39], 500);
        assert_eq!(out[2 * 40], 0, "a one-shot ends after its last frame");
        assert_eq!(m.playing(), 0);

        m.play("city", 2, Arc::clone(&pcm), 1.0, true, 0.0);
        let mut long = vec![0i16; 2 * 250];
        m.mix(&mut long);
        assert!(long.iter().all(|&s| s == 1000), "a loop wraps around");
        assert!(m.is_playing("city", 2));
        m.stop("city", 2);
        let mut tail = vec![0i16; 2 * (STOP_FADE_FRAMES as usize + 10)];
        m.mix(&mut tail);
        assert!(tail[0] > tail[2 * (STOP_FADE_FRAMES as usize - 1)]);
        assert_eq!(*tail.last().unwrap(), 0);
        assert_eq!(m.playing(), 0);

        // A fade-in starts quiet; stopping a resource stops only its sounds.
        m.play("city", 3, Arc::clone(&pcm), 1.0, true, 0.001);
        m.play("other", 3, Arc::clone(&pcm), 1.0, true, 0.0);
        let mut fade = vec![0i16; 2 * 4];
        m.mix(&mut fade);
        assert!(fade[0] < 2000);
        m.stop_resource("city");
        assert!(m.is_playing("other", 3));
        assert!(!m.is_playing("city", 3));
    }

    #[test]
    fn a_sound_stopped_while_decoding_never_starts() {
        let mut m = ScriptSoundMixer::new();
        m.expect("city", 4);
        m.stop("city", 4);
        assert!(!m.take_expected("city", 4));
        m.expect("city", 5);
        assert!(m.take_expected("city", 5));
        m.expect("city", 6);
        m.stop_resource("city");
        assert!(!m.take_expected("city", 6));
    }

    #[test]
    fn player_decodes_a_file_off_thread_and_plays_it() {
        let dir = std::env::temp_dir().join(format!("am-sound-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("beep.wav");
        std::fs::write(&path, wav(1, 48_000, &[100; 4800])).unwrap();
        let mut p = ScriptSoundPlayer::new(true);
        p.play_file("city", 1, path.clone(), 1.0, true, 0.0, |_| {});
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while p.playing() == 0 && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(p.playing(), 1);
        let (tx, rx) = std::sync::mpsc::channel();
        p.play_file("city", 2, dir.join("missing.wav"), 1.0, false, 0.0, move |e| {
            let _ = tx.send(e);
        });
        assert!(rx.recv_timeout(Duration::from_secs(5)).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn streams_buffer_first_follow_volume_and_place_and_end_with_their_feed() {
        let mut m = ScriptSoundMixer::new();
        let feed = Arc::new(StreamFeed::new());
        m.play_stream("radio", 1, Arc::clone(&feed), 0.5, 0.0);
        let mut out = vec![0i16; 2 * 100];
        feed.push(&[1000; 200]);
        m.mix(&mut out);
        assert!(out.iter().all(|&s| s == 0), "waits until half a second is buffered");
        feed.push(&vec![1000; PRIME_SAMPLES]);
        m.mix(&mut out);
        assert!(out.iter().all(|&s| s == 500));

        // Moving the sound to the left eases the right side down instead of jumping.
        m.set_place("radio", 1, [1.0, 0.0]);
        m.set_volume("radio", 1, 1.0);
        let mut long = vec![0i16; 2 * (PLACE_SLEW_FRAMES as usize + 10)];
        m.mix(&mut long);
        assert_eq!(long[0], 1000);
        assert!(long[1] > 900 && long[1] < 1000, "right starts near full: {}", long[1]);
        assert_eq!(*long.last().unwrap(), 0, "right side reached silence");
        assert_eq!(long[long.len() - 2], 1000);

        // The decoder ends: what is buffered plays, then the voice goes.
        feed.finish();
        let mut rest = vec![0i16; 2 * 24_000];
        m.mix(&mut rest);
        assert_eq!(m.playing(), 0);

        // Stopping a stream ends its decoder, and the stream cap ends the oldest one.
        let feeds: Vec<_> = (0..=MAX_SCRIPT_STREAMS as u32)
            .map(|id| {
                let f = Arc::new(StreamFeed::new());
                m.play_stream("radio", 10 + id, Arc::clone(&f), 1.0, 0.0);
                f
            })
            .collect();
        assert!(feeds[0].is_cancelled());
        assert!(!feeds[1].is_cancelled());
        assert_eq!(m.playing(), MAX_SCRIPT_STREAMS);
        m.stop("radio", 11);
        assert!(feeds[1].is_cancelled());
        m.mix(&mut out);
        assert!(!m.is_playing("radio", 11), "a stream stopped before it buffered ends at once");
        m.clear();
        assert!(feeds.iter().all(|f| f.is_cancelled()));
    }

    #[test]
    fn voice_cap_drops_the_oldest() {
        let pcm: SoundPcm = Arc::from(vec![1i16; 20]);
        let mut m = ScriptSoundMixer::new();
        for id in 1..=(MAX_SCRIPT_VOICES as u32 + 1) {
            m.play("city", id, Arc::clone(&pcm), 1.0, true, 0.0);
        }
        assert_eq!(m.playing(), MAX_SCRIPT_VOICES);
        assert!(!m.is_playing("city", 1));
        assert!(m.is_playing("city", MAX_SCRIPT_VOICES as u32 + 1));
    }
}
