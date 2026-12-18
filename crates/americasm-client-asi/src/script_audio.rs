//! Applies the server's script audio commands to this player's game: the game's volume and
//! mute (through [`crate::game_volume`]) and sounds from resource files (through
//! [`americasm_voice::script_sound::ScriptSoundPlayer`]).
//!
//! Volume and mute belong to the resource that set them: when that resource stops, the game
//! goes back to the player's level. Sounds stop with their resource. Everything resets on
//! disconnect.
//!
//! Client scripts' audio streams (`PlayAudioStream`) play through the same player. Each tick
//! [`update_places`] turns where a stream is (a point, a vehicle, a player) into its left and
//! right gain for where the player stands.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Mutex;

use americasm_proto::{PlayerId, ScriptAudioCmd};
use americasm_scripting::{AudioPlace, AudioStreamOp, AudioStreamSource, ScriptVehicle};
use americasm_voice::audio_stream::{StreamEvent, StreamSource, stream_content_type};
use americasm_voice::script_sound::ScriptSoundPlayer;

/// Sound ids of client streams, kept apart from the server's `PlayPlayerSound` ids.
const CLIENT_STREAM_ID_BASE: u32 = 0x8000_0000;
/// Most client streams that keep a place; the voice mixer ends streams past its own cap.
const MAX_PLACED_STREAMS: usize = 64;
/// How loud a vehicle's radio is from outside it, against inside.
const OUTSIDE_VEHICLE_GAIN: f32 = 0.7;

/// Volume and mute requested by scripts, and who requested them.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct GameAudioOverrides {
    /// `(resource, volume)` below full volume.
    pub volume: Option<(String, f32)>,
    /// Resource that muted the game.
    pub muted_by: Option<String>,
}

impl GameAudioOverrides {
    /// The scale for the game's sound: 0 while muted, else the script volume (1 when none).
    pub fn gain(&self) -> f32 {
        if self.muted_by.is_some() {
            0.0
        } else {
            self.volume.as_ref().map_or(1.0, |(_, v)| *v)
        }
    }

    /// Applies a volume or mute command; `false` for any other command.
    pub fn apply(&mut self, cmd: &ScriptAudioCmd) -> bool {
        match cmd {
            ScriptAudioCmd::Volume { resource, volume } => {
                self.volume = (*volume < 0.999).then(|| (resource.clone(), volume.clamp(0.0, 1.0)));
                true
            }
            ScriptAudioCmd::Mute { resource, muted } => {
                self.muted_by = muted.then(|| resource.clone());
                true
            }
            _ => false,
        }
    }

    /// Drops what `resource` set.
    pub fn resource_stopped(&mut self, resource: &str) {
        if self.volume.as_ref().is_some_and(|(r, _)| r == resource) {
            self.volume = None;
        }
        if self.muted_by.as_deref() == Some(resource) {
            self.muted_by = None;
        }
    }
}

struct ClientScriptAudio {
    overrides: GameAudioOverrides,
    player: Option<ScriptSoundPlayer>,
    /// `(resource, stream id, place)` of client streams.
    streams: Vec<(String, u32, AudioPlace)>,
}

static STATE: Mutex<ClientScriptAudio> = Mutex::new(ClientScriptAudio {
    overrides: GameAudioOverrides {
        volume: None,
        muted_by: None,
    },
    player: None,
    streams: Vec::new(),
});

/// Stream news for scripts, from decoder threads: `(resource, stream id, event)`.
static STREAM_EVENTS: Mutex<Vec<(String, u32, StreamEvent)>> = Mutex::new(Vec::new());

fn push_stream_event(resource: &str, id: u32, ev: StreamEvent) {
    let mut q = STREAM_EVENTS.lock().unwrap_or_else(|e| e.into_inner());
    if q.len() < 256 {
        q.push((resource.to_owned(), id, ev));
    }
}

/// Takes the stream news for `audioStreamState`: `(resource, id, state, detail)`.
pub fn drain_stream_events() -> Vec<(String, u32, &'static str, String)> {
    std::mem::take(&mut *STREAM_EVENTS.lock().unwrap_or_else(|e| e.into_inner()))
        .into_iter()
        .map(|(res, id, ev)| match ev {
            StreamEvent::Playing => (res, id, "playing", String::new()),
            StreamEvent::Ended => (res, id, "ended", String::new()),
            StreamEvent::Failed(e) => (res, id, "error", e),
        })
        .collect()
}

/// How a client stream's file or address is played.
fn stream_source(
    resource: &str,
    source: &AudioStreamSource,
    resolve: impl Fn(&str, &str) -> Option<PathBuf>,
) -> Result<StreamSource, String> {
    match source {
        AudioStreamSource::Url(url) => Ok(StreamSource::Url(url.clone())),
        AudioStreamSource::File(file) => {
            let content_type = stream_content_type(file)
                .ok_or_else(|| format!("{file} is not an audio file that can be streamed"))?;
            let path = resolve(resource, file)
                .ok_or_else(|| format!("{file} is not a file the resource sends to players"))?;
            Ok(StreamSource::File { path, content_type })
        }
    }
}

/// Applies a client script's stream change. `resolve(resource, file)` finds the local copy of a
/// resource file.
pub fn stream_op(
    resource: &str,
    op: AudioStreamOp,
    resolve: impl Fn(&str, &str) -> Option<PathBuf>,
) {
    americasm_voice::audio_stream::set_url_policy(americasm_scripting::valid_audio_url);
    let mut st = state();
    match op {
        AudioStreamOp::Play {
            id,
            source,
            volume,
            fade_in,
            place,
        } => {
            let source = match stream_source(resource, &source, resolve) {
                Ok(s) => s,
                Err(e) => {
                    crate::diag_log::log("audio_stream", &format!("resource={resource} err={e}"));
                    push_stream_event(resource, id, StreamEvent::Failed(e));
                    return;
                }
            };
            st.streams.retain(|(r, i, _)| !(r == resource && *i == id));
            if st.streams.len() >= MAX_PLACED_STREAMS {
                st.streams.remove(0);
            }
            st.streams.push((resource.to_owned(), id, place));
            let res = resource.to_owned();
            st.player
                .get_or_insert_with(|| ScriptSoundPlayer::new(!cfg!(windows)))
                .play_stream(
                    resource,
                    CLIENT_STREAM_ID_BASE | id,
                    source,
                    volume,
                    fade_in,
                    move |ev| {
                        if let StreamEvent::Failed(e) = &ev {
                            crate::diag_log::log(
                                "audio_stream",
                                &format!("resource={res} id={id} err={e}"),
                            );
                        }
                        push_stream_event(&res, id, ev);
                    },
                );
        }
        AudioStreamOp::Stop { id } => {
            st.streams.retain(|(r, i, _)| !(r == resource && *i == id));
            if let Some(p) = st.player.as_mut() {
                p.stop(resource, CLIENT_STREAM_ID_BASE | id);
            }
        }
        AudioStreamOp::Volume { id, volume } => {
            if let Some(p) = st.player.as_mut() {
                p.set_volume(resource, CLIENT_STREAM_ID_BASE | id, volume);
            }
        }
        AudioStreamOp::Place { id, place } => {
            if let Some(entry) = st
                .streams
                .iter_mut()
                .find(|(r, i, _)| r == resource && *i == id)
            {
                entry.2 = place;
            }
        }
        // The server's wheel station is not a script stream (see `custom_radio`).
        AudioStreamOp::Station { .. } | AudioStreamOp::StationOff => {}
    }
}

/// Where the player listens from: their position and heading in degrees.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Listener {
    pub pos: [f32; 3],
    pub heading_deg: f32,
    pub player: PlayerId,
}

/// Left and right gain of a sound at `place` for `listener`.
pub fn place_gains(
    place: &AudioPlace,
    listener: &Listener,
    vehicles: &[ScriptVehicle],
    players: &HashMap<PlayerId, [f32; 3]>,
) -> [f32; 2] {
    let (pos, range, outside) = match *place {
        AudioPlace::None => return [1.0, 1.0],
        AudioPlace::Coords { pos, range } => (Some(pos), range, 1.0),
        AudioPlace::Vehicle { net_id, range } => {
            let Some(v) = vehicles.iter().find(|v| v.net_id == net_id) else {
                return [0.0, 0.0];
            };
            if v.occupants.iter().any(|&(_, p)| p == listener.player) {
                return [1.0, 1.0];
            }
            (Some(v.pos), range, OUTSIDE_VEHICLE_GAIN)
        }
        AudioPlace::Player { id, range } => {
            if id == listener.player {
                return [1.0, 1.0];
            }
            (players.get(&id).copied(), range, 1.0)
        }
    };
    let Some(pos) = pos else {
        return [0.0, 0.0];
    };
    let d = [
        pos[0] - listener.pos[0],
        pos[1] - listener.pos[1],
        pos[2] - listener.pos[2],
    ];
    let dist = (d[0] * d[0] + d[1] * d[1] + d[2] * d[2]).sqrt();
    if !dist.is_finite() || range <= 0.0 || dist >= range {
        return [0.0, 0.0];
    }
    let near = 1.0 - dist / range;
    let gain = near * near * outside;
    // Heading 0 faces +y and turns to the left as it grows, so the right hand points along
    // (cos h, sin h).
    let flat = (d[0] * d[0] + d[1] * d[1]).sqrt();
    let pan = if flat > 1.0 {
        let h = listener.heading_deg.to_radians();
        ((d[0] * h.cos() + d[1] * h.sin()) / flat).clamp(-1.0, 1.0) * 0.8
    } else {
        0.0
    };
    // Equal power, scaled so a sound straight ahead is at full gain in both ears.
    let angle = (pan + 1.0) * std::f32::consts::FRAC_PI_4;
    let l = (angle.cos() * std::f32::consts::SQRT_2).min(1.0);
    let r = (angle.sin() * std::f32::consts::SQRT_2).min(1.0);
    [gain * l, gain * r]
}

/// Sets each client stream's gains from where it is and where the player is.
pub fn update_places(
    listener: &Listener,
    vehicles: &[ScriptVehicle],
    players: &HashMap<PlayerId, [f32; 3]>,
) {
    let mut st = state();
    let ClientScriptAudio {
        player, streams, ..
    } = &mut *st;
    let Some(player) = player.as_mut() else {
        return;
    };
    streams.retain(|(res, id, _)| player.is_playing(res, CLIENT_STREAM_ID_BASE | *id));
    for (res, id, place) in streams.iter() {
        let gains = place_gains(place, listener, vehicles, players);
        player.set_place(res, CLIENT_STREAM_ID_BASE | *id, gains);
    }
}

fn state() -> std::sync::MutexGuard<'static, ClientScriptAudio> {
    STATE.lock().unwrap_or_else(|e| e.into_inner())
}

/// Applies one command. `resolve(resource, file)` finds the verified local copy of a sound.
pub fn apply(cmd: ScriptAudioCmd, resolve: impl Fn(&str, &str) -> Option<PathBuf>) {
    let mut st = state();
    if st.overrides.apply(&cmd) {
        crate::game_volume::set_game_gain(st.overrides.gain());
        return;
    }
    match cmd {
        ScriptAudioCmd::Play {
            resource,
            sound_id,
            file,
            volume,
            looped,
            fade_in,
        } => {
            let Some(path) = resolve(&resource, &file) else {
                crate::diag_log::log(
                    "script_sound",
                    &format!("resource={resource} file={file} err=not shipped by the resource"),
                );
                return;
            };
            let log_res = resource.clone();
            st.player
                .get_or_insert_with(|| ScriptSoundPlayer::new(!cfg!(windows)))
                .play_file(&resource, sound_id, path, volume, looped, fade_in, move |e| {
                    crate::diag_log::log(
                        "script_sound",
                        &format!("resource={log_res} file={file} err={e}"),
                    );
                });
        }
        ScriptAudioCmd::Stop { resource, sound_id } => {
            if let Some(p) = st.player.as_mut() {
                p.stop(&resource, sound_id);
            }
        }
        ScriptAudioCmd::StopAll { resource } => {
            if let Some(p) = st.player.as_mut() {
                p.stop_resource(&resource);
            }
        }
        ScriptAudioCmd::Volume { .. } | ScriptAudioCmd::Mute { .. } => {}
    }
}

/// A client resource stopped: its sounds end and its volume or mute is undone.
pub fn resource_stopped(resource: &str) {
    let mut st = state();
    st.streams.retain(|(r, _, _)| r != resource);
    if let Some(p) = st.player.as_mut() {
        p.stop_resource(resource);
    }
    let before = st.overrides.clone();
    st.overrides.resource_stopped(resource);
    if st.overrides != before {
        crate::game_volume::set_game_gain(st.overrides.gain());
    }
}

/// Left the server: every sound ends and the game is back at the player's level.
pub fn reset() {
    let mut st = state();
    st.streams.clear();
    if let Some(p) = st.player.as_mut() {
        p.clear();
    }
    if st.overrides != GameAudioOverrides::default() {
        st.overrides = GameAudioOverrides::default();
        crate::game_volume::set_game_gain(1.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn listener() -> Listener {
        Listener {
            pos: [0.0, 0.0, 0.0],
            heading_deg: 0.0,
            player: PlayerId(1),
        }
    }

    #[test]
    fn places_fade_with_distance_and_pan_to_the_side() {
        let none = HashMap::new();
        let at = |pos| AudioPlace::Coords { pos, range: 10.0 };
        assert_eq!(place_gains(&AudioPlace::None, &listener(), &[], &none), [1.0, 1.0]);
        let ahead = place_gains(&at([0.0, 5.0, 0.0]), &listener(), &[], &none);
        assert!((ahead[0] - 0.25).abs() < 1e-4 && (ahead[1] - 0.25).abs() < 1e-4, "{ahead:?}");
        assert_eq!(place_gains(&at([0.0, 11.0, 0.0]), &listener(), &[], &none), [0.0, 0.0]);
        let right = place_gains(&at([3.0, 0.0, 0.0]), &listener(), &[], &none);
        assert!(right[1] > right[0] * 3.0, "{right:?}");
        // Turned around (heading 180), the same point is on the left.
        let turned = Listener {
            heading_deg: 180.0,
            ..listener()
        };
        let left = place_gains(&at([3.0, 0.0, 0.0]), &turned, &[], &none);
        assert!(left[0] > left[1] * 3.0, "{left:?}");
    }

    #[test]
    fn a_vehicle_radio_is_full_inside_and_quieter_outside() {
        let car = ScriptVehicle {
            net_id: 9,
            pos: [0.0, 4.0, 0.0],
            occupants: vec![(0, PlayerId(2))],
            ..ScriptVehicle::default()
        };
        let place = AudioPlace::Vehicle {
            net_id: 9,
            range: 8.0,
        };
        let none = HashMap::new();
        let outside = place_gains(&place, &listener(), std::slice::from_ref(&car), &none);
        assert!((outside[0] - 0.25 * OUTSIDE_VEHICLE_GAIN).abs() < 1e-4, "{outside:?}");
        let inside = Listener {
            player: PlayerId(2),
            ..listener()
        };
        assert_eq!(place_gains(&place, &inside, &[car], &none), [1.0, 1.0]);
        assert_eq!(place_gains(&place, &listener(), &[], &none), [0.0, 0.0], "gone car");
        let mut players = HashMap::new();
        players.insert(PlayerId(3), [0.0, 0.0, 2.0]);
        let ped = AudioPlace::Player {
            id: PlayerId(3),
            range: 4.0,
        };
        assert!(place_gains(&ped, &listener(), &[], &players)[0] > 0.2);
    }

    #[test]
    fn stream_files_must_be_shipped_and_streamable() {
        let shipped = |_: &str, f: &str| (f == "music/a.mp3").then(|| PathBuf::from("cache/abc"));
        assert_eq!(
            stream_source("radio", &AudioStreamSource::File("music/a.mp3".into()), shipped),
            Ok(StreamSource::File {
                path: PathBuf::from("cache/abc"),
                content_type: "audio/mpeg"
            })
        );
        assert!(stream_source("radio", &AudioStreamSource::File("music/b.mp3".into()), shipped).is_err());
        assert!(stream_source("radio", &AudioStreamSource::File("music/a.txt".into()), shipped).is_err());
    }

    #[test]
    fn overrides_follow_their_resource() {
        let mut o = GameAudioOverrides::default();
        assert_eq!(o.gain(), 1.0);
        o.apply(&ScriptAudioCmd::Volume {
            resource: "city".into(),
            volume: 0.3,
        });
        assert_eq!(o.gain(), 0.3);
        o.apply(&ScriptAudioCmd::Mute {
            resource: "door".into(),
            muted: true,
        });
        assert_eq!(o.gain(), 0.0);
        o.resource_stopped("city");
        assert_eq!(o.volume, None);
        assert_eq!(o.gain(), 0.0, "the mute from another resource stays");
        o.resource_stopped("door");
        assert_eq!(o.gain(), 1.0);
        o.apply(&ScriptAudioCmd::Volume {
            resource: "city".into(),
            volume: 1.0,
        });
        assert_eq!(o, GameAudioOverrides::default());
        assert!(!o.apply(&ScriptAudioCmd::StopAll {
            resource: "city".into()
        }));
    }
}
