//! Client Lua natives for audio streams and the game's radio.
//!
//! `PlayAudioStream(source, opts)` plays an internet stream (`https://...`, MP3 or AAC) or an
//! audio file the resource ships (`music/song.mp3`, also `.m4a`, `.aac`, `.ogg` and `.wav`)
//! and returns its id. `StopAudioStream`, `SetAudioStreamVolume`,
//! `SetAudioStreamCoords`, `AttachAudioStreamToEntity` and `DetachAudioStream` change it. The
//! client tells the resource how it goes with the local event `audioStreamState`
//! `(id, state, detail)`: `"playing"`, `"ended"` or `"error"`.
//!
//! `GetPlayerRadioState()` reads the game's own radio for the local player, so a script can
//! leave the game's station alone while it plays its own.

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use americasm_proto::PlayerId;
use americasm_scripting::{
    AudioPlace, AudioStreamOp, AudioStreamSource, CUSTOM_RADIO_STATION_HASH, ClientWorldOp,
    DEFAULT_AUDIO_RANGE,
    MAX_AUDIO_RANGE, MAX_SOUND_FADE_IN_SECS, MAX_STATION_NAME_BYTES, valid_audio_file, valid_audio_url, valid_picture_path,
};
use mlua::{Lua, Table, Value};

use crate::blip_lua::{VEHICLE_HANDLE_BASE, blip_id};
use crate::{LockRecover, LuaScriptRuntime, MAX_PENDING_OPS};

/// A number from a script value.
fn number(v: &Value) -> Option<f32> {
    let n = match v {
        Value::Integer(i) => *i as f64,
        Value::Number(n) => *n,
        _ => return None,
    };
    n.is_finite().then_some(n as f32)
}

/// A volume (`0.0..=1.0`); `None` for anything that is not a number.
fn volume(v: &Value) -> Option<f32> {
    number(v).map(|n| n.clamp(0.0, 1.0))
}

/// A hearing range in metres; the default when not given.
fn range(v: &Value) -> Option<f32> {
    match v {
        Value::Nil => Some(DEFAULT_AUDIO_RANGE),
        v => number(v)
            .filter(|&r| r > 0.0)
            .map(|r| r.min(MAX_AUDIO_RANGE)),
    }
}

/// A point from `vector3(x, y, z)`, `{ x = .., y = .., z = .. }` or `{ x, y, z }`.
fn point(v: &Value) -> Option<[f32; 3]> {
    let Value::Table(t) = v else {
        return None;
    };
    let get = |name: &str, index: i64| -> Option<f32> {
        let by_name: Value = t.get(name).ok()?;
        match by_name {
            Value::Nil => number(&t.get::<Value>(index).ok()?),
            v => number(&v),
        }
    };
    Some([get("x", 1)?, get("y", 2)?, get("z", 3)?])
}

/// The place of an entity handle: a player's ped (its server id) or a vehicle handle.
fn entity_place(entity: &Value, range: f32) -> Option<AudioPlace> {
    let handle = blip_id(entity)?;
    if let Some(net_id) = handle.checked_sub(VEHICLE_HANDLE_BASE).filter(|&n| n > 0) {
        return Some(AudioPlace::Vehicle { net_id, range });
    }
    let id = u16::try_from(handle).ok()?;
    Some(AudioPlace::Player {
        id: PlayerId(id),
        range,
    })
}

/// The source of `PlayAudioStream`: an internet address or a file of the resource.
fn source(raw: &str) -> Option<AudioStreamSource> {
    let lower = raw.to_ascii_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") {
        return valid_audio_url(raw).then(|| AudioStreamSource::Url(raw.to_owned()));
    }
    let file = raw.trim_start_matches("./");
    valid_audio_file(file).then(|| AudioStreamSource::File(file.to_owned()))
}

/// Reads the options table of `PlayAudioStream`; `None` when an option is malformed.
fn play_options(opts: &Value) -> Option<(f32, f32, AudioPlace)> {
    let t = match opts {
        Value::Nil => return Some((1.0, 0.0, AudioPlace::None)),
        Value::Table(t) => t,
        _ => return None,
    };
    let field = |name: &str| t.get::<Value>(name).unwrap_or(Value::Nil);
    let vol = match field("volume") {
        Value::Nil => 1.0,
        v => volume(&v)?,
    };
    let fade_in = match field("fadeIn") {
        Value::Nil => 0.0,
        v => number(&v)?.clamp(0.0, MAX_SOUND_FADE_IN_SECS),
    };
    let range = range(&field("range"))?;
    let place = match (field("coords"), field("entity")) {
        (Value::Nil, Value::Nil) => AudioPlace::None,
        (coords, Value::Nil) => AudioPlace::Coords {
            pos: point(&coords)?,
            range,
        },
        (Value::Nil, entity) => entity_place(&entity, range)?,
        _ => return None,
    };
    Some((vol, fade_in, place))
}

impl LuaScriptRuntime {
    pub(crate) fn install_audio_streams(
        &self,
        globals: &Table,
        lua: &Lua,
        res_arc: &Arc<str>,
    ) -> mlua::Result<()> {
        let queue = {
            let bridge = self.bridge.clone();
            let res = Arc::clone(res_arc);
            move |op: AudioStreamOp| {
                let mut br = bridge.lock_recover();
                if br.client_world_ops.len() >= MAX_PENDING_OPS {
                    return false;
                }
                br.client_world_ops.push((
                    Arc::clone(&res),
                    ClientWorldOp::AudioStream {
                        resource: res.to_string(),
                        op,
                    },
                ));
                true
            }
        };
        let next_id = Arc::new(AtomicU32::new(1));
        {
            let queue = queue.clone();
            globals.set(
                "PlayAudioStream",
                lua.create_function(move |_, (raw, opts): (Value, Value)| {
                    let Value::String(raw) = raw else {
                        return Ok(None);
                    };
                    let Some(source) = raw.to_str().ok().and_then(|s| source(&s)) else {
                        return Ok(None);
                    };
                    let Some((volume, fade_in, place)) = play_options(&opts) else {
                        return Ok(None);
                    };
                    let id = next_id.fetch_add(1, Ordering::Relaxed);
                    let op = AudioStreamOp::Play {
                        id,
                        source,
                        volume,
                        fade_in,
                        place,
                    };
                    Ok(queue(op).then_some(id))
                })?,
            )?;
        }
        {
            let queue = queue.clone();
            globals.set(
                "StopAudioStream",
                lua.create_function(move |_, id: Value| {
                    Ok(blip_id(&id).is_some_and(|id| queue(AudioStreamOp::Stop { id })))
                })?,
            )?;
        }
        {
            let queue = queue.clone();
            globals.set(
                "SetAudioStreamVolume",
                lua.create_function(move |_, (id, vol): (Value, Value)| {
                    let (Some(id), Some(volume)) = (blip_id(&id), volume(&vol)) else {
                        return Ok(false);
                    };
                    Ok(queue(AudioStreamOp::Volume { id, volume }))
                })?,
            )?;
        }
        {
            let queue = queue.clone();
            globals.set(
                "SetAudioStreamCoords",
                lua.create_function(
                    move |_, (id, x, y, z, r): (Value, Value, Value, Value, Value)| {
                        // `(id, vector3, range)` or `(id, x, y, z, range)`.
                        let (pos, r) = match point(&x) {
                            Some(p) => (Some(p), y),
                            None => {
                                let p = (|| Some([number(&x)?, number(&y)?, number(&z)?]))();
                                (p, r)
                            }
                        };
                        let (Some(id), Some(pos), Some(range)) = (blip_id(&id), pos, range(&r))
                        else {
                            return Ok(false);
                        };
                        let place = AudioPlace::Coords { pos, range };
                        Ok(queue(AudioStreamOp::Place { id, place }))
                    },
                )?,
            )?;
        }
        {
            let queue = queue.clone();
            globals.set(
                "AttachAudioStreamToEntity",
                lua.create_function(move |_, (id, entity, r): (Value, Value, Value)| {
                    let Some(id) = blip_id(&id) else {
                        return Ok(false);
                    };
                    let Some(place) = range(&r).and_then(|r| entity_place(&entity, r)) else {
                        return Ok(false);
                    };
                    Ok(queue(AudioStreamOp::Place { id, place }))
                })?,
            )?;
        }
        {
            let queue = queue.clone();
            globals.set(
                "SetCustomRadioStation",
                lua.create_function(move |_, (name, url, vol, pic): (Value, Value, Value, Value)| {
                    let (Value::String(name), Value::String(url)) = (name, url) else {
                        return Ok(false);
                    };
                    let (Ok(name), Ok(url)) = (name.to_str(), url.to_str()) else {
                        return Ok(false);
                    };
                    let name = name.trim();
                    if name.is_empty()
                        || name.len() > MAX_STATION_NAME_BYTES
                        || name.chars().any(char::is_control)
                        || !valid_audio_url(&url)
                    {
                        return Ok(false);
                    }
                    let volume = match vol {
                        Value::Nil => 1.0,
                        v => match volume(&v) {
                            Some(v) => v,
                            None => return Ok(false),
                        },
                    };
                    let picture = match pic {
                        Value::Nil => None,
                        Value::String(p) => {
                            let p = p.to_str().map(|p| p.trim().trim_start_matches("./").to_owned());
                            match p {
                                Ok(p) if valid_picture_path(&p) => Some(p),
                                _ => return Ok(false),
                            }
                        }
                        _ => return Ok(false),
                    };
                    Ok(queue(AudioStreamOp::Station {
                        name: name.to_owned(),
                        url: url.to_owned(),
                        volume,
                        picture,
                    }))
                })?,
            )?;
        }
        {
            let queue = queue.clone();
            globals.set(
                "ClearCustomRadioStation",
                lua.create_function(move |_, ()| Ok(queue(AudioStreamOp::StationOff)))?,
            )?;
        }
        globals.set(
            "DetachAudioStream",
            lua.create_function(move |_, id: Value| {
                let Some(id) = blip_id(&id) else {
                    return Ok(false);
                };
                Ok(queue(AudioStreamOp::Place {
                    id,
                    place: AudioPlace::None,
                }))
            })?,
        )?;
        {
            let bridge = self.bridge.clone();
            globals.set(
                "GetPlayerRadioState",
                lua.create_function(move |lua, ()| {
                    let radio = bridge
                        .lock_recover()
                        .local_player
                        .as_ref()
                        .map(|l| l.radio)
                        .unwrap_or_default();
                    let t = lua.create_table_with_capacity(0, 5)?;
                    t.set("known", radio.known)?;
                    t.set("inVehicle", radio.in_vehicle)?;
                    t.set("on", radio.on)?;
                    t.set("station", i64::from(radio.station))?;
                    t.set(
                        "custom",
                        radio.on && radio.station == CUSTOM_RADIO_STATION_HASH,
                    )?;
                    Ok(t)
                })?,
            )?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sources_are_public_addresses_or_resource_files() {
        assert_eq!(
            source("https://radio.example.com/live.mp3"),
            Some(AudioStreamSource::Url("https://radio.example.com/live.mp3".into()))
        );
        assert_eq!(
            source("./music/song.mp3"),
            Some(AudioStreamSource::File("music/song.mp3".into()))
        );
        for bad in [
            "http://localhost:8000/a.mp3",
            "http://192.168.1.10/a.mp3",
            "http://[::1]/a.mp3",
            "http://user@example.com/a.mp3",
            "file:///C:/a.mp3",
            "../other/a.mp3",
            "music/a.exe",
            "C:/music/a.mp3",
        ] {
            assert_eq!(source(bad), None, "{bad}");
        }
    }

    #[test]
    fn places_from_options_and_handles() {
        let lua = Lua::new();
        let opts: Value = lua
            .load("return { volume = 2, coords = { x = 1, y = 2, z = 3 }, range = 9999 }")
            .eval()
            .unwrap();
        assert_eq!(
            play_options(&opts),
            Some((
                1.0,
                0.0,
                AudioPlace::Coords {
                    pos: [1.0, 2.0, 3.0],
                    range: MAX_AUDIO_RANGE
                }
            ))
        );
        let car = Value::Integer(i64::from(VEHICLE_HANDLE_BASE) + 7);
        assert_eq!(
            entity_place(&car, 20.0),
            Some(AudioPlace::Vehicle {
                net_id: 7,
                range: 20.0
            })
        );
        assert_eq!(
            entity_place(&Value::Integer(3), 20.0),
            Some(AudioPlace::Player {
                id: PlayerId(3),
                range: 20.0
            })
        );
        let both: Value = lua
            .load("return { coords = { 1, 2, 3 }, entity = 3 }")
            .eval()
            .unwrap();
        assert_eq!(play_options(&both), None, "a stream has one place");
        assert_eq!(play_options(&Value::Nil), Some((1.0, 0.0, AudioPlace::None)));
    }
}
