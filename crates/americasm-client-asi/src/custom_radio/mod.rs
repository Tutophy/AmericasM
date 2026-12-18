//! The server's own 24/7 station on the game's radio wheel (`SetCustomRadioStation`).
//!
//! A resource names the station and a live stream. The client copies an idle game station
//! onto the end of the wheel under that name ([`station`]) and plays the stream through the
//! game's own mixer in place of the copy's carrier song ([`mixer`]), so it sounds like any game
//! station: from the car's speakers, muffled through closed doors, fading with distance. Every
//! player joins the same live stream, so everyone hears the same moment.
//!
//! The stream runs only while someone hears the station (the player tunes in, or a car on it
//! plays nearby) and stops 20 seconds after that. A dropped stream is opened again after a
//! short wait. Nothing is installed until a server's resource asks for a station.
//!
//! The game layout and the wheel and mixer method for build 1.0.2.1 come from
//! GTA-VI-Spotify-Radio (MIT, Copyright (c) 2026 c4k3ss); see THIRD_PARTY_NOTICES.md.

/// One line in the client log under `custom_radio`.
macro_rules! log {
    ($($t:tt)*) => {
        crate::diag_log::log("custom_radio", &format!($($t)*))
    };
}

mod game;
mod icon;
mod mixer;
mod patch;
mod station;

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use americasm_voice::audio_stream::{StreamEvent, StreamFeed, StreamSource, run_decoder};

/// How long the stream keeps running after the station was last heard.
const IDLE_STOP: Duration = Duration::from_secs(20);
/// Wait before opening a stream again after it failed or ended.
const RETRY_AFTER: Duration = Duration::from_secs(2);
/// Wait between attempts to put the station on the wheel while the game loads.
const INSTALL_RETRY: Duration = Duration::from_secs(2);
/// Attempts before giving up for this game session (three minutes).
const INSTALL_TRIES: u32 = 90;
/// How often the client log gets a line about the playing stream.
const STATS_EVERY: Duration = Duration::from_secs(15);
/// Feeder pacing: keep about this much queued in the mixer's ring (frames).
const FEED_TARGET_FRAMES: u32 = 14_400;
/// Decoded audio (stereo samples, 2 s) held back before the station starts playing.
const CUSHION_SAMPLES: usize = 48_000 * 2 * 2;

#[derive(Clone, Debug, PartialEq)]
struct Config {
    resource: String,
    name: String,
    url: String,
    volume: f32,
    /// The wheel picture (256 x 256 RGBA8), if the resource gave one.
    picture: Option<Arc<Vec<u8>>>,
}

#[derive(Debug, PartialEq)]
enum Install {
    Waiting { tries: u32, next: Option<Instant> },
    Done,
    Failed,
}

struct Stream {
    url: String,
    feed: Arc<StreamFeed>,
    /// Set by the decoder thread when the stream stops on its own.
    over: Arc<Mutex<Option<String>>>,
}

impl Drop for Stream {
    fn drop(&mut self) {
        self.feed.cancel();
    }
}

struct State {
    config: Option<Config>,
    install: Install,
    shown: Option<(String, String)>,
    stream: Option<Stream>,
    last_hits: u64,
    last_heard: Option<Instant>,
    retry_at: Option<Instant>,
    last_stats: Option<Instant>,
    /// Cars the station is played from (network ids), and the address and volume they play.
    from_cars: Vec<u32>,
    from_cars_as: Option<(String, u32)>,
}

static STATE: Mutex<State> = Mutex::new(State {
    config: None,
    install: Install::Waiting {
        tries: 0,
        next: None,
    },
    shown: None,
    stream: None,
    last_hits: 0,
    last_heard: None,
    retry_at: None,
    last_stats: None,
    from_cars: Vec::new(),
    from_cars_as: None,
});

fn state() -> std::sync::MutexGuard<'static, State> {
    STATE.lock().unwrap_or_else(|e| e.into_inner())
}

/// A resource set (`Some`) or cleared (`None`) the server's station.
pub fn configure(resource: &str, station: Option<(String, String, f32)>) {
    let mut st = state();
    match station {
        Some((name, url, volume)) => {
            if st.config.as_ref().is_none_or(|c| c.name != name || c.url != url) {
                log!("{resource} names the station {name:?}");
            }
            let picture = st
                .config
                .as_ref()
                .filter(|c| c.resource == resource)
                .and_then(|c| c.picture.clone());
            st.config = Some(Config {
                resource: resource.to_owned(),
                name,
                url,
                volume,
                picture,
            });
        }
        None => {
            if st.config.as_ref().is_some_and(|c| c.resource == resource) {
                st.config = None;
            }
        }
    }
}

/// The resource that set the station stopped: the station goes quiet.
pub fn resource_stopped(resource: &str) {
    configure(resource, None);
}

/// The station's wheel picture from `resource`'s PNG (`None`: the template's icon). Only the
/// resource that names the station sets it.
pub fn set_picture(resource: &str, png: Option<&[u8]>) -> Result<(), String> {
    let picture = png.map(icon::decode_png).transpose()?.map(Arc::new);
    let mut st = state();
    match st.config.as_mut() {
        Some(c) if c.resource == resource => {
            c.picture = picture;
            Ok(())
        }
        _ => Err("the resource does not name the station".to_owned()),
    }
}

/// The largest picture file a resource may give.
pub const MAX_PICTURE_FILE: u64 = icon::MAX_FILE;

/// Left the server: the station goes quiet. It stays on the wheel (the game holds pointers to
/// it) until a server names a new one.
pub fn reset() {
    let mut st = state();
    st.config = None;
    st.stream = None;
    // The script streams end with the session too.
    st.from_cars.clear();
    st.from_cars_as = None;
}

/// Owner of the streams played from cars: no resource can have this name.
const FROM_CARS_OWNER: &str = "*radio";
/// How far from a car its station is heard outside it (metres); inside it is heard fully.
const FROM_CAR_RANGE: f32 = 25.0;

/// The car radio sync: the cars whose shared radio is the station but whose game radio cannot
/// play it here (another player picked it on their wheel). The client plays the station from
/// each of them, placed on the car, until it is no longer listed.
pub fn play_from_cars(cars: &[u32]) {
    for op in plan_from_cars(cars) {
        crate::script_audio::stream_op(FROM_CARS_OWNER, op, |_, _| None);
    }
}

/// The stream changes [`play_from_cars`] makes, recorded as made.
fn plan_from_cars(cars: &[u32]) -> Vec<americasm_scripting::AudioStreamOp> {
    let mut ops = Vec::new();
    {
        let mut st = state();
        let want_as = st
            .config
            .as_ref()
            .map(|c| (c.url.clone(), c.volume.to_bits()));
        let keep = if st.from_cars_as == want_as && want_as.is_some() {
            cars
        } else {
            &[][..]
        };
        for id in std::mem::take(&mut st.from_cars) {
            if keep.contains(&id) {
                st.from_cars.push(id);
            } else {
                ops.push(americasm_scripting::AudioStreamOp::Stop { id });
            }
        }
        st.from_cars_as = want_as.clone();
        if let Some((url, volume)) = want_as {
            for &id in cars {
                if !st.from_cars.contains(&id) {
                    st.from_cars.push(id);
                    ops.push(americasm_scripting::AudioStreamOp::Play {
                        id,
                        source: americasm_scripting::AudioStreamSource::Url(url.clone()),
                        volume: f32::from_bits(volume),
                        fade_in: 1.0,
                        place: americasm_scripting::AudioPlace::Vehicle {
                            net_id: id,
                            range: FROM_CAR_RANGE,
                        },
                    });
                }
            }
        }
    }
    ops
}

/// The station's name, the title and the artist the wheel shows.
fn texts(config: Option<&Config>) -> (String, String) {
    match config {
        Some(c) => (c.name.clone(), "Live".to_owned()),
        None => ("Off air".to_owned(), String::new()),
    }
}

/// Per game frame from the multiplayer runtime: puts the station on the wheel once the game is
/// ready, and runs the stream while the station is heard.
pub fn tick(image: usize, size: usize) {
    let now = Instant::now();
    let mut st = state();
    if (st.config.is_none() || !crate::vehicle_radio::enabled()) && st.install != Install::Done {
        return;
    }
    if let Install::Waiting { tries, next } = st.install {
        if next.is_some_and(|n| now < n) {
            return;
        }
        st.install = match try_install(image, size) {
            Ok(()) => {
                log!("station on the radio wheel");
                Install::Done
            }
            Err(e) if tries + 1 >= INSTALL_TRIES => {
                log!("station not installed: {e}");
                Install::Failed
            }
            Err(e) => {
                if tries == 0 {
                    log!("waiting to install the station: {e}");
                }
                Install::Waiting {
                    tries: tries + 1,
                    next: Some(now + INSTALL_RETRY),
                }
            }
        };
        if st.install != Install::Done {
            return;
        }
    }
    if st.install != Install::Done {
        return;
    }
    icon::set_picture(st.config.as_ref().and_then(|c| c.picture.clone()));
    // SAFETY: the station is installed on this image; called on the game's thread.
    unsafe { icon::keep(image) };
    let shown = texts(st.config.as_ref());
    if st.shown.as_ref() != Some(&shown) {
        station::set_texts(&shown.0, &shown.1, "");
        st.shown = Some(shown);
    }
    let hits = mixer::HITS.load(std::sync::atomic::Ordering::Relaxed);
    if hits != st.last_hits {
        st.last_hits = hits;
        st.last_heard = Some(now);
    }
    let tuned = station::CLONE.load(std::sync::atomic::Ordering::Relaxed);
    if tuned != 0 && game::tuned_station(image) == Some(tuned) {
        st.last_heard = Some(now);
    }
    let heard = st.last_heard.is_some_and(|t| now.duration_since(t) < IDLE_STOP);
    let Some(config) = st.config.clone() else {
        st.stream = None;
        return;
    };
    mixer::set_gain(config.volume);
    // A different address, or the stream stopped on its own: drop it.
    let over = st.stream.as_ref().and_then(|s| {
        if s.url != config.url {
            Some(None)
        } else {
            s.over.lock().ok().and_then(|o| o.clone()).map(Some)
        }
    });
    if let Some(why) = over {
        st.stream = None;
        if let Some(why) = why {
            log!("stream stopped: {why}");
            st.retry_at = Some(now + RETRY_AFTER);
        }
    }
    if !heard {
        if st.stream.take().is_some() {
            log!("stream stopped: nobody hears the station");
        }
        return;
    }
    if st.stream.is_none() && st.retry_at.is_none_or(|t| now >= t) {
        st.retry_at = None;
        log!("stream started");
        st.stream = Some(start(&config.url));
    }
    if st.last_stats.is_none_or(|t| now.duration_since(t) >= STATS_EVERY) {
        st.last_stats = Some(now);
        log!(
            "playing: wave player calls {hits}, underruns {}, skips {}, queued {} ms",
            mixer::UNDERRUNS.load(std::sync::atomic::Ordering::Relaxed),
            mixer::SKIPS.load(std::sync::atomic::Ordering::Relaxed),
            mixer::queued() / 48,
        );
    }
}

fn try_install(image: usize, size: usize) -> Result<(), String> {
    let r = game::radio_object(image, size).ok_or("the game's radio is not loaded yet")?;
    if !station::ready(r) {
        return Err("the radio stations are not loaded yet".to_owned());
    }
    game::remember_image(image, size);
    // SAFETY: the radio object matched this build's vtable and its stations are loaded; every
    // patch checks the bytes it replaces.
    unsafe {
        let clone = station::install(image, r)?;
        mixer::install(image, clone)?;
        // The picture is optional: the station plays with the template's icon without it.
        if let Err(e) = icon::install(image) {
            log!("no station picture: {e}");
        }
    }
    Ok(())
}

/// Opens the stream: a decoder thread fills a feed, a feeder thread moves it into the mixer's
/// ring at the pace the mixer plays it.
fn start(url: &str) -> Stream {
    americasm_voice::audio_stream::set_url_policy(americasm_scripting::valid_audio_url);
    let feed = Arc::new(StreamFeed::new());
    let over = Arc::new(Mutex::new(None));
    {
        let (feed, over) = (Arc::clone(&feed), Arc::clone(&over));
        let source = StreamSource::Url(url.to_owned());
        let _ = std::thread::Builder::new()
            .name("am-radio-decode".into())
            .spawn(move || {
                let last = Mutex::new(None);
                run_decoder(&source, &feed, &|ev| {
                    if let Ok(mut l) = last.lock() {
                        *l = Some(ev);
                    }
                });
                if !feed.is_cancelled()
                    && let Ok(mut o) = over.lock()
                {
                    *o = Some(match last.into_inner().ok().flatten() {
                        Some(StreamEvent::Failed(e)) => e,
                        _ => "the stream ended".to_owned(),
                    });
                }
            });
    }
    {
        let feed = Arc::clone(&feed);
        let _ = std::thread::Builder::new()
            .name("am-radio-feed".into())
            .spawn(move || {
                let mut buf = vec![0i16; 4800];
                // A live stream arrives at the pace it plays, so the cushion against network
                // hiccups is built once, before playing, and again after the feed ran dry.
                let mut cushioned = false;
                while !feed.is_cancelled() {
                    if !cushioned {
                        cushioned = feed.buffered() >= CUSHION_SAMPLES || feed.finished();
                    }
                    if cushioned && mixer::queued() < FEED_TARGET_FRAMES {
                        let n = feed.take(&mut buf);
                        if n > 0 {
                            mixer::push(&buf[..n]);
                            continue;
                        }
                        if feed.drained() {
                            break;
                        }
                        cushioned = false;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
            });
    }
    Stream {
        url: url.to_owned(),
        feed,
        over,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cars_play_the_station_only_while_listed_and_while_it_is_on_air() {
        let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        reset();
        assert!(plan_from_cars(&[7]).is_empty(), "off air: nothing to play");
        configure("a", Some(("A FM".into(), "https://example.com/a.mp3".into(), 0.8)));
        assert_eq!(plan_from_cars(&[7, 9]).len(), 2);
        assert_eq!(state().from_cars, vec![7, 9]);
        assert!(plan_from_cars(&[7, 9]).is_empty(), "already playing");
        assert!(matches!(
            plan_from_cars(&[9])[..],
            [americasm_scripting::AudioStreamOp::Stop { id: 7 }]
        ));
        assert_eq!(state().from_cars, vec![9]);
        // Another address: every car starts again on it.
        configure("a", Some(("A FM".into(), "https://example.com/b.mp3".into(), 0.8)));
        assert_eq!(plan_from_cars(&[9]).len(), 2, "stopped, then played on the new address");
        assert_eq!(state().from_cars, vec![9]);
        assert_eq!(state().from_cars_as.as_ref().map(|a| a.0.as_str()), Some("https://example.com/b.mp3"));
        resource_stopped("a");
        assert_eq!(plan_from_cars(&[9]).len(), 1, "off air: stopped");
        assert!(state().from_cars.is_empty());
        reset();
    }

    static TEST_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn only_the_resource_that_set_the_station_clears_it() {
        let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        configure("a", Some(("A FM".into(), "https://example.com/a.mp3".into(), 0.8)));
        configure("b", None);
        assert!(state().config.is_some());
        resource_stopped("a");
        assert!(state().config.is_none());
        configure("a", Some(("A FM".into(), "https://example.com/a.mp3".into(), 0.8)));
        reset();
        assert!(state().config.is_none());
    }

    #[test]
    fn off_with_a_configured_station_does_not_try_to_install() {
        let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        reset();
        configure("a", Some(("A FM".into(), "https://example.com/a.mp3".into(), 0.8)));
        crate::vehicle_radio::set_enabled(false);
        {
            let mut st = state();
            st.install = Install::Waiting { tries: 0, next: None };
        }
        tick(0, 0);
        assert_eq!(state().install, Install::Waiting { tries: 0, next: None });
        reset();
    }

    #[test]
    fn the_wheel_shows_the_name_or_off_air() {
        let c = Config {
            resource: "r".into(),
            name: "Night FM".into(),
            url: String::new(),
            volume: 1.0,
            picture: None,
        };
        assert_eq!(texts(Some(&c)), ("Night FM".to_owned(), "Live".to_owned()));
        assert_eq!(texts(None).0, "Off air");
    }
}
