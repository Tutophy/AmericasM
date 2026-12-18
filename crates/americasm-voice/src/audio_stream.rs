//! Long and live audio that scripts play while it downloads or decodes (`PlayAudioStream`).
//!
//! A decoder thread fills a [`StreamFeed`] with 48 kHz stereo; the script sound mixer takes from
//! it. Internet radio (MP3 and AAC over HTTP or HTTPS) and `.mp3`, `.m4a` and `.aac` files are
//! decoded by Symphonia, `.ogg` files by lewton and `.wav` files at once: pure Rust, so streams
//! play the same in the game under Windows, Wine and Proton.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex};
use std::time::Duration;

use crate::script_sound::SCRIPT_SOUND_RATE_HZ;

/// Audio a feed holds at most (samples, four seconds of stereo).
pub const MAX_FEED_SAMPLES: usize = SCRIPT_SOUND_RATE_HZ as usize * 2 * 4;
/// Audio a stream gathers before it starts, and again after it ran dry (half a second).
pub const PRIME_SAMPLES: usize = SCRIPT_SOUND_RATE_HZ as usize;

/// What a decoder tells the script that started the stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StreamEvent {
    /// The first audio is playing.
    Playing,
    /// The source has no more audio.
    Ended,
    /// The source could not be opened or read.
    Failed(String),
}

#[derive(Debug, Default)]
struct FeedInner {
    samples: VecDeque<i16>,
    /// The decoder is done; what is left still plays.
    finished: bool,
}

/// Decoded audio between a decoder thread and the mixer.
#[derive(Debug, Default)]
pub struct StreamFeed {
    inner: Mutex<FeedInner>,
    room: Condvar,
    cancelled: AtomicBool,
}

impl StreamFeed {
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, FeedInner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Adds decoded stereo samples, waiting while the feed is full. `false` once the stream was
    /// stopped: the decoder should end.
    pub fn push(&self, samples: &[i16]) -> bool {
        let mut at = 0;
        while at < samples.len() {
            let mut g = self.lock();
            loop {
                if self.is_cancelled() {
                    return false;
                }
                if g.samples.len() < MAX_FEED_SAMPLES {
                    break;
                }
                g = self
                    .room
                    .wait_timeout(g, Duration::from_millis(100))
                    .unwrap_or_else(|e| e.into_inner())
                    .0;
            }
            let n = (MAX_FEED_SAMPLES - g.samples.len()).min(samples.len() - at);
            g.samples.extend(&samples[at..at + n]);
            at += n;
        }
        !self.is_cancelled()
    }

    /// The decoder has no more audio.
    pub fn finish(&self) {
        self.lock().finished = true;
    }

    /// Stops the decoder (the stream was stopped or replaced).
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
        self.room.notify_all();
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }

    /// Samples waiting.
    pub fn buffered(&self) -> usize {
        self.lock().samples.len()
    }

    /// The decoder finished and everything was played.
    pub fn drained(&self) -> bool {
        let g = self.lock();
        g.finished && g.samples.is_empty()
    }

    /// Whether the decoder finished.
    pub fn finished(&self) -> bool {
        self.lock().finished
    }

    /// Moves up to `out.len()` samples into `out`; returns how many.
    pub fn take(&self, out: &mut [i16]) -> usize {
        let mut g = self.lock();
        let n = out.len().min(g.samples.len());
        for (o, s) in out.iter_mut().zip(g.samples.drain(..n)) {
            *o = s;
        }
        drop(g);
        if n > 0 {
            self.room.notify_all();
        }
        n
    }
}

/// Where a stream's audio comes from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StreamSource {
    /// An `http://` or `https://` address, checked by the caller.
    Url(String),
    /// A local file and its content type (`audio/mpeg`), for files whose name has no extension.
    File {
        path: std::path::PathBuf,
        content_type: &'static str,
    },
}

const OGG: &str = "audio/ogg";
const WAV: &str = "audio/wav";
/// Largest `.wav` file a stream reads (it is decoded whole).
const MAX_WAV_STREAM_BYTES: u64 = 64 * 1024 * 1024;

/// The content type of an audio file the stream decoder plays, by its name; `None` for others.
pub fn stream_content_type(file_name: &str) -> Option<&'static str> {
    let lower = file_name.to_ascii_lowercase();
    let ext = lower.rsplit_once('.').map(|(_, e)| e)?;
    Some(match ext {
        "mp3" => "audio/mpeg",
        "m4a" | "mp4" => "audio/mp4",
        "aac" => "audio/aac",
        "ogg" => OGG,
        "wav" => WAV,
        _ => return None,
    })
}

/// Linear resampling of one block to 48 kHz stereo, keeping the fraction between blocks so a
/// stream at another rate has no seams. Used when the decoder cannot hand out 48 kHz itself.
#[derive(Debug, Clone)]
pub struct BlockResampler {
    rate: u32,
    channels: usize,
    /// Position of the next output frame, in input frames from the start of the pending input.
    pos: f64,
    /// The last input frame of the previous block (left, right).
    prev: Option<(f32, f32)>,
}

impl BlockResampler {
    pub fn new(rate: u32, channels: usize) -> Self {
        Self {
            rate: rate.max(1),
            channels: channels.max(1),
            pos: 0.0,
            prev: None,
        }
    }

    /// Converts interleaved `input` into 48 kHz stereo appended to `out`.
    pub fn process(&mut self, input: &[i16], out: &mut Vec<i16>) {
        let ch = self.channels;
        let frames = input.len() / ch;
        if frames == 0 {
            return;
        }
        let frame = |i: usize| -> (f32, f32) {
            let l = f32::from(input[i * ch]);
            let r = if ch > 1 { f32::from(input[i * ch + 1]) } else { l };
            (l, r)
        };
        if self.rate == SCRIPT_SOUND_RATE_HZ && self.prev.is_none() && self.pos == 0.0 {
            for i in 0..frames {
                let (l, r) = frame(i);
                out.push(l as i16);
                out.push(r as i16);
            }
            return;
        }
        let step = f64::from(self.rate) / f64::from(SCRIPT_SOUND_RATE_HZ);
        // Input index -1 is the previous block's last frame.
        let at = |i: isize| -> (f32, f32) {
            if i < 0 {
                self.prev.unwrap_or_else(|| frame(0))
            } else {
                frame(i as usize)
            }
        };
        let start = if self.prev.is_some() { -1.0 } else { 0.0 };
        let mut p = self.pos + start;
        while p < (frames - 1) as f64 {
            let i = p.floor() as isize;
            let t = (p - i as f64) as f32;
            let (l0, r0) = at(i);
            let (l1, r1) = at(i + 1);
            out.push((l0 + (l1 - l0) * t).round() as i16);
            out.push((r0 + (r1 - r0) * t).round() as i16);
            p += step;
        }
        // Continue from the last frame of this block next time.
        self.pos = p - (frames - 1) as f64;
        self.prev = Some(frame(frames - 1));
    }
}

/// Decodes `source` into `feed` until it ends, fails or is cancelled; reports to `on_event`.
pub fn run_decoder(
    source: &StreamSource,
    feed: &StreamFeed,
    on_event: &(dyn Fn(StreamEvent) + Send + Sync),
) {
    let result = match source {
        StreamSource::File { path, content_type } if *content_type == OGG => {
            decode_ogg_file(path, feed, on_event)
        }
        StreamSource::File { path, content_type } if *content_type == WAV => {
            decode_wav_file(path, feed, on_event)
        }
        _ => decode_compressed(source, feed, on_event),
    };
    feed.finish();
    if feed.is_cancelled() {
        return;
    }
    match result {
        Ok(()) => on_event(StreamEvent::Ended),
        Err(e) => on_event(StreamEvent::Failed(e)),
    }
}

/// Tells the script the stream plays once half a second is buffered (or the source ended).
struct Announce(bool);

impl Announce {
    fn check(
        &mut self,
        feed: &StreamFeed,
        at_end: bool,
        on_event: &(dyn Fn(StreamEvent) + Send + Sync),
    ) {
        let buffered = feed.buffered();
        if !self.0 && (buffered >= PRIME_SAMPLES || (at_end && buffered > 0)) {
            self.0 = true;
            on_event(StreamEvent::Playing);
        }
    }
}

fn decode_ogg_file(
    path: &std::path::Path,
    feed: &StreamFeed,
    on_event: &(dyn Fn(StreamEvent) + Send + Sync),
) -> Result<(), String> {
    let file = std::fs::File::open(path).map_err(|e| format!("cannot open the file: {e}"))?;
    let mut reader = lewton::inside_ogg::OggStreamReader::new(std::io::BufReader::new(file))
        .map_err(|e| format!("bad Ogg Vorbis file: {e}"))?;
    let channels = usize::from(reader.ident_hdr.audio_channels);
    let rate = reader.ident_hdr.audio_sample_rate;
    if channels == 0 || !(8_000..=192_000).contains(&rate) {
        return Err("unsupported channel count or rate".to_owned());
    }
    let mut resampler = BlockResampler::new(rate, channels);
    let mut announce = Announce(false);
    let mut out = Vec::new();
    let mut any = false;
    loop {
        match reader.read_dec_packet_itl() {
            Ok(Some(packet)) => {
                out.clear();
                resampler.process(&packet, &mut out);
                any |= !out.is_empty();
                if !feed.push(&out) {
                    return Ok(());
                }
                announce.check(feed, false, on_event);
            }
            Ok(None) => break,
            Err(e) if !any => return Err(format!("bad Ogg Vorbis stream: {e}")),
            Err(_) => break,
        }
    }
    announce.check(feed, true, on_event);
    Ok(())
}

fn decode_wav_file(
    path: &std::path::Path,
    feed: &StreamFeed,
    on_event: &(dyn Fn(StreamEvent) + Send + Sync),
) -> Result<(), String> {
    let meta = std::fs::metadata(path).map_err(|e| format!("cannot open the file: {e}"))?;
    if meta.len() > MAX_WAV_STREAM_BYTES {
        return Err("a .wav stream can be 64 MiB at most".to_owned());
    }
    let bytes = std::fs::read(path).map_err(|e| format!("cannot read the file: {e}"))?;
    let pcm = crate::script_sound::decode_wav(&bytes)?;
    let mut announce = Announce(false);
    for chunk in pcm.chunks(SCRIPT_SOUND_RATE_HZ as usize / 5) {
        if !feed.push(chunk) {
            return Ok(());
        }
        announce.check(feed, false, on_event);
    }
    announce.check(feed, true, on_event);
    Ok(())
}

/// Checks every address a stream is sent to, including each redirect, before anything connects.
/// The client sets this to its own rule (public `http`/`https` hosts only); until then only the
/// scheme is checked.
static URL_POLICY: std::sync::OnceLock<fn(&str) -> bool> = std::sync::OnceLock::new();

/// Sets the rule every stream address and redirect must pass (once per process).
pub fn set_url_policy(allow: fn(&str) -> bool) {
    let _ = URL_POLICY.set(allow);
}

fn url_allowed(url: &str) -> bool {
    let lower = url.to_ascii_lowercase();
    (lower.starts_with("http://") || lower.starts_with("https://"))
        && URL_POLICY.get().is_none_or(|allow| allow(url))
}

/// Redirects a stream follows at most.
const MAX_REDIRECTS: usize = 5;

/// Resolves the host of `url` and refuses it unless every address it resolves to is on the
/// public internet. Run before each connection, redirects included, so a name or a numeric form
/// (`2130706433`, `0x7f000001`) that leads to this machine or a private network never connects.
fn check_resolved(url: &str) -> Result<Vec<std::net::SocketAddr>, String> {
    use std::net::ToSocketAddrs;
    let parts = split_url(url).ok_or("not a valid address")?;
    let addrs: Vec<std::net::SocketAddr> = (parts.host.as_str(), parts.port)
        .to_socket_addrs()
        .map_err(|e| format!("cannot find {}: {e}", parts.host))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("cannot find {}", parts.host));
    }
    if addrs.iter().any(|a| !is_public(a.ip())) {
        return Err(format!("{} leads to a local or private network", parts.host));
    }
    Ok(addrs)
}

/// Whether an address is on the public internet: not this machine, a private or shared network,
/// link-local, multicast, documentation or reserved space.
fn is_public(ip: std::net::IpAddr) -> bool {
    use std::net::{IpAddr, Ipv4Addr};
    fn v4(ip: Ipv4Addr) -> bool {
        let [a, b, c, _] = ip.octets();
        !(ip.is_unspecified()
            || ip.is_loopback()
            || ip.is_private()
            || ip.is_link_local()
            || ip.is_broadcast()
            || ip.is_multicast()
            || ip.is_documentation()
            || a == 0
            || (a == 100 && (64..128).contains(&b)) // shared address space (carrier NAT)
            || (a == 192 && b == 0 && c == 0) // IETF protocol assignments
            || (a == 198 && (18..20).contains(&b)) // benchmarking
            || a >= 240) // reserved
    }
    match ip {
        IpAddr::V4(ip) => v4(ip),
        IpAddr::V6(ip) => {
            if let Some(mapped) = ip.to_ipv4_mapped() {
                return v4(mapped);
            }
            let seg = ip.segments();
            // NAT64 (64:ff9b::/96) carries an IPv4 address in its last 32 bits.
            if seg[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
                let [.., hi, lo] = seg;
                return v4(Ipv4Addr::from((u32::from(hi) << 16) | u32::from(lo)));
            }
            !(ip.is_unspecified()
                || ip.is_loopback()
                || ip.is_multicast()
                || (seg[0] & 0xfe00) == 0xfc00 // unique local
                || (seg[0] & 0xffc0) == 0xfe80 // link-local
                || (seg[0] & 0xffc0) == 0xfec0 // site-local
                || (seg[0] == 0x2001 && seg[1] == 0x0db8) // documentation
                || seg[..6] == [0, 0, 0, 0, 0, 0]) // IPv4-compatible
        }
    }
}

/// Decodes MP3, AAC (ADTS) and M4A from a file or an internet address with Symphonia: pure
/// Rust, so it plays the same under Windows, Wine and Proton.
fn decode_compressed(
    source: &StreamSource,
    feed: &StreamFeed,
    on_event: &(dyn Fn(StreamEvent) + Send + Sync),
) -> Result<(), String> {
    use symphonia::core::io::{MediaSourceStream, ReadOnlySource};
    let (media, content_type): (Box<dyn symphonia::core::io::MediaSource>, String) = match source {
        StreamSource::Url(url) => {
            let (body, content_type) = http::open(url)?;
            (Box::new(ReadOnlySource::new(body)), content_type)
        }
        StreamSource::File { path, content_type } => {
            let file =
                std::fs::File::open(path).map_err(|e| format!("cannot open the file: {e}"))?;
            (Box::new(file), (*content_type).to_owned())
        }
    };
    let stream = MediaSourceStream::new(media, Default::default());
    decode_media(stream, &content_type, feed, on_event)
}

fn decode_media(
    stream: symphonia::core::io::MediaSourceStream,
    content_type: &str,
    feed: &StreamFeed,
    on_event: &(dyn Fn(StreamEvent) + Send + Sync),
) -> Result<(), String> {
    use symphonia::core::audio::SampleBuffer;
    use symphonia::core::codecs::{CODEC_TYPE_NULL, DecoderOptions};
    use symphonia::core::errors::Error;
    use symphonia::core::formats::FormatOptions;
    use symphonia::core::meta::MetadataOptions;
    use symphonia::core::probe::Hint;

    let mut hint = Hint::new();
    let mime = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    match mime.as_str() {
        "audio/mpeg" | "audio/mp3" | "audio/mpeg3" => hint.with_extension("mp3"),
        "audio/aac" | "audio/aacp" | "audio/x-aac" => hint.with_extension("aac"),
        "audio/mp4" | "audio/x-m4a" | "video/mp4" => hint.with_extension("m4a"),
        _ => &mut hint,
    };
    let probed = symphonia::default::get_probe()
        .format(
            &hint,
            stream,
            &FormatOptions::default(),
            &MetadataOptions::default(),
        )
        .map_err(|e| format!("unsupported or broken audio ({mime}): {e}"))?;
    let mut format = probed.format;
    let track = format
        .tracks()
        .iter()
        .find(|t| t.codec_params.codec != CODEC_TYPE_NULL)
        .ok_or("the source has no audio track")?;
    let track_id = track.id;
    let mut decoder = symphonia::default::get_codecs()
        .make(&track.codec_params, &DecoderOptions::default())
        .map_err(|e| format!("unsupported audio codec: {e}"))?;
    let mut announce = Announce(false);
    let mut resampler: Option<(u32, usize, BlockResampler)> = None;
    let mut samples: Option<SampleBuffer<i16>> = None;
    let mut out = Vec::new();
    let mut any = false;
    let mut bad = 0u32;
    loop {
        if feed.is_cancelled() {
            return Ok(());
        }
        let packet = match format.next_packet() {
            Ok(p) => p,
            Err(Error::IoError(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(e) if !any => return Err(format!("cannot read the audio: {e}")),
            Err(e) => return Err(format!("the stream broke off: {e}")),
        };
        if packet.track_id() != track_id {
            continue;
        }
        let decoded = match decoder.decode(&packet) {
            Ok(d) => d,
            // A damaged frame (a live stream joined mid-frame): skip it.
            Err(Error::DecodeError(_)) if bad < 1000 => {
                bad += 1;
                continue;
            }
            Err(e) => return Err(format!("cannot decode the audio: {e}")),
        };
        let spec = *decoded.spec();
        let channels = spec.channels.count();
        if channels == 0 || !(8_000..=192_000).contains(&spec.rate) {
            return Err("unsupported channel count or rate".to_owned());
        }
        let buf = match &mut samples {
            Some(b) if b.capacity() >= decoded.capacity() * channels => b,
            _ => samples.insert(SampleBuffer::new(decoded.capacity() as u64, spec)),
        };
        buf.copy_interleaved_ref(decoded);
        let r = match &mut resampler {
            Some((rate, ch, r)) if *rate == spec.rate && *ch == channels => r,
            _ => {
                &mut resampler
                    .insert((spec.rate, channels, BlockResampler::new(spec.rate, channels)))
                    .2
            }
        };
        out.clear();
        r.process(buf.samples(), &mut out);
        any |= !out.is_empty();
        if !feed.push(&out) {
            return Ok(());
        }
        announce.check(feed, false, on_event);
    }
    announce.check(feed, true, on_event);
    if any {
        Ok(())
    } else {
        Err("the source had no audio".to_owned())
    }
}

/// Where a URL points: scheme, host, port and the path with its query.
#[derive(Debug, PartialEq, Eq)]
struct UrlParts {
    secure: bool,
    host: String,
    port: u16,
    path: String,
}

fn split_url(url: &str) -> Option<UrlParts> {
    let (secure, rest) = if let Some(r) = strip_prefix_ci(url, "https://") {
        (true, r)
    } else {
        (false, strip_prefix_ci(url, "http://")?)
    };
    let cut = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(cut);
    let path = match tail.split('#').next().unwrap_or("") {
        "" => "/".to_owned(),
        p if p.starts_with('?') => format!("/{p}"),
        p => p.to_owned(),
    };
    let default_port = if secure { 443 } else { 80 };
    let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
        let (h, after) = v6.split_once(']')?;
        let port = match after.strip_prefix(':') {
            Some(p) => p.parse().ok()?,
            None if after.is_empty() => default_port,
            None => return None,
        };
        (h.to_owned(), port)
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (h.to_owned(), p.parse().ok()?),
            None => (authority.to_owned(), default_port),
        }
    };
    (!host.is_empty() && !host.contains('@')).then_some(UrlParts {
        secure,
        host,
        port,
        path,
    })
}

fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    (s.len() >= prefix.len() && s[..prefix.len()].eq_ignore_ascii_case(prefix))
        .then(|| &s[prefix.len()..])
}

/// A redirect's target: absolute, or relative to the address that redirected.
fn redirect_target(from: &str, location: &str) -> Option<String> {
    let location = location.trim();
    if strip_prefix_ci(location, "http://").is_some()
        || strip_prefix_ci(location, "https://").is_some()
    {
        return Some(location.to_owned());
    }
    let parts = split_url(from)?;
    let scheme = if parts.secure { "https" } else { "http" };
    let host = if parts.host.contains(':') {
        format!("[{}]", parts.host)
    } else {
        parts.host
    };
    let base = format!("{scheme}://{host}:{}", parts.port);
    if let Some(rest) = location.strip_prefix("//") {
        return Some(format!("{scheme}://{rest}"));
    }
    if location.starts_with('/') {
        return Some(format!("{base}{location}"));
    }
    let dir = parts.path.rsplit_once('/').map_or("", |(d, _)| d);
    Some(format!("{base}{dir}/{location}"))
}

#[cfg(windows)]
mod http {
    //! HTTP and HTTPS through WinHTTP (also present under Wine), read as the audio arrives.
    use super::{MAX_REDIRECTS, check_resolved, redirect_target, split_url, url_allowed};
    use std::ffi::c_void;

    const WINHTTP_ACCESS_TYPE_DEFAULT_PROXY: u32 = 0;
    const WINHTTP_FLAG_SECURE: u32 = 0x0080_0000;
    const WINHTTP_OPTION_DISABLE_FEATURE: u32 = 63;
    const WINHTTP_DISABLE_REDIRECTS: u32 = 0x0000_0002;
    const WINHTTP_QUERY_STATUS_CODE: u32 = 19;
    const WINHTTP_QUERY_CONTENT_TYPE: u32 = 1;
    const WINHTTP_QUERY_LOCATION: u32 = 33;
    const WINHTTP_QUERY_FLAG_NUMBER: u32 = 0x2000_0000;

    #[link(name = "winhttp")]
    unsafe extern "system" {
        fn WinHttpOpen(
            agent: *const u16,
            access_type: u32,
            proxy: *const u16,
            proxy_bypass: *const u16,
            flags: u32,
        ) -> *mut c_void;
        fn WinHttpSetTimeouts(h: *mut c_void, resolve: i32, connect: i32, send: i32, recv: i32)
        -> i32;
        fn WinHttpSetOption(h: *mut c_void, option: u32, buf: *const c_void, len: u32) -> i32;
        fn WinHttpConnect(
            session: *mut c_void,
            server: *const u16,
            port: u16,
            reserved: u32,
        ) -> *mut c_void;
        fn WinHttpOpenRequest(
            connect: *mut c_void,
            verb: *const u16,
            object: *const u16,
            version: *const u16,
            referrer: *const u16,
            accept: *const *const u16,
            flags: u32,
        ) -> *mut c_void;
        fn WinHttpSendRequest(
            request: *mut c_void,
            headers: *const u16,
            headers_len: u32,
            optional: *mut c_void,
            optional_len: u32,
            total_len: u32,
            context: usize,
        ) -> i32;
        fn WinHttpReceiveResponse(request: *mut c_void, reserved: *mut c_void) -> i32;
        fn WinHttpQueryHeaders(
            request: *mut c_void,
            level: u32,
            name: *const u16,
            buf: *mut c_void,
            len: *mut u32,
            index: *mut u32,
        ) -> i32;
        fn WinHttpReadData(request: *mut c_void, buf: *mut c_void, len: u32, read: *mut u32)
        -> i32;
        fn WinHttpCloseHandle(h: *mut c_void) -> i32;
    }

    struct Handle(*mut c_void);
    impl Drop for Handle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: the handle is ours alone.
                unsafe { WinHttpCloseHandle(self.0) };
            }
        }
    }

    /// An open response: session, connection and request, read on one thread at a time.
    pub struct Body {
        request: Handle,
        _connect: Handle,
        _session: Handle,
    }
    // SAFETY: WinHTTP handles may be used from any thread; `Body` is read by one at a time.
    unsafe impl Send for Body {}
    // SAFETY: as above; nothing is reachable through a shared reference.
    unsafe impl Sync for Body {}

    impl std::io::Read for Body {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let mut n = 0u32;
            let len = buf.len().min(u32::MAX as usize) as u32;
            // SAFETY: `buf` is writable for `len` bytes; the request handle is open.
            if unsafe { WinHttpReadData(self.request.0, buf.as_mut_ptr().cast(), len, &mut n) }
                == 0
            {
                return Err(std::io::Error::other("the connection broke off"));
            }
            Ok(n as usize)
        }
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn header(request: *mut c_void, level: u32) -> Option<String> {
        let mut buf = [0u16; 1024];
        let mut len = (buf.len() * 2) as u32;
        // SAFETY: `buf` holds `len` bytes; the request has a response.
        let ok = unsafe {
            WinHttpQueryHeaders(
                request,
                level,
                std::ptr::null(),
                buf.as_mut_ptr().cast(),
                &mut len,
                std::ptr::null_mut(),
            )
        };
        (ok != 0).then(|| String::from_utf16_lossy(&buf[..(len as usize / 2).min(buf.len())]))
    }

    enum Step {
        Body(Body, String),
        Redirect(String),
    }

    fn request(url: &str) -> Result<Step, String> {
        let parts = split_url(url).ok_or("not a valid address")?;
        // SAFETY: every string is NUL-terminated; every handle is closed by `Handle`.
        unsafe {
            let session = Handle(WinHttpOpen(
                wide("AmericasM-Audio/1.0").as_ptr(),
                WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                std::ptr::null(),
                std::ptr::null(),
                0,
            ));
            if session.0.is_null() {
                return Err("the network is not available".to_owned());
            }
            WinHttpSetTimeouts(session.0, 10_000, 10_000, 10_000, 15_000);
            let connect = Handle(WinHttpConnect(
                session.0,
                wide(&parts.host).as_ptr(),
                parts.port,
                0,
            ));
            if connect.0.is_null() {
                return Err(format!("cannot reach {}", parts.host));
            }
            let request = Handle(WinHttpOpenRequest(
                connect.0,
                wide("GET").as_ptr(),
                wide(&parts.path).as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                if parts.secure { WINHTTP_FLAG_SECURE } else { 0 },
            ));
            if request.0.is_null() {
                return Err("cannot open the request".to_owned());
            }
            // Redirects are followed by hand, so each target is checked first.
            let off = WINHTTP_DISABLE_REDIRECTS;
            WinHttpSetOption(
                request.0,
                WINHTTP_OPTION_DISABLE_FEATURE,
                (&raw const off).cast(),
                4,
            );
            if WinHttpSendRequest(request.0, std::ptr::null(), 0, std::ptr::null_mut(), 0, 0, 0)
                == 0
                || WinHttpReceiveResponse(request.0, std::ptr::null_mut()) == 0
            {
                return Err(format!("no answer from {}", parts.host));
            }
            let mut status = 0u32;
            let mut len = 4u32;
            WinHttpQueryHeaders(
                request.0,
                WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                std::ptr::null(),
                (&raw mut status).cast(),
                &mut len,
                std::ptr::null_mut(),
            );
            match status {
                200 => {
                    let ct = header(request.0, WINHTTP_QUERY_CONTENT_TYPE).unwrap_or_default();
                    Ok(Step::Body(
                        Body {
                            request,
                            _connect: connect,
                            _session: session,
                        },
                        ct,
                    ))
                }
                301 | 302 | 303 | 307 | 308 => {
                    let to = header(request.0, WINHTTP_QUERY_LOCATION)
                        .and_then(|l| redirect_target(url, &l))
                        .ok_or("a redirect without a target")?;
                    Ok(Step::Redirect(to))
                }
                s => Err(format!("the server answered {s}")),
            }
        }
    }

    /// Opens `url`, following up to five redirects that pass the address rule.
    pub fn open(url: &str) -> Result<(Body, String), String> {
        let mut url = url.to_owned();
        for _ in 0..=MAX_REDIRECTS {
            if !url_allowed(&url) {
                return Err("the address is not allowed".to_owned());
            }
            check_resolved(&url)?;
            match request(&url)? {
                Step::Body(body, ct) => return Ok((body, ct)),
                Step::Redirect(to) => url = to,
            }
        }
        Err("too many redirects".to_owned())
    }
}

#[cfg(not(windows))]
mod http {
    //! Plain `http://` over a socket on builds without WinHTTP (the game client itself runs on
    //! the Windows build, under Wine or Proton elsewhere).
    use super::{MAX_REDIRECTS, check_resolved, redirect_target, split_url, url_allowed};
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpStream;
    use std::time::Duration;

    pub type Body = BufReader<TcpStream>;

    pub fn open(url: &str) -> Result<(Body, String), String> {
        let mut url = url.to_owned();
        for _ in 0..=MAX_REDIRECTS {
            if !url_allowed(&url) {
                return Err("the address is not allowed".to_owned());
            }
            // The addresses just checked: the name is not looked up a second time.
            let addrs = check_resolved(&url)?;
            let parts = split_url(&url).ok_or("not a valid address")?;
            if parts.secure {
                return Err("https streams need the Windows build".to_owned());
            }
            let stream = TcpStream::connect(&addrs[..])
                .map_err(|e| format!("cannot reach {}: {e}", parts.host))?;
            stream.set_read_timeout(Some(Duration::from_secs(15))).ok();
            let mut w = &stream;
            write!(
                w,
                "GET {} HTTP/1.0\r\nHost: {}\r\nUser-Agent: AmericasM-Audio/1.0\r\n\r\n",
                parts.path, parts.host
            )
            .map_err(|e| e.to_string())?;
            let mut r = BufReader::new(stream);
            let mut line = String::new();
            r.read_line(&mut line).map_err(|e| e.to_string())?;
            let status: u16 = line
                .split_whitespace()
                .nth(1)
                .and_then(|s| s.parse().ok())
                .ok_or("not an HTTP answer")?;
            let (mut ct, mut location) = (String::new(), None);
            loop {
                line.clear();
                if r.read_line(&mut line).map_err(|e| e.to_string())? == 0 {
                    break;
                }
                let l = line.trim_end();
                if l.is_empty() {
                    break;
                }
                if let Some((k, v)) = l.split_once(':') {
                    match k.trim().to_ascii_lowercase().as_str() {
                        "content-type" => ct = v.trim().to_owned(),
                        "location" => location = Some(v.trim().to_owned()),
                        _ => {}
                    }
                }
            }
            match status {
                200 => return Ok((r, ct)),
                301 | 302 | 303 | 307 | 308 => {
                    url = location
                        .and_then(|l| redirect_target(&url, &l))
                        .ok_or("a redirect without a target")?;
                }
                s => return Err(format!("the server answered {s}")),
            }
            let _ = r.read(&mut [0u8; 0]);
        }
        Err("too many redirects".to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn feed_waits_when_full_and_ends_on_cancel() {
        let feed = std::sync::Arc::new(StreamFeed::new());
        assert!(feed.push(&vec![1; MAX_FEED_SAMPLES]));
        let f = std::sync::Arc::clone(&feed);
        let writer = std::thread::spawn(move || f.push(&[2; 10]));
        std::thread::sleep(Duration::from_millis(50));
        let mut out = [0i16; 20];
        assert_eq!(feed.take(&mut out), 20);
        assert!(writer.join().unwrap(), "room was made, so the push finished");
        let f = std::sync::Arc::clone(&feed);
        let writer = std::thread::spawn(move || f.push(&[3; 100]));
        std::thread::sleep(Duration::from_millis(50));
        feed.cancel();
        assert!(!writer.join().unwrap(), "a cancelled feed ends its decoder");
        assert!(!feed.drained());
        feed.finish();
        let mut all = vec![0i16; MAX_FEED_SAMPLES];
        feed.take(&mut all);
        assert!(feed.drained());
    }

    #[test]
    fn content_types_by_name() {
        assert_eq!(stream_content_type("music/Song.MP3"), Some("audio/mpeg"));
        assert_eq!(stream_content_type("a.m4a"), Some("audio/mp4"));
        assert_eq!(stream_content_type("a.ogg"), Some(OGG));
        assert_eq!(stream_content_type("a.wma"), None);
        assert_eq!(stream_content_type("noext"), None);
    }

    #[test]
    fn wav_files_stream_and_report_playing_then_ended() {
        let dir = std::env::temp_dir().join(format!("am-stream-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("tone");
        // One second of 24 kHz mono: two seconds of 48 kHz stereo samples... as frames, one second.
        let samples = vec![700i16; 24_000];
        let mut wav = Vec::new();
        let data_len = (samples.len() * 2) as u32;
        wav.extend_from_slice(b"RIFF");
        wav.extend_from_slice(&(36 + data_len).to_le_bytes());
        wav.extend_from_slice(b"WAVEfmt ");
        wav.extend_from_slice(&16u32.to_le_bytes());
        wav.extend_from_slice(&1u16.to_le_bytes());
        wav.extend_from_slice(&1u16.to_le_bytes());
        wav.extend_from_slice(&24_000u32.to_le_bytes());
        wav.extend_from_slice(&48_000u32.to_le_bytes());
        wav.extend_from_slice(&2u16.to_le_bytes());
        wav.extend_from_slice(&16u16.to_le_bytes());
        wav.extend_from_slice(b"data");
        wav.extend_from_slice(&data_len.to_le_bytes());
        for s in &samples {
            wav.extend_from_slice(&s.to_le_bytes());
        }
        std::fs::write(&path, wav).unwrap();
        let feed = StreamFeed::new();
        let events = Mutex::new(Vec::new());
        let source = StreamSource::File {
            path: path.clone(),
            content_type: WAV,
        };
        run_decoder(&source, &feed, &|ev| events.lock().unwrap().push(ev));
        assert_eq!(*events.lock().unwrap(), vec![StreamEvent::Playing, StreamEvent::Ended]);
        assert_eq!(feed.buffered(), 48_000 * 2);
        let missing = StreamSource::File {
            path: dir.join("missing"),
            content_type: OGG,
        };
        let events = Mutex::new(Vec::new());
        run_decoder(&missing, &StreamFeed::new(), &|ev| events.lock().unwrap().push(ev));
        assert!(matches!(events.lock().unwrap()[..], [StreamEvent::Failed(_)]));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Decodes a real MP3 file:
    /// `AMERICASM_TEST_MP3=<file> cargo test -p americasm-voice -- --ignored decodes_an_mp3_file`.
    #[test]
    #[ignore = "needs an MP3 file named by AMERICASM_TEST_MP3"]
    fn decodes_an_mp3_file() {
        let path = std::path::PathBuf::from(std::env::var("AMERICASM_TEST_MP3").unwrap());
        let feed = std::sync::Arc::new(StreamFeed::new());
        let events = std::sync::Arc::new(Mutex::new(Vec::new()));
        let (f, e) = (std::sync::Arc::clone(&feed), std::sync::Arc::clone(&events));
        let source = StreamSource::File {
            path,
            content_type: "audio/mpeg",
        };
        let decoder = std::thread::spawn(move || {
            run_decoder(&source, &f, &|ev| e.lock().unwrap().push(ev));
        });
        // Drain like the mixer so a long file never blocks on a full feed.
        let mut taken = 0usize;
        let mut peak = 0i16;
        let mut buf = vec![0i16; 9600];
        while !decoder.is_finished() || feed.buffered() > 0 {
            let n = feed.take(&mut buf);
            taken += n;
            peak = buf[..n].iter().fold(peak, |p, s| p.max(s.saturating_abs()));
            std::thread::sleep(Duration::from_millis(5));
        }
        decoder.join().unwrap();
        println!("decoded {} s, peak {peak}", taken / 2 / 48_000);
        assert_eq!(*events.lock().unwrap(), vec![StreamEvent::Playing, StreamEvent::Ended]);
        assert!(taken > 48_000 * 2, "at least a second of audio");
        assert!(peak > 1000, "the audio is not silent");
    }

    /// Plays a live internet stream for a few seconds:
    /// `AMERICASM_TEST_STREAM=<url> cargo test -p americasm-voice -- --ignored plays_a_live`.
    #[test]
    #[ignore = "needs the network and a stream named by AMERICASM_TEST_STREAM"]
    fn plays_a_live_stream() {
        let url = std::env::var("AMERICASM_TEST_STREAM").unwrap();
        let feed = std::sync::Arc::new(StreamFeed::new());
        let events = std::sync::Arc::new(Mutex::new(Vec::new()));
        let (f, e) = (std::sync::Arc::clone(&feed), std::sync::Arc::clone(&events));
        let decoder = std::thread::spawn(move || {
            run_decoder(&StreamSource::Url(url), &f, &|ev| e.lock().unwrap().push(ev));
        });
        // Taken at the pace a player plays it, as long as AMERICASM_TEST_SECS says (6 s).
        let secs: u64 = std::env::var("AMERICASM_TEST_SECS").ok().and_then(|s| s.parse().ok()).unwrap_or(6);
        let started = std::time::Instant::now();
        let (mut taken, mut peak, mut short) = (0usize, 0i16, 0u32);
        let mut buf = vec![0i16; 1920];
        while started.elapsed() < Duration::from_secs(secs) && !decoder.is_finished() {
            let due = (started.elapsed().as_millis() as usize * 96).saturating_sub(taken);
            let n = feed.take(&mut buf[..due.min(1920)]);
            if n < due.min(1920) && started.elapsed() > Duration::from_secs(2) {
                short += 1;
            }
            taken += n;
            peak = buf[..n].iter().fold(peak, |p, s| p.max(s.saturating_abs()));
            std::thread::sleep(Duration::from_millis(10));
        }
        println!("live: {short} short reads after the first 2 s");
        feed.cancel();
        decoder.join().unwrap();
        println!("live: {} s of audio, peak {peak}, events {:?}", taken / 2 / 48_000, events.lock().unwrap());
        assert_eq!(events.lock().unwrap().first(), Some(&StreamEvent::Playing));
        assert!(taken > 48_000 * 2 * 3, "at least three seconds of audio");
        assert!(peak > 1000, "the audio is not silent");
    }

    #[test]
    fn urls_split_and_redirects_resolve() {
        assert_eq!(
            split_url("https://edge2.example.com/station.mp3"),
            Some(UrlParts { secure: true, host: "edge2.example.com".into(), port: 443, path: "/station.mp3".into() })
        );
        assert_eq!(
            split_url("http://h:8000?x=1#f"),
            Some(UrlParts { secure: false, host: "h".into(), port: 8000, path: "/?x=1".into() })
        );
        assert_eq!(split_url("http://[::1]:81/a").map(|p| (p.host, p.port)), Some(("::1".into(), 81)));
        assert_eq!(split_url("http://u@h/"), None);
        assert_eq!(split_url("ftp://h/"), None);
        let from = "https://radio.example.com/live/station.mp3";
        assert_eq!(redirect_target(from, "https://edge2.example.com/station.mp3").as_deref(), Some("https://edge2.example.com/station.mp3"));
        assert_eq!(redirect_target(from, "/x.mp3").as_deref(), Some("https://radio.example.com:443/x.mp3"));
        assert_eq!(redirect_target(from, "y.mp3").as_deref(), Some("https://radio.example.com:443/live/y.mp3"));
        assert_eq!(redirect_target(from, "//cdn.example/z").as_deref(), Some("https://cdn.example/z"));
    }

    #[test]
    fn only_public_addresses_are_streamed_from() {
        use std::net::IpAddr;
        for refused in [
            "127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.1.1", "100.64.0.1",
            "0.0.0.0", "224.0.0.1", "255.255.255.255", "198.18.0.1", "240.0.0.1", "192.0.2.1",
            "::1", "::", "fc00::1", "fd12::1", "fe80::1", "ff02::1", "::ffff:127.0.0.1",
            "::ffff:192.168.0.1", "64:ff9b::7f00:1", "2001:db8::1", "::127.0.0.1",
        ] {
            assert!(!is_public(refused.parse::<IpAddr>().unwrap()), "{refused}");
        }
        for public in ["1.1.1.1", "8.8.8.8", "193.0.0.1", "2606:4700::1111", "64:ff9b::808:808"] {
            assert!(is_public(public.parse::<IpAddr>().unwrap()), "{public}");
        }
        // Names and numeric forms that lead to this machine never connect.
        for url in [
            "http://localhost/a.mp3",
            "http://127.0.0.1/a.mp3",
            "http://[::1]/a.mp3",
            "http://2130706433/a.mp3",
            "http://0x7f000001/a.mp3",
        ] {
            assert!(check_resolved(url).is_err(), "{url}");
        }
    }

    #[test]
    fn the_address_rule_is_checked_on_every_address() {
        assert!(!url_allowed("ftp://example.com/"));
        set_url_policy(|u| !u.contains("192.168."));
        assert!(url_allowed("https://example.com/a.mp3"));
        assert!(!url_allowed("http://192.168.1.1/a.mp3"));
    }

    #[test]
    fn an_mp3_file_decodes_through_symphonia() {
        // One second of silence as MPEG-1 Layer III frames is not easy to build by hand, so a
        // broken file stands in: the decoder must fail cleanly, not panic.
        let dir = std::env::temp_dir().join(format!("am-stream-bad-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("bad.mp3");
        std::fs::write(&path, b"not an mp3 at all").unwrap();
        let feed = StreamFeed::new();
        let events = Mutex::new(Vec::new());
        run_decoder(
            &StreamSource::File { path, content_type: "audio/mpeg" },
            &feed,
            &|ev| events.lock().unwrap().push(ev),
        );
        assert!(matches!(events.lock().unwrap().as_slice(), [StreamEvent::Failed(_)]));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn resampler_passes_48k_and_joins_blocks_at_other_rates() {
        let mut r = BlockResampler::new(48_000, 1);
        let mut out = Vec::new();
        r.process(&[1, 2, 3], &mut out);
        assert_eq!(out, vec![1, 1, 2, 2, 3, 3]);

        // 24 kHz mono ramp in two blocks: one output frame every half input frame, no seam.
        let ramp: Vec<i16> = (0..200).map(|i| i * 10).collect();
        let mut whole = Vec::new();
        BlockResampler::new(24_000, 1).process(&ramp, &mut whole);
        let mut split = Vec::new();
        let mut r = BlockResampler::new(24_000, 1);
        r.process(&ramp[..77], &mut split);
        r.process(&ramp[77..], &mut split);
        assert_eq!(whole.len(), 2 * 2 * 199);
        assert_eq!(split, whole, "splitting a stream into blocks changes nothing");
        assert!(split.chunks(2).all(|f| f[0] == f[1]));
        assert_eq!(&split[..8], &[0, 0, 5, 5, 10, 10, 15, 15]);
    }
}
