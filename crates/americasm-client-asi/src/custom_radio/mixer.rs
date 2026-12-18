//! The station's audio inside the game's own mixer: car speakers, distance, doors and the
//! player's radio volume all apply as for the game's stations.
//!
//! Method for build 1.0.2.1 from GTA-VI-Spotify-Radio (MIT, Copyright (c) 2026 c4k3ss); see
//! THIRD_PARTY_NOTICES.md. The wave player's GenerateFrame (slot 0 of its vtable at
//! image+0x65f4e20, the function at image+0x34eb0) decodes 256 frames per channel each mixer
//! tick into the mixer's channel buffers (`[[image+0xa923120] + 0x28] + slot * 0x400`, 256 f32;
//! slots are u16 at wave player +0x08, count u16 at +0x78). Wave player +0x34 is the sound id
//! of the station it plays for. Our hook runs the game's function, and for our station's wave
//! players writes our stream over the carrier song it decoded, raised by the song's headroom
//! (wave player +0xec), which the game takes off again later.

use std::cell::UnsafeCell;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use super::game::*;

const VT_WAVE_PLAYER: usize = 0x65f_4e20;
const FN_GENERATE: usize = 0x3_4eb0;
const G_OUT: usize = 0xa92_3120;
const G_AUDIO: usize = 0xa92_4088;
const OUT_BUFS: usize = 0x28;
const AUDIO_TICK: usize = 0x1548;
const WP_SLOTS: usize = 0x08;
const WP_SOUND_ID: usize = 0x34;
const WP_CHANNELS: usize = 0x78;
const WP_HEADROOM: usize = 0xec;
/// Anything else read as a headroom (dB) is not one: the block is left as it is.
const HEADROOM_MAX: f32 = 24.0;
const FRAMES: usize = 256;

/// Ring of interleaved stereo f32 (1.37 s).
const NFR: usize = 1 << 16;
/// Start (again) once 150 ms are queued.
const PREROLL: u32 = 7200;
/// More than 600 ms queued: drop back to the preroll, so the station stays live.
const HIGH: u32 = 28_800;

static INSTALLED: AtomicBool = AtomicBool::new(false);
static IMAGE: AtomicUsize = AtomicUsize::new(0);
static CLONE: AtomicUsize = AtomicUsize::new(0);
/// Output gain (f32 bits).
static GAIN: AtomicU32 = AtomicU32::new(0x3f80_0000);
/// Wave player calls for our station so far: the station is being heard while this grows.
pub static HITS: AtomicU64 = AtomicU64::new(0);
pub static UNDERRUNS: AtomicU64 = AtomicU64::new(0);
pub static SKIPS: AtomicU64 = AtomicU64::new(0);

/// Relaxed atomics: if the feeder ever laps a stalled reader that block is torn audio, never a
/// data race.
static RING: [AtomicU32; NFR * 2] = [const { AtomicU32::new(0) }; NFR * 2];
static W: AtomicU32 = AtomicU32::new(0);
static R: AtomicU32 = AtomicU32::new(0);
static PRIMED: AtomicBool = AtomicBool::new(false);

/// This tick's block, per tick parity: left, right, mono.
struct Blocks(UnsafeCell<[[f32; FRAMES * 3]; 2]>);
// SAFETY: one builder per tick writes a block (CLOCK decides who), readers wait for READY.
unsafe impl Sync for Blocks {}
static BLK: Blocks = Blocks(UnsafeCell::new([[0.0; FRAMES * 3]; 2]));
static SILENT: [f32; FRAMES * 3] = [0.0; FRAMES * 3];
static CLOCK: AtomicU32 = AtomicU32::new(u32::MAX);
static READY: AtomicU32 = AtomicU32::new(u32::MAX);
/// The carrier's outgoing song while its next one starts: it gets silence, so our audio is
/// not heard twice. Two wave players of different songs in one tick, the one that played alone
/// before being the old song.
static MUTE_WP: AtomicUsize = AtomicUsize::new(0);
static SOLO_WP: AtomicUsize = AtomicUsize::new(0);
static TICK_AT: AtomicU32 = AtomicU32::new(0);
static TICK_N: AtomicU32 = AtomicU32::new(0);
static TICK_WP: [AtomicUsize; 2] = [const { AtomicUsize::new(0) }; 2];
static TICK_H: [AtomicU32; 2] = [const { AtomicU32::new(0) }; 2];

pub fn set_gain(g: f32) {
    GAIN.store(g.clamp(0.0, 2.0).to_bits(), Ordering::Relaxed);
}

/// Feeder thread: decoded 48 kHz stereo samples.
pub fn push(samples: &[i16]) {
    let mut w = W.load(Ordering::Relaxed);
    for frame in samples.chunks_exact(2) {
        let at = (w as usize & (NFR - 1)) * 2;
        RING[at].store((f32::from(frame[0]) / 32768.0).to_bits(), Ordering::Relaxed);
        RING[at + 1].store((f32::from(frame[1]) / 32768.0).to_bits(), Ordering::Relaxed);
        w = w.wrapping_add(1);
    }
    W.store(w, Ordering::Release);
}

/// Frames waiting in the ring.
pub fn queued() -> u32 {
    W.load(Ordering::Acquire)
        .wrapping_sub(R.load(Ordering::Relaxed))
        .min(NFR as u32)
}

/// The wave player that gets silence next tick (see [`MUTE_WP`]).
fn outgoing(n: u32, wp: [usize; 2], hb: [u32; 2], solo: usize, gap: bool) -> usize {
    let real = |b: u32| {
        let h = f32::from_bits(b);
        h.is_finite() && h.abs() <= HEADROOM_MAX
    };
    if gap || n != 2 || solo == 0 || wp[0] == wp[1] || hb[0] == hb[1] || !real(hb[0]) || !real(hb[1])
    {
        return 0;
    }
    if wp[0] == solo {
        wp[0]
    } else if wp[1] == solo {
        wp[1]
    } else {
        0
    }
}

/// The tick's builder: decide from the tick before which wave player is outgoing.
fn close_tick(tick: u32) {
    let at = TICK_AT.swap(tick, Ordering::Relaxed);
    let n = TICK_N.swap(0, Ordering::Relaxed);
    let gap = tick.wrapping_sub(at) > 1;
    let wp = [TICK_WP[0].load(Ordering::Relaxed), TICK_WP[1].load(Ordering::Relaxed)];
    let h = [TICK_H[0].load(Ordering::Relaxed), TICK_H[1].load(Ordering::Relaxed)];
    MUTE_WP.store(
        outgoing(n, wp, h, SOLO_WP.load(Ordering::Relaxed), gap),
        Ordering::Relaxed,
    );
    if gap {
        SOLO_WP.store(0, Ordering::Relaxed);
    } else if n == 1 {
        SOLO_WP.store(wp[0], Ordering::Relaxed);
    }
}

/// Builds one tick's 256 frames from the ring, or silence.
fn build(blk: &mut [f32; FRAMES * 3]) {
    let w = W.load(Ordering::Acquire);
    let mut r = R.load(Ordering::Relaxed);
    let mut avail = w.wrapping_sub(r);
    let mut ok = false;
    if avail > NFR as u32 {
        r = w;
        PRIMED.store(false, Ordering::Relaxed);
    } else {
        if avail > HIGH {
            r = w.wrapping_sub(PREROLL);
            avail = PREROLL;
            SKIPS.fetch_add(1, Ordering::Relaxed);
        }
        if !PRIMED.load(Ordering::Relaxed) && avail >= PREROLL {
            PRIMED.store(true, Ordering::Relaxed);
        }
        if PRIMED.load(Ordering::Relaxed) {
            if avail >= FRAMES as u32 {
                ok = true;
            } else {
                PRIMED.store(false, Ordering::Relaxed);
                UNDERRUNS.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
    if ok {
        let g = f32::from_bits(GAIN.load(Ordering::Relaxed));
        for k in 0..FRAMES {
            let at = ((r as usize + k) & (NFR - 1)) * 2;
            let l = f32::from_bits(RING[at].load(Ordering::Relaxed)) * g;
            let rr = f32::from_bits(RING[at + 1].load(Ordering::Relaxed)) * g;
            blk[k] = l;
            blk[FRAMES + k] = rr;
            blk[2 * FRAMES + k] = (l + rr) * 0.5;
        }
        r = r.wrapping_add(FRAMES as u32);
    } else {
        blk.fill(0.0);
    }
    R.store(r, Ordering::Relaxed);
}

/// Writes our block over what the game decoded into `wp`'s channels, if `wp` plays our station.
///
/// # Safety
/// `wp` is a wave player the game just ran GenerateFrame on.
unsafe fn replace(wp: usize) {
    let clone = CLONE.load(Ordering::Relaxed);
    if clone == 0 {
        return;
    }
    // SAFETY: the clone is our own page; the wave player is the game's live object.
    let (target, sid) = unsafe {
        (
            std::ptr::read_unaligned((clone + ST_SOUND_ID) as *const u16),
            std::ptr::read_unaligned((wp + WP_SOUND_ID) as *const u16),
        )
    };
    if target == 0xffff || sid != target {
        return;
    }
    let image = IMAGE.load(Ordering::Relaxed);
    // SAFETY: globals of the game image, set while the game mixes audio.
    let (ob, tick) = unsafe {
        let g = std::ptr::read_unaligned((image + G_OUT) as *const usize);
        let a = std::ptr::read_unaligned((image + G_AUDIO) as *const usize);
        if g == 0 || a == 0 {
            return;
        }
        let ob = std::ptr::read_unaligned((g + OUT_BUFS) as *const usize);
        if ob == 0 {
            return;
        }
        (ob, std::ptr::read_unaligned((a + AUDIO_TICK) as *const u32))
    };
    HITS.fetch_add(1, Ordering::Relaxed);
    let cell = BLK.0.get();
    let par = (tick & 1) as usize;
    let old = CLOCK.load(Ordering::Acquire);
    let mut lost = false;
    if old != tick
        && CLOCK
            .compare_exchange(old, tick, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
    {
        close_tick(tick);
        // SAFETY: only this tick's builder writes this parity's block.
        build(unsafe { &mut (*cell)[par] });
        READY.store(tick, Ordering::Release);
    } else {
        // Another wave player of the station builds this tick's block: wait for it briefly.
        let mut n = 0;
        while READY.load(Ordering::Acquire) != tick {
            n += 1;
            if n > 20_000 {
                lost = true;
                break;
            }
            std::hint::spin_loop();
        }
    }
    let muted = !lost && wp == MUTE_WP.load(Ordering::Relaxed);
    // SAFETY: the block is complete (READY) and not written again this tick.
    let blk: &[f32; FRAMES * 3] = if lost || muted { &SILENT } else { unsafe { &(*cell)[par] } };
    // SAFETY: reads fields of the live wave player.
    let h = unsafe { std::ptr::read_unaligned((wp + WP_HEADROOM) as *const f32) };
    let hg = if h.is_finite() && h.abs() <= HEADROOM_MAX {
        10f32.powf(h / 20.0)
    } else {
        1.0
    };
    if !lost && TICK_AT.load(Ordering::Relaxed) == tick {
        let i = TICK_N.fetch_add(1, Ordering::Relaxed) as usize;
        if i < 2 {
            TICK_WP[i].store(wp, Ordering::Relaxed);
            TICK_H[i].store(h.to_bits(), Ordering::Relaxed);
        }
    }
    // SAFETY: as above; each slot names one 256-float channel buffer of the mixer.
    unsafe {
        let ch = (std::ptr::read_unaligned((wp + WP_CHANNELS) as *const u16) as usize).min(8);
        for i in 0..ch {
            let slot = std::ptr::read_unaligned((wp + WP_SLOTS + 2 * i) as *const u16);
            if slot == 0xffff {
                continue;
            }
            let src = if ch == 1 {
                &blk[2 * FRAMES..3 * FRAMES]
            } else {
                &blk[(i & 1) * FRAMES..(i & 1) * FRAMES + FRAMES]
            };
            let dst = (ob + slot as usize * 0x400) as *mut f32;
            for (k, v) in src.iter().enumerate() {
                *dst.add(k) = v * hg;
            }
        }
    }
}

/// Slot 0 of the wave player vtable; the game's return value passes through.
unsafe extern "system" fn generate_hook(wp: usize) -> usize {
    // SAFETY: the game's own GenerateFrame, called as the game would have.
    let orig: unsafe extern "system" fn(usize) -> usize =
        unsafe { std::mem::transmute(IMAGE.load(Ordering::Relaxed) + FN_GENERATE) };
    // SAFETY: as the game called it.
    let r = unsafe { orig(wp) };
    if r & 0xff != 0 {
        // SAFETY: the game just produced audio for `wp`.
        unsafe { replace(wp) };
    }
    r
}

/// Hooks the wave player for the station copy `clone`.
///
/// # Safety
/// `image` must be the game image of build 1.0.2.1 and `clone` our station copy.
pub unsafe fn install(image: usize, clone: usize) -> Result<(), String> {
    if INSTALLED.load(Ordering::SeqCst) {
        CLONE.store(clone, Ordering::SeqCst);
        return Ok(());
    }
    IMAGE.store(image, Ordering::SeqCst);
    CLONE.store(clone, Ordering::SeqCst);
    // SAFETY: the vtable slot of this build; swapped only from the game's own function.
    unsafe {
        super::patch::swap_slot(
            image + VT_WAVE_PLAYER,
            image + FN_GENERATE,
            generate_hook as *const () as usize,
        )?;
    }
    INSTALLED.store(true, Ordering::SeqCst);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_carriers_outgoing_song_is_silenced() {
        let (a, b) = (2.67f32.to_bits(), 2.16f32.to_bits());
        assert_eq!(outgoing(2, [1, 2], [a, b], 1, false), 1);
        assert_eq!(outgoing(2, [2, 1], [b, a], 1, false), 1);
        assert_eq!(outgoing(2, [1, 2], [a, a], 1, false), 0, "another radio of the station");
        assert_eq!(outgoing(2, [1, 2], [a, b], 3, false), 0);
        assert_eq!(outgoing(2, [1, 2], [a, b], 1, true), 0);
        assert_eq!(outgoing(3, [1, 2], [a, b], 1, false), 0);
        assert_eq!(outgoing(2, [1, 2], [f32::NAN.to_bits(), b], 1, false), 0);
    }

    #[test]
    fn blocks_wait_for_the_preroll_then_play_and_skip_back_when_far_behind() {
        let mut blk = [1.0f32; FRAMES * 3];
        set_gain(1.0);
        build(&mut blk);
        assert!(blk.iter().all(|&s| s == 0.0), "nothing queued: silence");
        let frames: Vec<i16> = (0..PREROLL as usize).flat_map(|_| [16384i16, -16384]).collect();
        push(&frames);
        build(&mut blk);
        assert!((blk[0] - 0.5).abs() < 1e-6 && (blk[FRAMES] + 0.5).abs() < 1e-6);
        assert!(blk[2 * FRAMES].abs() < 1e-6, "mono is the average");
        // Far behind: back to the preroll.
        let lots: Vec<i16> = vec![0; HIGH as usize * 2 + 2000];
        push(&lots);
        let skips = SKIPS.load(Ordering::Relaxed);
        build(&mut blk);
        assert_eq!(SKIPS.load(Ordering::Relaxed), skips + 1);
        assert!(queued() <= PREROLL);
    }
}
