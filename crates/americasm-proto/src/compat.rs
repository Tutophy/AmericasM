//! Crossplay build descriptor exchanged after the handshake.
//!
//! Builds cut from different repositories, forks and release lines share one frozen wire
//! baseline (see `tests/wire_golden.rs`). Everything added on top of that baseline is
//! additive, and this module is how two peers learn what the other one can take:
//!
//! - [`Lmp3Capabilities`] bits gate optional *behaviour* (delta packing, scope events, ...).
//! - [`WIRE_SCHEMA_REV`] says how tolerant the peer's *decoder* is. Revision `0` is every
//!   build up to 2.0.0, whose decoder rejects unknown tags and trailing bytes. Revision `1`
//!   and later skip unknown message tags and ignore trailing bytes, so a sender may use
//!   newer additive messages with them.
//!
//! The descriptor travels as the payload of the [`EVENT_COMPAT_BUILD`] `NetEvent`, inside the
//! encrypted session. Peers that predate it never answer, and [`BuildInfo::LEGACY`] is
//! assumed for them. The payload is a list of `type(1) len(1) value` records; a decoder skips
//! record types it does not know, so the descriptor itself can grow.

use std::fmt;

use crate::codec::CodecError;
use crate::lmp3::Lmp3Capabilities;
use crate::types::{MIN_SUPPORTED_PROTOCOL_VERSION, PROTOCOL_VERSION};

/// `NetEvent` name carrying an encoded [`BuildInfo`] in both directions.
///
/// It lives under the `__americasm:lmp3:` prefix on purpose: 2.0.0 servers silently drop
/// unknown client events under that prefix without a rate-limit strike.
pub const EVENT_COMPAT_BUILD: &str = "__americasm:lmp3:build";

/// Decoder tolerance revision of this build (see the module docs).
///
/// Bump it when a new additive wire feature needs the peer to know about it and no
/// capability bit fits. Never reuse or lower a revision.
pub const WIRE_SCHEMA_REV: u32 = 1;

/// First revision whose decoder skips unknown message tags and ignores trailing bytes.
pub const WIRE_SCHEMA_REV_TOLERANT: u32 = 1;

/// Identifier of this distribution. A fork changes it so mixed sessions show up in logs.
pub const FORK_ID: &str = "americasm";

/// Magic prefix of an encoded [`BuildInfo`] (`"BI"`).
pub const BUILD_INFO_MAGIC: [u8; 2] = *b"BI";

/// Longest accepted `release` / `fork` string, in bytes.
pub const MAX_BUILD_INFO_STR_LEN: usize = 48;

/// Longest accepted encoded [`BuildInfo`], in bytes.
pub const MAX_BUILD_INFO_LEN: usize = 256;

const REC_RELEASE: u8 = 1;
const REC_FORK: u8 = 2;
const REC_PROTOCOL_RANGE: u8 = 3;
const REC_CAPS: u8 = 4;
const REC_SCHEMA_REV: u8 = 5;
const REC_HOST: u8 = 6;

/// Environment variable a launcher sets to name the host runtime (wins over the program name).
pub const HOST_ENV: &str = "AMERICASM_HOST";

/// Names the host runtime a process runs in from its program file name (`larp.exe`,
/// `vodka.exe`, `victory.exe`, ...). Unknown programs report their own lowercased name, so a new
/// host fork shows up in server logs without a code change.
pub fn host_runtime_name(program_file_stem: &str) -> String {
    let stem = program_file_stem.trim().to_ascii_lowercase();
    let known = if stem.starts_with("victory") {
        "oceandrive"
    } else if stem.starts_with("vodka") {
        "vodka"
    } else if stem.starts_with("larp") {
        "larp"
    } else {
        ""
    };
    if !known.is_empty() {
        return known.to_owned();
    }
    stem.chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .take(MAX_BUILD_INFO_STR_LEN)
        .collect()
}

/// Host runtime of the current process: [`HOST_ENV`] when set, else from the program name.
pub fn local_host_runtime() -> String {
    if let Ok(named) = std::env::var(HOST_ENV)
        && !named.trim().is_empty()
    {
        return host_runtime_name(&named);
    }
    std::env::current_exe()
        .ok()
        .and_then(|exe| exe.file_stem().map(|s| s.to_string_lossy().into_owned()))
        .map(|stem| host_runtime_name(&stem))
        .unwrap_or_default()
}

/// What one peer tells the other about the build it runs.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BuildInfo {
    /// Release version of the build, for example `"2.0.0"`. Informational only.
    pub release: String,
    /// Distribution identifier (see [`FORK_ID`]). Informational only.
    pub fork: String,
    /// Oldest packet-header protocol version the build accepts.
    pub protocol_min: u8,
    /// Newest packet-header protocol version the build accepts (and the one it sends).
    pub protocol_max: u8,
    /// Every capability bit the build implements.
    pub caps: Lmp3Capabilities,
    /// Decoder tolerance revision (see [`WIRE_SCHEMA_REV`]).
    pub wire_schema_rev: u32,
    /// Host runtime the peer runs in (`"larp"`, `"vodka"`, `"oceandrive"`, ...), empty when
    /// unknown. Informational only: hosts differ in how they run the title, not in the wire.
    pub host: String,
}

impl BuildInfo {
    /// Descriptor of the build this crate was compiled into.
    pub fn local() -> Self {
        Self {
            release: env!("CARGO_PKG_VERSION").to_owned(),
            fork: FORK_ID.to_owned(),
            protocol_min: MIN_SUPPORTED_PROTOCOL_VERSION,
            protocol_max: PROTOCOL_VERSION,
            caps: Lmp3Capabilities::IMPLEMENTED,
            wire_schema_rev: WIRE_SCHEMA_REV,
            host: local_host_runtime(),
        }
    }

    /// Descriptor assumed for a peer that never sent one (any build up to 2.0.0).
    pub fn legacy() -> Self {
        Self {
            release: String::new(),
            fork: String::new(),
            protocol_min: 2,
            protocol_max: 2,
            caps: Lmp3Capabilities::NONE,
            wire_schema_rev: 0,
            host: String::new(),
        }
    }

    /// True when the peer's decoder skips unknown message tags and ignores trailing bytes.
    #[inline]
    pub const fn tolerates_unknown(&self) -> bool {
        self.wire_schema_rev >= WIRE_SCHEMA_REV_TOLERANT
    }

    /// Encodes the descriptor as `"BI"` followed by `type(1) len(1) value` records.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(48);
        out.extend_from_slice(&BUILD_INFO_MAGIC);
        push_str_record(&mut out, REC_RELEASE, &self.release);
        push_str_record(&mut out, REC_FORK, &self.fork);
        out.extend_from_slice(&[REC_PROTOCOL_RANGE, 2, self.protocol_min, self.protocol_max]);
        out.extend_from_slice(&[REC_CAPS, 8]);
        out.extend_from_slice(&self.caps.bits().to_le_bytes());
        out.extend_from_slice(&[REC_SCHEMA_REV, 4]);
        out.extend_from_slice(&self.wire_schema_rev.to_le_bytes());
        if !self.host.is_empty() {
            push_str_record(&mut out, REC_HOST, &self.host);
        }
        out
    }

    /// Decodes a descriptor, starting from [`BuildInfo::legacy`] for any record left out.
    ///
    /// Unknown record types are skipped. A numeric record longer than expected keeps its
    /// known prefix, so later builds can widen a field.
    pub fn decode(bytes: &[u8]) -> Result<Self, CodecError> {
        if bytes.len() > MAX_BUILD_INFO_LEN {
            return Err(CodecError::LengthLimitExceeded {
                len: bytes.len(),
                limit: MAX_BUILD_INFO_LEN,
            });
        }
        let Some(mut rest) = bytes.strip_prefix(&BUILD_INFO_MAGIC) else {
            return Err(CodecError::BadMagic);
        };
        let mut info = Self::legacy();
        while let [kind, len, tail @ ..] = rest {
            let len = usize::from(*len);
            if tail.len() < len {
                return Err(CodecError::Truncated {
                    needed: len,
                    remaining: tail.len(),
                });
            }
            let (value, next) = tail.split_at(len);
            rest = next;
            match *kind {
                REC_RELEASE => info.release = decode_str_record(value)?,
                REC_FORK => info.fork = decode_str_record(value)?,
                REC_PROTOCOL_RANGE => {
                    let [min, max, ..] = value else {
                        return Err(short_record(2, value.len()));
                    };
                    if min > max {
                        return Err(CodecError::InvalidTag(REC_PROTOCOL_RANGE));
                    }
                    info.protocol_min = *min;
                    info.protocol_max = *max;
                }
                REC_CAPS => {
                    let Some(raw) = value.first_chunk::<8>() else {
                        return Err(short_record(8, value.len()));
                    };
                    info.caps = Lmp3Capabilities::from_raw(u64::from_le_bytes(*raw));
                }
                REC_SCHEMA_REV => {
                    let Some(raw) = value.first_chunk::<4>() else {
                        return Err(short_record(4, value.len()));
                    };
                    info.wire_schema_rev = u32::from_le_bytes(*raw);
                }
                REC_HOST => info.host = decode_str_record(value)?,
                _ => {}
            }
        }
        if !rest.is_empty() {
            return Err(CodecError::Truncated {
                needed: 2,
                remaining: rest.len(),
            });
        }
        Ok(info)
    }

    /// Works out what this build and `peer` can do together.
    pub fn negotiate(&self, peer: &Self) -> CompatReport {
        let lo = self.protocol_min.max(peer.protocol_min);
        let hi = self.protocol_max.min(peer.protocol_max);
        CompatReport {
            protocol_version: (lo <= hi).then_some(hi),
            caps: Lmp3Capabilities::from_bits_truncate(self.caps.bits() & peer.caps.bits()),
            wire_schema_rev: self.wire_schema_rev.min(peer.wire_schema_rev),
            same_release: self.release == peer.release && self.fork == peer.fork,
        }
    }
}

impl fmt::Display for BuildInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let or_unknown = |s: &str| {
            if s.is_empty() {
                "?".to_owned()
            } else {
                s.to_owned()
            }
        };
        write!(
            f,
            "{}/{} on {} proto {}..={} schema r{} caps 0x{:x}",
            or_unknown(&self.fork),
            or_unknown(&self.release),
            or_unknown(&self.host),
            self.protocol_min,
            self.protocol_max,
            self.wire_schema_rev,
            self.caps.bits()
        )
    }
}

/// Outcome of [`BuildInfo::negotiate`].
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct CompatReport {
    /// Highest packet-header protocol version both peers accept, or `None` when their
    /// windows do not overlap (the session cannot work).
    pub protocol_version: Option<u8>,
    /// Capabilities both peers implement, limited to bits this build knows.
    pub caps: Lmp3Capabilities,
    /// Lower of the two decoder tolerance revisions.
    pub wire_schema_rev: u32,
    /// True when both peers run the same release of the same distribution.
    pub same_release: bool,
}

impl CompatReport {
    /// True when the two builds can share a session at all.
    #[inline]
    pub const fn is_compatible(&self) -> bool {
        self.protocol_version.is_some()
    }

    /// True when either side may send message tags or trailing fields the other might not
    /// know, because both decoders skip what they do not understand.
    #[inline]
    pub const fn tolerates_unknown(&self) -> bool {
        self.wire_schema_rev >= WIRE_SCHEMA_REV_TOLERANT
    }
}

fn push_str_record(out: &mut Vec<u8>, kind: u8, value: &str) {
    let mut end = value.len().min(MAX_BUILD_INFO_STR_LEN);
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    out.push(kind);
    out.push(end as u8);
    out.extend_from_slice(&value.as_bytes()[..end]);
}

fn decode_str_record(value: &[u8]) -> Result<String, CodecError> {
    if value.len() > MAX_BUILD_INFO_STR_LEN {
        return Err(CodecError::LengthLimitExceeded {
            len: value.len(),
            limit: MAX_BUILD_INFO_STR_LEN,
        });
    }
    let text = std::str::from_utf8(value).map_err(|_| CodecError::InvalidUtf8)?;
    Ok(text.chars().filter(|c| !c.is_control()).collect())
}

fn short_record(needed: usize, remaining: usize) -> CodecError {
    CodecError::Truncated { needed, remaining }
}

/// Returns whether a package version contains a non-empty SemVer prerelease identifier.
pub fn is_prerelease_version(version: &str) -> bool {
    let version_without_build_metadata = version
        .split_once('+')
        .map_or(version, |(version, _)| version);

    version_without_build_metadata
        .split_once('-')
        .is_some_and(|(_, prerelease)| !prerelease.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_prerelease_versions_and_ignores_build_metadata() {
        assert!(!is_prerelease_version("3.6.0"));
        assert!(is_prerelease_version("3.6.1-exp.42"));
        assert!(is_prerelease_version("3.6.1-rc.1"));
        assert!(!is_prerelease_version("3.6.0+abc"));
        assert!(is_prerelease_version("3.6.1-rc.1+abc"));
        assert!(!is_prerelease_version("3.6.0-"));
    }

    #[test]
    fn local_build_info_round_trips() {
        let local = BuildInfo::local();
        let wire = local.encode();
        assert!(wire.len() <= MAX_BUILD_INFO_LEN);
        assert_eq!(BuildInfo::decode(&wire).unwrap(), local);
        assert!(local.tolerates_unknown());
        assert!(!BuildInfo::legacy().tolerates_unknown());
    }

    #[test]
    fn decoder_skips_unknown_records_and_widened_fields() {
        let mut wire = BuildInfo::local().encode();
        // A record type from the future, and a schema rev widened to 8 bytes.
        wire.extend_from_slice(&[200, 3, 1, 2, 3]);
        wire.extend_from_slice(&[REC_SCHEMA_REV, 8, 7, 0, 0, 0, 9, 9, 9, 9]);
        let info = BuildInfo::decode(&wire).unwrap();
        assert_eq!(info.wire_schema_rev, 7);
        assert_eq!(info.release, env!("CARGO_PKG_VERSION"));
    }

    #[test]
    fn missing_records_fall_back_to_legacy() {
        assert_eq!(BuildInfo::decode(b"BI").unwrap(), BuildInfo::legacy());
    }

    #[test]
    fn malformed_descriptors_are_rejected() {
        assert_eq!(BuildInfo::decode(b""), Err(CodecError::BadMagic));
        assert_eq!(BuildInfo::decode(b"0x3f"), Err(CodecError::BadMagic));
        assert!(matches!(
            BuildInfo::decode(&[b'B', b'I', REC_CAPS, 8, 1, 2]),
            Err(CodecError::Truncated { .. })
        ));
        assert!(matches!(
            BuildInfo::decode(&[b'B', b'I', REC_CAPS, 2, 1, 2]),
            Err(CodecError::Truncated { .. })
        ));
        assert!(matches!(
            BuildInfo::decode(&[b'B', b'I', REC_PROTOCOL_RANGE, 2, 5, 3]),
            Err(CodecError::InvalidTag(_))
        ));
        assert!(matches!(
            BuildInfo::decode(&[b'B', b'I', REC_RELEASE]),
            Err(CodecError::Truncated { .. })
        ));
        assert!(matches!(
            BuildInfo::decode(&[0u8; MAX_BUILD_INFO_LEN + 1]),
            Err(CodecError::LengthLimitExceeded { .. })
        ));
        assert_eq!(
            BuildInfo::decode(&[b'B', b'I', REC_FORK, 2, 0xff, 0xfe]),
            Err(CodecError::InvalidUtf8)
        );
    }

    #[test]
    fn negotiate_picks_overlap_and_lowest_tolerance() {
        let local = BuildInfo::local();
        let legacy = BuildInfo::legacy();
        let with_legacy = local.negotiate(&legacy);
        assert_eq!(with_legacy.protocol_version, Some(2));
        assert!(with_legacy.is_compatible());
        assert!(!with_legacy.tolerates_unknown());
        assert!(with_legacy.caps.is_empty());
        assert!(!with_legacy.same_release);

        let mut future = BuildInfo::local();
        future.release = "9.0.0".to_owned();
        future.protocol_max = 4;
        future.wire_schema_rev = 12;
        future.caps = Lmp3Capabilities::from_raw(u64::MAX);
        let with_future = local.negotiate(&future);
        assert_eq!(with_future.protocol_version, Some(PROTOCOL_VERSION));
        assert_eq!(with_future.wire_schema_rev, WIRE_SCHEMA_REV);
        assert_eq!(with_future.caps, Lmp3Capabilities::IMPLEMENTED);
        assert!(with_future.tolerates_unknown());

        future.protocol_min = 3;
        assert!(!local.negotiate(&future).is_compatible());
    }

    #[test]
    fn overlong_strings_are_truncated_on_a_char_boundary() {
        let mut info = BuildInfo::local();
        info.release = "é".repeat(40);
        let decoded = BuildInfo::decode(&info.encode()).unwrap();
        assert_eq!(decoded.release, "é".repeat(MAX_BUILD_INFO_STR_LEN / 2));
    }

    #[test]
    fn host_runtime_is_named_from_the_program_and_round_trips() {
        assert_eq!(host_runtime_name("larp"), "larp");
        assert_eq!(host_runtime_name("VODKA"), "vodka");
        assert_eq!(host_runtime_name("victory-diag"), "oceandrive");
        assert_eq!(host_runtime_name("My Fork!"), "myfork");

        let mut info = BuildInfo::local();
        info.host = "vodka".to_owned();
        assert_eq!(BuildInfo::decode(&info.encode()).unwrap().host, "vodka");

        // A descriptor without the host record (any earlier build) decodes with no host.
        info.host.clear();
        assert_eq!(BuildInfo::decode(&info.encode()).unwrap().host, "");
    }
}
