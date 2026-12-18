//! Track V3.7 — Ultra-Lightweight `americasm://connect/` Deep Link Parser & HKCU Protocol Helper.
//!
//! 100% safe Rust (`#![forbid(unsafe_code)]`) with zero heavy dependencies:
//! - Strictly parses `americasm://connect/<host>[:<port>]` (IPv4, bracketed IPv6, or RFC-1123
//!   hostname; port defaults to `30120`).
//! - Rejects shell metacharacters, whitespace, quotes, control chars, CRLF, path traversal,
//!   query/fragment injection, userinfo (`@`), and unknown actions.
//! - Builds & registers the per-user `HKCU\Software\Classes\americasm` URL protocol without
//!   requiring UAC elevation.

#![forbid(unsafe_code)]

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;

/// Default AmericasM multiplayer server UDP/QUIC port when omitted from a deep link.
pub const DEFAULT_AMERICASM_PORT: u16 = 30120;

/// Environment variable used to forward a validated deep-link server target to the isolated MP runtime.
pub const AMERICASM_SERVER_ENV: &str = "AMERICASM_SERVER";

/// Registry root under `HKEY_CURRENT_USER` (requires zero UAC elevation).
pub const HKCU_PROTOCOL_KEY: &str = r"HKCU\Software\Classes\americasm";

/// Set to `1` to leave `HKCU\Software\Classes\americasm` alone (tests, sandboxed runs): a run
/// against a temporary folder would otherwise point every `americasm://` link at that folder.
pub const SKIP_URL_PROTOCOL_ENV: &str = "AMERICASM_SKIP_URL_PROTOCOL";

/// `true` when [`SKIP_URL_PROTOCOL_ENV`] is `1`.
pub fn url_protocol_registration_skipped() -> bool {
    std::env::var_os(SKIP_URL_PROTOCOL_ENV).is_some_and(|v| v == "1")
}

/// Maximum accepted deep-link URI length.
const MAX_DEEP_LINK_LEN: usize = 320;

/// Validated `americasm://connect/` server target.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConnectTarget {
    pub host: String,
    pub port: u16,
}

impl ConnectTarget {
    /// Formats the target as `<host>:<port>` (or `[<ipv6>]:<port>` for IPv6 literals) for
    /// `AMERICASM_SERVER`.
    pub fn to_server_addr(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

/// Builds `americasm://connect/<endpoint>`, bracketing bare IPv6 literals (`::1:port` is not parsed here,
/// so a bare IPv6 with no port is bracketed whole; `[v6]:port` is passed through).
pub fn build_join_link(endpoint: &str) -> String {
    let e = endpoint.trim();
    if crate::hub::catalog::is_directory_join_link(e) {
        return e.to_owned();
    }
    if !e.starts_with('[') && e.matches(':').count() > 1 {
        format!("americasm://connect/[{e}]")
    } else {
        format!("americasm://connect/{e}")
    }
}

/// Strictly parses an `americasm://connect/<host>[:<port>]` deep-link URI.
///
/// Security guarantees:
/// - Rejects any control characters, CRLF (`\r`, `\n`), NUL, whitespace, quotes (`"`, `'`),
///   or shell metacharacters (`&`, `|`, `;`, `$`, `` ` ``, `<`, `>`, `(`, `)`, `{`, `}`, `!`,
///   `^`, `%`, `*`, `?`, `\`).
/// - Rejects path traversal (`..`), extra path segments, query strings, fragments, and userinfo (`@`).
/// - Only allows the `connect` action under the `americasm://` scheme.
/// - Validates host as IPv4, bracketed IPv6 (`[::1]`), or strict RFC-1123 hostname, and port in `1..=65535`.
pub fn parse_americasm_deep_link(uri: &str) -> Result<ConnectTarget, String> {
    if uri.is_empty() || uri.len() > MAX_DEEP_LINK_LEN {
        return Err("deep link URI is empty or exceeds maximum length".to_owned());
    }

    // Strict character screen FIRST: reject any control char, whitespace, quote, or shell metachar.
    for ch in uri.chars() {
        if ch.is_control()
            || ch.is_whitespace()
            || matches!(
                ch,
                '"' | '\''
                    | '&'
                    | '|'
                    | ';'
                    | '$'
                    | '`'
                    | '<'
                    | '>'
                    | '('
                    | ')'
                    | '{'
                    | '}'
                    | '!'
                    | '^'
                    | '%'
                    | '*'
                    | '?'
                    | '#'
                    | '\\'
                    | '@'
            )
        {
            return Err(format!("deep link URI contains forbidden character '{ch}'"));
        }
        if !ch.is_ascii() {
            return Err("deep link URI must be strictly ASCII".to_owned());
        }
    }

    if uri.contains("..") {
        return Err("deep link URI must not contain path traversal '..'".to_owned());
    }

    // Scheme check (case-insensitive `americasm://`)
    let Some((scheme, rest)) = uri.split_once("://") else {
        return Err("deep link URI must start with americasm://".to_owned());
    };
    if !scheme.eq_ignore_ascii_case("americasm") {
        return Err(format!(
            "unsupported URI scheme '{scheme}' (expected 'americasm')"
        ));
    }

    // Action check: must be `connect/<authority>` (case-insensitive `connect`)
    let Some((action, after_action)) = rest.split_once('/') else {
        return Err("deep link URI must specify 'connect/<host>[:<port>]'".to_owned());
    };
    if !action.eq_ignore_ascii_case("connect") {
        return Err(format!(
            "unsupported deep link action '{action}' (expected 'connect')"
        ));
    }

    // Allow at most one optional trailing `/` (browsers sometimes append one), reject any extra path segments.
    let authority = after_action.strip_suffix('/').unwrap_or(after_action);
    if authority.is_empty() || authority.contains('/') {
        return Err(
            "deep link target must be a single <host>[:<port>] without extra path".to_owned(),
        );
    }

    // Parse host and optional port (supporting bracketed IPv6 `[addr]` or `[addr]:port`).
    let (host_str, port) = if let Some(after_open) = authority.strip_prefix('[') {
        let Some((v6_raw, remainder)) = after_open.split_once(']') else {
            return Err("unclosed IPv6 bracket in deep link target".to_owned());
        };
        let parsed_v6: Ipv6Addr = v6_raw
            .parse()
            .map_err(|_| format!("invalid IPv6 address '{v6_raw}'"))?;
        let port = if remainder.is_empty() {
            DEFAULT_AMERICASM_PORT
        } else if let Some(port_raw) = remainder.strip_prefix(':') {
            parse_port_strict(port_raw)?
        } else {
            return Err("unexpected characters after IPv6 address".to_owned());
        };
        (parsed_v6.to_string(), port)
    } else {
        if authority.contains('[') || authority.contains(']') {
            return Err("malformed brackets in deep link target".to_owned());
        }
        let colon_count = authority.bytes().filter(|&b| b == b':').count();
        if colon_count > 1 {
            return Err("bare IPv6 addresses must be enclosed in brackets [...]".to_owned());
        }
        let (raw_host, port) = match authority.split_once(':') {
            Some((h, p)) => (h, parse_port_strict(p)?),
            None => (authority, DEFAULT_AMERICASM_PORT),
        };
        validate_ipv4_or_hostname(raw_host)?;
        (raw_host.to_ascii_lowercase(), port)
    };

    Ok(ConnectTarget {
        host: host_str,
        port,
    })
}

fn parse_port_strict(port_raw: &str) -> Result<u16, String> {
    if port_raw.is_empty() || port_raw.len() > 5 || !port_raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid port '{port_raw}'"));
    }
    let port: u16 = port_raw
        .parse()
        .map_err(|_| format!("port '{port_raw}' out of range (1..=65535)"))?;
    if port == 0 {
        return Err("port 0 is not allowed".to_owned());
    }
    Ok(port)
}

fn validate_ipv4_or_hostname(host: &str) -> Result<(), String> {
    if host.is_empty() || host.len() > 253 {
        return Err("host is empty or exceeds 253 characters".to_owned());
    }
    if host.parse::<Ipv4Addr>().is_ok() {
        return Ok(());
    }
    if host.starts_with('.') || host.ends_with('.') {
        return Err(format!("invalid hostname '{host}'"));
    }
    // Reject all-numeric dotted strings that failed IPv4 parsing (e.g. 999.999.999.999).
    if host
        .split('.')
        .all(|lbl| !lbl.is_empty() && lbl.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(format!("invalid IPv4 address '{host}'"));
    }
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(format!("invalid hostname label in '{host}'"));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(format!(
                "hostname label cannot start or end with '-': '{host}'"
            ));
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(format!("hostname contains invalid characters: '{host}'"));
        }
    }
    Ok(())
}

// -----------------------------------------------------------------------------
// HKCU URL Protocol Registration (Zero UAC Elevation Required)
// -----------------------------------------------------------------------------

/// Declarative per-user registry specification for `HKCU\Software\Classes\americasm`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProtocolRegistrationSpec {
    pub root_key: String,
    pub description: String,
    pub icon_key: String,
    pub icon_value: String,
    pub command_key: String,
    pub command_value: String,
}

/// Protocol-handler guard: the registered command is `"<exe>" --connect-uri "%1"`, and Windows
/// substitutes `%1` verbatim, so a raw `"` in the URL could smuggle extra installer flags
/// (`--target`, `--pubkey`). `raw_args` (without argv[0]) must be exactly `--connect-uri <uri>` or
/// `--connect-uri=<uri>`; anything else is rejected.
pub fn protocol_handler_args_are_exact(raw_args: &[String]) -> Result<(), String> {
    match raw_args {
        [flag, _] if flag == "--connect-uri" => Ok(()),
        [single] if single.starts_with("--connect-uri=") => Ok(()),
        _ => Err("--connect-uri accepts exactly one argument and no other flags".to_owned()),
    }
}

/// Builds the HKCU `Software\Classes\americasm` registry specification for `setup_exe`.
pub fn build_hkcu_protocol_spec(setup_exe: &Path) -> Result<ProtocolRegistrationSpec, String> {
    let raw = setup_exe.to_string_lossy();
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('"') || trimmed.chars().any(|c| c.is_control()) {
        return Err("setup executable path is empty or contains unsafe characters".to_owned());
    }
    Ok(ProtocolRegistrationSpec {
        root_key: HKCU_PROTOCOL_KEY.to_owned(),
        description: "URL:AmericasM Protocol".to_owned(),
        icon_key: format!(r"{HKCU_PROTOCOL_KEY}\DefaultIcon"),
        icon_value: format!("\"{trimmed}\",0"),
        command_key: format!(r"{HKCU_PROTOCOL_KEY}\shell\open\command"),
        command_value: format!("\"{trimmed}\" --connect-uri \"%1\""),
    })
}

/// Registers the `americasm://` URL protocol in `HKCU\Software\Classes\americasm` without
/// requiring UAC elevation. No-op on non-Windows platforms.
#[cfg(windows)]
pub fn register_americasm_url_protocol_hkcu(setup_exe: &Path) -> io::Result<()> {
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let spec = build_hkcu_protocol_spec(setup_exe)
        .map_err(|msg| io::Error::new(io::ErrorKind::InvalidInput, msg))?;
    if url_protocol_registration_skipped() {
        return Ok(());
    }

    let entries: &[(&str, &[&str])] = &[
        (
            &spec.root_key,
            &["/ve", "/t", "REG_SZ", "/d", &spec.description, "/f"],
        ),
        (
            &spec.root_key,
            &["/v", "URL Protocol", "/t", "REG_SZ", "/d", "", "/f"],
        ),
        (
            &spec.icon_key,
            &["/ve", "/t", "REG_SZ", "/d", &spec.icon_value, "/f"],
        ),
        (
            &spec.command_key,
            &["/ve", "/t", "REG_SZ", "/d", &spec.command_value, "/f"],
        ),
    ];

    for (key, args) in entries {
        let status = Command::new("reg.exe")
            .arg("add")
            .arg(key)
            .args(*args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .status()?;
        if !status.success() {
            return Err(io::Error::other(format!(
                "reg.exe failed registering {key} (exit {:?})",
                status.code()
            )));
        }
    }
    Ok(())
}

/// Non-Windows stub returning `Ok(())`.
#[cfg(not(windows))]
pub fn register_americasm_url_protocol_hkcu(setup_exe: &Path) -> io::Result<()> {
    let _ = build_hkcu_protocol_spec(setup_exe)
        .map_err(|msg| io::Error::new(io::ErrorKind::InvalidInput, msg))?;
    Ok(())
}

#[cfg(test)]
mod join_link_tests {
    use super::*;

    #[test]
    fn join_link_round_trips() {
        for (ep, host, port) in [
            ("1.2.3.4:7777", "1.2.3.4", 7777),
            ("play.example.com:8000", "play.example.com", 8000),
            ("[::1]:7777", "::1", 7777),
        ] {
            let t = parse_americasm_deep_link(&build_join_link(ep)).unwrap();
            assert_eq!((t.host.as_str(), t.port), (host, port));
        }
        assert_eq!(parse_americasm_deep_link(&build_join_link("::1")).unwrap().host, "::1");
    }
}
