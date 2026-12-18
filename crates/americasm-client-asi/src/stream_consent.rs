//! The player's say over a server's own game files.
//!
//! A resource's `stream/` files are read by the game's own loader, which trusts what is in them,
//! so a hostile server could use one to crash the game or worse. The first time a server sends
//! such files the loading screen asks the player, and the answer is remembered per server address
//! in `<data-mp>\stream-consent.txt`. Without an answer nothing is mounted.
//!
//! Plain bookkeeping, unit tested without a game.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

/// File under `<data-mp>` holding one `<allow|skip> <server address>` line per server.
pub const CONSENT_FILE: &str = "stream-consent.txt";

/// Most servers remembered; the oldest lines beyond it are dropped on save.
const MAX_REMEMBERED: usize = 512;

/// What the player answered for a server.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Choice {
    /// Load the server's own game files.
    Allow,
    /// Play without them.
    Skip,
}

/// What the loading screen asks about.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Prompt {
    /// Game files the server wants to load, and their total size.
    pub files: usize,
    pub bytes: u64,
}

/// The key a server's answer is stored under: its address, trimmed and lower-cased.
pub fn server_key(endpoint: &str) -> String {
    endpoint.trim().to_ascii_lowercase()
}

/// The server whose own game files are mounted in this game process, if it is not `endpoint`.
/// The engine cannot unload them, so joining another server needs a game restart first.
pub fn restart_needed_for<'a>(mounted_from: Option<&'a (String, String)>, endpoint: &str) -> Option<&'a str> {
    mounted_from
        .filter(|(key, _)| *key != server_key(endpoint))
        .map(|(_, name)| name.as_str())
}

/// True when `endpoint` is one of the servers the directory owner verified (`verified`, as the
/// server list names them). Such servers load their files without the question.
pub fn is_verified(endpoint: &str, verified: &[String]) -> bool {
    let key = server_key(&americasm_proto::normalize_server_endpoint(endpoint));
    !key.is_empty()
        && verified
            .iter()
            .any(|v| server_key(&americasm_proto::normalize_server_endpoint(v)) == key)
}

/// Counts the game-engine stream files in a server's resource list (`path -> size`).
pub fn summarize<'a>(files: impl Iterator<Item = (&'a str, u64)>) -> Prompt {
    let mut prompt = Prompt::default();
    for (path, size) in files {
        let base = path.rsplit(['/', '\\']).next().unwrap_or(path);
        if crate::engine_stream::is_engine_stream_file(base) {
            prompt.files += 1;
            prompt.bytes = prompt.bytes.saturating_add(size);
        }
    }
    prompt
}

/// Remembered answers, oldest first.
#[derive(Clone, Debug, Default)]
pub struct ConsentStore {
    path: Option<PathBuf>,
    order: Vec<String>,
    choices: BTreeMap<String, Choice>,
}

impl ConsentStore {
    /// Reads `<data_mp>\stream-consent.txt`; a missing or damaged file means nothing remembered.
    pub fn load(data_mp: &Path) -> Self {
        let path = data_mp.join(CONSENT_FILE);
        let mut store = Self {
            path: Some(path.clone()),
            ..Self::default()
        };
        if let Ok(text) = fs::read_to_string(&path) {
            for line in text.lines() {
                let Some((word, endpoint)) = line.trim().split_once(' ') else {
                    continue;
                };
                let choice = match word {
                    "allow" => Choice::Allow,
                    "skip" => Choice::Skip,
                    _ => continue,
                };
                store.remember(endpoint, choice);
            }
        }
        store
    }

    /// The remembered answer for `endpoint`, if any.
    pub fn get(&self, endpoint: &str) -> Option<Choice> {
        self.choices.get(&server_key(endpoint)).copied()
    }

    fn remember(&mut self, endpoint: &str, choice: Choice) {
        let key = server_key(endpoint);
        if key.is_empty() || key.len() > 300 || key.chars().any(char::is_control) {
            return;
        }
        self.order.retain(|k| k != &key);
        self.order.push(key.clone());
        self.choices.insert(key, choice);
        while self.order.len() > MAX_REMEMBERED {
            let old = self.order.remove(0);
            self.choices.remove(&old);
        }
    }

    /// Remembers `choice` for `endpoint` and writes the file. A failed write only costs the
    /// player being asked again next time.
    pub fn set(&mut self, endpoint: &str, choice: Choice) {
        self.remember(endpoint, choice);
        if let Err(error) = self.save() {
            crate::diag_log::log("stream_consent", &format!("could not save choice: {error}"));
        }
    }

    pub fn forget(&mut self, endpoint: &str) -> std::io::Result<bool> {
        let key = server_key(endpoint);
        let Some(choice) = self.choices.remove(&key) else {
            return Ok(false);
        };
        if let Err(error) = self.save() {
            self.choices.insert(key, choice);
            return Err(error);
        }
        self.order.retain(|entry| entry != &key);
        Ok(true)
    }

    fn save(&self) -> std::io::Result<()> {
        let Some(path) = &self.path else { return Ok(()) };
        let mut text = String::new();
        for key in &self.order {
            let word = match self.choices.get(key) {
                Some(Choice::Allow) => "allow",
                Some(Choice::Skip) => "skip",
                None => continue,
            };
            text.push_str(word);
            text.push(' ');
            text.push_str(key);
            text.push('\n');
        }
        fs::write(crate::sp_isolation::guard_mp_write_path_io(path)?, text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_engine_stream_files_are_counted() {
        let files = [
            ("stream/car.zft", 100u64),
            ("stream/CAR.ZTD", 50),
            ("client/main.lua", 999),
            ("stream/old.yft", 999),
            ("html/logo.png", 5),
        ];
        let p = summarize(files.iter().map(|(n, s)| (*n, *s)));
        assert_eq!(p, Prompt { files: 2, bytes: 150 });
        assert_eq!(summarize(std::iter::empty()), Prompt::default());
    }

    #[test]
    fn answers_are_remembered_per_server_across_restarts() {
        let dir = std::env::temp_dir().join(format!("am-consent-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let mut store = ConsentStore::load(&dir);
        assert_eq!(store.get("203.0.113.5:30120"), None);
        store.set(" 203.0.113.5:30120 ", Choice::Allow);
        store.set("Play.Example.com:30120", Choice::Skip);
        store.set("bad\nline:1", Choice::Allow);

        let again = ConsentStore::load(&dir);
        assert_eq!(again.get("203.0.113.5:30120"), Some(Choice::Allow));
        assert_eq!(again.get("play.example.com:30120"), Some(Choice::Skip));
        assert_eq!(again.get("203.0.113.5:30121"), None);
        assert_eq!(again.get("bad\nline:1"), None);

        // A new answer replaces the old one.
        let mut again = again;
        again.set("203.0.113.5:30120", Choice::Skip);
        assert_eq!(ConsentStore::load(&dir).get("203.0.113.5:30120"), Some(Choice::Skip));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn verified_servers_match_by_address_and_port() {
        let verified = vec!["203.0.113.5:30120".to_owned(), "Play.Example.com:30121".to_owned()];
        assert!(is_verified("203.0.113.5:30120", &verified));
        assert!(is_verified("203.0.113.5", &verified), "the default port is implied");
        assert!(is_verified("play.example.com:30121", &verified));
        assert!(!is_verified("203.0.113.5:30121", &verified));
        assert!(!is_verified("203.0.113.50:30120", &verified));
        assert!(!is_verified("", &verified));
        assert!(!is_verified("203.0.113.5:30120", &[]));
    }

    #[test]
    fn a_damaged_file_means_ask_again() {
        let dir = std::env::temp_dir().join(format!("am-consent-bad-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(CONSENT_FILE), "yes 1.2.3.4:1\nallow\n\u{0}\nallow 5.6.7.8:9\n").unwrap();
        let store = ConsentStore::load(&dir);
        assert_eq!(store.get("1.2.3.4:1"), None);
        assert_eq!(store.get("5.6.7.8:9"), Some(Choice::Allow));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn another_server_needs_a_restart_once_files_are_mounted() {
        let mounted = (server_key("1.2.3.4:30120"), "Server A".to_owned());
        assert_eq!(restart_needed_for(None, "5.6.7.8:30120"), None);
        assert_eq!(restart_needed_for(Some(&mounted), "1.2.3.4:30120"), None);
        assert_eq!(restart_needed_for(Some(&mounted), " 1.2.3.4:30120 "), None);
        assert_eq!(restart_needed_for(Some(&mounted), "5.6.7.8:30120"), Some("Server A"));
    }
}
