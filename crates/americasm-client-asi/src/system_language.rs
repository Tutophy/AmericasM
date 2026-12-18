//! Reads the Windows user's locale for client `GetPlayerLanguage()`.

/// The user's locale name from Windows (`pl-PL`, `pt-BR`), with any sort-order suffix
/// (`de-DE_phoneb`) dropped, or `None` where it cannot be read. Scripts get `en-US` then.
#[cfg(windows)]
pub fn read() -> Option<String> {
    use windows_sys::Win32::Globalization::GetUserDefaultLocaleName;
    // LOCALE_NAME_MAX_LENGTH, terminator included.
    let mut buf = [0u16; 85];
    // SAFETY: the buffer is writable and its length in UTF-16 units is passed with it.
    let len = unsafe { GetUserDefaultLocaleName(buf.as_mut_ptr(), buf.len() as i32) };
    let len = usize::try_from(len).ok()?.checked_sub(1)?;
    let name = String::from_utf16(buf.get(..len)?).ok()?;
    strip_sort_suffix(&name)
}

#[cfg(not(windows))]
pub fn read() -> Option<String> {
    None
}

/// `de-DE_phoneb` -> `de-DE`. Windows marks an alternate sort order with `_`, never a region.
#[cfg_attr(not(windows), allow(dead_code))]
fn strip_sort_suffix(name: &str) -> Option<String> {
    let base = name.split('_').next().unwrap_or_default();
    (!base.is_empty()).then(|| base.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sort_order_suffix_is_dropped() {
        assert_eq!(strip_sort_suffix("de-DE_phoneb").as_deref(), Some("de-DE"));
        assert_eq!(strip_sort_suffix("pl-PL").as_deref(), Some("pl-PL"));
        assert_eq!(strip_sort_suffix(""), None);
        assert_eq!(strip_sort_suffix("_x"), None);
    }

    #[cfg(windows)]
    #[test]
    fn the_system_locale_reads_as_a_language_tag() {
        let tag = read().expect("Windows always has a user locale");
        assert!(
            americasm_script_lua::language_tag::normalize_language_tag(&tag).is_some(),
            "{tag:?}"
        );
    }
}
