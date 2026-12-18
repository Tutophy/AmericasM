//! The player's language for client `GetPlayerLanguage()`: a BCP 47 tag such as `pl-PL`.

/// What `GetPlayerLanguage()` returns when the host could not read the player's language.
pub const DEFAULT_PLAYER_LANGUAGE: &str = "en-US";

/// Longest tag kept. Longer input is refused, not cut, so a tag never changes meaning.
const MAX_TAG_LEN: usize = 35;

/// Normalizes a language tag to BCP 47 casing (`pt_br` -> `pt-BR`, `zh-hant-tw` -> `zh-Hant-TW`):
/// the language lower case, a four-letter script in title case, a region upper case and any other
/// subtag lower case. `_` separates subtags like `-`. Returns `None` for anything that is not a
/// tag: empty, too long, a subtag that is not 1 to 8 letters or digits, or a language that is not
/// 2 or 3 letters (`und`, the "undetermined" language, counts as not a tag).
pub fn normalize_language_tag(raw: &str) -> Option<String> {
    let raw = raw.trim();
    if raw.is_empty() || raw.len() > MAX_TAG_LEN {
        return None;
    }
    let mut out = String::with_capacity(raw.len());
    for (idx, sub) in raw.split(['-', '_']).enumerate() {
        if sub.is_empty() || sub.len() > 8 || !sub.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return None;
        }
        let alpha = sub.bytes().all(|b| b.is_ascii_alphabetic());
        if idx == 0 {
            if !alpha || !(2..=3).contains(&sub.len()) || sub.eq_ignore_ascii_case("und") {
                return None;
            }
            out.push_str(&sub.to_ascii_lowercase());
            continue;
        }
        out.push('-');
        let digits = sub.bytes().all(|b| b.is_ascii_digit());
        if (alpha && sub.len() == 2) || (digits && sub.len() == 3) {
            out.push_str(&sub.to_ascii_uppercase());
        } else if alpha && sub.len() == 4 {
            let lower = sub.to_ascii_lowercase();
            out.push_str(&lower[..1].to_ascii_uppercase());
            out.push_str(&lower[1..]);
        } else {
            out.push_str(&sub.to_ascii_lowercase());
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_locale_names_keep_their_form() {
        for tag in ["pl-PL", "pt-BR", "en-US", "en-GB", "de-DE", "sr-Latn-RS", "es-419"] {
            assert_eq!(normalize_language_tag(tag).as_deref(), Some(tag));
        }
    }

    #[test]
    fn casing_and_separators_are_normalized() {
        assert_eq!(normalize_language_tag("pt_br").as_deref(), Some("pt-BR"));
        assert_eq!(normalize_language_tag("PL-pl").as_deref(), Some("pl-PL"));
        assert_eq!(normalize_language_tag("zh-hant-tw").as_deref(), Some("zh-Hant-TW"));
        assert_eq!(normalize_language_tag(" fr ").as_deref(), Some("fr"));
        assert_eq!(normalize_language_tag("FIL-ph").as_deref(), Some("fil-PH"));
    }

    #[test]
    fn non_tags_are_refused() {
        for bad in [
            "",
            "   ",
            "p",
            "polish",
            "1a-PL",
            "pl--PL",
            "pl-",
            "-PL",
            "pl PL",
            "pl-PL,en-US",
            "und",
            "pl-toolongsubtag",
            "ąę-PL",
            "a-b-c-d-e-f-g-h-i-j-k-l-m-n-o-p-q-r-s-t",
        ] {
            assert_eq!(normalize_language_tag(bad), None, "{bad:?}");
        }
    }
}
