//! A server's language on the server list: its flag, its name and the language filter.
//!
//! A server sets one BCP 47 tag (`sets locale "pt-BR"`); the directory sends it normalized, or
//! none for an international server.

/// The language filter on the Servers page.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum LanguageFilter {
    #[default]
    All,
    English,
    Portuguese,
    Spanish,
    French,
    German,
    Polish,
    /// A language that has no pill of its own.
    Other,
    /// No language set.
    International,
}

/// The language pills: full label, short label for narrow windows, filter.
pub const LANGUAGE_FILTERS: [(&str, &str, LanguageFilter); 9] = [
    ("All languages", "All", LanguageFilter::All),
    ("English", "EN", LanguageFilter::English),
    ("Portuguese", "PT", LanguageFilter::Portuguese),
    ("Spanish", "ES", LanguageFilter::Spanish),
    ("French", "FR", LanguageFilter::French),
    ("German", "DE", LanguageFilter::German),
    ("Polish", "PL", LanguageFilter::Polish),
    ("Other languages", "Other", LanguageFilter::Other),
    ("International", "Intl", LanguageFilter::International),
];

/// Primary languages with a pill of their own.
const PILL_LANGUAGES: [&str; 6] = ["en", "pt", "es", "fr", "de", "pl"];

impl LanguageFilter {
    /// Whether a server with `locale` (`None`: international) passes, by its primary language.
    pub fn matches(self, locale: Option<&str>) -> bool {
        let Some(primary) = locale.map(primary_language) else {
            return matches!(self, Self::All | Self::International);
        };
        match self {
            Self::All => true,
            Self::English => primary == "en",
            Self::Portuguese => primary == "pt",
            Self::Spanish => primary == "es",
            Self::French => primary == "fr",
            Self::German => primary == "de",
            Self::Polish => primary == "pl",
            Self::Other => !PILL_LANGUAGES.contains(&primary.as_str()),
            Self::International => false,
        }
    }
}

/// The primary language subtag, lower case (`pt-BR` -> `pt`).
pub fn primary_language(tag: &str) -> String {
    tag.split(['-', '_'])
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase()
}

/// Each language's country when the tag names none, and its English name.
const LANGUAGES: [(&str, &str, &str); 38] = [
    ("en", "GB", "English"),
    ("pt", "PT", "Portuguese"),
    ("es", "ES", "Spanish"),
    ("fr", "FR", "French"),
    ("de", "DE", "German"),
    ("pl", "PL", "Polish"),
    ("it", "IT", "Italian"),
    ("nl", "NL", "Dutch"),
    ("ru", "RU", "Russian"),
    ("uk", "UA", "Ukrainian"),
    ("tr", "TR", "Turkish"),
    ("cs", "CZ", "Czech"),
    ("sk", "SK", "Slovak"),
    ("hu", "HU", "Hungarian"),
    ("ro", "RO", "Romanian"),
    ("bg", "BG", "Bulgarian"),
    ("el", "GR", "Greek"),
    ("sv", "SE", "Swedish"),
    ("da", "DK", "Danish"),
    ("nb", "NO", "Norwegian"),
    ("no", "NO", "Norwegian"),
    ("fi", "FI", "Finnish"),
    ("et", "EE", "Estonian"),
    ("lv", "LV", "Latvian"),
    ("lt", "LT", "Lithuanian"),
    ("sl", "SI", "Slovenian"),
    ("hr", "HR", "Croatian"),
    ("sr", "RS", "Serbian"),
    ("he", "IL", "Hebrew"),
    ("ar", "SA", "Arabic"),
    ("fa", "IR", "Persian"),
    ("hi", "IN", "Hindi"),
    ("ja", "JP", "Japanese"),
    ("ko", "KR", "Korean"),
    ("zh", "CN", "Chinese"),
    ("th", "TH", "Thai"),
    ("vi", "VN", "Vietnamese"),
    ("id", "ID", "Indonesian"),
];

/// Languages with a name but no country of their own in [`LANGUAGES`].
const MORE_LANGUAGES: [(&str, &str, &str); 2] = [("ms", "MY", "Malay"), ("fil", "PH", "Filipino")];

fn language_row(primary: &str) -> Option<&'static (&'static str, &'static str, &'static str)> {
    LANGUAGES
        .iter()
        .chain(MORE_LANGUAGES.iter())
        .find(|(code, _, _)| *code == primary)
}

/// The English name of the tag's language (`pt-BR` -> `Portuguese`), or `None` when unknown.
pub fn language_name(tag: &str) -> Option<&'static str> {
    language_row(&primary_language(tag)).map(|row| row.2)
}

/// The country whose flag stands for `tag`: its region subtag (`pt-BR` -> `BR`), else the
/// language's usual country (`pt` -> `PT`). `None` when there is neither: a globe is shown.
pub fn flag_country(tag: &str) -> Option<String> {
    let region = tag
        .split(['-', '_'])
        .skip(1)
        .find(|s| s.len() == 2 && s.bytes().all(|b| b.is_ascii_alphabetic()));
    if let Some(region) = region {
        return Some(region.to_ascii_uppercase());
    }
    language_row(&primary_language(tag)).map(|row| row.1.to_owned())
}

/// A country's flag as the two regional indicator letters fonts draw it from (`PL` -> 🇵🇱).
pub fn flag_emoji(country: &str) -> String {
    country
        .bytes()
        .filter(u8::is_ascii_alphabetic)
        .filter_map(|b| char::from_u32(0x1F1E6 + u32::from(b.to_ascii_uppercase() - b'A')))
        .collect()
}

/// The globe drawn for an international server, or a language without a country.
pub const GLOBE: &str = "\u{1F310}";

/// What the server list shows for a server's language: the flag (or globe), the label and the
/// tooltip. `None` is an international server.
pub fn language_chip(locale: Option<&str>) -> (String, String, String) {
    let Some(tag) = locale else {
        return (
            GLOBE.to_owned(),
            "International".to_owned(),
            "No set language".to_owned(),
        );
    };
    let symbol = flag_country(tag).map_or_else(|| GLOBE.to_owned(), |c| flag_emoji(&c));
    let name = language_name(tag).map_or_else(|| tag.to_owned(), str::to_owned);
    (symbol, tag.to_ascii_uppercase(), name)
}

/// English country names by ISO 3166 code, `|`-separated.
const COUNTRIES: &str = "AD Andorra|AE United Arab Emirates|AF Afghanistan|AG Antigua and Barbuda|AL Albania|AM Armenia|AO Angola|AR Argentina|AT Austria|AU Australia|AZ Azerbaijan|BA Bosnia and Herzegovina|BB Barbados|BD Bangladesh|BE Belgium|BF Burkina Faso|BG Bulgaria|BH Bahrain|BI Burundi|BJ Benin|BN Brunei|BO Bolivia|BR Brazil|BS Bahamas|BT Bhutan|BW Botswana|BY Belarus|BZ Belize|CA Canada|CD DR Congo|CF Central African Republic|CG Congo|CH Switzerland|CI Côte d'Ivoire|CL Chile|CM Cameroon|CN China|CO Colombia|CR Costa Rica|CU Cuba|CV Cape Verde|CY Cyprus|CZ Czechia|DE Germany|DJ Djibouti|DK Denmark|DM Dominica|DO Dominican Republic|DZ Algeria|EC Ecuador|EE Estonia|EG Egypt|ER Eritrea|ES Spain|ET Ethiopia|FI Finland|FJ Fiji|FR France|GA Gabon|GB United Kingdom|GD Grenada|GE Georgia|GH Ghana|GM Gambia|GN Guinea|GQ Equatorial Guinea|GR Greece|GT Guatemala|GW Guinea-Bissau|GY Guyana|HK Hong Kong|HN Honduras|HR Croatia|HT Haiti|HU Hungary|ID Indonesia|IE Ireland|IL Israel|IN India|IQ Iraq|IR Iran|IS Iceland|IT Italy|JM Jamaica|JO Jordan|JP Japan|KE Kenya|KG Kyrgyzstan|KH Cambodia|KR South Korea|KW Kuwait|KZ Kazakhstan|LA Laos|LB Lebanon|LI Liechtenstein|LK Sri Lanka|LR Liberia|LS Lesotho|LT Lithuania|LU Luxembourg|LV Latvia|LY Libya|MA Morocco|MC Monaco|MD Moldova|ME Montenegro|MG Madagascar|MK North Macedonia|ML Mali|MM Myanmar|MN Mongolia|MO Macao|MR Mauritania|MT Malta|MU Mauritius|MV Maldives|MW Malawi|MX Mexico|MY Malaysia|MZ Mozambique|NA Namibia|NE Niger|NG Nigeria|NI Nicaragua|NL Netherlands|NO Norway|NP Nepal|NZ New Zealand|OM Oman|PA Panama|PE Peru|PG Papua New Guinea|PH Philippines|PK Pakistan|PL Poland|PR Puerto Rico|PS Palestine|PT Portugal|PY Paraguay|QA Qatar|RO Romania|RS Serbia|RU Russia|RW Rwanda|SA Saudi Arabia|SC Seychelles|SD Sudan|SE Sweden|SG Singapore|SI Slovenia|SK Slovakia|SL Sierra Leone|SM San Marino|SN Senegal|SO Somalia|SR Suriname|SS South Sudan|SV El Salvador|SY Syria|SZ Eswatini|TD Chad|TG Togo|TH Thailand|TJ Tajikistan|TL Timor-Leste|TM Turkmenistan|TN Tunisia|TR Türkiye|TT Trinidad and Tobago|TW Taiwan|TZ Tanzania|UA Ukraine|UG Uganda|US United States|UY Uruguay|UZ Uzbekistan|VA Vatican City|VE Venezuela|VN Vietnam|XK Kosovo|YE Yemen|ZA South Africa|ZM Zambia|ZW Zimbabwe";

/// The English name of a two-letter country code (`PL` -> `Poland`), or `None` when unknown.
pub fn country_name(code: &str) -> Option<&'static str> {
    let code = code.to_ascii_uppercase();
    COUNTRIES
        .split('|')
        .find_map(|row| row.strip_prefix(code.as_str())?.strip_prefix(' '))
}

/// The flag and country after the peak on the server page (`🇧🇷 Brazil`). A server without a
/// language, or a language without a country, gets the globe and `International` or its name.
pub fn language_country(locale: Option<&str>) -> String {
    let Some(tag) = locale else {
        return format!("{GLOBE}  International");
    };
    match flag_country(tag) {
        Some(code) => {
            let name = country_name(&code).map_or_else(|| code.clone(), str::to_owned);
            format!("{}  {name}", flag_emoji(&code))
        }
        None => format!("{GLOBE}  {}", language_name(tag).unwrap_or(tag)),
    }
}

/// The detail page's Language row.
pub fn language_detail(locale: Option<&str>) -> String {
    match locale {
        None => "Not set (international)".to_owned(),
        Some(tag) => match language_name(tag) {
            Some(name) => format!("{name} ({tag})"),
            None => tag.to_owned(),
        },
    }
}

/// Whether a search text finds a server by its language: its name (`portuguese`) or its tag.
pub fn search_matches_language(locale: Option<&str>, query_lower: &str) -> bool {
    if query_lower.is_empty() {
        return false;
    }
    match locale {
        None => "international".contains(query_lower),
        Some(tag) => {
            tag.to_ascii_lowercase() == query_lower
                || language_name(tag)
                    .is_some_and(|name| name.to_ascii_lowercase().contains(query_lower))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_come_from_the_region_or_the_language() {
        assert_eq!(flag_country("pt-BR").as_deref(), Some("BR"));
        assert_eq!(flag_country("pt").as_deref(), Some("PT"));
        assert_eq!(flag_country("en").as_deref(), Some("GB"));
        assert_eq!(flag_country("zh-Hant-TW").as_deref(), Some("TW"));
        assert_eq!(flag_country("es-419").as_deref(), Some("ES"));
        assert_eq!(flag_country("nb").as_deref(), Some("NO"));
        assert_eq!(flag_country("fil").as_deref(), Some("PH"));
        assert_eq!(flag_country("eo"), None, "no country: a globe");
        assert_eq!(flag_emoji("PL"), "\u{1F1F5}\u{1F1F1}");
    }

    #[test]
    fn the_chip_shows_the_flag_and_tag_or_international() {
        let (flag, label, tip) = language_chip(Some("pt-BR"));
        assert_eq!(flag, "\u{1F1E7}\u{1F1F7}");
        assert_eq!(label, "PT-BR");
        assert_eq!(tip, "Portuguese");
        assert_eq!(language_chip(Some("eo")).0, GLOBE);
        assert_eq!(language_chip(None).1, "International");
        assert_eq!(language_detail(None), "Not set (international)");
        assert_eq!(language_detail(Some("pl-PL")), "Polish (pl-PL)");
    }

    #[test]
    fn the_filter_matches_the_primary_language() {
        use LanguageFilter::*;
        assert!(Portuguese.matches(Some("pt-BR")) && Portuguese.matches(Some("pt-PT")));
        assert!(!English.matches(Some("pt-BR")));
        assert!(Other.matches(Some("it-IT")) && !Other.matches(Some("pl-PL")));
        assert!(
            !Other.matches(None),
            "international is not another language"
        );
        assert!(International.matches(None) && !International.matches(Some("en")));
        assert!(All.matches(None) && All.matches(Some("ja")));
    }

    #[test]
    fn the_server_page_names_the_flag_country() {
        assert_eq!(country_name("pl"), Some("Poland"));
        assert_eq!(country_name("P"), None);
        assert_eq!(
            language_country(Some("pt-BR")),
            "\u{1F1E7}\u{1F1F7}  Brazil"
        );
        assert_eq!(language_country(Some("pt")), "\u{1F1F5}\u{1F1F9}  Portugal");
        assert_eq!(
            language_country(Some("pl-PL")),
            "\u{1F1F5}\u{1F1F1}  Poland"
        );
        assert_eq!(language_country(None), format!("{GLOBE}  International"));
        assert_eq!(language_country(Some("eo")), format!("{GLOBE}  eo"));
    }

    #[test]
    fn search_finds_the_language_name() {
        assert!(search_matches_language(Some("pt-BR"), "portug"));
        assert!(search_matches_language(Some("pt-BR"), "pt-br"));
        assert!(
            !search_matches_language(Some("pt-BR"), "pt"),
            "too short to mean the tag"
        );
        assert!(search_matches_language(None, "internat"));
        assert!(!search_matches_language(Some("en"), ""));
    }
}
