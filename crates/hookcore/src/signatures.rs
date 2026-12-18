//! Loader for the build-specific signature tables in `signatures/*.json`
//! (repo root), embedded into the DLL at build time with `include_str!`.
//!
//! These used to be hand-edited Rust `const` tables. They're data now so
//! the unattended signature pipeline can add an entry by appending to a
//! JSON file -- a mechanical, validated edit -- instead of rewriting Rust
//! source. Each module declares its own entry struct and loads its file
//! through [`load`]; the formats below are the shared building blocks.
//!
//! Safety rule: a signature file is parsed inside whatever process the
//! DLL was injected into, so a bad file must never panic there. [`load`]
//! therefore returns an *empty* table on any error (and reports a
//! diagnostic), which only means "no known builds" for that stack. The
//! build-time guarantee is the `every_signature_file_parses` test: a file
//! that doesn't parse fails CI, so no release ships with one.

use serde::de::DeserializeOwned;

/// Parses one embedded signature file. Never panics.
pub fn load<T: DeserializeOwned>(name: &str, json: &str) -> Vec<T> {
    match serde_json::from_str::<Vec<T>>(json) {
        Ok(entries) => entries,
        Err(e) => {
            crate::hooks::report_diagnostic(format!("signature file {name}.json is invalid, ignoring it: {e}"));
            Vec::new()
        }
    }
}

/// True if `spec` is a valid byte pattern: whitespace-separated tokens,
/// each exactly two hex digits or `??`, with at least one real byte.
/// `signature::Pattern::parse` is deliberately lenient (an unparsable
/// token silently becomes a wildcard), so this is what tests and the CI
/// validator use to reject a corrupted entry instead of shipping a
/// pattern that matches too loosely.
#[cfg(test)]
pub fn is_valid_pattern(spec: &str) -> bool {
    let tokens: Vec<&str> = spec.split_whitespace().collect();
    !tokens.is_empty()
        && tokens.iter().all(|t| *t == "??" || (t.len() == 2 && t.bytes().all(|b| b.is_ascii_hexdigit())))
        && tokens.iter().any(|t| *t != "??")
}

fn parse_number(s: &str) -> Result<usize, String> {
    let s = s.trim().replace('_', "");
    let parsed = match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        Some(hex) => usize::from_str_radix(hex, 16),
        None => s.parse::<usize>(),
    };
    parsed.map_err(|e| format!("not a number: {s:?} ({e})"))
}

/// A number written as a string, `"0x39f8f0"` (or plain decimal). JSON has
/// no hex literals, and RVAs are always read as hex.
pub mod hex_usize {
    use serde::{Deserialize, Deserializer};
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<usize, D::Error> {
        let s = String::deserialize(d)?;
        super::parse_number(&s).map_err(serde::de::Error::custom)
    }
}

/// Optional counterpart of [`hex_usize`]: absent or `null` is `None`.
pub mod hex_usize_opt {
    use serde::{Deserialize, Deserializer};
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<usize>, D::Error> {
        match Option::<String>::deserialize(d)? {
            None => Ok(None),
            Some(s) => super::parse_number(&s).map(Some).map_err(serde::de::Error::custom),
        }
    }
}

/// Bytes written as space-separated hex, `"57 56 53 48"`.
pub mod hex_bytes {
    use serde::{Deserialize, Deserializer};
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(d)?;
        s.split_whitespace()
            .map(|b| u8::from_str_radix(b, 16).map_err(|e| serde::de::Error::custom(format!("bad hex byte {b:?}: {e}"))))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use serde::Deserialize;

    #[derive(Deserialize, Debug, PartialEq)]
    struct Entry {
        label: String,
        #[serde(with = "super::hex_usize")]
        rva: usize,
        #[serde(default, with = "super::hex_usize_opt")]
        maybe: Option<usize>,
        #[serde(with = "super::hex_bytes")]
        prefix: Vec<u8>,
    }

    #[test]
    fn parses_hex_decimal_optional_and_bytes() {
        let json = r#"[{"label":"a","rva":"0x1F","maybe":"16","prefix":"57 56 0A"},
                        {"label":"b","rva":"255","prefix":""}]"#;
        let v: Vec<Entry> = super::load("t", json);
        assert_eq!(v[0], Entry { label: "a".into(), rva: 31, maybe: Some(16), prefix: vec![0x57, 0x56, 0x0A] });
        assert_eq!(v[1].maybe, None);
        assert_eq!(v[1].rva, 255);
    }

    #[test]
    fn bad_file_yields_an_empty_table_not_a_panic() {
        let v: Vec<Entry> = super::load("t", r#"[{"label":"a","rva":"zz"}]"#);
        assert!(v.is_empty());
        let v: Vec<Entry> = super::load("t", "not json");
        assert!(v.is_empty());
    }
}
