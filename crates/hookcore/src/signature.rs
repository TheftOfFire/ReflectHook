//! Wildcard byte-pattern matching — the primitive `staticssl.rs` builds on
//! to locate a function with no exported name by its compiled bytes
//! instead. Deliberately minimal: parse a hex-with-`??`-wildcards string
//! into a pattern, and scan a byte slice for it.

pub struct Pattern {
    /// `None` = wildcard (matches any byte), `Some(b)` = must equal `b`.
    bytes: Vec<Option<u8>>,
}

impl Pattern {
    /// Parses a whitespace-separated string of two-hex-digit bytes or
    /// `??` wildcards, e.g. `"48 83 EC 38 ?? ?? ?? ?? 48 31 E0"`.
    pub fn parse(spec: &str) -> Pattern {
        let bytes = spec
            .split_whitespace()
            .map(|tok| if tok == "??" { None } else { u8::from_str_radix(tok, 16).ok() })
            .collect();
        Pattern { bytes }
    }

    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    fn matches_at(&self, haystack: &[u8], pos: usize) -> bool {
        if pos + self.bytes.len() > haystack.len() {
            return false;
        }
        for (i, expected) in self.bytes.iter().enumerate() {
            if let Some(b) = expected {
                if haystack[pos + i] != *b {
                    return false;
                }
            }
        }
        true
    }

    /// Every offset in `haystack` where this pattern matches. A plain
    /// O(n*m) scan — the haystacks here are single PE sections (hundreds
    /// of KB to a few MB), not whole-process memory, so this stays fast
    /// enough without needing a multi-pattern search algorithm.
    pub fn scan(&self, haystack: &[u8]) -> Vec<usize> {
        if self.bytes.is_empty() || haystack.len() < self.bytes.len() {
            return Vec::new();
        }
        let mut hits = Vec::new();
        for pos in 0..=(haystack.len() - self.bytes.len()) {
            if self.matches_at(haystack, pos) {
                hits.push(pos);
            }
        }
        hits
    }
}
