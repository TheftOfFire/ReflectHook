//! `Content-Length` auto-correction for HTTP/1.1 messages captured as
//! raw bytes. HTTP/2 chunks get the equivalent treatment already (see
//! `http2::content_length_corrections`), operating on structurally
//! parsed frames — HTTP/1.1 has no such structural parse in this
//! project, since intercepted chunks are edited as raw bytes in a hex
//! editor, so this works directly on those bytes instead: find the
//! header block, read any already-declared `Content-Length`, and if it
//! no longer matches the real body length (a grown/shrunk edit),
//! rewrite just that header's value in place, leaving every other byte
//! untouched.
//!
//! Deliberately conservative: only touches bytes that look like a real
//! HTTP/1.1 request or response (a recognizable request/status line
//! ending in ` HTTP/1.0`/` HTTP/1.1`, or starting with `HTTP/1.0 `/
//! `HTTP/1.1 `) — anything else (an SMTP line, a raw binary protocol) is
//! left completely untouched. Works identically on a request or a
//! response; nothing here is direction-specific. Chunked transfer-
//! encoding is deliberately NOT handled — rewriting a chunk-size hex
//! prefix needs knowing which chunk boundary an edit fell in relative to
//! the whole body, which this single-chunk, no-protocol-state view
//! can't determine; a `Transfer-Encoding: chunked` message has no
//! `Content-Length` header to find in the first place, so it's left
//! alone the same way a bodyless request is.

fn looks_like_http11(bytes: &[u8]) -> bool {
    let line_end = bytes.iter().position(|&b| b == b'\n').unwrap_or(bytes.len());
    let line = &bytes[..line_end];
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    line.starts_with(b"HTTP/1.0 ") || line.starts_with(b"HTTP/1.1 ") || line.ends_with(b" HTTP/1.0") || line.ends_with(b" HTTP/1.1")
}

fn find_header_end(bytes: &[u8]) -> Option<usize> {
    bytes.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

/// Finds the byte range of just the digits in `Content-Length: <here>`,
/// within the header block `bytes[..header_end]`. Skips the start line.
fn find_content_length_value_range(bytes: &[u8], header_end: usize) -> Option<(usize, usize)> {
    let first_nl = bytes[..header_end].iter().position(|&b| b == b'\n')? + 1;
    let mut pos = first_nl;
    while pos < header_end {
        let line_end = bytes[pos..header_end].iter().position(|&b| b == b'\n')? + pos + 1;
        let line = &bytes[pos..line_end];
        let trimmed = line.strip_suffix(b"\r\n").or_else(|| line.strip_suffix(b"\n")).unwrap_or(line);
        if let Some(colon) = trimmed.iter().position(|&b| b == b':') {
            if trimmed[..colon].eq_ignore_ascii_case(b"content-length") {
                let mut val_start = pos + colon + 1;
                while val_start < line_end && matches!(bytes[val_start], b' ' | b'\t') {
                    val_start += 1;
                }
                let mut val_end = val_start;
                while val_end < line_end && bytes[val_end].is_ascii_digit() {
                    val_end += 1;
                }
                return Some((val_start, val_end));
            }
        }
        pos = line_end;
    }
    None
}

/// Returns the possibly-corrected bytes, plus `Some((old, new))` iff a
/// correction was actually made (for a Diagnostics-panel note, mirroring
/// `http2::content_length_corrections`'s callers) — `None` either means
/// nothing needed fixing, or this chunk isn't a `Content-Length`-framed
/// HTTP/1.1 message at all (not HTTP/1.1, no header block, no
/// `Content-Length` header present).
pub fn fix_content_length(bytes: &[u8]) -> (Vec<u8>, Option<(String, String)>) {
    if !looks_like_http11(bytes) {
        return (bytes.to_vec(), None);
    }
    let Some(header_end) = find_header_end(bytes) else {
        return (bytes.to_vec(), None);
    };
    let Some((val_start, val_end)) = find_content_length_value_range(bytes, header_end) else {
        return (bytes.to_vec(), None);
    };
    let declared = std::str::from_utf8(&bytes[val_start..val_end]).unwrap_or("");
    let actual = (bytes.len() - header_end).to_string();
    if declared == actual {
        return (bytes.to_vec(), None);
    }
    let mut out = Vec::with_capacity(bytes.len() - (val_end - val_start) + actual.len());
    out.extend_from_slice(&bytes[..val_start]);
    out.extend_from_slice(actual.as_bytes());
    out.extend_from_slice(&bytes[val_end..]);
    let old = declared.to_string();
    (out, Some((old, actual)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resp(content_length: &str, body: &[u8]) -> Vec<u8> {
        let mut out = format!("HTTP/1.1 200 OK\r\nContent-Length: {content_length}\r\nConnection: close\r\n\r\n").into_bytes();
        out.extend_from_slice(body);
        out
    }

    #[test]
    fn corrects_a_grown_response_body() {
        let bytes = resp("5", b"123456789");
        let (fixed, correction) = fix_content_length(&bytes);
        assert_eq!(correction, Some(("5".to_string(), "9".to_string())));
        assert!(fixed.ends_with(b"Content-Length: 9\r\nConnection: close\r\n\r\n123456789"));
    }

    #[test]
    fn corrects_a_shrunk_response_body() {
        let bytes = resp("9", b"123");
        let (fixed, correction) = fix_content_length(&bytes);
        assert_eq!(correction, Some(("9".to_string(), "3".to_string())));
        assert!(fixed.ends_with(b"Content-Length: 3\r\nConnection: close\r\n\r\n123"));
    }

    #[test]
    fn leaves_an_already_correct_length_untouched() {
        let bytes = resp("3", b"123");
        let (fixed, correction) = fix_content_length(&bytes);
        assert_eq!(correction, None);
        assert_eq!(fixed, bytes);
    }

    #[test]
    fn works_on_a_request_too() {
        let bytes = b"POST /x HTTP/1.1\r\nHost: h\r\nContent-Length: 2\r\n\r\nhello".to_vec();
        let (fixed, correction) = fix_content_length(&bytes);
        assert_eq!(correction, Some(("2".to_string(), "5".to_string())));
        assert!(fixed.ends_with(b"Content-Length: 5\r\n\r\nhello"));
    }

    #[test]
    fn ignores_non_http_bytes() {
        let bytes = b"EHLO reflecthook-test.local\r\n".to_vec();
        let (fixed, correction) = fix_content_length(&bytes);
        assert_eq!(correction, None);
        assert_eq!(fixed, bytes);
    }

    #[test]
    fn ignores_a_message_with_no_content_length_header() {
        let bytes = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n".to_vec();
        let (fixed, correction) = fix_content_length(&bytes);
        assert_eq!(correction, None);
        assert_eq!(fixed, bytes);
    }

    #[test]
    fn ignores_a_bodyless_request_with_no_content_length() {
        let bytes = b"GET / HTTP/1.1\r\nHost: h\r\n\r\n".to_vec();
        let (fixed, correction) = fix_content_length(&bytes);
        assert_eq!(correction, None);
        assert_eq!(fixed, bytes);
    }
}
