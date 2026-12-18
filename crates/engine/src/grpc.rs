//! Schema-less gRPC message decoding for the Connections tab's HTTP/2
//! DATA-frame display — detects gRPC streams via `content-type`,
//! reassembles gRPC's own 5-byte message-length framing across DATA
//! frames (a gRPC message routinely spans multiple DATA frames, and
//! multiple messages routinely pack into one — both confirmed live
//! 2026-11-23 against a real `google.golang.org/grpc` server), and
//! renders each complete message's protobuf bytes as a best-effort
//! field tree. Display only, for now — see `http2.rs`'s module doc for
//! why editable re-encoding is a much harder, separate problem (same
//! reasoning as HPACK's stateful dynamic table).
//!
//! The field-tree decode needs no `.proto`/schema at all: protobuf's
//! wire format is self-describing enough (a `(field_number, wire_type)`
//! tag precedes every value) for the same schema-less walk
//! `protoc --decode_raw` and Wireshark's generic protobuf dissector
//! both already use — field *names* and the exact int/float type stay
//! genuinely ambiguous without a real schema, so this shows raw
//! numeric values and, for length-delimited fields, tries (in order) a
//! nested message, then UTF-8 text, then raw bytes — never guessing
//! confidently wrong, same rule `http2.rs`'s HPACK-decode-failure
//! handling already follows.

/// `content-type` header value, as decoded (not necessarily lowercased
/// by the peer) — gRPC's own spec defines the bare `application/grpc`
/// plus suffixed variants (`application/grpc+proto`, `+json`, etc.) for
/// the serialization format; all of them use the exact same message
/// framing this module reassembles.
pub fn is_grpc_content_type(value: &[u8]) -> bool {
    value.len() >= b"application/grpc".len() && value[..b"application/grpc".len()].eq_ignore_ascii_case(b"application/grpc")
}

/// Per-stream leftover bytes that don't yet form one complete gRPC
/// message: 1-byte compressed-flag + 4-byte big-endian length + that
/// many payload bytes. `feed` can return zero, one, or several complete
/// messages for a single DATA frame's bytes.
#[derive(Default, Clone)]
pub struct Reassembly {
    leftover: Vec<u8>,
}

impl Reassembly {
    pub fn feed(&mut self, data: &[u8]) -> Vec<Vec<u8>> {
        self.leftover.extend_from_slice(data);
        let mut messages = Vec::new();
        loop {
            if self.leftover.len() < 5 {
                break;
            }
            let len = u32::from_be_bytes([self.leftover[1], self.leftover[2], self.leftover[3], self.leftover[4]]) as usize;
            let total = 5 + len;
            if self.leftover.len() < total {
                break;
            }
            messages.push(self.leftover[5..total].to_vec());
            self.leftover.drain(..total);
        }
        messages
    }
}

/// Renders one complete gRPC message's protobuf bytes as an indented,
/// human-readable field tree, or `None` if the bytes don't parse as
/// valid protobuf at all (malformed tag, truncated length, an
/// unsupported wire type) — the caller falls back to the existing raw
/// hex/text preview for that one message in that case.
pub fn decode_message(bytes: &[u8]) -> Option<String> {
    let mut out = String::new();
    if decode_fields(bytes, 1, &mut out) {
        Some(out)
    } else {
        None
    }
}

fn decode_fields(bytes: &[u8], indent: usize, out: &mut String) -> bool {
    let mut pos = 0;
    while pos < bytes.len() {
        let Some((tag, n)) = read_varint(&bytes[pos..]) else {
            return false;
        };
        pos += n;
        let field_number = tag >> 3;
        let wire_type = tag & 0x7;
        if field_number == 0 {
            return false;
        }
        let pad = "  ".repeat(indent);
        match wire_type {
            0 => {
                let Some((value, n)) = read_varint(&bytes[pos..]) else {
                    return false;
                };
                pos += n;
                out.push_str(&format!("{pad}field {field_number} (varint): {value}\n"));
            }
            1 => {
                if pos + 8 > bytes.len() {
                    return false;
                }
                let raw: [u8; 8] = bytes[pos..pos + 8].try_into().expect("checked length above");
                out.push_str(&format!(
                    "{pad}field {field_number} (64-bit): {} / {}\n",
                    u64::from_le_bytes(raw),
                    f64::from_le_bytes(raw)
                ));
                pos += 8;
            }
            2 => {
                let Some((len, n)) = read_varint(&bytes[pos..]) else {
                    return false;
                };
                pos += n;
                let len = len as usize;
                if pos + len > bytes.len() {
                    return false;
                }
                let segment = &bytes[pos..pos + len];
                pos += len;
                describe_length_delimited(field_number, segment, indent, &pad, out);
            }
            5 => {
                if pos + 4 > bytes.len() {
                    return false;
                }
                let raw: [u8; 4] = bytes[pos..pos + 4].try_into().expect("checked length above");
                out.push_str(&format!(
                    "{pad}field {field_number} (32-bit): {} / {}\n",
                    u32::from_le_bytes(raw),
                    f32::from_le_bytes(raw)
                ));
                pos += 4;
            }
            // 3/4 (deprecated "group" start/end) or anything else: not a
            // real protobuf wire type this project will see from a
            // modern proto3 service — abort the structured decode for
            // this message rather than guess.
            _ => return false,
        }
    }
    true
}

/// A length-delimited (wire type 2) field is the genuinely ambiguous
/// case without a schema — could be a nested message, a string, or raw
/// bytes. Tried in that order: a non-empty segment that fully decodes
/// as nested fields with nothing left over is shown as a sub-tree;
/// otherwise valid, printable UTF-8 is shown as text; otherwise raw
/// hex. A real nested message's own first field tag coincidentally
/// looking like valid UTF-8 is an inherent, accepted ambiguity here —
/// same category of "best effort, not definitive" every other heuristic
/// in this module already accepts.
fn describe_length_delimited(field_number: u64, segment: &[u8], indent: usize, pad: &str, out: &mut String) {
    let mut nested = String::new();
    if !segment.is_empty() && decode_fields(segment, indent + 1, &mut nested) {
        out.push_str(&format!("{pad}field {field_number} (message, {} bytes):\n", segment.len()));
        out.push_str(&nested);
        return;
    }
    if let Ok(text) = std::str::from_utf8(segment) {
        if text.chars().all(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t')) {
            out.push_str(&format!("{pad}field {field_number} (string): {text:?}\n"));
            return;
        }
    }
    out.push_str(&format!("{pad}field {field_number} (bytes, {}): {}\n", segment.len(), hex_preview(segment)));
}

fn read_varint(bytes: &[u8]) -> Option<(u64, usize)> {
    let mut value = 0u64;
    let mut shift = 0;
    for (i, &b) in bytes.iter().enumerate().take(10) {
        value |= ((b & 0x7f) as u64) << shift;
        if b & 0x80 == 0 {
            return Some((value, i + 1));
        }
        shift += 7;
    }
    None
}

fn hex_preview(bytes: &[u8]) -> String {
    bytes.iter().take(32).map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_grpc_content_type_matches_bare_and_suffixed() {
        assert!(is_grpc_content_type(b"application/grpc"));
        assert!(is_grpc_content_type(b"application/grpc+proto"));
        assert!(is_grpc_content_type(b"application/grpc+json"));
        assert!(!is_grpc_content_type(b"application/json"));
        assert!(!is_grpc_content_type(b"application/gr"));
    }

    #[test]
    fn reassembly_splits_one_frame_holding_two_messages() {
        let mut r = Reassembly::default();
        let mut frame = vec![0u8, 0, 0, 0, 2, 0xaa, 0xbb]; // msg 1: 2 bytes
        frame.extend_from_slice(&[0, 0, 0, 0, 1, 0xcc]); // msg 2: 1 byte
        let msgs = r.feed(&frame);
        assert_eq!(msgs, vec![vec![0xaa, 0xbb], vec![0xcc]]);
    }

    #[test]
    fn reassembly_joins_a_message_split_across_two_feeds() {
        let mut r = Reassembly::default();
        assert!(r.feed(&[0, 0, 0, 0, 4, 0x11, 0x22]).is_empty());
        let msgs = r.feed(&[0x33, 0x44]);
        assert_eq!(msgs, vec![vec![0x11, 0x22, 0x33, 0x44]]);
    }

    #[test]
    fn decode_message_reads_a_real_captured_health_check_reply() {
        // Real bytes captured live 2026-11-23 from grpc-tls-server's
        // ServerReflectionResponse (see grpc_http2_scoping.md): field 7
        // (length-delimited, len=1) containing byte 0x2a.
        let decoded = decode_message(&[0x3a, 0x01, 0x2a]).unwrap();
        assert!(decoded.contains("field 7"), "got: {decoded}");
    }

    #[test]
    fn decode_message_decodes_nested_messages_recursively() {
        // field 1 (varint) = 150, inside a nested message at field 3.
        let inner = [0x08, 0x96, 0x01];
        let mut outer = vec![(3u8 << 3) | 2, inner.len() as u8];
        outer.extend_from_slice(&inner);
        let decoded = decode_message(&outer).unwrap();
        assert!(decoded.contains("field 3 (message"), "got: {decoded}");
        assert!(decoded.contains("field 1 (varint): 150"), "got: {decoded}");
    }

    #[test]
    fn decode_message_falls_back_to_none_on_garbage() {
        // A truncated varint tag (continuation bit set, no following byte).
        assert!(decode_message(&[0x80]).is_none());
    }

    #[test]
    fn decode_message_of_empty_bytes_is_an_empty_tree() {
        assert_eq!(decode_message(&[]), Some(String::new()));
    }
}
