//! WebSocket frame decoding for the Connections tab's display — like
//! `http2::Registry`, this is a pure engine-side feature: `wss://`
//! traffic already flows through whichever TLS stack is already
//! hooked (OpenSSL/BoringSSL/rustls/Go/etc.), so there's no
//! new signature-fetch work here, only RFC 6455's own framing to
//! parse. See `websocket_scoping.md` for the full plan this builds
//! from.
//!
//! **v1 scope**: the HTTP/1.1 upgrade path only (`101 Switching
//! Protocols`) — the overwhelmingly common real-world shape. RFC
//! 8441's HTTP/2 Extended-CONNECT upgrade (one stream switches, the
//! rest of the connection stays ordinary HTTP/2 — architecturally the
//! same shape this project's own `quic.rs` already handles for
//! WebTransport) is a real, deliberately deferred follow-up, not
//! attempted here. Display only, same reasoning `http2.rs` gives for
//! HPACK: editable re-encoding needs its own pass (re-masking,
//! possibly-changing length-field width) and isn't attempted yet.
//!
//! A WebSocket connection starts as an ordinary HTTP/1.1 request that
//! *upgrades*: once a `101` response with the right headers is seen,
//! EVERY later byte on that connection, both directions, is WebSocket
//! framing — it stops being HTTP/1.1 at all. Frame format (RFC 6455
//! §5.2): byte 0 is FIN(1 bit) + RSV1-3(3 bits, assumed always 0 — no
//! extension negotiation attempted here) + a 4-bit opcode; byte 1 is
//! MASK(1 bit) + a 7-bit length that is itself variable-width (126/127
//! are escape values meaning "the real length is the next 2/8 bytes").
//! Client-to-server frames are ALWAYS masked (a real protocol
//! requirement); server-to-client frames never are. A logical message
//! can be fragmented across several frames (`opcode=0x0` continuation,
//! `FIN=0` on every fragment but the last).

use std::collections::HashMap;

pub const OPCODE_CONTINUATION: u8 = 0x0;
pub const OPCODE_TEXT: u8 = 0x1;
pub const OPCODE_BINARY: u8 = 0x2;
pub const OPCODE_CLOSE: u8 = 0x8;
pub const OPCODE_PING: u8 = 0x9;
pub const OPCODE_PONG: u8 = 0xa;

/// Bound matching `http2.rs`'s own `MAX_CAPTURE` — a frame legitimately
/// declaring a bigger payload than this is skipped over (its bytes
/// still consumed correctly, so later frames keep parsing) rather than
/// decoded, same "cap, don't guess, don't hang" reasoning.
const MAX_FRAME_PAYLOAD: u64 = 0x4000;

pub struct Frame {
    pub fin: bool,
    pub opcode: u8,
    pub masked: bool,
    /// The real masking key, if `masked` — kept (not just used
    /// transiently to unmask) so an edited payload can be re-masked
    /// with the SAME key on reencode, exactly as the real frame had it.
    pub mask_key: Option<[u8; 4]>,
    /// Already unmasked, if it was masked on the wire.
    pub payload: Vec<u8>,
}

enum ParseOutcome {
    /// Not enough bytes yet for even the frame header.
    Incomplete,
    /// A complete frame, declaring more payload than `MAX_FRAME_PAYLOAD`
    /// — `consumed` still correctly accounts for the whole frame so the
    /// caller can skip past it and keep parsing, just without
    /// attempting to decode or display its content.
    TooLarge { consumed: usize },
    Frame { frame: Frame, consumed: usize },
}

/// Parses one frame from the start of `buf`, or reports why it can't
/// yet (see `ParseOutcome`). Never panics on a short/malformed buffer —
/// every length check is explicit.
fn parse_frame(buf: &[u8]) -> ParseOutcome {
    if buf.len() < 2 {
        return ParseOutcome::Incomplete;
    }
    let fin = buf[0] & 0x80 != 0;
    let opcode = buf[0] & 0x0f;
    let masked = buf[1] & 0x80 != 0;
    let len7 = buf[1] & 0x7f;
    let mut pos = 2usize;

    let payload_len: u64 = if len7 < 126 {
        len7 as u64
    } else if len7 == 126 {
        if buf.len() < pos + 2 {
            return ParseOutcome::Incomplete;
        }
        let n = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        pos += 2;
        n as u64
    } else {
        if buf.len() < pos + 8 {
            return ParseOutcome::Incomplete;
        }
        let n = u64::from_be_bytes(buf[pos..pos + 8].try_into().expect("checked length above"));
        pos += 8;
        n
    };

    let mask_key = if masked {
        if buf.len() < pos + 4 {
            return ParseOutcome::Incomplete;
        }
        let key = [buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]];
        pos += 4;
        Some(key)
    } else {
        None
    };

    if payload_len > MAX_FRAME_PAYLOAD {
        let total = pos.saturating_add(payload_len as usize);
        if buf.len() < total {
            return ParseOutcome::Incomplete;
        }
        return ParseOutcome::TooLarge { consumed: total };
    }

    let payload_len = payload_len as usize;
    if buf.len() < pos + payload_len {
        return ParseOutcome::Incomplete;
    }
    let mut payload = buf[pos..pos + payload_len].to_vec();
    if let Some(key) = mask_key {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= key[i % 4];
        }
    }
    pos += payload_len;
    ParseOutcome::Frame { frame: Frame { fin, opcode, masked, mask_key, payload }, consumed: pos }
}

pub fn opcode_name(opcode: u8) -> &'static str {
    match opcode {
        OPCODE_CONTINUATION => "CONTINUATION",
        OPCODE_TEXT => "TEXT",
        OPCODE_BINARY => "BINARY",
        OPCODE_CLOSE => "CLOSE",
        OPCODE_PING => "PING",
        OPCODE_PONG => "PONG",
        _ => "(unknown opcode)",
    }
}

/// Human-readable description of one complete frame, appended to the
/// Connections-tab text log — mirrors `http2.rs`'s `describe_frame` in
/// spirit (opcode/fin/len, then a text/hex preview of the payload).
fn describe_frame(dir: &str, frame: &Frame, out: &mut String) {
    out.push_str(&format!(
        "{dir} WS {} fin={} masked={} len={}\n",
        opcode_name(frame.opcode),
        frame.fin,
        frame.masked,
        frame.payload.len()
    ));
    match frame.opcode {
        OPCODE_CLOSE if frame.payload.len() >= 2 => {
            let code = u16::from_be_bytes([frame.payload[0], frame.payload[1]]);
            let reason = String::from_utf8_lossy(&frame.payload[2..]);
            out.push_str(&format!("  code={code} reason={reason:?}\n"));
        }
        OPCODE_TEXT | OPCODE_CLOSE => {
            out.push_str(&String::from_utf8_lossy(&frame.payload));
            out.push('\n');
        }
        _ => {
            if !frame.payload.is_empty() {
                out.push_str(&format!("  (binary, {} bytes)\n", frame.payload.len()));
            }
        }
    }
}

/// One connection's upgrade/decode state.
///
/// `client_buf`/`server_buf` hold the two directions' bytes, but which
/// REAL half of the handshake (the Upgrade request vs. the `101`
/// response) ends up in which of the two is NOT assumed — `shared::
/// Direction` is injected-process-relative (`ClientToServer` means
/// "this process's own outgoing bytes," always, regardless of whether
/// the hooked process is actually playing the TLS client or server
/// role — confirmed empirically for Go: injecting a real TLS SERVER
/// process puts the real incoming client request under
/// `ServerToClient`, the opposite of what the name suggests at a
/// glance). `saw_request`/`saw_response` are tracked independently of
/// which buffer produced them for exactly this reason.
#[derive(Clone)]
struct ConnState {
    upgraded: bool,
    client_buf: Vec<u8>,
    server_buf: Vec<u8>,
    saw_request: bool,
    saw_response: bool,
    /// Reassembly across `CONTINUATION` frames, per direction: the
    /// original message opcode plus accumulated payload so far.
    client_fragment: Option<(u8, Vec<u8>)>,
    server_fragment: Option<(u8, Vec<u8>)>,
}

impl ConnState {
    fn new() -> Self {
        ConnState {
            upgraded: false,
            client_buf: Vec::new(),
            server_buf: Vec::new(),
            saw_request: false,
            saw_response: false,
            client_fragment: None,
            server_fragment: None,
        }
    }
}

#[derive(Default)]
pub struct Registry {
    conns: HashMap<(u32, u64), ConnState>,
}

impl Registry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn forget(&mut self, process_id: u32, connection_seq: u64) {
        self.conns.remove(&(process_id, connection_seq));
    }

    pub fn forget_process(&mut self, process_id: u32) {
        self.conns.retain(|key, _| key.0 != process_id);
    }

    /// Feeds one captured chunk. Returns `None` whenever this
    /// connection isn't (confirmed, or still watching to become) a
    /// WebSocket connection — the caller should fall through to its own
    /// HTTP/1.1 or HTTP/2 decoding for those bytes, exactly as before
    /// this module existed. Once upgraded, always returns `Some`, same
    /// "never show garbled framing with no explanation" rule
    /// `http2::Registry::feed` already follows.
    pub fn feed(&mut self, process_id: u32, connection_seq: u64, direction: shared::Direction, bytes: &[u8]) -> Option<String> {
        let key = (process_id, connection_seq);
        if self.conns.len() >= 500 && !self.conns.contains_key(&key) {
            self.conns.clear();
        }
        let state = self.conns.entry(key).or_insert_with(ConnState::new);

        match direction {
            shared::Direction::ClientToServer => state.client_buf.extend_from_slice(bytes),
            shared::Direction::ServerToClient => state.server_buf.extend_from_slice(bytes),
        }

        if !state.upgraded {
            try_complete_handshake(state);
            if !state.upgraded {
                return None;
            }
        }

        let mut out = String::new();
        drain_frames(&mut state.client_buf, &mut state.client_fragment, "-->", &mut out);
        drain_frames(&mut state.server_buf, &mut state.server_fragment, "<--", &mut out);
        if out.is_empty() {
            out.push_str("(WebSocket — buffering, no complete frame in this chunk yet)");
        }
        Some(out)
    }

    /// Structured, editable preview of a chunk that's still *held*
    /// (Intercept tab) — same role and same "operate on a throwaway
    /// clone, the real state only ever advances via `feed`" contract as
    /// `http2::Registry::preview`. Returns `Raw` when this chunk
    /// doesn't start at a clean frame boundary (an earlier, unresolved
    /// chunk on the same connection left a partial frame behind) — not
    /// supported here any more than `http2.rs` attempts it for a
    /// HEADERS block split across chunks.
    pub fn preview(&self, process_id: u32, connection_seq: u64, direction: shared::Direction, bytes: &[u8]) -> PreviewedChunk {
        let key = (process_id, connection_seq);
        let mut state = self.conns.get(&key).cloned().unwrap_or_else(ConnState::new);

        let carry_over_len = match direction {
            shared::Direction::ClientToServer => state.client_buf.len(),
            shared::Direction::ServerToClient => state.server_buf.len(),
        };

        match direction {
            shared::Direction::ClientToServer => state.client_buf.extend_from_slice(bytes),
            shared::Direction::ServerToClient => state.server_buf.extend_from_slice(bytes),
        }

        if !state.upgraded {
            try_complete_handshake(&mut state);
            if !state.upgraded {
                return PreviewedChunk::NotWebSocket;
            }
        }

        if carry_over_len != 0 {
            return PreviewedChunk::Raw;
        }

        let buf = match direction {
            shared::Direction::ClientToServer => &state.client_buf,
            shared::Direction::ServerToClient => &state.server_buf,
        };
        PreviewedChunk::Frames(collect_editable_frames(buf))
    }
}

/// What `Registry::preview` found for one held chunk.
pub enum PreviewedChunk {
    /// Not (yet, or ever) confirmed WebSocket for this connection —
    /// show the existing raw byte-level editor (or let HTTP/2 try).
    NotWebSocket,
    /// Confirmed WebSocket, but this chunk doesn't start at a clean
    /// frame boundary — show the existing raw byte-level editor for
    /// this one chunk specifically.
    Raw,
    Frames(Vec<EditableFrame>),
}

/// One WebSocket frame, as given to the Intercept tab's editable
/// preview. Reconstructed back into real wire bytes by
/// `reencode_frames`.
pub enum EditableFrame {
    Frame { fin: bool, opcode: u8, mask_key: Option<[u8; 4]>, payload: Vec<u8> },
    /// A frame too large to decode (see `MAX_FRAME_PAYLOAD`) or
    /// incomplete trailing bytes that don't yet form a whole frame —
    /// shown read-only; `raw` is forwarded byte-for-byte, unchanged, on
    /// reencode, same role `http2::EditableFrame::Other` plays.
    Other { raw: Vec<u8> },
}

/// Chunk-scoped only, same reasoning `http2.rs`'s `collect_editable_
/// frames` gives for not reassembling HEADERS/CONTINUATION across
/// chunks: fragmented messages are edited at the PHYSICAL frame level
/// here (including a raw `CONTINUATION` frame on its own), never
/// reassembled into one logical message the way the read-only
/// `feed`/`drain_frames` path does for display.
fn collect_editable_frames(buf: &[u8]) -> Vec<EditableFrame> {
    let mut frames = Vec::new();
    let mut pos = 0usize;
    loop {
        match parse_frame(&buf[pos..]) {
            ParseOutcome::Incomplete => {
                if pos < buf.len() {
                    frames.push(EditableFrame::Other { raw: buf[pos..].to_vec() });
                }
                break;
            }
            ParseOutcome::TooLarge { consumed } => {
                frames.push(EditableFrame::Other { raw: buf[pos..pos + consumed].to_vec() });
                pos += consumed;
            }
            ParseOutcome::Frame { frame, consumed } => {
                frames.push(EditableFrame::Frame { fin: frame.fin, opcode: frame.opcode, mask_key: frame.mask_key, payload: frame.payload });
                pos += consumed;
            }
        }
    }
    frames
}

/// Reconstructs real WebSocket wire bytes from a (possibly human-
/// edited) `Vec<EditableFrame>` — the Intercept tab's Forward handler
/// calls this on whatever it's holding, edited or not.
///
/// Unlike gRPC's fixed 4-byte length or HTTP/2's own frame header,
/// WebSocket's length field is written FRESH here from the edited
/// payload's real current size, not patched in place — so the
/// 1/3/9-byte width choice (the `126`/`127` escape values) is always
/// correct for whatever size the edit ended up being, including
/// crossing the 125 or 65535 boundary. A masked frame is re-masked with
/// its own REAL key (never a new one) applied fresh over the edited
/// payload, cycling from byte 0 exactly as the real protocol requires —
/// this is what makes growing or shrinking a client-to-server (always
/// masked) frame's payload actually valid on the wire, not just
/// byte-identical-length-preserving.
pub fn reencode_frames(frames: &[EditableFrame]) -> Vec<u8> {
    let mut out = Vec::new();
    for frame in frames {
        match frame {
            EditableFrame::Frame { fin, opcode, mask_key, payload } => write_frame(&mut out, *fin, *opcode, *mask_key, payload),
            EditableFrame::Other { raw } => out.extend_from_slice(raw),
        }
    }
    out
}

fn write_frame(out: &mut Vec<u8>, fin: bool, opcode: u8, mask_key: Option<[u8; 4]>, payload: &[u8]) {
    out.push((if fin { 0x80 } else { 0 }) | (opcode & 0x0f));
    let len = payload.len();
    let mask_bit = if mask_key.is_some() { 0x80 } else { 0 };
    if len < 126 {
        out.push(mask_bit | len as u8);
    } else if len <= 0xffff {
        out.push(mask_bit | 126);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(mask_bit | 127);
        out.extend_from_slice(&(len as u64).to_be_bytes());
    }
    match mask_key {
        Some(key) => {
            out.extend_from_slice(&key);
            let masked: Vec<u8> = payload.iter().enumerate().map(|(i, b)| b ^ key[i % 4]).collect();
            out.extend_from_slice(&masked);
        }
        None => out.extend_from_slice(payload),
    }
}

/// Looks for a complete HTTP/1.1 Upgrade request (`Upgrade: websocket`
/// + a `Connection` header listing `upgrade`) and a complete `101`
/// response (`Sec-WebSocket-Accept` present) — checking BOTH buffers
/// for BOTH patterns (see `ConnState`'s own doc comment for why which
/// buffer holds which isn't assumed), consuming whichever one it finds
/// out of its own buffer immediately, whether or not the other half
/// has arrived yet, so leftover bytes in the same chunk (the first WS
/// frames, arriving right after the handshake) are correctly left for
/// `drain_frames` instead of being treated as more header text. Marks
/// the connection upgraded only once BOTH halves are confirmed.
fn try_complete_handshake(state: &mut ConnState) {
    check_one_side(&mut state.client_buf, &mut state.saw_request, &mut state.saw_response);
    check_one_side(&mut state.server_buf, &mut state.saw_request, &mut state.saw_response);
    if state.saw_request && state.saw_response {
        state.upgraded = true;
    }
}

fn check_one_side(buf: &mut Vec<u8>, saw_request: &mut bool, saw_response: &mut bool) {
    let Some(end) = find_header_end(buf) else {
        return;
    };
    let head = String::from_utf8_lossy(&buf[..end]).to_ascii_lowercase();
    if header_says_upgrade_to_websocket(&head) {
        *saw_request = true;
    }
    let is_101 = head.lines().next().is_some_and(|line| line.contains("101"));
    if is_101 && head.contains("sec-websocket-accept:") {
        *saw_response = true;
    }
    buf.drain(..end + 4); // +4 for the trailing "\r\n\r\n"
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn header_says_upgrade_to_websocket(head_lowercase: &str) -> bool {
    let has_upgrade_header = head_lowercase.lines().any(|line| line.starts_with("upgrade:") && line.contains("websocket"));
    let has_connection_upgrade =
        head_lowercase.lines().any(|line| line.starts_with("connection:") && line.contains("upgrade"));
    has_upgrade_header && has_connection_upgrade
}

fn drain_frames(buf: &mut Vec<u8>, fragment: &mut Option<(u8, Vec<u8>)>, dir: &str, out: &mut String) {
    loop {
        match parse_frame(buf) {
            ParseOutcome::Incomplete => break,
            ParseOutcome::TooLarge { consumed } => {
                out.push_str(&format!("{dir} WS (frame larger than {MAX_FRAME_PAYLOAD} bytes, not decoded)\n"));
                buf.drain(..consumed);
            }
            ParseOutcome::Frame { frame, consumed } => {
                buf.drain(..consumed);
                describe_one_frame_with_reassembly(frame, fragment, dir, out);
            }
        }
    }
}

/// Handles `CONTINUATION` reassembly before describing: a fragmented
/// message's own first frame carries the real opcode with `FIN=0`;
/// every later piece is `CONTINUATION` (`FIN=0` until the last). Only
/// the fully reassembled message is described — an in-progress
/// fragment produces no output yet, same "wait for the complete thing"
/// rule `http2.rs` already follows for a HEADERS block split across
/// CONTINUATION frames.
fn describe_one_frame_with_reassembly(frame: Frame, fragment: &mut Option<(u8, Vec<u8>)>, dir: &str, out: &mut String) {
    if frame.opcode == OPCODE_CONTINUATION {
        if let Some((_, buf)) = fragment.as_mut() {
            buf.extend_from_slice(&frame.payload);
        }
        if frame.fin {
            if let Some((opcode, payload)) = fragment.take() {
                describe_frame(dir, &Frame { fin: true, opcode, masked: frame.masked, mask_key: frame.mask_key, payload }, out);
            }
        }
        return;
    }
    if !frame.fin && matches!(frame.opcode, OPCODE_TEXT | OPCODE_BINARY) {
        *fragment = Some((frame.opcode, frame.payload));
        return;
    }
    describe_frame(dir, &frame, out);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 6455 §5.7's own published example: a single-frame unmasked
    /// text message containing "Hello".
    #[test]
    fn parses_the_rfc_example_unmasked_text_frame() {
        let bytes = [0x81, 0x05, 0x48, 0x65, 0x6c, 0x6c, 0x6f];
        let ParseOutcome::Frame { frame, consumed } = parse_frame(&bytes) else { panic!("expected a complete frame") };
        assert_eq!(consumed, bytes.len());
        assert!(frame.fin);
        assert_eq!(frame.opcode, OPCODE_TEXT);
        assert!(!frame.masked);
        assert_eq!(frame.payload, b"Hello");
    }

    /// RFC 6455 §5.7's own published example: a single-frame MASKED
    /// text message containing "Hello", mask key 0x37fa213d.
    #[test]
    fn parses_and_unmasks_the_rfc_example_masked_text_frame() {
        let bytes = [0x81, 0x85, 0x37, 0xfa, 0x21, 0x3d, 0x7f, 0x9f, 0x4d, 0x51, 0x58];
        let ParseOutcome::Frame { frame, consumed } = parse_frame(&bytes) else { panic!("expected a complete frame") };
        assert_eq!(consumed, bytes.len());
        assert!(frame.masked);
        assert_eq!(frame.payload, b"Hello");
    }

    /// RFC 6455 §5.7's own published example: an unmasked Ping request
    /// containing "Hello".
    #[test]
    fn parses_the_rfc_example_ping_frame() {
        let bytes = [0x89, 0x05, 0x48, 0x65, 0x6c, 0x6c, 0x6f];
        let ParseOutcome::Frame { frame, .. } = parse_frame(&bytes) else { panic!("expected a complete frame") };
        assert_eq!(frame.opcode, OPCODE_PING);
        assert_eq!(frame.payload, b"Hello");
    }

    /// RFC 6455 §5.7's own published example: a 256-byte binary message
    /// using the 16-bit extended length encoding (the `126` escape
    /// value).
    #[test]
    fn parses_the_rfc_example_16bit_extended_length_frame() {
        let mut bytes = vec![0x82, 0x7e, 0x01, 0x00];
        bytes.extend(std::iter::repeat_n(0xab, 256));
        let ParseOutcome::Frame { frame, consumed } = parse_frame(&bytes) else { panic!("expected a complete frame") };
        assert_eq!(consumed, bytes.len());
        assert_eq!(frame.payload.len(), 256);
    }

    /// Confirms the 64-bit extended length encoding (the `127` escape
    /// value) is read correctly too — using a payload just over the
    /// 16-bit escape's own range (65536 bytes) so a bug that collapsed
    /// this case into the 16-bit path would be caught, not a size this
    /// project would want to actually buffer/decode (see `TooLarge`).
    #[test]
    fn parses_the_64bit_extended_length_header_even_when_the_payload_is_too_large_to_decode() {
        let mut bytes = vec![0x82u8, 0x7f];
        bytes.extend_from_slice(&65536u64.to_be_bytes());
        bytes.extend(std::iter::repeat_n(0xab, 65536));
        let ParseOutcome::TooLarge { consumed } = parse_frame(&bytes) else { panic!("expected TooLarge") };
        assert_eq!(consumed, bytes.len());
    }

    /// RFC 6455 §5.7's own published example: a fragmented unmasked
    /// text message, "Hel" then final "lo" via a CONTINUATION frame.
    #[test]
    fn reassembles_the_rfc_example_fragmented_text_message() {
        let mut client_buf = vec![0x01, 0x03, 0x48, 0x65, 0x6c]; // "Hel", FIN=0, opcode=TEXT
        client_buf.extend_from_slice(&[0x80, 0x02, 0x6c, 0x6f]); // "lo", FIN=1, opcode=CONTINUATION
        let mut fragment = None;
        let mut out = String::new();
        drain_frames(&mut client_buf, &mut fragment, "-->", &mut out);
        assert!(out.contains("Hello"), "got: {out}");
        assert!(fragment.is_none(), "the completed fragment must be cleared");
    }

    /// A frame split across two separate `feed` calls must not be
    /// described until the second call supplies the rest.
    #[test]
    fn frame_split_across_two_feeds_only_describes_once_complete() {
        let mut registry = Registry::new();
        let (pid, seq) = (1u32, 1u64);
        upgrade_connection(&mut registry, pid, seq);

        let full = [0x81u8, 0x05, 0x48, 0x65, 0x6c, 0x6c, 0x6f];
        let out = registry.feed(pid, seq, shared::Direction::ClientToServer, &full[..4]).unwrap();
        assert!(out.contains("buffering"), "got: {out}");
        let out = registry.feed(pid, seq, shared::Direction::ClientToServer, &full[4..]).unwrap();
        assert!(out.contains("Hello"), "got: {out}");
    }

    /// End-to-end through the real `Registry::feed` path: an HTTP/1.1
    /// upgrade handshake followed by a real masked client frame and an
    /// unmasked server frame both decode correctly, and bytes BEFORE
    /// the handshake completes are correctly left alone (`None`, so the
    /// caller's normal HTTP/1.1 raw-text display still applies to the
    /// handshake itself).
    #[test]
    fn full_handshake_then_frames_both_directions() {
        let mut registry = Registry::new();
        let (pid, seq) = (1u32, 1u64);

        let request = b"GET /chat HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
        let out = registry.feed(pid, seq, shared::Direction::ClientToServer, request);
        assert!(out.is_none(), "handshake request alone must not be treated as WebSocket framing yet");

        let response =
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";
        let out = registry.feed(pid, seq, shared::Direction::ServerToClient, response).unwrap();
        assert!(out.contains("buffering"), "once upgraded, even an empty chunk reports buffering, not None -- got: {out}");

        let masked_client_frame = [0x81u8, 0x85, 0x37, 0xfa, 0x21, 0x3d, 0x7f, 0x9f, 0x4d, 0x51, 0x58];
        let out = registry.feed(pid, seq, shared::Direction::ClientToServer, &masked_client_frame).unwrap();
        assert!(out.contains("Hello") && out.contains("masked=true"), "got: {out}");

        let unmasked_server_frame = [0x81u8, 0x05, 0x48, 0x65, 0x6c, 0x6c, 0x6f];
        let out = registry.feed(pid, seq, shared::Direction::ServerToClient, &unmasked_server_frame).unwrap();
        assert!(out.contains("Hello") && out.contains("masked=false"), "got: {out}");
    }

    /// End-to-end through the real `Registry::feed` path, using the
    /// EXACT bytes captured live 2026-11-23 from a real
    /// `github.com/gorilla/websocket` server (`testapps-go/
    /// ws-tls-server`) and a real client of the same library — not
    /// RFC examples this time, a genuine independent implementation's
    /// own wire bytes. Confirms the masked client request frame
    /// unmasks to "hello-1" and the unmasked server response frame
    /// reads as "echo: hello-1".
    #[test]
    fn real_captured_gorilla_websocket_handshake_and_frames() {
        let mut registry = Registry::new();
        let (pid, seq) = (1u32, 1u64);

        let request = b"GET /ws HTTP/1.1\r\nHost: 127.0.0.1:8443\r\nUser-Agent: Go-http-client/1.1\r\nConnection: Upgrade\r\nSec-WebSocket-Key: qRLNe9Veujfg47QepyUJjw==\r\nSec-WebSocket-Version: 13\r\nUpgrade: websocket\r\n\r\n";
        assert!(registry.feed(pid, seq, shared::Direction::ServerToClient, request).is_none());

        let response = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ozobGMFhiQZLdRdBxoMGsNA1fN4=\r\n\r\n";
        registry.feed(pid, seq, shared::Direction::ClientToServer, response).unwrap();

        let masked_request_frame = [0x81u8, 0x87, 0x38, 0x6d, 0xb4, 0xa4, 0x50, 0x08, 0xd8, 0xc8, 0x57, 0x40, 0x85];
        let out = registry.feed(pid, seq, shared::Direction::ServerToClient, &masked_request_frame).unwrap();
        assert!(out.contains("hello-1") && out.contains("masked=true"), "got: {out}");

        let unmasked_response_frame = [0x81u8, 0x0d, 0x65, 0x63, 0x68, 0x6f, 0x3a, 0x20, 0x68, 0x65, 0x6c, 0x6c, 0x6f, 0x2d, 0x31];
        let out = registry.feed(pid, seq, shared::Direction::ClientToServer, &unmasked_response_frame).unwrap();
        assert!(out.contains("echo: hello-1") && out.contains("masked=false"), "got: {out}");
    }

    /// An edited, GROWN masked (client-to-server) frame must re-mask
    /// correctly with its own real key over the new, longer payload —
    /// and round-trip back through `parse_frame` to the exact edited
    /// content, not something corrupted by cycling the mask key
    /// against the wrong starting offset.
    #[test]
    fn reencode_regrows_and_remasks_a_masked_frame_correctly() {
        let frames = vec![EditableFrame::Frame {
            fin: true,
            opcode: OPCODE_TEXT,
            mask_key: Some([0x37, 0xfa, 0x21, 0x3d]),
            payload: b"Hello, grown much longer than the original five bytes".to_vec(),
        }];
        let bytes = reencode_frames(&frames);
        let ParseOutcome::Frame { frame, consumed } = parse_frame(&bytes) else { panic!("expected a complete frame") };
        assert_eq!(consumed, bytes.len());
        assert!(frame.masked);
        assert_eq!(frame.payload, b"Hello, grown much longer than the original five bytes");
    }

    /// Shrinking a masked frame must re-mask correctly too — not just
    /// reuse however many leading bytes of a stale mask application.
    #[test]
    fn reencode_shrinks_and_remasks_a_masked_frame_correctly() {
        let frames =
            vec![EditableFrame::Frame { fin: true, opcode: OPCODE_TEXT, mask_key: Some([0x37, 0xfa, 0x21, 0x3d]), payload: b"x".to_vec() }];
        let bytes = reencode_frames(&frames);
        let ParseOutcome::Frame { frame, .. } = parse_frame(&bytes) else { panic!("expected a complete frame") };
        assert_eq!(frame.payload, b"x");
    }

    /// Growing a payload past 125 bytes must switch the length field's
    /// own on-wire width from the direct 1-byte form to the `126`
    /// escape + 2-byte extended length -- not just grow the direct
    /// 1-byte field past what it can represent.
    #[test]
    fn reencode_switches_to_16bit_length_when_growing_past_125_bytes() {
        let payload = vec![0xab; 200];
        let frames = vec![EditableFrame::Frame { fin: true, opcode: OPCODE_BINARY, mask_key: None, payload: payload.clone() }];
        let bytes = reencode_frames(&frames);
        assert_eq!(bytes[1], 126, "should use the 16-bit extended-length escape value");
        let ParseOutcome::Frame { frame, consumed } = parse_frame(&bytes) else { panic!("expected a complete frame") };
        assert_eq!(consumed, bytes.len());
        assert_eq!(frame.payload, payload);
    }

    /// Same idea at the next boundary: growing past 65535 bytes must
    /// switch to the `127` escape + 8-byte extended length.
    #[test]
    fn reencode_switches_to_64bit_length_when_growing_past_65535_bytes() {
        let payload = vec![0xcd; 70_000];
        let frames = vec![EditableFrame::Frame { fin: true, opcode: OPCODE_BINARY, mask_key: None, payload: payload.clone() }];
        let bytes = reencode_frames(&frames);
        assert_eq!(bytes[1], 127, "should use the 64-bit extended-length escape value");
        // Not run through `parse_frame` -- 70,000 bytes exceeds
        // `MAX_FRAME_PAYLOAD`, correctly reported as `TooLarge` by the
        // same decode path a real capture this size would hit; the
        // length-field WIDTH choice, not full re-decoding, is what
        // this test is confirming.
        let declared_len = u64::from_be_bytes(bytes[2..10].try_into().unwrap());
        assert_eq!(declared_len, 70_000);
    }

    /// An unedited frame (no `EditableFrame` construction involved at
    /// all beyond parsing then immediately re-encoding) must round-trip
    /// byte-for-byte -- same "untouched means untouched" guarantee
    /// `http2::reencode_frames` already provides.
    #[test]
    fn collect_then_reencode_round_trips_an_unedited_masked_frame_exactly() {
        let original = [0x81u8, 0x85, 0x37, 0xfa, 0x21, 0x3d, 0x7f, 0x9f, 0x4d, 0x51, 0x58];
        let frames = collect_editable_frames(&original);
        let reencoded = reencode_frames(&frames);
        assert_eq!(reencoded, original);
    }

    /// `Registry::preview` returns `Raw` for a chunk that doesn't start
    /// at a clean frame boundary (an earlier chunk on the same
    /// connection left a partial frame behind) -- not attempting
    /// cross-chunk reassembly for editing, same as the read-only path.
    #[test]
    fn preview_returns_raw_for_a_chunk_with_carried_over_partial_frame() {
        let mut registry = Registry::new();
        let (pid, seq) = (1u32, 1u64);
        upgrade_connection(&mut registry, pid, seq);

        let full = [0x81u8, 0x05, 0x48, 0x65, 0x6c, 0x6c, 0x6f];
        registry.feed(pid, seq, shared::Direction::ClientToServer, &full[..4]); // leaves a partial frame behind
        let preview = registry.preview(pid, seq, shared::Direction::ClientToServer, &full[4..]);
        assert!(matches!(preview, PreviewedChunk::Raw));
    }

    /// `Registry::preview` on a clean chunk returns exactly the frames
    /// it holds, ready to edit.
    #[test]
    fn preview_returns_frames_for_a_clean_chunk() {
        let mut registry = Registry::new();
        let (pid, seq) = (1u32, 1u64);
        upgrade_connection(&mut registry, pid, seq);

        let full = [0x81u8, 0x05, 0x48, 0x65, 0x6c, 0x6c, 0x6f];
        let PreviewedChunk::Frames(frames) = registry.preview(pid, seq, shared::Direction::ClientToServer, &full) else {
            panic!("expected Frames")
        };
        assert_eq!(frames.len(), 1);
    }

    /// Full Intercept-tab simulation (preview -> human edit -> Forward)
    /// on the EXACT real masked client request frame captured live
    /// 2026-11-23 from `ws-tls-server`/`ws-tls-client`
    /// (`github.com/gorilla/websocket`): grows "hello-1" to a much
    /// longer string, through the real `collect_editable_frames`
    /// (implicitly, via `Registry::preview`) -> edit -> `reencode_frames`
    /// -> `parse_frame` pipeline — confirms the grown, re-masked frame
    /// round-trips to exactly the edited text, not just that SOME
    /// bytes came out.
    #[test]
    fn real_captured_request_frame_grows_correctly_through_a_full_edit_round_trip() {
        let mut registry = Registry::new();
        let (pid, seq) = (1u32, 1u64);
        upgrade_connection(&mut registry, pid, seq);

        let masked_request_frame = [0x81u8, 0x87, 0x38, 0x6d, 0xb4, 0xa4, 0x50, 0x08, 0xd8, 0xc8, 0x57, 0x40, 0x85];
        let PreviewedChunk::Frames(frames) = registry.preview(pid, seq, shared::Direction::ClientToServer, &masked_request_frame) else {
            panic!("expected Frames")
        };
        let EditableFrame::Frame { fin, opcode, mask_key, payload } = &frames[0] else { panic!("expected a Frame") };
        assert_eq!(payload, b"hello-1");
        assert!(mask_key.is_some(), "a real client frame must be masked");

        let edited = vec![EditableFrame::Frame {
            fin: *fin,
            opcode: *opcode,
            mask_key: *mask_key,
            payload: b"hello-1-grown-much-longer-than-the-original".to_vec(),
        }];
        let reencoded = reencode_frames(&edited);
        let ParseOutcome::Frame { frame, consumed } = parse_frame(&reencoded) else { panic!("expected a complete frame") };
        assert_eq!(consumed, reencoded.len());
        assert_eq!(frame.payload, b"hello-1-grown-much-longer-than-the-original");
    }

    /// Same idea, response direction: the EXACT real unmasked server
    /// response frame, SHRUNK down to a much shorter reply.
    #[test]
    fn real_captured_response_frame_shrinks_correctly_through_a_full_edit_round_trip() {
        let mut registry = Registry::new();
        let (pid, seq) = (1u32, 1u64);
        upgrade_connection(&mut registry, pid, seq);

        let unmasked_response_frame = [0x81u8, 0x0d, 0x65, 0x63, 0x68, 0x6f, 0x3a, 0x20, 0x68, 0x65, 0x6c, 0x6c, 0x6f, 0x2d, 0x31];
        let PreviewedChunk::Frames(frames) = registry.preview(pid, seq, shared::Direction::ServerToClient, &unmasked_response_frame) else {
            panic!("expected Frames")
        };
        let EditableFrame::Frame { fin, opcode, mask_key, payload } = &frames[0] else { panic!("expected a Frame") };
        assert_eq!(payload, b"echo: hello-1");
        assert!(mask_key.is_none(), "a real server frame must never be masked");

        let edited = vec![EditableFrame::Frame { fin: *fin, opcode: *opcode, mask_key: *mask_key, payload: b"x".to_vec() }];
        let reencoded = reencode_frames(&edited);
        let ParseOutcome::Frame { frame, consumed } = parse_frame(&reencoded) else { panic!("expected a complete frame") };
        assert_eq!(consumed, reencoded.len());
        assert_eq!(frame.payload, b"x");
    }

    fn upgrade_connection(registry: &mut Registry, pid: u32, seq: u64) {
        let request = b"GET / HTTP/1.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n";
        registry.feed(pid, seq, shared::Direction::ClientToServer, request);
        let response = b"HTTP/1.1 101 Switching Protocols\r\nSec-WebSocket-Accept: x\r\n\r\n";
        registry.feed(pid, seq, shared::Direction::ServerToClient, response);
    }
}
