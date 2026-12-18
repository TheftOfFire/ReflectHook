//! Best-effort HTTP/2 frame + HPACK decoding, for the Decrypted panel's
//! display only — no editing/re-encoding (that's a separate, much harder
//! feature: HPACK's dynamic table is stateful across the whole connection,
//! so rewriting compressed header blocks in place risks desyncing every
//! later frame; see memory for the full reasoning).
//!
//! Without this, HTTP/2 traffic looks indistinguishable from corruption
//! in the UI even though it's correct, expected wire format: HTTP/2 is
//! binary-framed (9-byte frame headers) and its headers go through HPACK
//! compression (Huffman-coded, with a dynamic table that evolves across
//! the connection) — no amount of chunk reassembly makes that readable,
//! unlike plain-text HTTP/1.1. This module parses the framing and runs a
//! real HPACK decoder (one stateful instance per connection per
//! direction, since HPACK's dynamic table is direction-specific) so the
//! panel can show `:method`/`:path`/header lines and body previews the
//! same way a protocol analyzer (Wireshark, etc.) would.
//!
//! **Deliberately does not require catching a connection's true start.**
//! An earlier version gated *all* decoding (including DATA frame bodies —
//! plain bytes, never HPACK-compressed) behind first matching the literal
//! 24-byte client preface or the server's mandatory initial SETTINGS
//! frame. That was a real mistake: it conflated "HPACK header decoding
//! needs the connection's full history to be reliable" (true — HPACK's
//! dynamic table is genuinely stateful) with "we can't show anything at
//! all for a connection we attached to mid-stream" (false — every other
//! hook in this project, `SSL_write`/`SSL_read` included, shows correct
//! content regardless of when it attached, because HTTP/1.1 text needs no
//! connection history to be readable). This module now classifies a
//! connection once, cheaply (plain text vs. binary framing — a Chromium-
//! based app's TLS traffic is only ever HTTP/1.1 or HTTP/2, nothing else,
//! so this is a reliable distinction here even without a magic-byte
//! match), and then
//! *always* attempts frame-level parsing for binary-looking connections
//! regardless of whether the literal preface was ever seen. DATA frames
//! decode correctly either way. HEADERS/CONTINUATION blocks degrade
//! gracefully *per block* (a clear inline error note) when HPACK state
//! from before we attached is genuinely missing — never as a reason to
//! fall back to raw for the whole connection.

use std::collections::HashMap;

const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// Minimum sample size before judging plain-text-vs-binary — also the
/// minimum size of one real HTTP/2 frame header, so a connection that
/// turns out to be binary-framed always has at least one frame's worth of
/// bytes ready to attempt immediately after classification.
const CLASSIFY_SAMPLE_LEN: usize = 9;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Classification {
    Unknown,
    /// Looks like binary framing, not printable text — attempt frame-level
    /// parsing unconditionally from here on, whether or not we caught the
    /// connection's true start.
    Binary,
    /// Looks like plain, printable text (HTTP/1.1 etc.) — never attempt
    /// frame parsing; always show raw bytes, same as before this module
    /// existed.
    PlainText,
}

#[derive(Clone)]
struct PendingHeaderBlock {
    stream_id: u32,
    buf: Vec<u8>,
    end_stream: bool,
}

#[derive(Clone)]
struct ConnState {
    classification: Classification,
    client_buf: Vec<u8>,
    server_buf: Vec<u8>,
    client_decoder: hpack::Decoder<'static>,
    server_decoder: hpack::Decoder<'static>,
    client_pending: Option<PendingHeaderBlock>,
    server_pending: Option<PendingHeaderBlock>,
    /// Whether `client_decoder`/`server_decoder`'s *dynamic*-table
    /// portion can be trusted to faithfully mirror the real peer's own
    /// table — i.e. safe to *reference* (never write) when re-encoding
    /// an edited HEADERS block. Starts `true` only if this connection
    /// was classified via the literal client preface (a genuine true
    /// start, so the table starts in lockstep at empty on both sides);
    /// a heuristic classification means we attached mid-connection, so
    /// both directions' early table history — and hence every index
    /// numbering past the fixed static table — is unknown and
    /// untrustworthy from the start. Independently latched `false` the
    /// moment *that direction's* own HPACK decode ever fails (see
    /// `append_decoded_headers`) — once we've missed what one block did
    /// to the table, every later index on that direction is suspect,
    /// permanently, even if later blocks happen to decode fine.
    client_clean_history: bool,
    server_clean_history: bool,
    /// `stream_id -> declared content-length`, latched from whichever
    /// HEADERS block on that direction/stream *first* decoded with one —
    /// populated from the normal `feed()` path, which decodes every
    /// HEADERS block on *all* traffic for the Connections tab display,
    /// not just chunks a person happens to hold. This is what makes the
    /// Intercept tab able to enforce a stream's real declared
    /// content-length even when a later, separate held chunk contains
    /// only that stream's DATA frame (HEADERS already resolved and sent)
    /// — see `Registry::declared_content_length`.
    client_content_length: HashMap<u32, usize>,
    server_content_length: HashMap<u32, usize>,
    /// `stream_id -> is this a gRPC stream`, latched the same way as
    /// `*_content_length` above (first HEADERS block on that
    /// stream/direction to carry a `content-type: application/grpc...`
    /// header wins) — see `crate::grpc`'s own module doc.
    client_grpc_streams: HashMap<u32, bool>,
    server_grpc_streams: HashMap<u32, bool>,
    /// Per-stream gRPC message-framing reassembly — a gRPC message
    /// routinely spans multiple DATA frames, and a single DATA frame
    /// routinely holds more than one complete message.
    client_grpc_reassembly: HashMap<u32, crate::grpc::Reassembly>,
    server_grpc_reassembly: HashMap<u32, crate::grpc::Reassembly>,
}

impl ConnState {
    fn new() -> Self {
        ConnState {
            classification: Classification::Unknown,
            client_buf: Vec::new(),
            server_buf: Vec::new(),
            client_decoder: hpack::Decoder::new(),
            server_decoder: hpack::Decoder::new(),
            client_pending: None,
            server_pending: None,
            client_clean_history: true,
            server_clean_history: true,
            client_content_length: HashMap::new(),
            server_content_length: HashMap::new(),
            client_grpc_streams: HashMap::new(),
            server_grpc_streams: HashMap::new(),
            client_grpc_reassembly: HashMap::new(),
            server_grpc_reassembly: HashMap::new(),
        }
    }
}

/// Per-connection decode state, keyed by `(process_id, connection.seq)` —
/// `connection.seq` alone is only unique *within* one process (hookcore's
/// own counter resets per injected process; the MITM proxy keeps a
/// separate counter entirely, always under `process_id: 0`), so using it
/// bare would let two unrelated connections silently share — and corrupt
/// — one HPACK decoder's state.
#[derive(Default)]
pub struct Registry {
    conns: HashMap<(u32, u64), ConnState>,
    /// Classification-decision log — drained into the engine's own
    /// Diagnostics panel by the caller. Added mid-investigation (see
    /// memory: http2_live_test_findings) and deliberately kept rather
    /// than ripped out once that session's immediate question was
    /// answered: it's exactly the signal needed to confirm the
    /// connection-identity fix (read/write AEAD contexts sharing one
    /// `connection_seq`) actually works once that's built. Fine to remove
    /// once that fix has been validated live and this stops earning its
    /// keep as a diagnostics-panel line per connection.
    log: Vec<String>,
}

fn hex_preview(bytes: &[u8], max: usize) -> String {
    bytes.iter().take(max).map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(" ")
}

/// Fraction of `bytes` that decode as printable (or common whitespace)
/// characters. Shared by the plain-text-vs-binary connection classifier
/// and the DATA-frame body preview.
fn printable_ratio(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 1.0;
    }
    let text = String::from_utf8_lossy(bytes);
    let total = text.chars().count().max(1);
    let printable = text.chars().filter(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t')).count();
    printable as f64 / total as f64
}

impl Registry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn drain_log(&mut self) -> Vec<String> {
        std::mem::take(&mut self.log)
    }

    /// Feeds one captured chunk for display-time decoding. Returns `None`
    /// when the connection isn't (or isn't yet known to be) HTTP/2 — the
    /// caller should fall back to its normal raw-bytes preview. Once a
    /// connection is confirmed HTTP/2, always returns `Some` (even an
    /// empty-looking note) so garbled HPACK/frame bytes are never shown
    /// for it, even when a given chunk completes no full frame on its own.
    ///
    /// Note: frames are drained for *both* directions on every call, not
    /// just the direction of the chunk just fed — a backlog in the other
    /// direction gets flushed as soon as the connection is classified, and
    /// there's no correctness reason to hold it back further. This means a
    /// decoded block attributed to one chunk occasionally includes a
    /// frame that technically arrived with a different chunk; for a
    /// display-only feature, showing everything promptly and in order
    /// matters more than attributing each line to the exact originating
    /// hook call.
    pub fn feed(&mut self, process_id: u32, connection_seq: u64, direction: shared::Direction, bytes: &[u8]) -> Option<String> {
        let key = (process_id, connection_seq);
        // Safety valve for long engine runs: hookcore's own connections
        // get cleaned up promptly (`forget`/`forget_process`, driven by
        // `ConnectionClosed`/`Hello`), but the MITM proxy path has no
        // equivalent signal into this registry yet, so its entries would
        // otherwise accumulate for the life of the engine. A handful of
        // in-flight decoders losing state mid-connection (falling back to
        // raw display until reclassified) is a far smaller cost than
        // unbounded growth.
        if self.conns.len() >= 500 && !self.conns.contains_key(&key) {
            self.conns.clear();
        }
        let state = self.conns.entry(key).or_insert_with(ConnState::new);

        match direction {
            shared::Direction::ClientToServer => state.client_buf.extend_from_slice(bytes),
            shared::Direction::ServerToClient => state.server_buf.extend_from_slice(bytes),
        }

        match classify(state, process_id, connection_seq, &mut self.log) {
            Some(true) => {}
            _ => return None,
        }

        let mut out = String::new();
        drain_direction(
            &mut state.client_buf,
            &mut state.client_pending,
            &mut state.client_decoder,
            shared::Direction::ClientToServer,
            &mut out,
            &mut state.client_clean_history,
            &mut state.client_content_length,
            &mut state.client_grpc_streams,
            &mut state.client_grpc_reassembly,
        );
        drain_direction(
            &mut state.server_buf,
            &mut state.server_pending,
            &mut state.server_decoder,
            shared::Direction::ServerToClient,
            &mut out,
            &mut state.server_clean_history,
            &mut state.server_content_length,
            &mut state.server_grpc_streams,
            &mut state.server_grpc_reassembly,
        );
        if out.is_empty() {
            out.push_str("(HTTP/2 — buffering, no complete frame in this chunk yet)");
        }
        Some(out)
    }

    /// Drops all state for one connection (call on `ConnectionClosed`) —
    /// otherwise the registry grows unbounded over a long engine run.
    pub fn forget(&mut self, process_id: u32, connection_seq: u64) {
        self.conns.remove(&(process_id, connection_seq));
    }

    /// Drops all state for every connection belonging to one process
    /// (call on a fresh hookcore `Hello`) — a reused OS pid from an
    /// earlier, fully-exited injection must never let its stale decoder
    /// state (or worse, a mid-flight HPACK dynamic table) leak into a new
    /// process's traffic. Mirrors the same stale-state cleanup already
    /// done for `intercept_state`/`edit_buffers` on `Hello`.
    pub fn forget_process(&mut self, process_id: u32) {
        self.conns.retain(|key, _| key.0 != process_id);
    }

    /// Structured, editable preview of a chunk that's still *held*
    /// (Intercept tab, not yet resolved) — the whole reason `ConnState`
    /// derives `Clone` (see its own, and `hpack::Decoder`'s, doc
    /// comments). Decodes `bytes` against a throwaway *copy* of this
    /// connection's real decode state, so a chunk that ends up edited or
    /// dropped never mutates the state every later, actually-resolved
    /// frame on this connection depends on. The real state only ever
    /// advances via `feed`, exactly as before — called once, on whatever
    /// bytes actually get resolved (original or edited), same timing as
    /// today.
    ///
    /// Returns `Raw` (meaning: fall back to the byte-level editor) when
    /// this connection isn't confirmed HTTP/2, or when `bytes` doesn't
    /// start exactly at a frame boundary — i.e. this connection already
    /// has an in-progress partial frame left over from an earlier,
    /// already-resolved chunk. That carry-over case is deliberately not
    /// supported: a byte that's part of an already-forwarded frame isn't
    /// this chunk's to re-send, and a frame that straddles the boundary
    /// between "already gone out" and "still held" can't be safely
    /// chopped into an editable piece. Real traffic observed in this
    /// project so far aligns cleanly on frame boundaries per chunk, so
    /// this is expected to be the common case, not the exception.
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

        // Discarded, not merged into `self.log` -- a chunk that's still
        // only held hasn't actually happened yet as far as Diagnostics is
        // concerned; `feed`'s own (possibly identical) classification of
        // this same connection, once this chunk is actually resolved,
        // logs for real.
        let mut scratch_log = Vec::new();
        if classify(&mut state, process_id, connection_seq, &mut scratch_log) != Some(true) {
            return PreviewedChunk::NotHttp2;
        }

        if carry_over_len != 0 {
            return PreviewedChunk::Raw;
        }

        // `classify`'s preface-match branch can drain a leading prefix
        // off the buffer (see its own doc comment) -- since `carry_over_len
        // == 0` guarantees the buffer held *only* `bytes` at that point,
        // whatever's left is always an exact suffix of `bytes`, and the
        // difference is exactly what must be re-prepended, verbatim, by
        // `reencode_frames` to reproduce the original bytes untouched.
        let (this_chunk_buf, mut decoder, grpc_streams) = match direction {
            shared::Direction::ClientToServer => (&state.client_buf, state.client_decoder.clone(), &state.client_grpc_streams),
            shared::Direction::ServerToClient => (&state.server_buf, state.server_decoder.clone(), &state.server_grpc_streams),
        };
        let leading_raw = bytes[..bytes.len() - this_chunk_buf.len()].to_vec();
        let frames = collect_editable_frames(this_chunk_buf, &mut decoder, grpc_streams);
        PreviewedChunk::Frames { leading_raw, frames }
    }

    /// A fresh clone of this connection's *current, real* decoder for
    /// `direction`, plus whether its dynamic-table portion is safe to
    /// *reference* (never write) when re-encoding — see `ConnState`'s
    /// doc comment on `client_clean_history`/`server_clean_history` for
    /// the exact condition.
    ///
    /// Deliberately **not** read at `preview` time: a snapshot taken
    /// when a chunk first gets shown could go stale by the time a human
    /// actually resolves it, if the real dynamic table moved on in the
    /// meantime (entries evicted to make room for new ones) — referencing
    /// a now-reused index would silently point the real peer at the
    /// wrong header. That can't happen here: this is called from the
    /// Forward click handler itself, at the exact moment of resolving,
    /// and TLS record encryption/decryption is inherently sequential —
    /// this connection's own hook call is *blocked* on our decision the
    /// entire time a chunk is held, so nothing else can advance this
    /// connection's state while we're holding it. Reading it fresh right
    /// here is provably the real, current state the live peer has.
    pub fn current_decoder_and_history(
        &self,
        process_id: u32,
        connection_seq: u64,
        direction: shared::Direction,
    ) -> Option<(hpack::Decoder<'static>, bool)> {
        let state = self.conns.get(&(process_id, connection_seq))?;
        Some(match direction {
            shared::Direction::ClientToServer => (state.client_decoder.clone(), state.client_clean_history),
            shared::Direction::ServerToClient => (state.server_decoder.clone(), state.server_clean_history),
        })
    }

    /// The real, already-declared `content-length` for `stream_id`, if any
    /// HEADERS block on this connection/direction has ever decoded one —
    /// including one that arrived (and was resolved) in an earlier,
    /// separate chunk than whatever's being previewed/held right now. This
    /// is the one case `apply_content_length_fix`/`content_length_corrections`
    /// can't help with (see `data_totals_by_stream`'s doc comment): once a
    /// stream's HEADERS has already gone out, its `content-length` is fixed
    /// on the wire and can't be silently rewritten by a later DATA-only
    /// edit, so the Intercept tab uses this to lock that edit to the real
    /// declared length instead of guessing or allowing a mismatch.
    pub fn declared_content_length(
        &self,
        process_id: u32,
        connection_seq: u64,
        direction: shared::Direction,
        stream_id: u32,
    ) -> Option<usize> {
        let state = self.conns.get(&(process_id, connection_seq))?;
        match direction {
            shared::Direction::ClientToServer => state.client_content_length.get(&stream_id).copied(),
            shared::Direction::ServerToClient => state.server_content_length.get(&stream_id).copied(),
        }
    }
}

/// What `Registry::preview` found for one held chunk.
pub enum PreviewedChunk {
    /// Not (yet, or ever) confirmed HTTP/2 for this connection — show the
    /// existing raw byte-level editor.
    NotHttp2,
    /// Confirmed HTTP/2, but this chunk doesn't start at a clean frame
    /// boundary (see `Registry::preview`'s doc comment) — show the
    /// existing raw byte-level editor for this one chunk specifically.
    Raw,
    /// Safe to show (and edit) structurally. `leading_raw` is almost
    /// always empty — only non-empty for the very first chunk of a
    /// connection whose literal 24-byte client preface was stripped
    /// during classification; `reencode_frames` needs it back verbatim
    /// to reproduce the original bytes when nothing's been edited.
    Frames { leading_raw: Vec<u8>, frames: Vec<EditableFrame> },
}

/// One HTTP/2 frame, decoded structurally for the Intercept tab's
/// editable preview — a different consumer than `describe_frame` (which
/// builds a human-readable *text* log line for the read-only Connections
/// tab). Reconstructed back into real wire bytes by `reencode_frames`.
pub enum EditableFrame {
    Headers { stream_id: u32, end_stream: bool, headers: Vec<(String, String)> },
    /// HPACK decode failed (most likely missing dynamic-table history
    /// from before this preview's state was cloned) — shown read-only;
    /// `raw_block` is the original, undecoded HPACK bytes, forwarded
    /// verbatim on reencode since there's nothing meaningful to rebuild
    /// from a block that couldn't be parsed in the first place.
    HeadersDecodeFailed { stream_id: u32, end_stream: bool, raw_block: Vec<u8> },
    /// `is_grpc`: whether this stream was detected (via `content-type`)
    /// as carrying gRPC's own message framing — lets the Intercept tab
    /// show a live-decoded field tree alongside the raw bytes, and lets
    /// `reencode_frames` auto-fix gRPC's internal 4-byte length prefix
    /// if an edit changes the message's size without updating it (see
    /// `fix_grpc_length_prefix`).
    Data { stream_id: u32, end_stream: bool, payload: Vec<u8>, is_grpc: bool },
    /// Everything not structurally edited: every other real frame type
    /// (SETTINGS, PING, WINDOW_UPDATE, PRIORITY, RST_STREAM, GOAWAY,
    /// PUSH_PROMISE, an unrecognized type), a HEADERS frame without
    /// END_HEADERS or a bare CONTINUATION (would need cross-frame
    /// reassembly this chunk-scoped walk deliberately doesn't attempt —
    /// see `collect_editable_frames`'s doc comment), or incomplete
    /// trailing bytes that don't yet form a complete frame. `raw` is
    /// forwarded byte-for-byte, unchanged, on reencode.
    Other { label: String, raw: Vec<u8> },
}

/// Classifies `state` as `Binary`/`PlainText` if there's enough buffered
/// data to decide, given whatever's already been classified before.
/// Returns `Some(true)` once (or already) classified `Binary` (frame-
/// level parsing should proceed), `Some(false)` once (or already)
/// classified `PlainText` (never attempt frame parsing), or `None` if
/// neither side has enough bytes yet for a confident call.
///
/// Shared by `Registry::feed` (the real, permanent classification — logs
/// into the registry's own `log`) and `Registry::preview` (a throwaway
/// speculative classification of a cloned, about-to-be-discarded state —
/// passes a scratch `Vec` so a chunk that's still only held never shows
/// up in Diagnostics before it's actually been resolved).
fn classify(state: &mut ConnState, process_id: u32, connection_seq: u64, log: &mut Vec<String>) -> Option<bool> {
    if state.classification == Classification::PlainText {
        return Some(false);
    }
    if state.classification == Classification::Binary {
        return Some(true);
    }

    // The literal 24-byte preface is deliberately *printable ASCII*
    // (`PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n` — by RFC 7540 design, so a
    // non-HTTP/2-aware server sees what looks like a harmless HTTP/1.x
    // request line and fails gracefully). That means it would fool the
    // general printable-ratio heuristic below into misreading a
    // connection we *did* catch from its true start as plain text — so
    // it must be checked first, on its own, with the client side given
    // the full benefit of the doubt up to its exact length before any
    // heuristic runs at all. The server side has no equivalent ambiguity
    // (a real SETTINGS/HEADERS/DATA frame never coincidentally looks like
    // printable text), so it can resolve via the heuristic as soon as it
    // has a frame header's worth of bytes, without waiting on the client
    // side at all.
    if state.client_buf.len() >= PREFACE.len() {
        if state.client_buf[..PREFACE.len()] == *PREFACE {
            state.classification = Classification::Binary;
            state.client_buf.drain(..PREFACE.len());
            log.push(format!(
                "http2: pid={process_id} seq={connection_seq} classified Binary (client preface matched -- \
                 caught from true connection start)"
            ));
        } else if printable_ratio(&state.client_buf[..PREFACE.len()]) > 0.85 {
            state.classification = Classification::PlainText;
            log.push(format!(
                "http2: pid={process_id} seq={connection_seq} classified PlainText (not HTTP/2-looking, \
                 first bytes: {})",
                hex_preview(&state.client_buf, PREFACE.len())
            ));
            return Some(false);
        } else {
            state.classification = Classification::Binary;
            state.client_clean_history = false;
            state.server_clean_history = false;
            log.push(format!(
                "http2: pid={process_id} seq={connection_seq} classified Binary (printable-ratio \
                 heuristic on 24+ client bytes -- preface not seen, likely attached mid-connection; \
                 HEADERS blocks may not all decode until a fresh one arrives)"
            ));
        }
    } else if state.client_buf.len() >= CLASSIFY_SAMPLE_LEN && printable_ratio(&state.client_buf) <= 0.85 {
        // Short client sample (fewer than 24 bytes) but already
        // unambiguously non-printable -- no prefix of the real preface is
        // ever non-printable (it's printable ASCII in full), so this can
        // safely commit to Binary right now rather than waiting for 24
        // bytes that will never turn this into a preface match.
        state.classification = Classification::Binary;
        state.client_clean_history = false;
        state.server_clean_history = false;
        log.push(format!(
            "http2: pid={process_id} seq={connection_seq} classified Binary via short client sample \
             (printable-ratio heuristic -- preface not seen, likely attached mid-connection; HEADERS \
             blocks may not all decode until a fresh one arrives)"
        ));
    } else if state.server_buf.len() >= CLASSIFY_SAMPLE_LEN {
        if printable_ratio(&state.server_buf) > 0.85 {
            state.classification = Classification::PlainText;
            log.push(format!(
                "http2: pid={process_id} seq={connection_seq} classified PlainText via server side (not \
                 HTTP/2-looking, first bytes: {})",
                hex_preview(&state.server_buf, CLASSIFY_SAMPLE_LEN)
            ));
            return Some(false);
        }
        state.classification = Classification::Binary;
        state.client_clean_history = false;
        state.server_clean_history = false;
        log.push(format!(
            "http2: pid={process_id} seq={connection_seq} classified Binary via server side \
             (printable-ratio heuristic -- preface not seen, likely attached mid-connection; HEADERS \
             blocks may not all decode until a fresh one arrives)"
        ));
    } else {
        // Neither side has enough bytes for a confident call yet.
        return None;
    }
    Some(true)
}

/// Walks `buf` into zero or more `EditableFrame`s. A parallel, simpler
/// walker to `drain_direction`/`describe_frame` (the read-only Connections
/// tab's text renderer), deliberately not sharing that implementation:
/// this one assumes `buf` starts exactly at a frame boundary (the
/// caller's job to guarantee — see `Registry::preview`) and stops
/// structural parsing the moment it hits anything that would need
/// carrying reassembly state *across* chunks (a HEADERS frame without
/// END_HEADERS, or a bare CONTINUATION) — the remaining bytes from that
/// point on become one final opaque `Other`, rather than attempting the
/// same cross-chunk reassembly `describe_frame` does, which would need
/// state this throwaway, chunk-scoped preview has no safe way to carry
/// forward across a Forward/Drop decision that hasn't happened yet.
fn collect_editable_frames(buf: &[u8], decoder: &mut hpack::Decoder<'static>, grpc_streams: &HashMap<u32, bool>) -> Vec<EditableFrame> {
    let mut frames = Vec::new();
    let mut pos = 0usize;
    loop {
        if buf.len() - pos < 9 {
            if pos < buf.len() {
                frames.push(EditableFrame::Other {
                    label: "(incomplete trailing bytes)".to_string(),
                    raw: buf[pos..].to_vec(),
                });
            }
            break;
        }
        let length = ((buf[pos] as usize) << 16) | ((buf[pos + 1] as usize) << 8) | (buf[pos + 2] as usize);
        let frame_type = buf[pos + 3];
        let flags = buf[pos + 4];
        let stream_id = u32::from_be_bytes([buf[pos + 5], buf[pos + 6], buf[pos + 7], buf[pos + 8]]) & 0x7fff_ffff;
        let total = 9 + length;
        if buf.len() - pos < total {
            frames.push(EditableFrame::Other {
                label: "(incomplete trailing frame)".to_string(),
                raw: buf[pos..].to_vec(),
            });
            break;
        }
        let payload = &buf[pos + 9..pos + total];

        match frame_type {
            0x0 => {
                let data = strip_padding(payload, flags).to_vec();
                let end_stream = flags & 0x1 != 0;
                let is_grpc = grpc_streams.get(&stream_id).copied().unwrap_or(false);
                frames.push(EditableFrame::Data { stream_id, end_stream, payload: data, is_grpc });
            }
            0x1 => {
                let end_headers = flags & 0x4 != 0;
                let end_stream = flags & 0x1 != 0;
                if !end_headers {
                    frames.push(EditableFrame::Other {
                        label: "(HEADERS split across CONTINUATION -- not structurally editable)".to_string(),
                        raw: buf[pos..].to_vec(),
                    });
                    return frames;
                }
                let header_block = strip_headers_framing(payload, flags);
                match decoder.decode(header_block) {
                    Ok(headers) => {
                        let headers = headers
                            .into_iter()
                            .map(|(n, v)| (String::from_utf8_lossy(&n).into_owned(), String::from_utf8_lossy(&v).into_owned()))
                            .collect();
                        frames.push(EditableFrame::Headers { stream_id, end_stream, headers });
                    }
                    Err(_) => {
                        frames.push(EditableFrame::HeadersDecodeFailed { stream_id, end_stream, raw_block: header_block.to_vec() });
                    }
                }
            }
            0x9 => {
                frames.push(EditableFrame::Other {
                    label: "(bare CONTINUATION -- not structurally editable)".to_string(),
                    raw: buf[pos..].to_vec(),
                });
                return frames;
            }
            other => {
                let label = match other {
                    0x2 => format!("PRIORITY stream={stream_id}"),
                    0x3 => format!("RST_STREAM stream={stream_id}"),
                    0x4 => format!("SETTINGS{} ({} bytes)", if flags & 0x1 != 0 { " ack" } else { "" }, payload.len()),
                    0x5 => format!("PUSH_PROMISE stream={stream_id}"),
                    0x6 => format!("PING{}", if flags & 0x1 != 0 { " ack" } else { "" }),
                    0x7 => "GOAWAY".to_string(),
                    0x8 => format!("WINDOW_UPDATE stream={stream_id}"),
                    t => format!("(frame type {t}) stream={stream_id}"),
                };
                frames.push(EditableFrame::Other { label, raw: buf[pos..pos + total].to_vec() });
            }
        }
        pos += total;
    }
    frames
}

/// Reconstructs real HTTP/2 wire bytes from a (possibly human-edited)
/// `Vec<EditableFrame>` plus whatever `leading_raw` prefix
/// `Registry::preview` reported — the Intercept tab's Forward handler
/// calls this on whatever it's holding, edited or not, to produce the
/// bytes actually sent back to hookcore's blocked hook call.
///
/// `known` is this connection's own *current, real* decoder state (see
/// `Registry::current_decoder_and_history`) — `Headers` re-encoding uses
/// it to safely *reference* already-known entries (see
/// `encode_headers_referencing_known`) instead of always spelling every
/// header out as a full literal. Never writes to any table, on either
/// side, regardless: every representation this can produce is either a
/// read-only reference to an entry already safely known to exist, or a
/// fully self-contained literal (name *and* value inline, no
/// back-reference) — HPACK's "Literal Header Field Never Indexed" (RFC
/// 7541 §6.2.3), not `hpack::Encoder`'s own incremental-indexing path.
/// That's what makes referencing safe in the first place: nothing this
/// function does ever grows or reorders a dynamic table, so a reference
/// into `known`'s table can never be invalidated by this function's own
/// output, only by traffic from elsewhere on the connection — which
/// `current_decoder_and_history`'s doc comment explains can't happen
/// while a chunk is actually held.
pub fn reencode_frames(
    leading_raw: &[u8],
    frames: &[EditableFrame],
    known: Option<&(hpack::Decoder<'static>, bool)>,
) -> Vec<u8> {
    let data_totals = data_totals_by_stream(frames);
    let mut out = leading_raw.to_vec();
    for frame in frames {
        match frame {
            EditableFrame::Headers { stream_id, end_stream, headers } => {
                let headers = apply_content_length_fix(headers, data_totals.get(stream_id).copied());
                let block = encode_headers_referencing_known(&headers, known);
                let flags = 0x4 | if *end_stream { 0x1 } else { 0 };
                write_frame_header(&mut out, 0x1, flags, *stream_id, block.len());
                out.extend_from_slice(&block);
            }
            EditableFrame::HeadersDecodeFailed { stream_id, end_stream, raw_block } => {
                let flags = 0x4 | if *end_stream { 0x1 } else { 0 };
                write_frame_header(&mut out, 0x1, flags, *stream_id, raw_block.len());
                out.extend_from_slice(raw_block);
            }
            EditableFrame::Data { stream_id, end_stream, payload, is_grpc } => {
                let payload = if *is_grpc { fix_grpc_length_prefix(payload) } else { payload.clone() };
                let flags = if *end_stream { 0x1 } else { 0 };
                write_frame_header(&mut out, 0x0, flags, *stream_id, payload.len());
                out.extend_from_slice(&payload);
            }
            EditableFrame::Other { raw, .. } => out.extend_from_slice(raw),
        }
    }
    out
}

/// Total `EditableFrame::Data` payload bytes per stream — summed across
/// however many DATA frames exist for that stream in this same held
/// chunk (a body split across several writes still has one logical
/// Content-Length). A stream with no DATA frame in this chunk at all
/// (e.g. a response HEADERS-only message, or a request whose body was
/// already sent in an earlier, separate `SSL_write` call before this
/// chunk) simply has no entry — nothing here to fix in that case.
///
/// **This gap is permanent, not a "not yet built" TODO.** Bundling a
/// HEADERS-only chunk with a DATA chunk that arrives in a later, separate
/// `SSL_write` call would require *holding* the HEADERS call open while
/// waiting for the DATA call to show up — confirmed live 2026-10-31
/// (`electron_aead.rs`'s hookcore side, not this file) that Chromium
/// serializes every `SSL_write` call for one connection onto a single
/// thread: a bounded 3-second artificial delay on every call showed each
/// one's wake strictly before the next one's entry, never overlapping.
/// Holding the first call would prevent the second from ever being
/// entered at all — a permanent deadlock of the real `NetworkService`
/// process, not just a missed optimization. When HEADERS and DATA happen
/// to land in the same `SSL_write` call (confirmed to happen for some
/// requests), this fix applies correctly; when Chromium splits them,
/// there is no safe way to retroactively fix a `content-length` that's
/// already been transmitted.
fn data_totals_by_stream(frames: &[EditableFrame]) -> std::collections::HashMap<u32, usize> {
    let mut totals = std::collections::HashMap::new();
    for frame in frames {
        if let EditableFrame::Data { stream_id, payload, .. } = frame {
            *totals.entry(*stream_id).or_insert(0) += payload.len();
        }
    }
    totals
}

/// Returns `headers` with its `content-length` entry (if any) corrected
/// to `data_total` — found live 2026-10-31: growing or shrinking a DATA
/// body without also updating this header produces a request the real
/// server correctly rejects (confirmed directly: an edit that changed a
/// 35-byte body to 37 bytes failed every time until `content-length` was
/// manually updated to match, and even an off-by-one — 36 instead of 37
/// — still failed). `reencode_frames` already knows the real edited body
/// size, so there's no reason to make a person compute and retype it by
/// hand every time; this keeps it in sync automatically. Only ever
/// rewrites a `content-length` header that's already present — never
/// injects one that wasn't there, and never touches anything when
/// `data_total` is `None` (no DATA frame for this stream in this chunk).
/// Corrects a gRPC DATA frame payload's internal 4-byte big-endian
/// message-length prefix to match how many bytes actually follow it —
/// the same "only ever correct an already-identified value, never
/// guess a boundary" rule `apply_content_length_fix` follows for
/// HTTP/2's own `content-length` header, applied to gRPC's length
/// living as raw bytes inside the body instead of in a text header.
///
/// Scoped to the single-message-fills-the-whole-frame case (confirmed
/// live 2026-11-23 as the overwhelmingly common real shape for unary
/// RPCs — see `grpc_http2_scoping.md`): "already valid, nothing to
/// fix" means EVERY byte of `payload` is accounted for by one or more
/// complete messages with nothing left over (covers both the ordinary
/// single-message case and a genuine multi-message frame nobody
/// edited) — checking only "found at least one complete message"
/// isn't enough: a GROWING edit leaves a stale, too-SMALL declared
/// length behind, which still parses as one "complete" (just
/// truncated) message with the edit's extra bytes left over
/// unconsumed, so full consumption is the real test. Whenever that
/// full-consumption check fails, this rewrites the length as if the
/// WHOLE payload were meant to be one message — correct for the
/// common single-message case in both directions (growing or
/// shrinking), and a known, accepted residual gap for the rarer case
/// of editing one message's size within a genuine multi-message frame
/// (declining that case outright, rather than guessing a boundary,
/// would need distinguishing it from the single-message case first,
/// which isn't attempted here).
fn fix_grpc_length_prefix(payload: &[u8]) -> Vec<u8> {
    if payload.len() < 5 {
        return payload.to_vec();
    }
    // "Already valid" means EVERY byte is accounted for by complete
    // messages, not just "found at least one" -- a stale, too-SMALL
    // declared length (the shape a GROWING edit leaves behind) still
    // parses as one "complete" message by itself, just a truncated
    // one, with the edit's extra bytes left over unconsumed. Checking
    // only `!messages.is_empty()` (an earlier version of this function)
    // missed exactly this case: it only ever caught shrink-direction
    // staleness (where the stale, too-LARGE length makes the probe
    // find zero complete messages, consistently).
    let mut probe = crate::grpc::Reassembly::default();
    let messages = probe.feed(payload);
    let consumed: usize = messages.iter().map(|m| 5 + m.len()).sum();
    if !messages.is_empty() && consumed == payload.len() {
        return payload.to_vec();
    }
    let declared = u32::from_be_bytes([payload[1], payload[2], payload[3], payload[4]]) as usize;
    let actual = payload.len() - 5;
    if declared == actual {
        return payload.to_vec();
    }
    let mut fixed = payload.to_vec();
    fixed[1..5].copy_from_slice(&(actual as u32).to_be_bytes());
    fixed
}

fn apply_content_length_fix(headers: &[(String, String)], data_total: Option<usize>) -> Vec<(String, String)> {
    let Some(total) = data_total else {
        return headers.to_vec();
    };
    headers
        .iter()
        .map(|(name, value)| {
            if name.eq_ignore_ascii_case("content-length") {
                (name.clone(), total.to_string())
            } else {
                (name.clone(), value.clone())
            }
        })
        .collect()
}

/// Which `content-length` headers `reencode_frames` would silently
/// correct, as `(stream_id, old_value, new_value)` — called once, only
/// at the moment a held chunk is actually forwarded, so the correction
/// (made on every call to `reencode_frames` itself, including the
/// continuous re-renders that compute the live byte-count preview) gets
/// surfaced to a person exactly once per real edit rather than spammed
/// into Diagnostics on every UI frame.
pub fn content_length_corrections(frames: &[EditableFrame]) -> Vec<(u32, String, String)> {
    let data_totals = data_totals_by_stream(frames);
    let mut corrections = Vec::new();
    for frame in frames {
        let EditableFrame::Headers { stream_id, headers, .. } = frame else {
            continue;
        };
        let Some(&total) = data_totals.get(stream_id) else {
            continue;
        };
        for (name, value) in headers {
            if name.eq_ignore_ascii_case("content-length") {
                let correct = total.to_string();
                if *value != correct {
                    corrections.push((*stream_id, value.clone(), correct));
                }
            }
        }
    }
    corrections
}

fn write_frame_header(out: &mut Vec<u8>, frame_type: u8, flags: u8, stream_id: u32, length: usize) {
    out.push(((length >> 16) & 0xff) as u8);
    out.push(((length >> 8) & 0xff) as u8);
    out.push((length & 0xff) as u8);
    out.push(frame_type);
    out.push(flags);
    out.extend_from_slice(&(stream_id & 0x7fff_ffff).to_be_bytes());
}

/// RFC 7541 Appendix A's fixed static table — identical, by spec, for
/// every compliant HPACK implementation, independent of any connection's
/// own history. Using it (for a full `(name, value)` match, or just a
/// `name` match) never depends on — or risks desyncing — the dynamic
/// table's connection-specific state, the exact thing `reencode_frames`
/// avoids entirely. Duplicated here rather than reused from the vendored
/// `hpack` fork's own private copy of the same RFC-fixed table, which
/// isn't worth exposing just for this.
const STATIC_TABLE: &[(&[u8], &[u8])] = &[
    (b":authority", b""),
    (b":method", b"GET"),
    (b":method", b"POST"),
    (b":path", b"/"),
    (b":path", b"/index.html"),
    (b":scheme", b"http"),
    (b":scheme", b"https"),
    (b":status", b"200"),
    (b":status", b"204"),
    (b":status", b"206"),
    (b":status", b"304"),
    (b":status", b"400"),
    (b":status", b"404"),
    (b":status", b"500"),
    (b"accept-", b""),
    (b"accept-encoding", b"gzip, deflate"),
    (b"accept-language", b""),
    (b"accept-ranges", b""),
    (b"accept", b""),
    (b"access-control-allow-origin", b""),
    (b"age", b""),
    (b"allow", b""),
    (b"authorization", b""),
    (b"cache-control", b""),
    (b"content-disposition", b""),
    (b"content-encoding", b""),
    (b"content-language", b""),
    (b"content-length", b""),
    (b"content-location", b""),
    (b"content-range", b""),
    (b"content-type", b""),
    (b"cookie", b""),
    (b"date", b""),
    (b"etag", b""),
    (b"expect", b""),
    (b"expires", b""),
    (b"from", b""),
    (b"host", b""),
    (b"if-match", b""),
    (b"if-modified-since", b""),
    (b"if-none-match", b""),
    (b"if-range", b""),
    (b"if-unmodified-since", b""),
    (b"last-modified", b""),
    (b"link", b""),
    (b"location", b""),
    (b"max-forwards", b""),
    (b"proxy-authenticate", b""),
    (b"proxy-authorization", b""),
    (b"range", b""),
    (b"referer", b""),
    (b"refresh", b""),
    (b"retry-after", b""),
    (b"server", b""),
    (b"set-cookie", b""),
    (b"strict-transport-security", b""),
    (b"transfer-encoding", b""),
    (b"user-agent", b""),
    (b"vary", b""),
    (b"via", b""),
    (b"www-authenticate", b""),
];

/// Re-encodes `headers`, picking the most compact *safe* representation
/// available for each one, in order: an exact or name-only match in
/// `known`'s real decoder state (covers the static table too, plus —
/// only when that connection's `clean_history` holds — genuinely
/// unchanged headers via a short dynamic-table reference instead of a
/// full literal); failing that (or when `known` is `None`, e.g. the
/// connection isn't tracked at all), the same lookup against just the
/// fixed static table; failing that, a full literal (the only option
/// left for anything the fixed static table has no slot for — most
/// custom/modern headers, e.g. `sec-ch-ua`, have no static-table entry at
/// all).
///
/// Every representation here is either a read-only reference to an
/// already-safely-known entry, or a self-contained literal — this
/// function never *writes* a dynamic-table entry of its own, on either
/// decoder's table, regardless of path. That's deliberate: a `known`
/// decoder's dynamic-table portion is trustworthy to *reference* exactly
/// because nothing (including this re-encoding) ever adds to or alters
/// it — see `Registry::current_decoder_and_history`'s and `ConnState`'s
/// doc comments for the full safety argument (TLS's own sequential
/// encrypt/decrypt ordering plus the hold-for-decision block together
/// guarantee nothing else can move this connection's real table in the
/// meantime).
///
/// Found live: a first version using full literals unconditionally for
/// *every* header correctly round-tripped but bloated a real ~45-byte
/// request header block to 600+ bytes — comfortably past
/// `tls_seal_record`'s own fixed output-buffer size check, which then
/// silently refused the edit and sent the chunk unedited instead. Adding
/// the static table (plus Huffman-coded string literals,
/// `encode_hpack_string`) closed some of that gap; it still couldn't
/// touch a *repeated* request on an established connection, where the
/// real encoder's own dynamic table does nearly all the compression
/// work — exactly this function's main reason for existing.
fn encode_headers_referencing_known(headers: &[(String, String)], known: Option<&(hpack::Decoder<'static>, bool)>) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, value) in headers {
        let name_bytes = name.as_bytes();
        let value_bytes = value.as_bytes();

        let lookup = known
            .and_then(|(decoder, clean_history)| {
                decoder
                    .find_header_index(name_bytes, value_bytes)
                    .filter(|&(index, _)| index <= STATIC_TABLE.len() || *clean_history)
            })
            .or_else(|| {
                if known.is_some() {
                    // Already checked above via the real decoder, which
                    // covers the static table too -- a second, separate
                    // static-only scan here would only ever redundantly
                    // confirm "no match", never find anything new.
                    return None;
                }
                STATIC_TABLE
                    .iter()
                    .position(|&(n, v)| n == name_bytes && v == value_bytes)
                    .map(|i| (i + 1, true))
                    .or_else(|| STATIC_TABLE.iter().position(|&(n, _)| n == name_bytes).map(|i| (i + 1, false)))
            });

        match lookup {
            Some((index, true)) => {
                // "Indexed Header Field" (RFC 7541 §6.1) — a 1-based
                // index; the 7-bit prefix fits every static-table entry
                // (61 total) directly, and `encode_prefixed_integer`
                // handles a larger dynamic-table index correctly too.
                encode_prefixed_integer(index, 7, 0x80, &mut out);
            }
            Some((index, false)) => {
                // "Literal Header Field Never Indexed" with an indexed
                // name (RFC 7541 §6.2.3) — still never writes the
                // dynamic table, just skips re-spelling a name that's
                // already known by index.
                encode_prefixed_integer(index, 4, 0x10, &mut out);
                encode_hpack_string(value_bytes, &mut out);
            }
            None => {
                // No match anywhere safe -- full literal (index=0 means
                // "literal name follows").
                out.push(0x10);
                encode_hpack_string(name_bytes, &mut out);
                encode_hpack_string(value_bytes, &mut out);
            }
        }
    }
    out
}

/// One HPACK "string literal": a length-prefixed byte string, Huffman-
/// coded (RFC 7541 Appendix B) when that's actually smaller than the
/// plain bytes, plain otherwise — matching how real HPACK encoders
/// choose, and the specific thing that keeps re-encoded headers close to
/// their original wire size instead of inflating well past it.
fn encode_hpack_string(s: &[u8], out: &mut Vec<u8>) {
    let huffman = huffman_encode(s);
    if huffman.len() < s.len() {
        encode_prefixed_integer(huffman.len(), 7, 0x80, out);
        out.extend_from_slice(&huffman);
    } else {
        encode_prefixed_integer(s.len(), 7, 0x00, out);
        out.extend_from_slice(s);
    }
}

/// Huffman-encodes `bytes` per RFC 7541 Appendix B, reusing the vendored
/// `hpack` fork's own decode table (made `pub` for exactly this — see
/// that fork's doc comment) rather than retyping a 257-entry bit-pattern
/// table independently, which would be real new room for a transcription
/// error with no cross-check. `(code, code_len)` per entry is `code`
/// right-aligned within its low `code_len` bits — packed here MSB-first
/// into the output, padding any leftover bits at the end with the
/// high-order bits of the EOS symbol's own code, per spec.
fn huffman_encode(bytes: &[u8]) -> Vec<u8> {
    let (eos_code, eos_len) = hpack::huffman::HUFFMAN_CODE_TABLE[256];
    let mut out = Vec::new();
    let mut acc: u64 = 0;
    let mut acc_bits: u32 = 0;
    for &b in bytes {
        let (code, len) = hpack::huffman::HUFFMAN_CODE_TABLE[b as usize];
        acc = (acc << len as u32) | code as u64;
        acc_bits += len as u32;
        while acc_bits >= 8 {
            acc_bits -= 8;
            out.push(((acc >> acc_bits) & 0xFF) as u8);
        }
    }
    if acc_bits > 0 {
        let pad_len = 8 - acc_bits;
        let eos_high_bits = (eos_code as u64) >> (eos_len as u32 - pad_len);
        let last_byte = ((acc << pad_len) | eos_high_bits) & 0xFF;
        out.push(last_byte as u8);
    }
    out
}

/// HPACK's prefix-integer encoding (RFC 7541 §5.1): `flag_byte` carries
/// whatever fixed high bits belong in the representation's first byte
/// (e.g. the H-bit for a string length), with `value` encoded into the
/// low `prefix_bits` bits of that same byte, continuing into further
/// bytes if it doesn't fit — handled properly here (not just assumed to
/// always fit the prefix) since real header values can easily exceed it.
fn encode_prefixed_integer(value: usize, prefix_bits: u8, flag_byte: u8, out: &mut Vec<u8>) {
    let max_prefix = (1usize << prefix_bits) - 1;
    if value < max_prefix {
        out.push(flag_byte | value as u8);
        return;
    }
    out.push(flag_byte | max_prefix as u8);
    let mut remaining = value - max_prefix;
    while remaining >= 128 {
        out.push(((remaining % 128) | 0x80) as u8);
        remaining /= 128;
    }
    out.push(remaining as u8);
}

fn drain_direction(
    buf: &mut Vec<u8>,
    pending: &mut Option<PendingHeaderBlock>,
    decoder: &mut hpack::Decoder<'static>,
    direction: shared::Direction,
    out: &mut String,
    clean_history: &mut bool,
    content_length: &mut HashMap<u32, usize>,
    grpc_streams: &mut HashMap<u32, bool>,
    grpc_reassembly: &mut HashMap<u32, crate::grpc::Reassembly>,
) {
    loop {
        if buf.len() < 9 {
            break;
        }
        let length = ((buf[0] as usize) << 16) | ((buf[1] as usize) << 8) | (buf[2] as usize);
        let frame_type = buf[3];
        let flags = buf[4];
        let stream_id = u32::from_be_bytes([buf[5], buf[6], buf[7], buf[8]]) & 0x7fff_ffff;
        let total = 9 + length;
        if buf.len() < total {
            break;
        }
        let payload = buf[9..total].to_vec();
        buf.drain(..total);
        describe_frame(
            frame_type, flags, stream_id, &payload, pending, decoder, direction, out, clean_history, content_length,
            grpc_streams, grpc_reassembly,
        );
    }
}

fn describe_frame(
    frame_type: u8,
    flags: u8,
    stream_id: u32,
    payload: &[u8],
    pending: &mut Option<PendingHeaderBlock>,
    decoder: &mut hpack::Decoder<'static>,
    direction: shared::Direction,
    out: &mut String,
    clean_history: &mut bool,
    content_length: &mut HashMap<u32, usize>,
    grpc_streams: &mut HashMap<u32, bool>,
    grpc_reassembly: &mut HashMap<u32, crate::grpc::Reassembly>,
) {
    let dir = match direction {
        shared::Direction::ClientToServer => "-->",
        shared::Direction::ServerToClient => "<--",
    };
    match frame_type {
        0x0 => {
            // DATA
            let data = strip_padding(payload, flags);
            let end_stream = flags & 0x1 != 0;
            out.push_str(&format!("{dir} DATA stream={stream_id} len={} end_stream={end_stream}\n", data.len()));
            out.push_str(&preview_bytes(data));
            if !out.ends_with('\n') {
                out.push('\n');
            }
            if grpc_streams.get(&stream_id).copied().unwrap_or(false) {
                append_decoded_grpc_messages(grpc_reassembly.entry(stream_id).or_default(), data, out);
            }
        }
        0x1 => {
            // HEADERS
            let end_headers = flags & 0x4 != 0;
            let end_stream = flags & 0x1 != 0;
            let header_block = strip_headers_framing(payload, flags);
            if end_headers {
                out.push_str(&format!("{dir} HEADERS stream={stream_id} end_stream={end_stream}\n"));
                if !append_decoded_headers(decoder, header_block, out, content_length, grpc_streams, stream_id) {
                    *clean_history = false;
                }
            } else {
                *pending = Some(PendingHeaderBlock { stream_id, buf: header_block.to_vec(), end_stream });
            }
        }
        0x9 => {
            // CONTINUATION — only meaningful while a HEADERS block on the
            // same stream is still open; anything else is a malformed
            // stream and is silently ignored rather than guessed at.
            let end_headers = flags & 0x4 != 0;
            if let Some(p) = pending.as_mut() {
                if p.stream_id == stream_id {
                    p.buf.extend_from_slice(payload);
                    if end_headers {
                        let p = pending.take().expect("checked Some above");
                        out.push_str(&format!("{dir} HEADERS stream={stream_id} end_stream={}\n", p.end_stream));
                        if !append_decoded_headers(decoder, &p.buf, out, content_length, grpc_streams, stream_id) {
                            *clean_history = false;
                        }
                    }
                }
            }
        }
        0x4 => {
            let ack = flags & 0x1 != 0;
            out.push_str(&format!("{dir} SETTINGS{} ({} bytes)\n", if ack { " ack" } else { "" }, payload.len()));
        }
        0x3 => out.push_str(&format!("{dir} RST_STREAM stream={stream_id}\n")),
        0x6 => out.push_str(&format!("{dir} PING{}\n", if flags & 0x1 != 0 { " ack" } else { "" })),
        0x7 => out.push_str(&format!("{dir} GOAWAY\n")),
        0x8 => out.push_str(&format!("{dir} WINDOW_UPDATE stream={stream_id}\n")),
        0x2 => out.push_str(&format!("{dir} PRIORITY stream={stream_id}\n")),
        0x5 => out.push_str(&format!("{dir} PUSH_PROMISE stream={stream_id}\n")),
        other => out.push_str(&format!("{dir} (frame type {other}) stream={stream_id} len={}\n", payload.len())),
    }
}

fn strip_padding(payload: &[u8], flags: u8) -> &[u8] {
    if flags & 0x8 == 0 || payload.is_empty() {
        return payload;
    }
    let pad_len = payload[0] as usize;
    let rest = &payload[1..];
    if pad_len > rest.len() {
        return rest;
    }
    &rest[..rest.len() - pad_len]
}

fn strip_headers_framing(payload: &[u8], flags: u8) -> &[u8] {
    let mut p = payload;
    let padded = flags & 0x8 != 0;
    let has_priority = flags & 0x20 != 0;
    let mut pad_len = 0usize;
    if padded {
        if p.is_empty() {
            return p;
        }
        pad_len = p[0] as usize;
        p = &p[1..];
    }
    if has_priority {
        if p.len() < 5 {
            return p;
        }
        p = &p[5..]; // 4-byte stream dependency (+ exclusive bit) + 1-byte weight
    }
    if pad_len > p.len() {
        return p;
    }
    &p[..p.len() - pad_len]
}

/// Returns whether the decode succeeded — callers latch their
/// direction's `*_clean_history` flag `false` on a `false` return, since
/// a decode failure here means this decoder's dynamic-table state is no
/// longer trustworthy for anything past this point (see `ConnState`'s
/// doc comment on those two fields).
fn append_decoded_headers(
    decoder: &mut hpack::Decoder<'static>,
    block: &[u8],
    out: &mut String,
    content_length: &mut HashMap<u32, usize>,
    grpc_streams: &mut HashMap<u32, bool>,
    stream_id: u32,
) -> bool {
    match decoder.decode(block) {
        Ok(headers) => {
            for (name, value) in headers {
                out.push_str("  ");
                out.push_str(&String::from_utf8_lossy(&name));
                out.push_str(": ");
                out.push_str(&String::from_utf8_lossy(&value));
                out.push('\n');
                // Latched (not overwritten) the first time this stream's
                // real content-length is seen -- a stream only ever gets
                // one HEADERS block with one such header, so this is
                // belt-and-suspenders against a CONTINUATION-split block
                // walking this twice, not an expected real conflict.
                if name.eq_ignore_ascii_case(b"content-length") {
                    if let Ok(n) = String::from_utf8_lossy(&value).parse::<usize>() {
                        content_length.entry(stream_id).or_insert(n);
                    }
                }
                // Same latch-once pattern, for gRPC-stream detection —
                // see `crate::grpc`'s own module doc.
                if name.eq_ignore_ascii_case(b"content-type") && crate::grpc::is_grpc_content_type(&value) {
                    grpc_streams.entry(stream_id).or_insert(true);
                }
            }
            true
        }
        Err(_) => {
            // HPACK's dynamic table is cumulative across the whole
            // connection — one decode error here means every later
            // HEADERS block on this connection is now also at risk of
            // decoding wrong (or erroring), not just this one. Say so
            // plainly rather than silently showing nothing.
            out.push_str("  (HPACK decode error -- further headers on this connection may not decode correctly either)\n");
            false
        }
    }
}

fn preview_bytes(data: &[u8]) -> String {
    if data.is_empty() {
        return String::new();
    }
    if printable_ratio(data) > 0.85 {
        String::from_utf8_lossy(data).into_owned()
    } else {
        format!("(binary, {} bytes)", data.len())
    }
}

/// Feeds one DATA frame's body into this stream's gRPC reassembly
/// buffer and appends a decoded field tree for every complete message
/// that results, alongside (never replacing) the raw preview
/// `describe_frame` already wrote above — see `crate::grpc`'s own
/// module doc for why this never guesses a message's structure with
/// false confidence.
/// Decodes a single DATA frame's payload as gRPC, in isolation — for
/// the Intercept tab's live preview of a held, possibly-edited chunk,
/// which deliberately does NOT carry stateful reassembly across chunks
/// (same reasoning `collect_editable_frames`'s own doc comment gives
/// for not reassembling HEADERS/CONTINUATION across chunks either).
/// Returns an empty string for a payload that decodes to zero messages
/// or doesn't decode at all — the caller shows nothing extra in that
/// case rather than a confusing blank section.
pub fn decode_grpc_payload_standalone(payload: &[u8]) -> String {
    let mut out = String::new();
    let mut reassembly = crate::grpc::Reassembly::default();
    append_decoded_grpc_messages(&mut reassembly, payload, &mut out);
    out
}

fn append_decoded_grpc_messages(reassembly: &mut crate::grpc::Reassembly, data: &[u8], out: &mut String) {
    for message in reassembly.feed(data) {
        match crate::grpc::decode_message(&message) {
            Some(tree) if !tree.is_empty() => {
                out.push_str(&format!("  gRPC message ({} bytes):\n", message.len()));
                out.push_str(&tree);
            }
            Some(_) => out.push_str("  gRPC message (0 bytes, no fields)\n"),
            None => out.push_str(&format!("  gRPC message ({} bytes, did not decode as protobuf)\n", message.len())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hpack::Encoder;

    fn frame(frame_type: u8, flags: u8, stream_id: u32, payload: &[u8]) -> Vec<u8> {
        let len = payload.len();
        let mut out = vec![
            ((len >> 16) & 0xff) as u8,
            ((len >> 8) & 0xff) as u8,
            (len & 0xff) as u8,
            frame_type,
            flags,
        ];
        out.extend_from_slice(&stream_id.to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    /// Real request+response shape: client HEADERS (END_HEADERS|END_STREAM,
    /// no body — a GET), server SETTINGS + HEADERS (END_HEADERS only) +
    /// DATA (END_STREAM). Confirms frame parsing, HPACK decode, and
    /// pseudo-header/body display all work together, not just in
    /// isolation.
    #[test]
    fn decodes_request_and_response() {
        let mut registry = Registry::new();
        let (pid, seq) = (1234u32, 1u64);

        let mut enc = Encoder::new();
        let req_headers = enc.encode(vec![
            (&b":method"[..], &b"GET"[..]),
            (&b":path"[..], &b"/"[..]),
            (&b":authority"[..], &b"example.com"[..]),
        ]);
        let mut client_bytes = PREFACE.to_vec();
        client_bytes.extend(frame(0x1, 0x4 | 0x1, 1, &req_headers)); // HEADERS, END_HEADERS|END_STREAM

        let out = registry
            .feed(pid, seq, shared::Direction::ClientToServer, &client_bytes)
            .expect("24-byte preface should classify this connection as HTTP/2");
        assert!(out.contains(":method: GET"), "got: {out}");
        assert!(out.contains(":path: /"), "got: {out}");
        assert!(out.contains(":authority: example.com"), "got: {out}");

        let mut enc2 = Encoder::new();
        let resp_headers = enc2.encode(vec![(&b":status"[..], &b"200"[..]), (&b"content-type"[..], &b"text/plain"[..])]);
        let mut server_bytes = frame(0x4, 0x0, 0, &[]); // SETTINGS
        server_bytes.extend(frame(0x1, 0x4, 1, &resp_headers)); // HEADERS, END_HEADERS only
        server_bytes.extend(frame(0x0, 0x1, 1, b"hello world")); // DATA, END_STREAM

        let out = registry
            .feed(pid, seq, shared::Direction::ServerToClient, &server_bytes)
            .expect("already classified as HTTP/2 by the client side");
        assert!(out.contains("SETTINGS"), "got: {out}");
        assert!(out.contains(":status: 200"), "got: {out}");
        assert!(out.contains("content-type: text/plain"), "got: {out}");
        assert!(out.contains("DATA stream=1"), "got: {out}");
        assert!(out.contains("hello world"), "got: {out}");
    }

    /// End-to-end through the real `Registry::feed()` path (not just
    /// `crate::grpc`'s own unit tests in isolation): a HEADERS frame
    /// declaring `content-type: application/grpc` on a stream, followed
    /// by a DATA frame carrying real gRPC message framing, produces a
    /// decoded field-tree line in the Connections-tab text — using the
    /// EXACT bytes captured live 2026-11-23 from a real
    /// `google.golang.org/grpc` server's `ServerReflectionResponse`
    /// (see grpc_http2_scoping.md): 1-byte compressed-flag (0x00) +
    /// 4-byte length (3) + protobuf bytes `3a 01 2a` (field 7,
    /// length-delimited, 1 byte: 0x2a).
    #[test]
    fn grpc_data_frame_decodes_to_a_field_tree_on_a_detected_grpc_stream() {
        let mut registry = Registry::new();
        let (pid, seq) = (1234u32, 1u64);

        let mut enc = Encoder::new();
        let req_headers = enc.encode(vec![
            (&b":method"[..], &b"POST"[..]),
            (&b":path"[..], &b"/grpc.health.v1.Health/Check"[..]),
            (&b"content-type"[..], &b"application/grpc"[..]),
        ]);
        let mut client_bytes = PREFACE.to_vec();
        client_bytes.extend(frame(0x1, 0x4, 1, &req_headers)); // HEADERS, END_HEADERS only

        let out = registry
            .feed(pid, seq, shared::Direction::ClientToServer, &client_bytes)
            .expect("24-byte preface should classify this connection as HTTP/2");
        assert!(out.contains("content-type: application/grpc"), "got: {out}");

        let grpc_message_frame: &[u8] = &[0x00, 0x00, 0x00, 0x00, 0x03, 0x3a, 0x01, 0x2a];
        let data_frame = frame(0x0, 0x1, 1, grpc_message_frame); // DATA, END_STREAM

        let out = registry
            .feed(pid, seq, shared::Direction::ClientToServer, &data_frame)
            .expect("already classified as HTTP/2");
        assert!(out.contains("gRPC message (3 bytes)"), "got: {out}");
        assert!(out.contains("field 7"), "got: {out}");
    }

    /// The core of the Intercept tab's content-length lock: `feed()` (the
    /// path that runs for *all* traffic, not just held chunks) must latch
    /// a stream's declared `content-length` the moment its HEADERS block
    /// decodes, so a later, separate chunk holding only that stream's DATA
    /// can look it up even though its own HEADERS already went out.
    #[test]
    fn feed_remembers_a_streams_declared_content_length() {
        let mut registry = Registry::new();
        let mut enc = Encoder::new();
        let req_headers = enc.encode(vec![
            (&b":method"[..], &b"POST"[..]),
            (&b":path"[..], &b"/"[..]),
            (&b"content-length"[..], &b"42"[..]),
        ]);
        let mut client_bytes = PREFACE.to_vec();
        client_bytes.extend(frame(0x1, 0x4, 1, &req_headers)); // HEADERS, END_HEADERS only -- DATA arrives later

        registry
            .feed(1, 1, shared::Direction::ClientToServer, &client_bytes)
            .expect("preface should classify this connection as HTTP/2");

        assert_eq!(registry.declared_content_length(1, 1, shared::Direction::ClientToServer, 1), Some(42));
        // Wrong direction, stream, or connection must never see it.
        assert_eq!(registry.declared_content_length(1, 1, shared::Direction::ServerToClient, 1), None);
        assert_eq!(registry.declared_content_length(1, 1, shared::Direction::ClientToServer, 2), None);
        assert_eq!(registry.declared_content_length(1, 2, shared::Direction::ClientToServer, 1), None);
    }

    #[test]
    fn forget_clears_a_streams_declared_content_length() {
        let mut registry = Registry::new();
        let mut enc = Encoder::new();
        let req_headers = enc.encode(vec![(&b"content-length"[..], &b"7"[..])]);
        let mut client_bytes = PREFACE.to_vec();
        client_bytes.extend(frame(0x1, 0x4, 1, &req_headers));
        registry.feed(1, 1, shared::Direction::ClientToServer, &client_bytes);
        assert_eq!(registry.declared_content_length(1, 1, shared::Direction::ClientToServer, 1), Some(7));

        registry.forget(1, 1);
        assert_eq!(registry.declared_content_length(1, 1, shared::Direction::ClientToServer, 1), None);
    }

    #[test]
    fn non_http2_connections_fall_back_to_raw_display() {
        let mut registry = Registry::new();
        // Plain, printable ASCII text classifies PlainText immediately
        // from one side alone -- no need to wait for the other direction.
        let out = registry.feed(1, 1, shared::Direction::ClientToServer, b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n");
        assert!(out.is_none(), "plain HTTP/1.1 text should never attempt frame parsing");
        let out = registry.feed(1, 1, shared::Direction::ServerToClient, b"HTTP/1.1 200 OK\r\n\r\n");
        assert!(out.is_none(), "connection already classified PlainText -- stays that way");
    }

    /// Any binary-looking first sample from *either* side is enough to
    /// classify a connection as HTTP/2-shaped, not only the literal client
    /// preface -- a raw SETTINGS frame (server side) is one concrete case.
    #[test]
    fn binary_looking_server_bytes_classify_without_client_preface() {
        let mut registry = Registry::new();
        let settings = frame(0x4, 0x0, 0, &[0, 3, 0, 0, 0, 100]); // one SETTINGS entry, id=3 (MAX_CONCURRENT_STREAMS)=100

        let out = registry
            .feed(1, 1, shared::Direction::ServerToClient, &settings)
            .expect("binary-looking first bytes on the server side should classify Binary on their own");
        assert!(out.contains("SETTINGS"), "got: {out}");
    }

    /// The core case this module exists to handle correctly: hookcore
    /// attached *after* the connection's true start (the literal 24-byte
    /// client preface was never captured, same as any real mid-stream
    /// attach), yet a DATA frame body still decodes perfectly -- because
    /// DATA frames were never HPACK-compressed in the first place, their
    /// readability never depended on catching the connection's start.
    #[test]
    fn data_frames_decode_without_ever_seeing_the_preface() {
        let mut registry = Registry::new();
        // No PREFACE anywhere in this feed -- simulates attaching mid-
        // connection, after the real preface and any earlier frames
        // already went out unseen.
        let mid_stream_bytes = frame(0x0, 0x1, 1, b"{\"ok\":true}"); // DATA, END_STREAM, real JSON body

        let out = registry
            .feed(1, 1, shared::Direction::ClientToServer, &mid_stream_bytes)
            .expect("binary-looking DATA frame bytes should classify Binary even without the preface");
        assert!(out.contains("DATA stream=1"), "got: {out}");
        assert!(out.contains(r#"{"ok":true}"#), "got: {out}");
    }

    /// Companion to the above: a HEADERS block captured without the
    /// dynamic-table history from earlier (unseen) frames may genuinely
    /// fail to decode -- but that failure must be scoped to *that block*,
    /// reported inline, and must not prevent a *later* DATA frame on the
    /// same connection (which needs no HPACK state at all) from decoding
    /// correctly. This is the specific behavior the old all-or-nothing
    /// classifier got wrong.
    #[test]
    fn headers_decode_failure_does_not_block_later_data_frames() {
        let mut registry = Registry::new();
        // A HEADERS frame whose payload is *not* a valid HPACK block (a
        // dynamic-table-index reference the decoder has never built up,
        // since this decoder's dynamic table starts empty) -- forces a
        // real decode error, not a contrived one.
        let bogus_headers = frame(0x1, 0x4 | 0x1, 1, &[0xBE]); // indexed field, index 62 -- out of range on a fresh table
        let data = frame(0x0, 0x1, 3, b"still readable");
        let mut bytes = bogus_headers;
        bytes.extend(data);

        let out = registry.feed(1, 1, shared::Direction::ClientToServer, &bytes).expect("binary-looking, classifies");
        assert!(out.contains("HPACK decode error"), "got: {out}");
        assert!(out.contains("DATA stream=3"), "the later DATA frame must still be processed -- got: {out}");
        assert!(out.contains("still readable"), "the later DATA frame's body must still decode -- got: {out}");
    }

    /// A header block split across a HEADERS frame (no END_HEADERS) and a
    /// following CONTINUATION frame (END_HEADERS) must be reassembled into
    /// one HPACK block before decoding — decoding either fragment alone
    /// would either error or silently decode nonsense.
    #[test]
    fn continuation_frames_are_reassembled() {
        let mut registry = Registry::new();
        let (pid, seq) = (1u32, 1u64);

        let mut enc = Encoder::new();
        let headers = enc.encode(vec![(&b":method"[..], &b"POST"[..]), (&b":path"[..], &b"/upload"[..])]);
        let (first, rest) = headers.split_at(headers.len() / 2);
        let mut client_bytes = PREFACE.to_vec();
        client_bytes.extend(frame(0x1, 0x0, 1, first)); // HEADERS, no END_HEADERS
        client_bytes.extend(frame(0x9, 0x4, 1, rest)); // CONTINUATION, END_HEADERS

        let out = registry.feed(pid, seq, shared::Direction::ClientToServer, &client_bytes).unwrap();
        assert!(out.contains(":method: POST"), "got: {out}");
        assert!(out.contains(":path: /upload"), "got: {out}");
    }

    /// Two real connections that happen to share a `connection.seq` (true
    /// whenever they belong to different processes — hookcore's seq
    /// counter resets per injected process, and the MITM proxy keeps a
    /// wholly separate counter under `process_id: 0`) must not share
    /// decoder state. Feeds process A's real HTTP/2 preface, then process
    /// B's plain HTTP/1.1 traffic under the same bare `seq`, and confirms
    /// B is independently classified `Other` rather than inheriting A's
    /// `Http2` classification (which would otherwise try to frame-parse
    /// B's plain-text bytes as binary and panic or print garbage).
    #[test]
    fn same_seq_different_process_does_not_cross_contaminate() {
        let mut registry = Registry::new();
        let seq = 1u64;

        let out_a = registry.feed(111, seq, shared::Direction::ClientToServer, PREFACE);
        assert!(out_a.is_some(), "process A is real HTTP/2");

        registry.feed(222, seq, shared::Direction::ClientToServer, b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n");
        let out_b = registry.feed(222, seq, shared::Direction::ServerToClient, b"HTTP/1.1 200 OK\r\n\r\n");
        assert!(out_b.is_none(), "process B's plain HTTP/1.1 must classify independently as Other");
    }

    /// A chunk that arrives after a connection closes and gets forgotten
    /// re-classifies from scratch — forgetting must not leave the registry
    /// in a state where the *next* unrelated connection on the same
    /// `(process_id, seq)` key inherits a stale `Http2` classification
    /// without ever having seen a preface.
    #[test]
    fn forget_resets_classification() {
        let mut registry = Registry::new();
        let (pid, seq) = (1u32, 1u64);

        assert!(registry.feed(pid, seq, shared::Direction::ClientToServer, PREFACE).is_some());
        registry.forget(pid, seq);

        registry.feed(pid, seq, shared::Direction::ClientToServer, b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n");
        let out = registry.feed(pid, seq, shared::Direction::ServerToClient, b"HTTP/1.1 200 OK\r\n\r\n");
        assert!(out.is_none(), "forgotten connection must re-classify, not inherit the old HTTP/2 state");
    }

    /// Our never-indexed-literal HPACK encoding (used to re-encode edited
    /// headers) must decode correctly on a real, independent decoder --
    /// including a value long enough to need HPACK's multi-byte
    /// prefixed-integer continuation encoding (RFC 7541 §5.1), not just
    /// the common short-string case.
    #[test]
    fn hpack_literal_encoding_round_trips_via_real_decoder() {
        let long_value: String = "x".repeat(300);
        let headers = vec![
            (":method".to_string(), "GET".to_string()),
            (":path".to_string(), "/search?q=test".to_string()),
            ("x-custom".to_string(), long_value.clone()),
        ];
        let block = encode_headers_referencing_known(&headers, None);

        let mut decoder = hpack::Decoder::new();
        let decoded = decoder.decode(&block).expect("a well-formed never-indexed-literal block must always decode");
        let decoded: Vec<(String, String)> = decoded
            .into_iter()
            .map(|(n, v)| (String::from_utf8_lossy(&n).into_owned(), String::from_utf8_lossy(&v).into_owned()))
            .collect();
        assert_eq!(decoded, headers);
    }

    /// A DATA frame's payload is never HPACK-compressed, so an untouched
    /// one must reencode to byte-for-byte identical wire bytes -- any
    /// difference here would mean forwarding "unedited" HTTP/2 content
    /// isn't actually a no-op, the exact class of bug this whole feature
    /// exists to avoid repeating.
    #[test]
    fn reencode_frames_data_only_round_trips_exactly() {
        let original = frame(0x0, 0x1, 1, b"hello world"); // DATA, END_STREAM, no padding
        let frames = vec![EditableFrame::Data { stream_id: 1, end_stream: true, payload: b"hello world".to_vec(), is_grpc: false }];
        assert_eq!(reencode_frames(&[], &frames, None), original);
    }

    /// Editing a header's value and reencoding must produce bytes that a
    /// real, independent decoder reads back as exactly that edit -- not
    /// the original value, and not corrupted surrounding headers.
    #[test]
    fn reencode_frames_reflects_edited_header_values() {
        let frames = vec![EditableFrame::Headers {
            stream_id: 1,
            end_stream: true,
            headers: vec![
                (":method".to_string(), "GET".to_string()),
                (":path".to_string(), "/edited-path".to_string()),
            ],
        }];
        let bytes = reencode_frames(&[], &frames, None);

        // Reconstruct via the same frame-walking the real registry uses,
        // confirming the frame header itself (type/flags/stream id) is
        // also correct, not just the HPACK payload.
        assert_eq!(bytes[3], 0x1, "frame type must be HEADERS");
        assert_eq!(bytes[4] & 0x4, 0x4, "END_HEADERS must be set (never split across CONTINUATION)");
        assert_eq!(bytes[4] & 0x1, 0x1, "end_stream must be preserved");

        let mut decoder = hpack::Decoder::new();
        let header_block = &bytes[9..];
        let decoded = decoder.decode(header_block).unwrap();
        let decoded: Vec<(String, String)> = decoded
            .into_iter()
            .map(|(n, v)| (String::from_utf8_lossy(&n).into_owned(), String::from_utf8_lossy(&v).into_owned()))
            .collect();
        assert_eq!(decoded, vec![(":method".to_string(), "GET".to_string()), (":path".to_string(), "/edited-path".to_string())]);
    }

    /// The core case `Registry::preview` exists for: a brand-new
    /// connection's first-ever chunk (never fed through `feed` at all
    /// yet, since it's still only *held*) decodes structurally, with the
    /// stripped client preface correctly reported as `leading_raw` so
    /// reencoding can restore it.
    #[test]
    fn preview_returns_structured_frames_for_a_clean_first_chunk() {
        let registry = Registry::new();
        let mut enc = Encoder::new();
        let header_block = enc.encode(vec![(&b":method"[..], &b"GET"[..]), (&b":path"[..], &b"/"[..])]);
        let mut bytes = PREFACE.to_vec();
        bytes.extend(frame(0x1, 0x4 | 0x1, 1, &header_block));

        match registry.preview(1, 1, shared::Direction::ClientToServer, &bytes) {
            PreviewedChunk::Frames { leading_raw, frames } => {
                assert_eq!(leading_raw, PREFACE, "the stripped client preface must be reported for reencoding");
                assert_eq!(frames.len(), 1);
                match &frames[0] {
                    EditableFrame::Headers { stream_id, end_stream, headers } => {
                        assert_eq!(*stream_id, 1);
                        assert!(*end_stream);
                        assert!(headers.contains(&(":method".to_string(), "GET".to_string())));
                        assert!(headers.contains(&(":path".to_string(), "/".to_string())));
                    }
                    _ => panic!("expected a decoded Headers frame"),
                }
            }
            _ => panic!("a clean, preface-aligned first chunk must preview structurally"),
        }
    }

    /// A chunk that continues an already-in-progress partial frame from
    /// an earlier, already-resolved chunk must fall back to the raw
    /// editor -- there's no safe way to tell which of its bytes were
    /// already forwarded under a previous hold decision.
    #[test]
    fn preview_falls_back_to_raw_for_a_carry_over_chunk() {
        let mut registry = Registry::new();
        let (pid, seq) = (1u32, 1u64);
        // Feed only 5 bytes of a frame header (needs 9) -- leaves a
        // genuine in-progress partial frame sitting in the real buffer.
        registry.feed(pid, seq, shared::Direction::ClientToServer, &PREFACE[..24]);
        registry.feed(pid, seq, shared::Direction::ClientToServer, &[0, 0, 5, 0x0, 0x0]);

        let rest_of_frame = b"hello";
        match registry.preview(pid, seq, shared::Direction::ClientToServer, rest_of_frame) {
            PreviewedChunk::Raw => {}
            _ => panic!("a chunk continuing a partial frame must not preview structurally"),
        }
    }

    /// A connection already confirmed `PlainText` must never attempt
    /// structural preview -- same rule `feed` already follows.
    #[test]
    fn preview_returns_not_http2_for_plaintext_connections() {
        let mut registry = Registry::new();
        registry.feed(1, 1, shared::Direction::ClientToServer, b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n");

        match registry.preview(1, 1, shared::Direction::ClientToServer, b"more plain text") {
            PreviewedChunk::NotHttp2 => {}
            _ => panic!("a PlainText-classified connection must never preview structurally"),
        }
    }

    /// `preview` must be a pure lookahead: calling it must never advance
    /// the real connection's HPACK dynamic table. Confirmed by previewing
    /// the same bytes twice (a second, real decode against stale state
    /// would see a different dynamic table than the first) and then
    /// feeding those same bytes for real afterward -- it must decode
    /// exactly as if `preview` had never been called.
    #[test]
    fn preview_does_not_mutate_real_decoder_state() {
        let mut registry = Registry::new();
        let (pid, seq) = (1u32, 1u64);
        let mut enc = Encoder::new();
        let header_block = enc.encode(vec![(&b":method"[..], &b"GET"[..]), (&b":path"[..], &b"/"[..])]);
        let mut bytes = PREFACE.to_vec();
        bytes.extend(frame(0x1, 0x4 | 0x1, 1, &header_block));

        let first = registry.preview(pid, seq, shared::Direction::ClientToServer, &bytes);
        let second = registry.preview(pid, seq, shared::Direction::ClientToServer, &bytes);
        for preview in [first, second] {
            match preview {
                PreviewedChunk::Frames { frames, .. } => assert_eq!(frames.len(), 1),
                _ => panic!("expected structured frames both times"),
            }
        }

        let out = registry
            .feed(pid, seq, shared::Direction::ClientToServer, &bytes)
            .expect("real feed after preview-only lookahead must still classify and decode normally");
        assert!(out.contains(":method: GET"), "got: {out}");
    }

    /// Our Huffman encoder must produce exactly what the vendored
    /// decoder (confirmed correct against real HTTP/2 traffic all
    /// session) reads back as the original bytes.
    #[test]
    fn huffman_encode_round_trips_via_real_decoder() {
        let original = b"user-agent-ish text with Mixed Case and 123 numbers!";
        let encoded = huffman_encode(original);
        let decoded = hpack::huffman::HuffmanDecoder::new().decode(&encoded).expect("must decode cleanly");
        assert_eq!(decoded, original);
    }

    /// Typical English header-value text compresses under HPACK's
    /// Huffman table -- `encode_hpack_string` must actually pick it (the
    /// whole point of having it) rather than always falling back to
    /// plain bytes.
    #[test]
    fn encode_hpack_string_uses_huffman_when_it_shrinks() {
        let mut out = Vec::new();
        let text = b"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36";
        encode_hpack_string(text, &mut out);
        assert_eq!(out[0] & 0x80, 0x80, "H-bit must be set -- Huffman should win for ordinary text");
        assert!(out.len() < text.len(), "encoded form must actually be smaller: {} vs {}", out.len(), text.len());
    }

    /// A header matching the static table exactly (RFC 7541 Appendix A)
    /// must use the single-byte "Indexed Header Field" representation --
    /// index 2 is `:method: GET` by spec.
    #[test]
    fn static_table_exact_match_uses_indexed_header_field() {
        let block = encode_headers_referencing_known(&[(":method".to_string(), "GET".to_string())], None);
        assert_eq!(block, vec![0x80 | 2]);

        let mut decoder = hpack::Decoder::new();
        let decoded = decoder.decode(&block).unwrap();
        assert_eq!(decoded, vec![(b":method".to_vec(), b"GET".to_vec())]);
    }

    /// A header whose *name* (but not value) is in the static table must
    /// still skip spelling the name out literally, and must still decode
    /// correctly on a real, independent decoder.
    #[test]
    fn static_table_name_only_match_uses_indexed_name() {
        let block = encode_headers_referencing_known(&[(":path".to_string(), "/custom-path".to_string())], None);
        // Index 4 (":path") fits the 4-bit prefix directly: 0x10 | 4.
        assert_eq!(block[0], 0x10 | 4);

        let mut decoder = hpack::Decoder::new();
        let decoded = decoder.decode(&block).unwrap();
        assert_eq!(decoded, vec![(b":path".to_vec(), b"/custom-path".to_vec())]);
    }

    /// The core safety+efficiency property the dynamic-table-referencing
    /// path exists for: a header that's genuinely unchanged from what
    /// this connection's own decoder has already seen (its *dynamic*
    /// table, not just the fixed static one — simulated here by decoding
    /// real prior traffic through it first, same as a live connection
    /// would) gets referenced by a short index instead of spelled out as
    /// a full literal — and a real, independent decoder that's seen the
    /// same prior traffic (standing in for the actual downstream peer)
    /// reads it back correctly.
    #[test]
    fn encode_headers_referencing_known_uses_dynamic_table_when_clean() {
        let mut real_encoder = Encoder::new();
        let prior_bytes = real_encoder.encode(vec![(&b"x-custom"[..], &b"some-value"[..])]);
        let mut our_decoder = hpack::Decoder::new();
        our_decoder.decode(&prior_bytes).unwrap();
        let mut peer_decoder = hpack::Decoder::new();
        peer_decoder.decode(&prior_bytes).unwrap();

        let headers = vec![("x-custom".to_string(), "some-value".to_string())];
        let block = encode_headers_referencing_known(&headers, Some(&(our_decoder, true)));

        assert_eq!(block.len(), 1, "expected a single-byte indexed reference, got {} bytes: {block:?}", block.len());
        let decoded = peer_decoder.decode(&block).unwrap();
        assert_eq!(decoded, vec![(b"x-custom".to_vec(), b"some-value".to_vec())]);
    }

    /// The safety gate: even when a dynamic-table match genuinely
    /// exists, it must never be used while `clean_history` is false
    /// (attached mid-connection, or an earlier decode failure means this
    /// decoder's table state can no longer be trusted) — proven here by
    /// decoding the output on a completely fresh decoder with *zero*
    /// prior context: if the real encoder had referenced the (untrusted)
    /// dynamic table anyway, a context-free decoder could never resolve
    /// that index.
    #[test]
    fn encode_headers_referencing_known_ignores_dynamic_table_when_not_clean() {
        let mut real_encoder = Encoder::new();
        let prior_bytes = real_encoder.encode(vec![(&b"x-custom"[..], &b"some-value"[..])]);
        let mut our_decoder = hpack::Decoder::new();
        our_decoder.decode(&prior_bytes).unwrap();

        let headers = vec![("x-custom".to_string(), "some-value".to_string())];
        let block = encode_headers_referencing_known(&headers, Some(&(our_decoder, false)));

        let mut fresh_decoder = hpack::Decoder::new();
        let decoded = fresh_decoder.decode(&block).unwrap();
        assert_eq!(decoded, vec![(b"x-custom".to_vec(), b"some-value".to_vec())]);
    }

    /// The actual regression this exists to fix: a realistic browser
    /// request's headers (modeled on a real captured Chromium request)
    /// must re-encode to something close to its original size, not
    /// balloon past it -- an earlier, full-literal-only version of this
    /// encoder took a real ~45-byte block to 600+ bytes, which silently
    /// failed to deliver (exceeded `tls_seal_record`'s fixed output
    /// buffer) every time a header was edited.
    #[test]
    fn reencode_realistic_browser_headers_stays_compact() {
        let headers = vec![
            (":method".to_string(), "GET".to_string()),
            (":authority".to_string(), "example.net".to_string()),
            (":scheme".to_string(), "https".to_string()),
            (":path".to_string(), "/?t=1793306184989".to_string()),
            ("pragma".to_string(), "no-cache".to_string()),
            ("cache-control".to_string(), "no-cache".to_string()),
            ("sec-ch-ua-platform".to_string(), "\"Windows\"".to_string()),
            (
                "user-agent".to_string(),
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) \
                 Chrome/156.0.0.0 Safari/537.36 Edg/156.0.0.0"
                    .to_string(),
            ),
            (
                "sec-ch-ua".to_string(),
                "\"Chromium\";v=\"156\", \"Microsoft Edge\";v=\"156\", \"Not:A-Brand\";v=\"8\""
                    .to_string(),
            ),
            ("sec-ch-ua-mobile".to_string(), "?0".to_string()),
            ("accept".to_string(), "*/*".to_string()),
            ("sec-fetch-site".to_string(), "cross-site".to_string()),
            ("sec-fetch-mode".to_string(), "no-cors".to_string()),
            ("sec-fetch-dest".to_string(), "empty".to_string()),
            ("accept-encoding".to_string(), "gzip, deflate, br, zstd".to_string()),
            ("accept-language".to_string(), "sv,en;q=0.9,en-GB;q=0.8,en-US;q=0.7".to_string()),
            ("priority".to_string(), "u=1, i".to_string()),
        ];
        let block = encode_headers_referencing_known(&headers, None);

        // The original real capture this is modeled on was 45 bytes
        // (heavily indexed + Huffman-coded by the real encoder, which
        // also has dynamic-table context this safe reencoder
        // deliberately never uses). Never-indexed-literal encoding can't
        // match that, but static-table reuse + Huffman brings a block
        // like this down to ~400 bytes -- the earlier, plain-literal-only
        // version of this encoder produced 624 bytes for this exact
        // header set (confirmed live: it exceeded `tls_seal_record`'s
        // fixed output buffer and silently failed to deliver every
        // edit). This is a regression guard on that improvement holding,
        // not a claim of matching the original's size.
        assert!(block.len() < 450, "re-encoded block grew to {} bytes -- static-table/Huffman reuse regressed", block.len());

        let mut decoder = hpack::Decoder::new();
        let decoded = decoder.decode(&block).unwrap();
        let decoded: Vec<(String, String)> = decoded
            .into_iter()
            .map(|(n, v)| (String::from_utf8_lossy(&n).into_owned(), String::from_utf8_lossy(&v).into_owned()))
            .collect();
        assert_eq!(decoded, headers);
    }

    /// The actual scenario reported live: the same realistic header set
    /// above, but as a *repeat* request on an already-established
    /// connection (this test's whole reason to exist — a fresh,
    /// untracked connection, the case the test above covers, was never
    /// the problem). Editing just one header (the cache-busting
    /// timestamp) must stay close to the original size, not balloon —
    /// confirmed live to otherwise exceed `tls_seal_record`'s real output
    /// buffer on every single edit, even a one-character one, because
    /// *all 16* headers lost the real connection's dynamic-table
    /// compression at once, not just the one that changed.
    #[test]
    fn reencode_repeated_request_with_one_edit_stays_compact() {
        let unchanged = vec![
            (":method".to_string(), "GET".to_string()),
            (":authority".to_string(), "example.net".to_string()),
            (":scheme".to_string(), "https".to_string()),
            ("pragma".to_string(), "no-cache".to_string()),
            ("cache-control".to_string(), "no-cache".to_string()),
            ("sec-ch-ua-platform".to_string(), "\"Windows\"".to_string()),
            (
                "user-agent".to_string(),
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) \
                 Chrome/156.0.0.0 Safari/537.36 Edg/156.0.0.0"
                    .to_string(),
            ),
            (
                "sec-ch-ua".to_string(),
                "\"Chromium\";v=\"156\", \"Microsoft Edge\";v=\"156\", \"Not:A-Brand\";v=\"8\""
                    .to_string(),
            ),
            ("sec-ch-ua-mobile".to_string(), "?0".to_string()),
            ("accept".to_string(), "*/*".to_string()),
            ("sec-fetch-site".to_string(), "cross-site".to_string()),
            ("sec-fetch-mode".to_string(), "no-cors".to_string()),
            ("sec-fetch-dest".to_string(), "empty".to_string()),
            ("accept-encoding".to_string(), "gzip, deflate, br, zstd".to_string()),
            ("accept-language".to_string(), "sv,en;q=0.9,en-GB;q=0.8,en-US;q=0.7".to_string()),
            ("priority".to_string(), "u=1, i".to_string()),
        ];

        // Simulate the connection's real prior traffic: the exact same
        // headers (bar the timestamp, which genuinely changes every
        // request) already sent and decoded once before. Built by hand
        // with "Literal Header Field with Incremental Indexing" for
        // *every* header, deliberately not via this crate's own
        // `Encoder` -- it only ever indexes a header whose name has no
        // static-table match at all (anything else always falls back to
        // "indexed name, literal value" without growing its table, a
        // real but narrow quirk of this specific reference encoder, not
        // an HPACK requirement), which would make this simulation
        // undersell how much a real browser's own encoder genuinely
        // indexes on a repeated connection.
        let mut prior_headers = unchanged.clone();
        prior_headers.insert(3, (":path".to_string(), "/?t=1793306184989".to_string()));
        let mut prior_bytes = Vec::new();
        for (n, v) in &prior_headers {
            prior_bytes.push(0x40); // Literal Header Field with Incremental Indexing, new name
            encode_hpack_string(n.as_bytes(), &mut prior_bytes);
            encode_hpack_string(v.as_bytes(), &mut prior_bytes);
        }
        let mut our_decoder = hpack::Decoder::new();
        our_decoder.decode(&prior_bytes).unwrap();
        let mut peer_decoder = hpack::Decoder::new();
        peer_decoder.decode(&prior_bytes).unwrap();

        // Now the held, edited request: identical headers, except the
        // timestamp (a genuine, real edit — the only thing that should
        // need a fresh literal).
        let mut edited_headers = unchanged;
        edited_headers.insert(3, (":path".to_string(), "/?t=1793306184990".to_string()));
        let block = encode_headers_referencing_known(&edited_headers, Some(&(our_decoder, true)));

        assert!(
            block.len() < 60,
            "repeat-request re-encode with one real edit grew to {} bytes -- dynamic-table reuse regressed",
            block.len()
        );
        let decoded = peer_decoder.decode(&block).unwrap();
        let decoded: Vec<(String, String)> = decoded
            .into_iter()
            .map(|(n, v)| (String::from_utf8_lossy(&n).into_owned(), String::from_utf8_lossy(&v).into_owned()))
            .collect();
        assert_eq!(decoded, edited_headers);
    }

    /// Found live 2026-10-31: growing a DATA body without also updating
    /// `content-length` to match produces a request the real server
    /// correctly rejects (confirmed directly against httpbin.org -- even
    /// an off-by-one value still failed). `content_length_corrections`
    /// is what `ui.rs` calls once, at Forward time, to log what
    /// `reencode_frames` is about to silently fix.
    #[test]
    fn content_length_corrections_detects_a_mismatch() {
        let frames = vec![
            EditableFrame::Headers {
                stream_id: 1,
                end_stream: false,
                headers: vec![(":method".to_string(), "POST".to_string()), ("content-length".to_string(), "5".to_string())],
            },
            EditableFrame::Data { stream_id: 1, end_stream: true, payload: b"1234567".to_vec(), is_grpc: false }, // 7 bytes, header still says 5
        ];
        let corrections = content_length_corrections(&frames);
        assert_eq!(corrections, vec![(1, "5".to_string(), "7".to_string())]);
    }

    /// A `content-length` that already matches the real DATA size isn't a
    /// correction -- `reencode_frames` must stay a no-op for every chunk
    /// that was never wrong in the first place, not just ones a person
    /// happened to fix by hand.
    #[test]
    fn content_length_corrections_empty_when_already_correct() {
        let frames = vec![
            EditableFrame::Headers {
                stream_id: 1,
                end_stream: false,
                headers: vec![("content-length".to_string(), "7".to_string())],
            },
            EditableFrame::Data { stream_id: 1, end_stream: true, payload: b"1234567".to_vec(), is_grpc: false },
        ];
        assert_eq!(content_length_corrections(&frames), vec![]);
    }

    /// A HEADERS-only chunk (no DATA frame in this same held chunk at
    /// all -- e.g. the body was already sent in an earlier, separate
    /// `SSL_write` call) has nothing here to retroactively fix; its
    /// `content-length` must be left exactly as edited, not zeroed out
    /// or otherwise touched.
    #[test]
    fn content_length_corrections_empty_without_a_data_frame() {
        let frames = vec![EditableFrame::Headers {
            stream_id: 1,
            end_stream: true,
            headers: vec![("content-length".to_string(), "400".to_string())],
        }];
        assert_eq!(content_length_corrections(&frames), vec![]);
    }

    /// The actual bytes `reencode_frames` produces must carry the fixed
    /// value, not just report it -- a real, independent decoder has to
    /// read back `content-length: 7`, matching the real edited DATA
    /// frame it's now sitting next to, not the stale `5` a person left
    /// behind after growing the body.
    #[test]
    fn reencode_frames_applies_the_content_length_fix() {
        let frames = vec![
            EditableFrame::Headers {
                stream_id: 1,
                end_stream: false,
                headers: vec![(":method".to_string(), "POST".to_string()), ("content-length".to_string(), "5".to_string())],
            },
            EditableFrame::Data { stream_id: 1, end_stream: true, payload: b"1234567".to_vec(), is_grpc: false },
        ];
        let bytes = reencode_frames(&[], &frames, None);

        let headers_frame_len = u32::from_be_bytes([0, bytes[0], bytes[1], bytes[2]]) as usize;
        let header_block = &bytes[9..9 + headers_frame_len];
        let mut decoder = hpack::Decoder::new();
        let decoded = decoder.decode(header_block).unwrap();
        let decoded: Vec<(String, String)> = decoded
            .into_iter()
            .map(|(n, v)| (String::from_utf8_lossy(&n).into_owned(), String::from_utf8_lossy(&v).into_owned()))
            .collect();
        assert_eq!(
            decoded,
            vec![(":method".to_string(), "POST".to_string()), ("content-length".to_string(), "7".to_string())]
        );
    }

    /// A single-message gRPC frame edited to grow (or shrink) its
    /// protobuf content without updating the 4-byte length prefix must
    /// come out of `reencode_frames` with that prefix corrected —
    /// otherwise the real peer either truncates the message or waits
    /// forever for bytes that were never coming, same category of real
    /// bug `reencode_frames_applies_the_content_length_fix` already
    /// guards against for HTTP/2's own `content-length` header.
    #[test]
    fn reencode_frames_applies_the_grpc_length_prefix_fix() {
        // Declares length 3, but only 2 bytes actually follow -- as if
        // a person shrank a 3-byte message down to 2 without touching
        // the prefix.
        let payload = vec![0x00, 0x00, 0x00, 0x00, 0x03, 0xaa, 0xbb];
        let frames = vec![EditableFrame::Data { stream_id: 1, end_stream: true, payload, is_grpc: true }];
        let bytes = reencode_frames(&[], &frames, None);
        let data_payload = &bytes[9..];
        assert_eq!(data_payload, &[0x00, 0x00, 0x00, 0x00, 0x02, 0xaa, 0xbb]);
    }

    /// The exact same malformed-looking bytes on a stream NOT detected
    /// as gRPC must pass through completely untouched -- the fix must
    /// never fire just because a payload happens to look like gRPC
    /// framing.
    #[test]
    fn reencode_frames_never_applies_the_grpc_fix_to_a_non_grpc_stream() {
        let payload = vec![0x00, 0x00, 0x00, 0x00, 0x03, 0xaa, 0xbb];
        let frames = vec![EditableFrame::Data { stream_id: 1, end_stream: true, payload: payload.clone(), is_grpc: false }];
        let bytes = reencode_frames(&[], &frames, None);
        assert_eq!(&bytes[9..], payload.as_slice());
    }

    /// A genuine multi-message frame (two complete, correctly-framed
    /// messages, nobody edited either) must be left exactly alone --
    /// the fix must never mistake "there's a second message after this
    /// one" for "this one's length is wrong."
    #[test]
    fn fix_grpc_length_prefix_leaves_a_correct_multi_message_frame_alone() {
        let mut payload = vec![0x00, 0x00, 0x00, 0x00, 0x02, 0xaa, 0xbb];
        payload.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x01, 0xcc]);
        assert_eq!(fix_grpc_length_prefix(&payload), payload);
    }

    /// Simulates a full Intercept-tab round trip (preview -> human edit
    /// -> Forward) on `raw_data_frame`, the WHOLE real DATA-frame bytes
    /// captured live from a real `grpc-tls-server`/`grpcurl` exchange
    /// 2026-11-23 (see grpc_http2_scoping.md): decodes it via the real
    /// `collect_editable_frames`, replaces the one string field's
    /// content with `new_text` (growing or shrinking it -- the "human"
    /// is responsible for the field's own inner protobuf length prefix,
    /// exactly as a real person editing raw bytes would be; ReflectHook's
    /// job, verified here, is only the OUTER gRPC message-length fix),
    /// re-encodes via the real `reencode_frames`, then decodes the
    /// RESULT back with the real `grpc::decode_message` to confirm the
    /// edit survived a real round trip through this project's own
    /// production code -- not reimplemented or asserted by hand.
    fn round_trip_single_string_field_edit(raw_data_frame: &[u8], field_tag_byte: u8, old_text: &str, new_text: &str) -> String {
        let mut grpc_streams = HashMap::new();
        grpc_streams.insert(1u32, true);
        let mut decoder = hpack::Decoder::new();
        let frames = collect_editable_frames(raw_data_frame, &mut decoder, &grpc_streams);
        assert_eq!(frames.len(), 1, "expected exactly one collected frame");
        let EditableFrame::Data { payload, is_grpc, .. } = &frames[0] else {
            panic!("expected a Data frame");
        };
        assert!(*is_grpc, "grpc_streams marked this stream gRPC -- the collected frame must reflect that");

        // The "human edit": find the old text inside the gRPC message's
        // protobuf bytes and splice in the new text, fixing up ONLY
        // that one field's own inner length prefix (the byte right
        // before the text) -- a real person editing a text/hex box
        // would do exactly this by hand.
        let old_bytes = old_text.as_bytes();
        let pos = payload.windows(old_bytes.len()).position(|w| w == old_bytes).expect("old_text not found in payload");
        assert_eq!(payload[pos - 1], field_tag_byte, "byte before old_text should be its own length prefix");
        let mut edited_payload = payload[..pos - 1].to_vec();
        edited_payload.push(new_text.len() as u8);
        edited_payload.extend_from_slice(new_text.as_bytes());
        edited_payload.extend_from_slice(&payload[pos + old_bytes.len()..]);

        let edited_frames = vec![EditableFrame::Data { stream_id: 1, end_stream: true, payload: edited_payload, is_grpc: true }];
        let reencoded = reencode_frames(&[], &edited_frames, None);
        let data_payload = &reencoded[9..]; // strip the one HTTP/2 frame header back off
        let mut reassembly = crate::grpc::Reassembly::default();
        let messages = reassembly.feed(data_payload);
        assert_eq!(messages.len(), 1, "the outer gRPC length prefix must have been fixed to re-parse as exactly one message");
        crate::grpc::decode_message(&messages[0]).expect("edited message must still decode as valid protobuf")
    }

    /// Request direction, GROWTH: the real `HealthCheckRequest{service:
    /// "needle-marker-abc"}` (17 chars) grown to a longer string.
    #[test]
    fn grpc_intercept_round_trip_grows_a_request_field() {
        let raw = [
            0x00u8, 0x00, 0x18, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, // HTTP/2 DATA frame header, stream=1
            0x00, 0x00, 0x00, 0x00, 0x13, // gRPC: compressed=0 (1 byte), length=19 (4 bytes)
            0x0a, 0x11, // protobuf: field 1, length-delimited, len=17
        ];
        let mut raw = raw.to_vec();
        raw.extend_from_slice(b"needle-marker-abc");
        let decoded = round_trip_single_string_field_edit(&raw, 0x11, "needle-marker-abc", "needle-marker-abc-grown-much-longer");
        assert!(decoded.contains(r#"field 1 (string): "needle-marker-abc-grown-much-longer""#), "got: {decoded}");
    }

    /// Request direction, SHRINK: the same real request field shrunk to
    /// a much shorter string.
    #[test]
    fn grpc_intercept_round_trip_shrinks_a_request_field() {
        let raw = [
            0x00u8, 0x00, 0x18, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
            0x00, 0x00, 0x00, 0x00, 0x13,
            0x0a, 0x11,
        ];
        let mut raw = raw.to_vec();
        raw.extend_from_slice(b"needle-marker-abc");
        let decoded = round_trip_single_string_field_edit(&raw, 0x11, "needle-marker-abc", "x");
        assert!(decoded.contains(r#"field 1 (string): "x""#), "got: {decoded}");
    }

    /// Response direction, GROWTH: the real reflection `ListServiceResponse`
    /// field containing the service name `"grpc.health.v1.Health"` (22
    /// chars) grown to a longer string.
    #[test]
    fn grpc_intercept_round_trip_grows_a_response_field() {
        let raw = [
            0x00u8, 0x00, 0x1c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, // HTTP/2 DATA frame header, stream=1
            0x00, 0x00, 0x00, 0x00, 0x17, // gRPC: compressed=0 (1 byte), length=23 (4 bytes)
            0x22, 0x15, // protobuf: field 4, length-delimited, len=21
        ];
        let mut raw = raw.to_vec();
        raw.extend_from_slice(b"grpc.health.v1.Health");
        let decoded = round_trip_single_string_field_edit(&raw, 0x15, "grpc.health.v1.Health", "grpc.health.v1.Health.renamed.much.longer");
        assert!(decoded.contains(r#"field 4 (string): "grpc.health.v1.Health.renamed.much.longer""#), "got: {decoded}");
    }

    /// Response direction, SHRINK: the same real response field shrunk
    /// to a much shorter string.
    #[test]
    fn grpc_intercept_round_trip_shrinks_a_response_field() {
        let raw = [
            0x00u8, 0x00, 0x1c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
            0x00, 0x00, 0x00, 0x00, 0x17,
            0x22, 0x15,
        ];
        let mut raw = raw.to_vec();
        raw.extend_from_slice(b"grpc.health.v1.Health");
        let decoded = round_trip_single_string_field_edit(&raw, 0x15, "grpc.health.v1.Health", "x");
        assert!(decoded.contains(r#"field 4 (string): "x""#), "got: {decoded}");
    }
}
