//! Native GUI shell (egui/eframe — no browser, no server to open).
//!
//! Phase status: drives both traffic sources through the same Rules
//! engine and the same Intercept tab — the MITM proxy (`proxy.rs`,
//! unchanged) and, as of `handle_hook_data`, hookcore's in-process hooks
//! too. A rule's Forward/Drop answers a hookcore chunk's blocked hook
//! call almost immediately; Intercept holds it in the same UI humans
//! already use for proxy traffic, with an `EngineToHook::Hold` sent down
//! first so the hook call extends its patience past the short default
//! timeout while a person actually edits it.

use crate::ca::{self, RootCa};
use crate::intercept::{InterceptState, PendingKey};
use crate::proxy::{self, ProxyConfig};
use crate::rules::RuleSet;
use eframe::egui;
use shared::{DataEvent, Direction, EngineToHook, HookToEngine, InterceptDecision, Matcher, Rule, RuleAction};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use tokio::sync::mpsc;
use windows::Win32::System::SystemInformation::GetLocalTime;

/// Wall-clock `HH:MM:SS`, local time — for stamping Diagnostics panel
/// entries so a person (or a future "why did this fire" investigation)
/// can tell *when* something happened, not just that it did. Reads
/// straight off `GetLocalTime` rather than pulling in a calendar/time
/// crate for one `HH:MM:SS` string.
fn now_hms() -> String {
    let st = unsafe { GetLocalTime() };
    format!("{:02}:{:02}:{:02}", st.wHour, st.wMinute, st.wSecond)
}

/// Renders `bytes` as space-separated uppercase hex pairs (`"4C 6F 67"`)
/// — the Intercept tab's read-only hex reference line, mirroring
/// whatever the editable text box (see `bytes_to_text`) currently parses
/// to, the same relationship Echo Mirage's own hex/ASCII pair has (hex
/// as reference, the text column as what's actually edited).
fn bytes_to_hex_text(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(" ")
}

/// Renders `bytes` as a one-character-per-byte string (Latin-1/ISO-8859-1:
/// every `u8` maps straight to the Unicode codepoint of the same numeric
/// value) — the Intercept tab's actual editable buffer, edited directly
/// and in real time the way Echo Mirage's own Intercept view works,
/// replacing an earlier design that required typing raw hex pairs by
/// hand (correct, but "awkward" — not how the tool it's replacing works).
/// Also replacing an even earlier design, `String::from_utf8_lossy`,
/// which is genuinely lossy for arbitrary bytes: several different
/// invalid byte sequences can all collapse to the same `U+FFFD`, with no
/// way back. Latin-1 has no such failure mode — every one of the 256
/// possible byte values maps to its own distinct codepoint and back,
/// always. The *display* of non-printable bytes is unfamiliar (accented
/// Latin-1 glyphs rather than Wireshark-style dots), but the actual byte
/// content round-trips exactly, edited or not. See `text_to_bytes` for
/// the inverse.
fn bytes_to_text(bytes: &[u8]) -> String {
    bytes.iter().map(|&b| b as char).collect()
}

/// The inverse of `bytes_to_text`. A character outside Latin-1's range
/// (above U+00FF) has no single-byte representation at all — this can
/// only happen if someone pastes or IME-types a real multi-byte Unicode
/// character into the box, which has no equivalent in the 256-byte model
/// this editor (like Echo Mirage's own) actually operates on; it becomes
/// a literal `?` byte rather than silently discarding or corrupting
/// anything else in the buffer.
fn text_to_bytes(text: &str) -> Vec<u8> {
    text.chars()
        .map(|c| {
            let cp = c as u32;
            if cp <= 0xFF { cp as u8 } else { b'?' }
        })
        .collect()
}

/// Whether a decoded QUIC frame is ever worth holding for a human
/// decision at all -- `Other` covers every pure protocol-housekeeping
/// frame (ACK, PADDING, CRYPTO, NEW_CONNECTION_ID, HANDSHAKE_DONE, and
/// everything else `quic::walk_quic_frames` doesn't give its own
/// structural variant) and is never structurally editable regardless of
/// source; `Http3`/`StreamRaw`/`WebTransport`/`Datagram` all carry real
/// application content a user might genuinely want to see or change.
/// Used by `App::handle_hook_data`'s QUIC auto-forward override -- see
/// that call site's own doc comment for why this check exists at all.
fn quic_frame_is_structurally_editable(frame: &crate::quic::EditableQuicFrame) -> bool {
    !matches!(frame, crate::quic::EditableQuicFrame::Other { .. })
}

/// Height of `rows` lines of monospace text plus the spacing between
/// them, for a `ScrollArea::max_height` that actually tracks the current
/// font/DPI settings instead of a guessed pixel constant. Used to give
/// the Raw editor's edit box and its separate hex mirror each a small,
/// fixed, independently-scrollable height — found live 2026-11-02 that
/// only the edit box itself was height-capped; the hex mirror below it
/// was a single uncapped label that could grow to dozens of lines for a
/// large chunk, pushing the Forward/Drop buttons below the visible area
/// and costing real time scrolling to reach them during QUIC's ~10s
/// handshake-timeout window (see the `?` button next to Forward/Drop).
fn fixed_rows_height(ui: &egui::Ui, rows: f32) -> f32 {
    let row_height = ui.text_style_height(&egui::TextStyle::Monospace);
    row_height * rows + ui.spacing().item_spacing.y * (rows - 1.0).max(0.0)
}

/// Rows a fixed-height hex mirror/reference is capped to everywhere in
/// the Intercept tab — applied app-wide 2026-11-02 after the Raw
/// editor's own hex mirror got this treatment first and several *other*
/// hex displays (a failed-HPACK-decode block, an `Other`/not-structurally
/// -editable frame's bytes, QUIC's own equivalents) turned out to have
/// the exact same uncapped-label bug, just not yet hit by anyone holding
/// a large enough chunk through one of those specific paths.
const HEX_BOX_ROWS: f32 = 5.0;
/// Rows a fixed-height *editable* text box (DATA frame content, the Raw
/// editor's own buffer, a QUIC `StreamRaw` fragment) is capped to
/// everywhere in the Intercept tab — deliberately taller than
/// `HEX_BOX_ROWS` since this is the box someone is actually typing into.
const TEXT_BOX_ROWS: f32 = 6.0;

/// A read-only, fixed-height, independently-scrollable hex dump — the
/// one shared implementation every "show these bytes as reference-only
/// hex" spot in the Intercept tab uses, so none of them can silently
/// regress back to an uncapped label the way several did before this
/// helper existed.
fn hex_box(ui: &mut egui::Ui, id_salt: impl std::hash::Hash + std::fmt::Debug, bytes: &[u8]) {
    let height = fixed_rows_height(ui, HEX_BOX_ROWS);
    egui::ScrollArea::vertical().id_salt(id_salt).max_height(height).show(ui, |ui| {
        ui.label(egui::RichText::new(bytes_to_hex_text(bytes)).monospace().weak());
    });
}

/// A fixed-height, independently-scrollable multiline editable text
/// box — the one shared implementation every DATA-like editable field in
/// the Intercept tab uses.
///
/// `TextEdit` itself gets its own derived id (`(id_salt, "text")`), not
/// just the surrounding `ScrollArea` — without it, `TextEdit` falls back
/// to an auto ID from its position in the `Ui` tree, which is the *same*
/// position every time this function runs regardless of which chunk is
/// currently shown there. egui keys a `TextEdit`'s undo history (and any
/// other per-widget state it caches) off that ID, so a person editing
/// one held chunk, then moving on to the next one rendered at this same
/// screen position, could Ctrl+Z straight into the *previous* chunk's
/// edit history and have their text silently replaced with it — reported
/// live 2026-11-07 (seen as "the edit box got replaced with what I think
/// is the last edit box['s content]").
fn text_box(ui: &mut egui::Ui, id_salt: impl std::hash::Hash + std::fmt::Debug + Copy, text: &mut String) {
    let height = fixed_rows_height(ui, TEXT_BOX_ROWS);
    egui::ScrollArea::vertical().id_salt(id_salt).max_height(height).show(ui, |ui| {
        ui.add(
            egui::TextEdit::multiline(text)
                .id_salt((id_salt, "text"))
                .desired_rows(TEXT_BOX_ROWS as usize)
                .desired_width(f32::INFINITY)
                .code_editor(),
        );
    });
}

/// The Intercept tab's per-chunk edit state. `Raw` is the byte-level
/// Per-connection state for `App::feed_in_order` — holds any chunk that
/// arrived before it was its turn (an earlier `chunk_seq` on the same
/// connection is still awaiting confirmation), keyed by `chunk_seq`, so
/// it can be released once that gap closes. `next` is `None` until the
/// first chunk for this connection is seen, at which point it's
/// anchored to that chunk's own `chunk_seq` — this registry has no way
/// to know a connection's *true* first `chunk_seq` in advance, only that
/// chunks for one connection arrive in order relative to each other.
#[derive(Default)]
struct PendingFeed {
    next: Option<u64>,
    buffered: std::collections::BTreeMap<u64, DataEvent>,
}

/// Latin-1 editor (unchanged from before) — used for anything
/// `http2::Registry::preview` can't safely show structurally (not HTTP/2,
/// or this chunk doesn't start at a clean frame boundary). `Structured`
/// is the new path: a chunk `preview` confirmed is safe to decode, shown
/// (and edited) as actual HTTP/2 frames instead of an opaque byte blob —
/// matching the Connections tab's own decoded rendering, and Echo
/// ReflectHook's "edit the readable content directly" UX, for HTTP/2 traffic.
enum EditBuffer {
    Raw(String),
    Structured { leading_raw: Vec<u8>, frames: Vec<EditableFrameBuffer> },
    /// QUIC/HTTP-3 counterpart to `Structured` — seeded from
    /// `quic::Registry::preview`, always used for `Source::Quic` chunks
    /// (never `Raw`, never `Structured`) so QUIC's own frame-encoded
    /// bytes never risk being misparsed as HTTP/2 the way feeding them
    /// through `http2::Registry::preview` was found to do live
    /// 2026-11-02.
    QuicStructured { frames: Vec<EditableQuicFrameBuffer> },
    /// WebSocket counterpart to `Structured` — seeded from
    /// `websocket::Registry::preview`, used once a connection has
    /// confirmed upgrading. Edited at the physical-frame level (no
    /// cross-frame fragmented-message reassembly, same reasoning as
    /// `Structured`'s own HEADERS/CONTINUATION limit).
    WebSocketStructured { frames: Vec<EditableWebSocketFrameBuffer> },
}

/// One HTTP/2 frame's editable state. Each variant keeps the original
/// (as first previewed) value alongside the live-edited one specifically
/// so a chunk nobody touched can still forward the *real* original bytes
/// verbatim — re-encoding via `http2::reencode_frames` only happens when
/// something actually changed, since HPACK's literal-never-indexed
/// re-encoding (deliberately safe against dynamic-table desync — see
/// `http2::reencode_frames`'s doc comment) is not byte-identical to
/// whatever encoding the real traffic originally used, even when nothing
/// semantic changed.
enum EditableFrameBuffer {
    Headers { stream_id: u32, end_stream: bool, original: Vec<(String, String)>, current: Vec<(String, String)> },
    /// HPACK decode failed when this chunk was first previewed (most
    /// likely missing dynamic-table history from before this connection
    /// was attached to) — shown read-only, since editing a block that
    /// couldn't even be parsed in the first place has nothing meaningful
    /// to build on.
    HeadersDecodeFailed { stream_id: u32, end_stream: bool, raw_block: Vec<u8> },
    Data { stream_id: u32, end_stream: bool, original: Vec<u8>, current: String, is_grpc: bool },
    /// Every other real frame type, or a HEADERS/CONTINUATION sequence
    /// `http2::Registry::preview` deliberately doesn't attempt to
    /// reassemble within one chunk — see its own doc comment. Never
    /// editable; `raw` is forwarded byte-for-byte unchanged.
    Other { label: String, raw: Vec<u8> },
}

impl EditableFrameBuffer {
    fn seed(frame: crate::http2::EditableFrame) -> Self {
        use crate::http2::EditableFrame;
        match frame {
            EditableFrame::Headers { stream_id, end_stream, headers } => {
                EditableFrameBuffer::Headers { stream_id, end_stream, original: headers.clone(), current: headers }
            }
            EditableFrame::HeadersDecodeFailed { stream_id, end_stream, raw_block } => {
                EditableFrameBuffer::HeadersDecodeFailed { stream_id, end_stream, raw_block }
            }
            EditableFrame::Data { stream_id, end_stream, payload, is_grpc } => {
                let current = bytes_to_text(&payload);
                EditableFrameBuffer::Data { stream_id, end_stream, original: payload, current, is_grpc }
            }
            EditableFrame::Other { label, raw } => EditableFrameBuffer::Other { label, raw },
        }
    }

    fn is_edited(&self) -> bool {
        match self {
            EditableFrameBuffer::Headers { original, current, .. } => original != current,
            EditableFrameBuffer::Data { original, current, .. } => &text_to_bytes(current) != original,
            EditableFrameBuffer::HeadersDecodeFailed { .. } | EditableFrameBuffer::Other { .. } => false,
        }
    }

    fn to_editable_frame(&self) -> crate::http2::EditableFrame {
        use crate::http2::EditableFrame;
        match self {
            EditableFrameBuffer::Headers { stream_id, end_stream, current, .. } => {
                EditableFrame::Headers { stream_id: *stream_id, end_stream: *end_stream, headers: current.clone() }
            }
            EditableFrameBuffer::HeadersDecodeFailed { stream_id, end_stream, raw_block } => {
                EditableFrame::HeadersDecodeFailed { stream_id: *stream_id, end_stream: *end_stream, raw_block: raw_block.clone() }
            }
            EditableFrameBuffer::Data { stream_id, end_stream, current, is_grpc, .. } => {
                EditableFrame::Data { stream_id: *stream_id, end_stream: *end_stream, payload: text_to_bytes(current), is_grpc: *is_grpc }
            }
            EditableFrameBuffer::Other { label, raw } => EditableFrame::Other { label: label.clone(), raw: raw.clone() },
        }
    }

    fn render(&mut self, ui: &mut egui::Ui, id_salt: impl std::hash::Hash + std::fmt::Debug + Copy) {
        match self {
            EditableFrameBuffer::Headers { stream_id, end_stream, current, .. } => {
                ui.label(format!("HEADERS stream={stream_id} end_stream={end_stream}"));
                let mut remove_at = None;
                for (i, (name, value)) in current.iter_mut().enumerate() {
                    ui.horizontal(|ui| {
                        ui.add(egui::TextEdit::singleline(name).desired_width(180.0));
                        ui.label(":");
                        ui.add(egui::TextEdit::singleline(value).desired_width(f32::INFINITY));
                        if ui.small_button("✕").on_hover_text("Remove this header").clicked() {
                            remove_at = Some(i);
                        }
                    });
                }
                if let Some(i) = remove_at {
                    current.remove(i);
                }
                // A header a real response never had at all (e.g. adding
                // `access-control-allow-origin` to one that never sent
                // it) can't be edited into existence from an empty list
                // of existing rows — needs its own explicit add action.
                if ui.button("+ Add header").clicked() {
                    current.push((String::new(), String::new()));
                }
            }
            EditableFrameBuffer::HeadersDecodeFailed { stream_id, end_stream, raw_block } => {
                ui.colored_label(
                    egui::Color32::from_rgb(220, 140, 40),
                    format!(
                        "HEADERS stream={stream_id} end_stream={end_stream} — HPACK decode failed (missing \
                         dynamic-table history); shown read-only"
                    ),
                );
                hex_box(ui, id_salt, raw_block);
            }
            EditableFrameBuffer::Data { stream_id, end_stream, current, is_grpc, .. } => {
                ui.label(format!("DATA stream={stream_id} end_stream={end_stream}"));
                text_box(ui, id_salt, current);
                // Live, read-only decode of the CURRENT (possibly
                // edited) bytes -- recomputed every frame so editing
                // the raw text/hex above shows its own effect on the
                // decoded gRPC message immediately. Stateless (a fresh
                // `Reassembly` each call) and chunk-scoped on purpose --
                // same reasoning `collect_editable_frames`'s own doc
                // comment gives for not reassembling across chunks.
                if *is_grpc {
                    let decoded = crate::http2::decode_grpc_payload_standalone(&text_to_bytes(current));
                    if !decoded.is_empty() {
                        ui.label(egui::RichText::new("gRPC message (decoded):").weak());
                        ui.label(egui::RichText::new(decoded).monospace());
                    }
                }
            }
            EditableFrameBuffer::Other { label, raw } => {
                ui.label(egui::RichText::new(format!("{label} (not structurally editable)")).weak());
                if !raw.is_empty() {
                    hex_box(ui, id_salt, raw);
                }
            }
        }
    }
}

/// WebSocket counterpart to `EditableFrameBuffer` — same "keep the
/// original alongside the live-edited value" reasoning.
enum EditableWebSocketFrameBuffer {
    Frame { fin: bool, opcode: u8, mask_key: Option<[u8; 4]>, original: Vec<u8>, current: String },
    /// A frame too large to decode, or incomplete trailing bytes — see
    /// `websocket::EditableFrame::Other`. Shown read-only; `raw` is
    /// forwarded byte-for-byte unchanged on reencode.
    Other { raw: Vec<u8> },
}

impl EditableWebSocketFrameBuffer {
    fn seed(frame: crate::websocket::EditableFrame) -> Self {
        use crate::websocket::EditableFrame;
        match frame {
            EditableFrame::Frame { fin, opcode, mask_key, payload } => {
                let current = bytes_to_text(&payload);
                EditableWebSocketFrameBuffer::Frame { fin, opcode, mask_key, original: payload, current }
            }
            EditableFrame::Other { raw } => EditableWebSocketFrameBuffer::Other { raw },
        }
    }

    fn is_edited(&self) -> bool {
        match self {
            EditableWebSocketFrameBuffer::Frame { original, current, .. } => &text_to_bytes(current) != original,
            EditableWebSocketFrameBuffer::Other { .. } => false,
        }
    }

    fn to_editable_frame(&self) -> crate::websocket::EditableFrame {
        use crate::websocket::EditableFrame;
        match self {
            EditableWebSocketFrameBuffer::Frame { fin, opcode, mask_key, current, .. } => {
                EditableFrame::Frame { fin: *fin, opcode: *opcode, mask_key: *mask_key, payload: text_to_bytes(current) }
            }
            EditableWebSocketFrameBuffer::Other { raw } => EditableFrame::Other { raw: raw.clone() },
        }
    }

    fn render(&mut self, ui: &mut egui::Ui, id_salt: impl std::hash::Hash + std::fmt::Debug + Copy) {
        match self {
            EditableWebSocketFrameBuffer::Frame { fin, opcode, mask_key, current, .. } => {
                ui.label(format!(
                    "WS {} fin={} masked={}",
                    crate::websocket::opcode_name(*opcode),
                    fin,
                    mask_key.is_some()
                ));
                text_box(ui, id_salt, current);
            }
            EditableWebSocketFrameBuffer::Other { raw } => {
                ui.label(egui::RichText::new("(not structurally editable)").weak());
                if !raw.is_empty() {
                    hex_box(ui, id_salt, raw);
                }
            }
        }
    }
}

/// QUIC/HTTP-3 counterpart to `EditableFrameBuffer` — same "keep the
/// original alongside the live-edited value" reasoning, but one level
/// deeper: a QUIC `STREAM` frame's own data is itself a sequence of
/// HTTP/3 frames, so editing happens at the H3-frame level
/// (`EditableH3FrameBuffer`) while this type tracks which QUIC frame
/// that H3 content came from.
enum EditableQuicFrameBuffer {
    Http3 { stream_id: u64, offset: u64, fin: bool, has_len: bool, frames: Vec<EditableH3FrameBuffer> },
    /// A `STREAM` frame `quic::Registry::preview` couldn't safely treat
    /// as starting at a clean HTTP/3 frame boundary — edited as a raw
    /// byte blob instead, same fallback role `EditableFrameBuffer::Other`
    /// plays for a HEADERS/CONTINUATION split `http2.rs` won't reassemble
    /// within one chunk.
    StreamRaw { stream_id: u64, offset: u64, fin: bool, has_len: bool, original: Vec<u8>, current: String },
    /// A `STREAM` frame on a confirmed WebTransport stream (see
    /// `quic::EditableQuicFrame::WebTransport`) — `marker` is never shown
    /// as editable text (changing it would desync the stream-type
    /// signaling the peer already parsed), only `original`/`current`
    /// (the actual payload) are.
    WebTransport { stream_id: u64, offset: u64, fin: bool, has_len: bool, session_id: u64, marker: Vec<u8>, original: Vec<u8>, current: String },
    /// A `DATAGRAM` frame (see `quic::EditableQuicFrame::Datagram`) —
    /// `context_id`, when present, is never shown as editable text (same
    /// reasoning as `WebTransport`'s `marker`), only the payload is.
    Datagram { frame_type: u64, context_id: Option<u64>, original: Vec<u8>, current: String },
    /// Every other QUIC frame type (PADDING, ACK, CRYPTO, etc.) — never
    /// editable, forwarded byte-for-byte unchanged.
    Other { raw: Vec<u8> },
}

/// One HTTP/3 frame within an `Http3`-variant `EditableQuicFrameBuffer`.
enum EditableH3FrameBuffer {
    Headers { original: Vec<(String, String)>, current: Vec<(String, String)> },
    /// QPACK decode failed (most likely a dynamic-table reference this
    /// project doesn't track) — shown read-only, same reasoning as
    /// `EditableFrameBuffer::HeadersDecodeFailed`.
    HeadersUndecodable { raw: Vec<u8> },
    Data { original: Vec<u8>, current: String },
    /// SETTINGS, GOAWAY, an HTTP/3-level GREASE frame, or an
    /// unrecognized type — never editable, forwarded unchanged.
    Other { frame_type: u64, raw: Vec<u8> },
    /// Bytes that don't yet form one complete HTTP/3 frame — expected
    /// and common (a frame frequently spans more than one QUIC packet),
    /// not an error. Never editable, forwarded unchanged.
    IncompleteTail { raw: Vec<u8> },
}

impl EditableQuicFrameBuffer {
    fn seed(frame: crate::quic::EditableQuicFrame) -> Self {
        use crate::quic::EditableQuicFrame;
        match frame {
            EditableQuicFrame::Http3 { stream_id, offset, fin, has_len, frames } => EditableQuicFrameBuffer::Http3 {
                stream_id,
                offset,
                fin,
                has_len,
                frames: frames.into_iter().map(EditableH3FrameBuffer::seed).collect(),
            },
            EditableQuicFrame::StreamRaw { stream_id, offset, fin, has_len, data } => {
                let current = bytes_to_text(&data);
                EditableQuicFrameBuffer::StreamRaw { stream_id, offset, fin, has_len, original: data, current }
            }
            EditableQuicFrame::WebTransport { stream_id, offset, fin, has_len, session_id, marker, payload } => {
                let current = bytes_to_text(&payload);
                EditableQuicFrameBuffer::WebTransport { stream_id, offset, fin, has_len, session_id, marker, original: payload, current }
            }
            EditableQuicFrame::Datagram { frame_type, context_id, payload } => {
                let current = bytes_to_text(&payload);
                EditableQuicFrameBuffer::Datagram { frame_type, context_id, original: payload, current }
            }
            EditableQuicFrame::Other { raw } => EditableQuicFrameBuffer::Other { raw },
        }
    }

    fn is_edited(&self) -> bool {
        match self {
            EditableQuicFrameBuffer::Http3 { frames, .. } => frames.iter().any(EditableH3FrameBuffer::is_edited),
            EditableQuicFrameBuffer::StreamRaw { original, current, .. } => &text_to_bytes(current) != original,
            EditableQuicFrameBuffer::WebTransport { original, current, .. } => &text_to_bytes(current) != original,
            EditableQuicFrameBuffer::Datagram { original, current, .. } => &text_to_bytes(current) != original,
            EditableQuicFrameBuffer::Other { .. } => false,
        }
    }

    fn to_editable_frame(&self) -> crate::quic::EditableQuicFrame {
        use crate::quic::EditableQuicFrame;
        match self {
            EditableQuicFrameBuffer::Http3 { stream_id, offset, fin, has_len, frames } => EditableQuicFrame::Http3 {
                stream_id: *stream_id,
                offset: *offset,
                fin: *fin,
                has_len: *has_len,
                frames: frames.iter().map(EditableH3FrameBuffer::to_editable_frame).collect(),
            },
            EditableQuicFrameBuffer::WebTransport { stream_id, offset, fin, has_len, session_id, marker, current, .. } => EditableQuicFrame::WebTransport {
                stream_id: *stream_id,
                offset: *offset,
                fin: *fin,
                has_len: *has_len,
                session_id: *session_id,
                marker: marker.clone(),
                payload: text_to_bytes(current),
            },
            EditableQuicFrameBuffer::StreamRaw { stream_id, offset, fin, has_len, original, current } => {
                let data = text_to_bytes(current);
                // An implicit-length frame (`has_len: false`) consumes
                // every byte to the end of the packet, by definition --
                // there is no way, implicit or otherwise, for anything
                // to validly follow it. So when a shrink leaves hookcore
                // needing to zero-pad the gap back out to the original
                // captured length (`go_quic_encrypt_capture`'s/
                // `rustls_quic.rs`'s own `hooked_encrypt_in_place_core`'s
                // shared technique -- see either's doc comment), those
                // padding bytes can ONLY be parsed as a separate, valid
                // PADDING frame if THIS frame first declares an explicit
                // length short enough to leave room for one. Found live
                // 2026-11-30 testing quic-go's response-shrink path: the
                // padding was real at the hookcore level, but still
                // silently swallowed back into the application's own
                // received bytes, because the frame carrying it was
                // still encoded implicit-length -- a same-length edit
                // never needs this (no gap to explain), so `has_len`
                // stays exactly as originally encoded otherwise, same
                // "don't spuriously grow an untouched/same-length edit"
                // discipline `write_stream_frame`'s own doc comment
                // already establishes for the OFF/LEN bits.
                let has_len = *has_len || data.len() < original.len();
                EditableQuicFrame::StreamRaw { stream_id: *stream_id, offset: *offset, fin: *fin, has_len, data }
            }
            EditableQuicFrameBuffer::Datagram { frame_type, context_id, current, .. } => EditableQuicFrame::Datagram {
                frame_type: *frame_type,
                context_id: *context_id,
                payload: text_to_bytes(current),
            },
            EditableQuicFrameBuffer::Other { raw } => EditableQuicFrame::Other { raw: raw.clone() },
        }
    }

    fn render(&mut self, ui: &mut egui::Ui, id_salt: impl std::hash::Hash + std::fmt::Debug + Copy) {
        match self {
            EditableQuicFrameBuffer::Http3 { stream_id, offset, fin, frames, .. } => {
                ui.label(format!("QUIC STREAM stream={stream_id} offset={offset} fin={fin}"));
                for (i, frame) in frames.iter_mut().enumerate() {
                    frame.render(ui, (id_salt, i));
                    ui.add_space(4.0);
                }
            }
            EditableQuicFrameBuffer::StreamRaw { stream_id, offset, fin, current, .. } => {
                ui.label(format!("QUIC STREAM stream={stream_id} offset={offset} fin={fin} (raw — not a known HTTP/3 frame boundary)"));
                text_box(ui, id_salt, current);
            }
            EditableQuicFrameBuffer::WebTransport { stream_id, offset, fin, session_id, marker, current, .. } => {
                ui.label(format!("QUIC STREAM stream={stream_id} offset={offset} fin={fin} (WebTransport, session={session_id})"));
                if !marker.is_empty() {
                    ui.label(egui::RichText::new("(stream-type + session-id marker, not editable)").weak().small());
                }
                text_box(ui, id_salt, current);
            }
            EditableQuicFrameBuffer::Datagram { context_id, current, .. } => {
                match context_id {
                    Some(id) => ui.label(format!("QUIC DATAGRAM (context={id})")),
                    None => ui.label("QUIC DATAGRAM"),
                };
                text_box(ui, id_salt, current);
            }
            EditableQuicFrameBuffer::Other { raw } => {
                ui.label(egui::RichText::new("(QUIC frame, not structurally editable)").weak());
                if !raw.is_empty() {
                    hex_box(ui, id_salt, raw);
                }
            }
        }
    }
}

impl EditableH3FrameBuffer {
    fn seed(frame: crate::quic::EditableH3Frame) -> Self {
        use crate::quic::EditableH3Frame;
        match frame {
            EditableH3Frame::Headers { fields } => EditableH3FrameBuffer::Headers { original: fields.clone(), current: fields },
            EditableH3Frame::HeadersUndecodable { raw } => EditableH3FrameBuffer::HeadersUndecodable { raw },
            EditableH3Frame::Data { payload } => {
                let current = bytes_to_text(&payload);
                EditableH3FrameBuffer::Data { original: payload, current }
            }
            EditableH3Frame::Other { frame_type, raw } => EditableH3FrameBuffer::Other { frame_type, raw },
            EditableH3Frame::IncompleteTail { raw } => EditableH3FrameBuffer::IncompleteTail { raw },
        }
    }

    fn is_edited(&self) -> bool {
        match self {
            EditableH3FrameBuffer::Headers { original, current } => original != current,
            EditableH3FrameBuffer::Data { original, current } => &text_to_bytes(current) != original,
            EditableH3FrameBuffer::HeadersUndecodable { .. }
            | EditableH3FrameBuffer::Other { .. }
            | EditableH3FrameBuffer::IncompleteTail { .. } => false,
        }
    }

    fn to_editable_frame(&self) -> crate::quic::EditableH3Frame {
        use crate::quic::EditableH3Frame;
        match self {
            EditableH3FrameBuffer::Headers { current, .. } => EditableH3Frame::Headers { fields: current.clone() },
            EditableH3FrameBuffer::HeadersUndecodable { raw } => EditableH3Frame::HeadersUndecodable { raw: raw.clone() },
            EditableH3FrameBuffer::Data { current, .. } => EditableH3Frame::Data { payload: text_to_bytes(current) },
            EditableH3FrameBuffer::Other { frame_type, raw } => EditableH3Frame::Other { frame_type: *frame_type, raw: raw.clone() },
            EditableH3FrameBuffer::IncompleteTail { raw } => EditableH3Frame::IncompleteTail { raw: raw.clone() },
        }
    }

    fn render(&mut self, ui: &mut egui::Ui, id_salt: impl std::hash::Hash + std::fmt::Debug + Copy) {
        match self {
            EditableH3FrameBuffer::Headers { current, .. } => {
                ui.label("H3 HEADERS");
                let mut remove_at = None;
                for (i, (name, value)) in current.iter_mut().enumerate() {
                    ui.horizontal(|ui| {
                        ui.add(egui::TextEdit::singleline(name).desired_width(180.0));
                        ui.label(":");
                        ui.add(egui::TextEdit::singleline(value).desired_width(f32::INFINITY));
                        if ui.small_button("✕").on_hover_text("Remove this header").clicked() {
                            remove_at = Some(i);
                        }
                    });
                }
                if let Some(i) = remove_at {
                    current.remove(i);
                }
                if ui.button("+ Add header").clicked() {
                    current.push((String::new(), String::new()));
                }
            }
            EditableH3FrameBuffer::HeadersUndecodable { raw } => {
                ui.colored_label(
                    egui::Color32::from_rgb(220, 140, 40),
                    "H3 HEADERS — QPACK decode failed (dynamic-table reference, or malformed); shown read-only",
                );
                hex_box(ui, id_salt, raw);
            }
            EditableH3FrameBuffer::Data { current, .. } => {
                ui.label("H3 DATA");
                text_box(ui, id_salt, current);
            }
            EditableH3FrameBuffer::Other { frame_type, raw } => {
                ui.label(egui::RichText::new(format!("H3 (frame type {frame_type:#x}, not structurally editable)")).weak());
                if !raw.is_empty() {
                    hex_box(ui, id_salt, raw);
                }
            }
            EditableH3FrameBuffer::IncompleteTail { raw } => {
                ui.label(egui::RichText::new("(incomplete trailing HTTP/3 frame -- more likely arrives in a later packet)").weak());
                if !raw.is_empty() {
                    hex_box(ui, id_salt, raw);
                }
            }
        }
    }
}

/// The version shown in the app. Release builds get the real release number
/// from CI (`REFLECTHOOK_VERSION`); local builds fall back to Cargo's.
/// Diagnostic text for a hookcore whose message-format version differs from
/// this engine's, or `None` when they match. It never blocks anything: the
/// wire format tolerates added fields, so a mismatch is a hint about the cause
/// of odd behaviour, not an error.
fn protocol_mismatch_message(hook_protocol: u32, process_id: u32) -> Option<String> {
    use shared::PROTOCOL_VERSION as ENGINE;
    if hook_protocol == ENGINE {
        return None;
    }
    let which = if hook_protocol < ENGINE { "older" } else { "newer" };
    Some(format!(
        "pid {process_id}: the injected hookcore.dll is {which} than this reflecthook.exe \
         (message format {hook_protocol} vs {ENGINE}). Use the two files from the same release; \
         traffic may be missing or edits may not apply."
    ))
}

fn app_version() -> String {
    match option_env!("REFLECTHOOK_VERSION") {
        Some(v) => v.trim_start_matches('v').to_string(),
        None => format!("{} (local build)", env!("CARGO_PKG_VERSION")),
    }
}

fn app_data_dir() -> Option<PathBuf> {
    std::env::var_os("LOCALAPPDATA").map(|d| PathBuf::from(d).join("ReflectHook"))
}

/// `THIRD_PARTY_LICENSES.html` next to the exe (present in release downloads).
fn third_party_licenses_path() -> Option<PathBuf> {
    let path = std::env::current_exe().ok()?.parent()?.join("THIRD_PARTY_LICENSES.html");
    path.is_file().then_some(path)
}

/// Opens a file or folder with Windows' default handler, without a console flash.
fn open_in_shell(path: &std::path::Path) {
    use std::os::windows::process::CommandExt;
    let _ = std::process::Command::new("cmd")
        .args(["/C", "start", ""])
        .arg(path)
        .creation_flags(0x0800_0000) // CREATE_NO_WINDOW
        .spawn();
}

/// Masks things that identify the person or their network before a report is
/// pasted publicly: the Windows user name in paths and IPv4 addresses.
fn redact_for_report(text: &str) -> String {
    let user_path = regex::Regex::new(r"(?i)([A-Z]:\\Users\\)[^\\/\s]+").unwrap();
    let ipv4 = regex::Regex::new(r"\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b").unwrap();
    let text = user_path.replace_all(text, "${1}<user>");
    ipv4.replace_all(&text, "<ip>").into_owned()
}

/// A small "?" that shows `text` on hover — used to keep screens to one
/// short line per item while the full explanation stays one hover away.
fn help_icon(ui: &mut egui::Ui, text: &str) {
    ui.small_button("?").on_hover_text(text);
}

#[derive(PartialEq)]
enum Tab {
    Connections,
    Intercept,
    Rules,
    Diagnostics,
    Settings,
    About,
}

/// Which property of a connection the "add rule" form compares.
#[derive(PartialEq, Clone, Copy)]
enum RuleField {
    Host,
    Sni,
    Port,
    Pid,
    ProcessName,
    Source,
}

/// How the chosen property is compared with the typed value.
#[derive(PartialEq, Clone, Copy)]
enum RuleOp {
    Matches,
    DoesNotMatch,
    Includes,
}

impl RuleField {
    const ALL: [RuleField; 6] = [
        RuleField::Host,
        RuleField::Sni,
        RuleField::Port,
        RuleField::Pid,
        RuleField::ProcessName,
        RuleField::Source,
    ];

    fn label(&self) -> &'static str {
        match self {
            RuleField::Host => "Host",
            RuleField::Sni => "Server name (SNI)",
            RuleField::Port => "Port",
            RuleField::Pid => "PID",
            RuleField::ProcessName => "Process name",
            RuleField::Source => "Capture method",
        }
    }

    /// "Includes" (substring) only makes sense for free-text properties.
    fn supports_includes(&self) -> bool {
        matches!(self, RuleField::Host | RuleField::Sni | RuleField::ProcessName)
    }
}

impl RuleOp {
    const ALL: [RuleOp; 3] = [RuleOp::Matches, RuleOp::DoesNotMatch, RuleOp::Includes];

    fn label(&self) -> &'static str {
        match self {
            RuleOp::Matches => "matches",
            RuleOp::DoesNotMatch => "does not match",
            RuleOp::Includes => "includes",
        }
    }
}

/// Every capture method the rule form offers: (label shown, key parsed by `parse_source`).
const CAPTURE_METHODS: [(&str, &str); 16] = [
    ("OpenSSL (and compatible)", "openssl"),
    ("BoringSSL (Chromium / Electron)", "boringssl"),
    ("QUIC / HTTP-3", "quic"),
    ("rustls", "rustls"),
    ("Go TLS", "go"),
    ("Java (JSSE)", "jsse"),
    ("Conscrypt (Java)", "conscrypt"),
    ("NSS (Firefox)", "nss"),
    ("Netty (Java)", "netty"),
    ("mbedTLS", "mbedtls"),
    ("wolfSSL", "wolfssl"),
    ("BouncyCastle (Java)", "bc"),
    ("GnuTLS", "gnutls"),
    ("Protobuf messages", "protobuf"),
    ("MITM proxy", "mitmproxy"),
    ("Plain socket (raw, unencrypted)", "plainsocket"),
];

/// Parses a capture-method key (see `CAPTURE_METHODS`) into a `Source`.
fn parse_source(value: &str) -> Result<shared::Source, String> {
    match value.to_ascii_lowercase().as_str() {
        "openssl" => Ok(shared::Source::OpenSsl),
        "boringssl" => Ok(shared::Source::BoringSsl),
        "quic" => Ok(shared::Source::Quic),
        "plainsocket" | "plain" | "winsock" => Ok(shared::Source::PlainSocket),
        "mitmproxy" | "proxy" => Ok(shared::Source::MitmProxy),
        "rustls" => Ok(shared::Source::Rustls),
        "go" | "gotls" => Ok(shared::Source::GoTls),
        "nettytcnative" | "netty" => Ok(shared::Source::NettyTcnative),
        "nss" | "firefox" => Ok(shared::Source::Nss),
        "jsse" => Ok(shared::Source::Jsse),
        "conscrypt" => Ok(shared::Source::Conscrypt),
        "mbedtls" => Ok(shared::Source::MbedTls),
        "wolfssl" => Ok(shared::Source::WolfSsl),
        "bc" | "bouncycastle" => Ok(shared::Source::Bc),
        "gnutls" => Ok(shared::Source::GnuTls),
        "protobuf" => Ok(shared::Source::Protobuf),
        "opensslgcmrecord" => Ok(shared::Source::OpenSslGcmRecord),
        _ => Err(format!("'{value}' isn't a known capture method")),
    }
}

/// Builds the matcher for "<field> <op> <value>". `Includes` on a field
/// that doesn't support it is an error (the form resets it first, so this
/// is only a safety net).
fn build_matcher(field: RuleField, op: RuleOp, value: &str) -> Result<Matcher, String> {
    if value.is_empty() {
        return Err("type a value to compare against".to_string());
    }
    let base = match (field, op) {
        (RuleField::Host, RuleOp::Includes) => Matcher::HostContains(value.to_string()),
        (RuleField::Sni, RuleOp::Includes) => Matcher::SniContains(value.to_string()),
        (RuleField::ProcessName, RuleOp::Includes) => Matcher::ProcessNameContains(value.to_string()),
        (_, RuleOp::Includes) => return Err(format!("\"includes\" can't be used with {}", field.label())),
        (RuleField::Host, _) => Matcher::HostEquals(value.to_string()),
        (RuleField::Sni, _) => Matcher::SniEquals(value.to_string()),
        (RuleField::ProcessName, _) => Matcher::ProcessNameEquals(value.to_string()),
        (RuleField::Port, _) => Matcher::PortEquals(
            value.parse::<u16>().map_err(|_| format!("'{value}' is not a valid port number"))?,
        ),
        (RuleField::Pid, _) => Matcher::ProcessIdEquals(
            value.parse::<u32>().map_err(|_| format!("'{value}' is not a valid process ID"))?,
        ),
        (RuleField::Source, _) => Matcher::SourceEquals(parse_source(value)?),
    };
    Ok(if op == RuleOp::DoesNotMatch { Matcher::Not(Box::new(base)) } else { base })
}

#[derive(PartialEq, Clone, Copy)]
enum ActionKind {
    Forward,
    Intercept,
    Drop,
}

impl ActionKind {
    const ALL: [ActionKind; 3] = [ActionKind::Forward, ActionKind::Intercept, ActionKind::Drop];

    fn label(&self) -> &'static str {
        match self {
            ActionKind::Forward => "Forward",
            ActionKind::Intercept => "Intercept",
            ActionKind::Drop => "Drop",
        }
    }

    fn build(&self) -> RuleAction {
        match self {
            ActionKind::Forward => RuleAction::Forward,
            ActionKind::Intercept => RuleAction::Intercept,
            ActionKind::Drop => RuleAction::Drop,
        }
    }
}

pub struct App {
    active_tab: Tab,

    rt: tokio::runtime::Runtime,
    root_ca: Arc<RootCa>,
    ca_dir: PathBuf,
    rules: Arc<RwLock<RuleSet>>,
    intercept_state: Arc<InterceptState>,

    data_tx: mpsc::Sender<DataEvent>,
    data_rx: mpsc::Receiver<DataEvent>,
    diagnostic_tx: mpsc::Sender<String>,
    diagnostic_rx: mpsc::Receiver<String>,
    /// Separate from `data_tx`/`data_rx`: hookcore speaks `HookToEngine`
    /// (Hello/Data/ConnectionClosed/Diagnostic), not bare `DataEvent`s —
    /// the proxy and the injection path are two different sources feeding
    /// the same Connections/diagnostics views, not one shared pipe. The
    /// sending half (`hook_tx`) isn't stored here — its only job is being
    /// cloned once into the IPC listener task spawned in `new()`, which
    /// keeps its own clone alive for the engine's whole lifetime.
    hook_rx: mpsc::Receiver<HookToEngine>,
    /// How to reach each connected hookcore instance's write half, so a
    /// rule decision (or an Intercept `Hold`) can be routed back to the
    /// exact process whose hook call is waiting on it. Shared with
    /// `ipc::spawn_listener`, which populates/clears it per connection.
    hook_senders: crate::ipc::HookSenders,

    events: Vec<DataEvent>,
    /// In lockstep with `events` (same index, same push/trim points) —
    /// `Some` holds a decoded HTTP/2 rendering of that event's connection
    /// traffic for display, once the connection's been confirmed HTTP/2;
    /// `None` means show the event's raw bytes as before (not HTTP/2, not
    /// yet classified, or a `PlainSocket` event, which is never fed to
    /// the decoder — see `push_event`).
    event_decoded: Vec<Option<String>>,
    http2: crate::http2::Registry,
    /// QUIC/HTTP-3 counterpart to `http2` — see `quic::Registry`'s own
    /// doc comment for why it's a separate registry rather than sharing
    /// `http2`'s. `Source::Quic` events route here, every other
    /// non-`PlainSocket` source routes to `websocket` then `http2` (see
    /// `push_event`).
    quic: crate::quic::Registry,
    /// Checked BEFORE `http2` for every non-`PlainSocket`/non-`Quic`
    /// event — watches for an HTTP/1.1 WebSocket upgrade handshake, and
    /// once confirmed, decodes everything after as WebSocket framing
    /// instead. Returns `None` for a connection that hasn't (and may
    /// never) upgrade, letting those bytes fall through to `http2`
    /// (which itself falls through to raw display for plain HTTP/1.1)
    /// exactly as before this registry existed.
    websocket: crate::websocket::Registry,
    diagnostics: Vec<String>,
    /// Pids whose hookcore instance has connected but not yet sent
    /// `InstallComplete` — i.e. still somewhere in `install_all`, most
    /// likely one of the slower signature scans. Drives the spinner next
    /// to the Diagnostics heading; a pid is inserted on `Hello` and
    /// removed on `InstallComplete`.
    installing: std::collections::HashSet<u32>,

    /// Best-known process name for every pid that's ever sent a `Hello`
    /// — purely cosmetic (the Settings tab's "Injected PIDs" list and the
    /// Connections/Intercept display), never consulted for any matching
    /// decision (`rules::RuleSet::injected_pids` is the actual source of
    /// truth for "is this pid currently tracked"). Left stale rather than
    /// cleaned up on every connection close — a process can open/close
    /// many connections while still injected, and a slightly-stale name
    /// for a pid that's about to be removed from the list anyway is
    /// harmless.
    injected_pid_names: std::collections::HashMap<u32, String>,

    listen_port_text: String,
    upstream_port_text: String,
    /// Optional IP to actually dial upstream instead of resolving the
    /// client's SNI via real DNS. Blank = normal/default behavior (use
    /// the SNI as the real hostname). Exists for pointing at a local test
    /// fixture under a synthetic SNI, like `echo-server --host example.test`
    /// bound to 127.0.0.1 — found necessary by actually testing against it.
    upstream_override_text: String,
    proxy_handle: Option<tokio::task::JoinHandle<()>>,
    startup_error: Option<String>,

    new_rule_field: RuleField,
    /// Connections tab: show the raw / Winsock-level column (hidden by default).
    show_raw_traffic: bool,
    about_logo: Option<egui::TextureHandle>,
    about_copied_at: Option<std::time::Instant>,
    new_rule_op: RuleOp,
    new_rule_value: String,
    new_rule_action: ActionKind,
    new_rule_error: Option<String>,

    inject_target_text: String,
    /// Cache for the Java "?" hint next to the Inject field — (last text
    /// checked, whether it resolved to a JVM) — so `is_java_process`'s
    /// module-snapshot syscall runs once per text change, not once per
    /// frame (egui repaints continuously while this panel is open).
    inject_target_java_hint: (String, bool),
    show_process_browser: bool,
    /// On by default — chasing a target's own child processes is the
    /// expected behavior for this tool,
    /// and still toggleable per the "configurable per target" goal for
    /// anyone who wants to turn it off.
    auto_inject_children: bool,
    /// Off by default — length-changing edits work correctly at the
    /// socket level now (same-length always did), but that's a statement
    /// about *our* code, not about every target application's own
    /// protocol: plenty of real protocols frame messages by a fixed or
    /// self-declared size and will misbehave if handed a chunk that's a
    /// different length than they themselves asked for or declared,
    /// regardless of how cleanly it crossed the wire. When on, the
    /// Intercept tab refuses to Forward an edit whose length doesn't
    /// match the original exactly.
    fixed_length_edits: bool,
    /// Off by default — see `handle_hook_data`'s own check for what this
    /// actually does (forward everything through untouched, skip
    /// Connections/Intercept/Rules entirely). A UI/engine-side toggle
    /// only, not a real uninject — the hook/agent keeps running and
    /// reporting exactly as before, this just stops acting on what it
    /// reports while on.
    capture_paused: bool,
    process_filter_text: String,
    process_list: Vec<crate::injector::ProcessInfo>,

    /// Edit buffers for pending intercepted chunks, keyed the same as
    /// `InterceptState`'s own map. Initialized lazily on first render via
    /// `http2::Registry::preview` — `EditBuffer::Structured` for HTTP/2
    /// traffic `preview` can safely decode, `EditBuffer::Raw` (the
    /// byte-level Latin-1 editor) otherwise.
    edit_buffers: HashMap<PendingKey, EditBuffer>,

    /// Backing state for `feed_in_order` — see its own doc comment.
    pending_feeds: HashMap<(u32, u64), PendingFeed>,

    /// Always-on pcapng recording of everything shown in Connections —
    /// see `crate::pcap`'s module doc. Fed from `push_event`, the single
    /// point every chunk passes through in order and in its final
    /// (post-edit) form.
    recorder: crate::pcap::Recorder,
    /// Pre-edit bytes of chunks forwarded with an edit from the Intercept
    /// tab, keyed `(pid, connection_seq, client_to_server, chunk_seq)`,
    /// waiting for that chunk to reach `push_event` so the recording can
    /// note the original in the packet's comment.
    edit_originals: HashMap<(u32, u64, bool, u64), Vec<u8>>,
    /// Pids with a connected hook whose recording is still open; checked
    /// against `hook_senders` every frame to notice a hook that died.
    recording_pids: std::collections::HashSet<u32>,
    /// Result of the last Export click, shown next to the button.
    export_status: Option<String>,

    /// Pids an injection attempt we initiated (`inject_pid`/
    /// `launch_and_intercept`) has targeted but no `Hello` has been seen
    /// for yet. Lets the `Hello` handler tell "this is the very
    /// injection I just started — don't touch the Injected PID rule for
    /// it" apart from "an unrelated process reused this exact OS pid;
    /// any Injected-PID tracking left over from whatever used to own it
    /// is genuinely stale and should be cleared." Without this
    /// distinction, the Hello handler's own stale-pid cleanup
    /// (`remove_injected_pid`) reliably clobbered the Injected PID
    /// rule's own entry for an injection that was still in flight —
    /// hookcore's install thread connecting and sending `Hello` isn't a
    /// rare edge case that outraces this engine's own post-`inject()`
    /// `add_injected_pid` call, it's the common case (DllMain can return,
    /// unblocking `inject()`'s `WaitForSingleObject`, well before a
    /// thread *it spawned* finishes connecting out over IPC). Found
    /// live: the Injected PID rule consistently failed to intercept
    /// anything injected via Launch & Intercept.
    pending_injections: Arc<std::sync::Mutex<std::collections::HashSet<u32>>>,

    /// "Launch & Intercept" form fields — launches a fresh target and
    /// injects automatically, instead of needing to inject into one
    /// that's already running. `launch_child_name_text`/
    /// `launch_child_cmdline_text` are only needed for multi-process
    /// targets where the real TLS traffic happens in a descendant, not
    /// the launched process itself (e.g. Electron apps — the launched
    /// exe's NetworkService, which actually does TLS, is a grandchild
    /// that shares its exe name with every other role in the tree, so
    /// only its command line tells them apart). Left blank, the launched
    /// process itself is the injection target.
    launch_exe_text: String,
    launch_args_text: String,
    launch_child_name_text: String,
    launch_child_cmdline_text: String,
}

/// Whether `exe_path`'s filename is a JVM launcher (`java.exe`/
/// `javaw.exe`) — a pure string check, cheap enough to call every frame,
/// unlike `injector::is_java_process` (which needs a live pid and a
/// module-snapshot syscall). Shared between `launch_and_intercept`'s
/// actual branching and the UI's own "?" hint so they can never disagree.
/// Checked against the file *stem*, not the full file name — Windows
/// resolves an extension-less command like `java` (what actually works
/// when typed at a prompt, via `PATHEXT`) the same as `java.exe`, and
/// `std::process::Command::new("java")` relies on exactly that, so typing
/// the bare name this way must still match.
fn launch_exe_is_java(exe_path: &str) -> bool {
    std::path::Path::new(exe_path)
        .file_stem()
        .and_then(|n| n.to_str())
        .map(|n| n.eq_ignore_ascii_case("java") || n.eq_ignore_ascii_case("javaw"))
        .unwrap_or(false)
}

impl App {
    pub fn new(_cc: &eframe::CreationContext<'_>) -> Self {
        crate::theme::apply(&_cc.egui_ctx);
        let (data_tx, data_rx) = mpsc::channel(1024);
        let (diagnostic_tx, diagnostic_rx) = mpsc::channel(256);
        let (hook_tx, hook_rx) = mpsc::channel(1024);

        // A real failure here (can't build a tokio runtime, can't create
        // the CA directory, bad existing CA files) shouldn't take the
        // whole GUI down before it can even show the user what's wrong —
        // so it's surfaced as a startup diagnostic banner instead of a
        // panic or an early process exit.
        let mut startup_error = None;

        let rt = match tokio::runtime::Runtime::new() {
            Ok(rt) => rt,
            Err(e) => {
                startup_error = Some(format!("failed to start async runtime: {e}"));
                // Fall back to a minimal runtime so the struct can still be
                // constructed; the UI will just show the error and nothing
                // proxy-related will work until this is fixed.
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("even a current-thread tokio runtime failed to build")
            }
        };

        let ca_dir = ca::default_ca_dir().unwrap_or_else(|e| {
            startup_error = Some(format!("failed to resolve CA directory: {e}"));
            PathBuf::from(".")
        });

        let root_ca = match ca::load_or_create(&ca_dir) {
            Ok(ca) => Arc::new(ca),
            Err(e) => {
                startup_error = Some(format!("failed to load/create root CA: {e:#}"));
                // Construct a throwaway CA so the app doesn't need an
                // Option<RootCa> threaded through every proxy call; the
                // startup_error banner is what actually tells the user
                // something's wrong, not this placeholder being used.
                Arc::new(ca::load_or_create(&std::env::temp_dir().join("reflecthook-ca-fallback")).expect(
                    "even a fallback CA in the temp dir failed — environment is not usable",
                ))
            }
        };

        let hook_senders = crate::ipc::new_hook_senders();

        // Start the shared IPC listener unconditionally, right away —
        // *not* lazily on first use of the GUI's own inject button (the
        // previous design). hookcore always tries to connect out to this
        // port the moment it's loaded, however it got loaded — via this
        // GUI's own inject action, an external injector tool, or a future
        // automated "Launch & Intercept" feature — so the listener needs
        // to already be up for any of those to ever connect. Found the
        // hard way: an external injection landing before the GUI's own
        // inject button had ever been clicked once would silently never
        // connect (hookcore's one connection attempt just dies), with
        // nothing in Diagnostics to explain why — looked indistinguishable
        // from a GPU/rendering/timing problem until traced to this.
        {
            let hook_senders = hook_senders.clone();
            rt.spawn(async move {
                let _ = crate::ipc::spawn_listener(hook_tx, hook_senders).await;
            });
        }

        let mut app = Self {
            active_tab: Tab::Connections,
            rt,
            root_ca,
            ca_dir,
            rules: Arc::new(RwLock::new(RuleSet::new(Vec::new()))),
            intercept_state: Arc::new(InterceptState::default()),
            data_tx,
            data_rx,
            diagnostic_tx,
            diagnostic_rx,
            hook_rx,
            hook_senders,
            events: Vec::new(),
            event_decoded: Vec::new(),
            http2: crate::http2::Registry::new(),
            quic: crate::quic::Registry::new(),
            websocket: crate::websocket::Registry::new(),
            diagnostics: Vec::new(),
            installing: std::collections::HashSet::new(),
            injected_pid_names: std::collections::HashMap::new(),
            listen_port_text: "8443".to_string(),
            upstream_port_text: "7885".to_string(),
            upstream_override_text: String::new(),
            proxy_handle: None,
            startup_error,
            new_rule_field: RuleField::Host,
            show_raw_traffic: false,
            about_logo: None,
            about_copied_at: None,
            new_rule_op: RuleOp::Includes,
            new_rule_value: String::new(),
            new_rule_action: ActionKind::Intercept,
            new_rule_error: None,
            inject_target_text: String::new(),
            inject_target_java_hint: (String::new(), false),
            show_process_browser: false,
            auto_inject_children: true,
            fixed_length_edits: false,
            capture_paused: false,
            process_filter_text: String::new(),
            process_list: Vec::new(),
            edit_buffers: HashMap::new(),
            pending_feeds: HashMap::new(),
            recorder: crate::pcap::Recorder::new(&crate::pcap::Recorder::default_dir()),
            edit_originals: HashMap::new(),
            recording_pids: std::collections::HashSet::new(),
            export_status: None,
            pending_injections: Arc::new(std::sync::Mutex::new(std::collections::HashSet::new())),
            launch_exe_text: String::new(),
            launch_args_text: String::new(),
            launch_child_name_text: String::new(),
            launch_child_cmdline_text: String::new(),
        };
        app.push_diagnostic(format!("started shared IPC listener on 127.0.0.1:{}", shared::ENGINE_IPC_PORT));
        app
    }

    /// Additional CA certs to trust when verifying the upstream server,
    /// loaded from a conventional file next to the root CA if present.
    /// Lets you drop in a test/internal CA (e.g. `echo-server`'s own
    /// self-signed cert) without needing a dedicated UI control for it.
    fn load_extra_trusted_roots(&self) -> Vec<rustls_pki_types::CertificateDer<'static>> {
        let path = self.ca_dir.join("extra-trusted-roots.pem");
        let Ok(pem) = std::fs::read_to_string(&path) else {
            return Vec::new();
        };
        let mut reader = std::io::Cursor::new(pem.as_bytes());
        rustls_pemfile::certs(&mut reader)
            .filter_map(|c| c.ok())
            .collect()
    }

    /// The one place that ever appends to `self.diagnostics` — every call
    /// site used to push a raw, untimestamped string directly and
    /// separately re-implement the same 200-entry cap (and one hot path,
    /// hookcore's own diagnostic channel, was the only one that actually
    /// did). Routing everything through here means every entry gets a
    /// timestamp and the cap is enforced uniformly, not just on the
    /// highest-volume source.
    /// Sends the current ruleset to every connected hookcore instance —
    /// call after any rule add/remove/toggle. Without this, an instance
    /// that connected before the edit keeps round-tripping every hook
    /// call on a ruleset that's gone stale.
    fn broadcast_rules(&self) {
        let rules = self.rules.read().unwrap().list().to_vec();
        let senders = self.hook_senders.clone();
        self.rt.spawn(async move {
            crate::ipc::broadcast(&senders, EngineToHook::SyncRules(rules)).await;
        });
    }

    /// Export button, recording size and the TLS-port option, shown in
    /// the Connections header. Export is always available: it saves a
    /// copy of everything recorded so far, and recording carries on.
    fn recording_controls(&mut self, ui: &mut egui::Ui) {
        if let Some(err) = self.recorder.error() {
            ui.colored_label(egui::Color32::from_rgb(200, 60, 60), format!("Recording unavailable: {err}"));
            return;
        }
        let export = ui
            .button("Export .pcapng")
            .on_hover_text("Save everything recorded so far as a pcapng file for Wireshark (decrypted plaintext). Recording continues.");
        if export.clicked() {
            let secs = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
            let picked = rfd::FileDialog::new()
                .set_title("Export recording")
                .set_file_name(format!("reflecthook-{secs}.pcapng"))
                .add_filter("pcapng capture", &["pcapng"])
                .save_file();
            if let Some(dest) = picked {
                self.export_status = Some(match self.recorder.export_to(&dest) {
                    Ok(()) => format!("exported to {}", dest.display()),
                    Err(e) => format!("export failed: {e}"),
                });
            }
        }
        let recording_label = if self.capture_paused { "recording paused" } else { "recording" };
        ui.label(format!("{recording_label}: {}", format_size(self.recorder.bytes_written())))
            .on_hover_text("Decrypted traffic is recorded to a temporary file that's deleted when the app closes or you press Clear.");
        ui.checkbox(&mut self.recorder.rewrite_tls_ports, "443→80").on_hover_text(
            "In the exported file, show TLS ports as their plaintext equivalents (443→80, 993→143, …) so Wireshark \
             decodes the decrypted data without \"Decode As\". The real port is kept in each packet's comment. \
             Applies to connections that start after the change.",
        );
        if let Some(status) = &self.export_status {
            ui.label(status);
        }
    }

    fn push_diagnostic(&mut self, message: impl Into<String>) {
        self.diagnostics.push(format!("[{}] {}", now_hms(), message.into()));
        if self.diagnostics.len() > 200 {
            self.diagnostics.remove(0);
        }
    }

    /// The one place that ever appends to `self.events` — pairs every push
    /// with the matching `event_decoded` entry (same index) and the same
    /// 500-entry trim, so the two vecs can never drift out of lockstep.
    /// `PlainSocket` events are deliberately never fed to either decoder:
    /// for a TLS (or QUIC) connection that's also hooked one layer up
    /// (OpenSsl/BoringSsl/Quic), the PlainSocket view of the
    /// exact same connection is ciphertext — feeding it in would
    /// interleave real plaintext frame bytes with ciphertext noise under
    /// the same connection key and corrupt the decoder state for the
    /// real, decrypted side too. `Quic` events route to `self.quic`, not
    /// `self.http2` — found live 2026-11-02 that feeding QUIC's own
    /// frame-encoded bytes through the HTTP/2 decoder doesn't just fail
    /// to decode, it actively *misparses* them as HTTP/2 framing (QUIC's
    /// bytes are binary-looking enough to pass the plaintext-vs-binary
    /// classifier, then get walked as if they were 9-byte HTTP/2 frame
    /// headers), producing confidently-wrong garbage rather than an
    /// honest "can't decode this."
    fn push_event(&mut self, event: DataEvent) {
        let decoded = match event.source {
            shared::Source::PlainSocket => None,
            shared::Source::Quic => Some(self.quic.feed(
                event.connection.process_id,
                event.connection.seq,
                event.direction,
                &event.bytes,
            )),
            _ => self
                .websocket
                .feed(event.connection.process_id, event.connection.seq, event.direction, &event.bytes)
                .or_else(|| self.http2.feed(event.connection.process_id, event.connection.seq, event.direction, &event.bytes)),
        };
        // TEMPORARY, for the live-test investigation (remove once HTTP/2
        // classification is confirmed working against real traffic): logs
        // every classification decision (Http2 vs. Other) with the actual
        // first bytes seen, so a GUI run's Diagnostics panel shows exactly
        // why a real connection didn't decode instead of just showing raw
        // bytes with no explanation.
        for line in self.http2.drain_log() {
            self.push_diagnostic(line);
        }
        if !self.capture_paused {
            let original_key = (
                event.connection.process_id,
                event.connection.seq,
                matches!(event.direction, Direction::ClientToServer),
                event.chunk_seq,
            );
            let original = self.edit_originals.remove(&original_key);
            self.recorder.record(&event, original.as_deref());
        }
        self.events.push(event);
        self.event_decoded.push(decoded);
        if self.events.len() > 500 {
            self.events.remove(0);
            self.event_decoded.remove(0);
        }
    }

    /// Feeds a chunk to the decoder/display, but never out of
    /// `chunk_seq` order for its connection — buffering it if an
    /// earlier chunk on the same connection is still awaiting
    /// confirmation (see `pending_feeds`'s doc comment).
    ///
    /// Replaces calling `push_event` directly for every hookcore-sourced
    /// chunk (both the direct `RuleAction::Forward` path and the
    /// Intercept tab's resolved-chunk path) — needed because a growing
    /// `BoringSsl` edit's real outcome is now only known *after* an async
    /// round trip (`HookToEngine::EditOutcome`), and other traffic on the
    /// same connection must not race ahead of it into the decoder in the
    /// meantime: doing so was the actual cause of a real, confirmed
    /// regression (an edit-outcome correction landing after several more
    /// chunks had already decoded against the wrong intermediate state,
    /// then making things worse by wiping an otherwise-healthy
    /// connection's real, valid decoder state via `forget` — found live,
    /// not theorized).
    fn feed_in_order(&mut self, event: DataEvent) {
        let key = (event.connection.process_id, event.connection.seq);
        let ready = {
            let entry = self.pending_feeds.entry(key).or_insert_with(PendingFeed::default);
            if entry.next.is_none() {
                entry.next = Some(event.chunk_seq);
            }
            entry.buffered.insert(event.chunk_seq, event);
            let mut ready = Vec::new();
            while let Some(next) = entry.next {
                match entry.buffered.remove(&next) {
                    Some(ev) => {
                        ready.push(ev);
                        entry.next = Some(next + 1);
                    }
                    None => break,
                }
            }
            ready
        };
        for ev in ready {
            self.push_event(ev);
        }
    }

    /// Reserves this chunk's place in `feed_in_order`'s ordering for its
    /// connection, without feeding anything yet — called the moment a
    /// growing `BoringSsl` edit is deferred (awaiting its real outcome
    /// via `HookToEngine::EditOutcome`), so a *later* chunk on the same
    /// connection that resolves (and calls `feed_in_order`) first can't
    /// jump the queue by anchoring the cursor to itself before this
    /// earlier chunk ever gets the chance to.
    fn reserve_feed_slot(&mut self, process_id: u32, connection_seq: u64, chunk_seq: u64) {
        let entry = self.pending_feeds.entry((process_id, connection_seq)).or_insert_with(PendingFeed::default);
        if entry.next.is_none() {
            entry.next = Some(chunk_seq);
        }
    }

    fn drain_channels(&mut self) {
        while let Ok(event) = self.data_rx.try_recv() {
            self.push_event(event);
        }
        while let Ok(diag) = self.diagnostic_rx.try_recv() {
            self.push_diagnostic(diag);
        }
        while let Ok(msg) = self.hook_rx.try_recv() {
            match msg {
                HookToEngine::Hello { process_id, process_name, protocol } => {
                    // A fresh Hello for this pid unambiguously means a
                    // brand-new injection — any Intercept-tab state still
                    // associated with the same pid is guaranteed stale
                    // (an earlier process that died with a chunk still
                    // unresolved, with Windows later reusing its pid).
                    // Without this, a killed test process's orphaned
                    // chunk could silently resurface under a new,
                    // unrelated process that happens to land on the same
                    // (pid, connection_seq, chunk_seq) key.
                    self.intercept_state.discard_for_process(process_id);
                    self.edit_buffers.retain(|key, _| key.process_id != process_id);
                    self.http2.forget_process(process_id);
                    self.quic.forget_process(process_id);
                    self.websocket.forget_process(process_id);
                    self.installing.insert(process_id);
                    // A pid reused by a new process must not continue the
                    // previous process's recorded streams.
                    self.recorder.close_process(process_id);
                    self.recording_pids.insert(process_id);
                    self.push_diagnostic(format!("hookcore connected: pid {process_id} ({process_name})"));
                    if let Some(warning) = protocol_mismatch_message(protocol, process_id) {
                        self.push_diagnostic(warning);
                    }
                    self.injected_pid_names.insert(process_id, process_name);

                    // Same stale-state reasoning as the three lines above,
                    // applied to the "Injected PID" rule's matcher — but
                    // only for a `Hello` we didn't ourselves just start:
                    // if an injection we initiated is still in flight for
                    // this exact pid, its own success handler owns adding
                    // it (immediately, or already has) and this Hello
                    // must not strip that back out from under it. Only a
                    // `Hello` with no matching in-flight attempt could
                    // possibly be an unrelated process that reused the
                    // same OS pid, which is the actual case this stale
                    // cleanup exists for.
                    let was_pending = self.pending_injections.lock().unwrap().remove(&process_id);
                    let rule_changed = if was_pending {
                        false
                    } else {
                        self.rules.write().unwrap().remove_injected_pid(process_id)
                    };

                    // A freshly-connected instance has no idea what the
                    // current ruleset is yet — without this, every single
                    // hook call it makes round-trips over IPC unnecessarily
                    // until the next unrelated rule edit happens to send
                    // one.
                    let rules = self.rules.read().unwrap().list().to_vec();
                    let senders = self.hook_senders.clone();
                    self.rt.spawn(async move {
                        if rule_changed {
                            // The matcher actually shrank — every other
                            // already-connected instance needs to know
                            // too, not just this freshly-connected one.
                            crate::ipc::broadcast(&senders, EngineToHook::SyncRules(rules)).await;
                        } else {
                            crate::ipc::send_decision(&senders, process_id, EngineToHook::SyncRules(rules)).await;
                        }
                    });
                }
                HookToEngine::Data(event) => self.handle_hook_data(event),
                HookToEngine::ConnectionClosed(conn) => {
                    self.forget_connection(conn.process_id, conn.seq);
                    self.push_diagnostic(format!("hookcore: connection closed ({})", conn.remote_addr));
                }
                HookToEngine::Diagnostic { message } => {
                    self.push_diagnostic(format!("hookcore: {message}"));
                }
                HookToEngine::ChildProcessSpawned { pid } => {
                    if self.auto_inject_children {
                        self.push_diagnostic(format!("auto-injecting into child process pid {pid}"));
                        self.inject_pid(pid);
                    } else {
                        self.push_diagnostic(format!(
                            "child process spawned: pid {pid} (auto-inject is off — enable it in \
                             Settings, or inject manually via Browse processes)"
                        ));
                    }
                }
                HookToEngine::InstallComplete { process_id } => {
                    self.installing.remove(&process_id);
                }
                // The real, confirmed outcome of a growing `BoringSsl`
                // edit — see `shared::HookToEngine::EditOutcome`'s doc
                // comment. Routed through `feed_in_order` like every
                // other hookcore-sourced chunk, same as the immediate
                // path below would have, had this chunk's outcome been
                // known synchronously.
                HookToEngine::EditOutcome(event) => self.feed_in_order(event),
            }
        }

        // A hook whose IPC connection dropped (process exited, or the hook
        // died) has been removed from `hook_senders` by the listener: stop
        // its recording, closing its streams cleanly in the file.
        if !self.recording_pids.is_empty() {
            let connected: std::collections::HashSet<u32> = self.hook_senders.lock().unwrap().keys().copied().collect();
            let gone: Vec<u32> = self.recording_pids.iter().copied().filter(|pid| !connected.contains(pid)).collect();
            for pid in gone {
                self.recording_pids.remove(&pid);
                self.recorder.close_process(pid);
                self.push_diagnostic(format!("hookcore disconnected: pid {pid} (recording for it stopped)"));
            }
        }
    }

    /// Routes a chunk hookcore captured through the same Rules engine the
    /// MITM proxy already uses (`proxy::relay_direction`), and actually
    /// answers hookcore's blocked hook call either way — this is the
    /// piece that used to be missing entirely (every hookcore-sourced
    /// chunk just timed out and failed open, no matter what the rules
    /// said). Mirrors the proxy path's display semantics too: a Forward
    /// shows up immediately, a Drop never shows up at all (nothing really
    /// crossed the wire), and an Intercept only shows up once resolved,
    /// with whatever bytes actually ended up being sent.
    /// Drops every bit of state this engine keeps for one connection —
    /// shared by the normal `HookToEngine::ConnectionClosed` path (TCP/TLS,
    /// signaled via a real `closesocket` hook) and, for QUIC specifically,
    /// the moment a CONNECTION_CLOSE frame is actually observed on the
    /// wire (see `handle_hook_data`'s QUIC branch) — QUIC has no
    /// per-connection socket to close, so nothing else ever calls this for
    /// it otherwise. See `crate::quic::contains_connection_close`'s doc
    /// comment for why that second caller exists at all.
    fn forget_connection(&mut self, process_id: u32, connection_seq: u64) {
        self.recorder.close_connection(process_id, connection_seq);
        self.edit_originals.retain(|(pid, seq, _, _), _| !(*pid == process_id && *seq == connection_seq));
        self.http2.forget(process_id, connection_seq);
        self.quic.forget(process_id, connection_seq);
        self.websocket.forget(process_id, connection_seq);
        // A chunk that was still waiting on an edit outcome that's now
        // never coming (connection gone) would otherwise sit in
        // `pending_feeds` forever.
        self.pending_feeds.remove(&(process_id, connection_seq));
        // Same reasoning for any chunk of this connection still sitting in
        // the Intercept tab unresolved — see
        // `InterceptState::discard_for_connection`'s doc comment.
        self.intercept_state.discard_for_connection(process_id, connection_seq);
        self.edit_buffers
            .retain(|key, _| !(key.process_id == process_id && key.connection_seq == connection_seq));
    }

    fn handle_hook_data(&mut self, event: DataEvent) {
        // Global pause: forward everything through untouched and skip
        // Connections/Intercept/Rules entirely — added specifically so a
        // busy connection (polling every few seconds, say) doesn't keep
        // pushing new entries into view while reviewing history further
        // up the scroll area. Not a buffer: events seen while paused are
        // genuinely not recorded, not replayed on resume.
        if self.capture_paused {
            let pid = event.connection.process_id;
            let connection_seq = event.connection.seq;
            let chunk_seq = event.chunk_seq;
            let decision = InterceptDecision::Forward { bytes: event.bytes };
            let senders = self.hook_senders.clone();
            self.rt.spawn(async move {
                crate::ipc::send_decision(&senders, pid, EngineToHook::Decision { connection_seq, chunk_seq, decision }).await;
            });
            return;
        }
        let pid = event.connection.process_id;
        let connection_seq = event.connection.seq;
        // See `crate::quic::contains_connection_close`'s doc comment: QUIC
        // has no per-connection socket to close, so this is the only
        // signal the engine ever gets that one has ended. Checked
        // regardless of what this chunk's own Forward/Drop/Intercept
        // decision turns out to be below — cleaning up every *other*
        // pending chunk of this connection doesn't depend on it.
        let is_quic_connection_close = event.source == shared::Source::Quic && crate::quic::contains_connection_close(&event.bytes);
        let key = PendingKey {
            nonce: crate::intercept::next_nonce(),
            process_id: pid,
            connection_seq,
            client_to_server: matches!(event.direction, Direction::ClientToServer),
            chunk_seq: event.chunk_seq,
        };
        let mut action = self.rules.read().unwrap().decide(&event);

        // QUIC-specific auto-forward override, applies to every QUIC
        // implementation this project hooks (quic-go, rustls's own quic
        // module, Chromium's QUICHE) since they all share this one
        // `Source::Quic` tag and this one frame decoder. A single QUIC
        // connection generates a large volume of protocol-housekeeping
        // traffic (ACKs, NEW_CONNECTION_ID, PADDING, the TLS 1.3
        // handshake's own CRYPTO frames) that's never structurally
        // editable at all -- confirmed live 2026-11-29 holding a human
        // up for 60+ Forward clicks before any real STREAM/DATAGRAM
        // content even appeared, long enough that quic-go's own
        // connection-level timers gave up and the connection died
        // (a real, reproducible usability dead end, not a one-off).
        // Rather than hold these for a human decision nobody would ever
        // actually want to make, silently forward them the moment this
        // chunk's own decoded frames contain nothing worth a decision --
        // a real edit opportunity (an actual STREAM/DATAGRAM frame) still
        // intercepts normally, exactly as the matched rule says.
        if matches!(action, RuleAction::Intercept) && event.source == shared::Source::Quic {
            let frames = self.quic.preview(pid, event.connection.seq, event.direction, &event.bytes);
            if !frames.iter().any(quic_frame_is_structurally_editable) {
                action = RuleAction::Forward;
            }
        }

        let was_intercept = matches!(action, RuleAction::Intercept);
        match action {
            RuleAction::Forward => {
                let decision = InterceptDecision::Forward { bytes: event.bytes.clone() };
                self.feed_in_order(event);
                let senders = self.hook_senders.clone();
                self.rt.spawn(async move {
                    crate::ipc::send_decision(
                        &senders,
                        pid,
                        EngineToHook::Decision { connection_seq: key.connection_seq, chunk_seq: key.chunk_seq, decision },
                    )
                    .await;
                });
            }
            RuleAction::Drop => {
                let senders = self.hook_senders.clone();
                self.rt.spawn(async move {
                    crate::ipc::send_decision(
                        &senders,
                        pid,
                        EngineToHook::Decision {
                            connection_seq: key.connection_seq,
                            chunk_seq: key.chunk_seq,
                            decision: InterceptDecision::Drop,
                        },
                    )
                    .await;
                });
            }
            RuleAction::Intercept => {
                let (tx, rx) = tokio::sync::oneshot::channel();
                self.intercept_state.register(key, event.clone(), tx);

                let senders = self.hook_senders.clone();
                self.rt.spawn(async move {
                    // Tell hookcore's blocked hook call to stop counting
                    // down on its short default timeout — a human is
                    // actually looking at this one now.
                    crate::ipc::send_decision(
                        &senders,
                        pid,
                        EngineToHook::Hold { connection_seq: key.connection_seq, chunk_seq: key.chunk_seq },
                    )
                    .await;

                    // Display for a Forward decision does *not* happen
                    // here (unlike the proxy's `relay_direction`, which
                    // can safely do it inline — see that function). This
                    // task's only job is relaying the decision back to
                    // hookcore's blocked hook call. With one of these
                    // tasks spawned independently per held chunk, several
                    // chunks of the *same* connection can be mid-flight
                    // at once, and nothing guarantees this task's own
                    // `send_decision` await finishes in the same relative
                    // order the human actually resolved them in — found
                    // live: the Intercept tab's own display order was
                    // already fixed (`intercept.rs`'s sorted `snapshot`),
                    // but chunks still reached the HTTP/2 decoder
                    // scrambled, because *this* is the step that actually
                    // feeds it, and it wasn't ordered at all. Fixed by
                    // moving the decoder push to the Forward button's
                    // click handler itself, where it runs synchronously
                    // in exact click order with no task race possible.
                    match rx.await {
                        Ok(InterceptDecision::Forward { bytes }) => {
                            crate::ipc::send_decision(
                                &senders,
                                pid,
                                EngineToHook::Decision {
                                    connection_seq: key.connection_seq,
                                    chunk_seq: key.chunk_seq,
                                    decision: InterceptDecision::Forward { bytes },
                                },
                            )
                            .await;
                        }
                        Ok(InterceptDecision::Drop) => {
                            crate::ipc::send_decision(
                                &senders,
                                pid,
                                EngineToHook::Decision {
                                    connection_seq: key.connection_seq,
                                    chunk_seq: key.chunk_seq,
                                    decision: InterceptDecision::Drop,
                                },
                            )
                            .await;
                        }
                        // Sender dropped without resolving (e.g. the
                        // engine is shutting down) — don't send anything;
                        // hookcore's own held-timeout will eventually
                        // fail open on its own.
                        Err(_) => {}
                    }
                });
            }
        }
        // Run after the match, not before: an `Intercept` action means
        // this exact chunk (the one carrying the close frame) was just
        // registered in `intercept_state` above, and cleaning up here
        // unconditionally would immediately discard that same registration
        // out from under the human before they ever saw it. In practice
        // the QUIC auto-forward override already turns this into `Forward`
        // whenever the chunk is nothing but non-editable frames (true for
        // every CONNECTION_CLOSE seen so far), so this only ever skips the
        // rare case of a close frame genuinely coalesced with real
        // STREAM/DATAGRAM content in the same packet — left for that
        // chunk's own resolution (or a later close-frame retransmission)
        // to eventually trigger cleanup instead.
        if is_quic_connection_close && !was_intercept {
            self.forget_connection(pid, connection_seq);
        }
    }

    fn start_proxy(&mut self) {
        if self.proxy_handle.is_some() {
            return;
        }
        let listen_port: u16 = match self.listen_port_text.parse() {
            Ok(p) => p,
            Err(_) => {
                self.push_diagnostic(format!("invalid listen port: {}", self.listen_port_text));
                return;
            }
        };
        let upstream_port: u16 = match self.upstream_port_text.parse() {
            Ok(p) => p,
            Err(_) => {
                self.push_diagnostic(format!("invalid upstream port: {}", self.upstream_port_text));
                return;
            }
        };

        let upstream_connect_override = if self.upstream_override_text.trim().is_empty() {
            None
        } else {
            match self.upstream_override_text.trim().parse() {
                Ok(ip) => Some(ip),
                Err(_) => {
                    self.push_diagnostic(format!(
                        "invalid upstream override IP: {}",
                        self.upstream_override_text
                    ));
                    return;
                }
            }
        };
        let extra_trusted_roots = self.load_extra_trusted_roots();
        if !extra_trusted_roots.is_empty() {
            self.push_diagnostic(format!(
                "loaded {} extra trusted root(s) for upstream verification from {}",
                extra_trusted_roots.len(),
                self.ca_dir.join("extra-trusted-roots.pem").display()
            ));
        }

        let config = ProxyConfig {
            listen_addr: ([127, 0, 0, 1], listen_port).into(),
            upstream_port,
            extra_trusted_roots,
            upstream_connect_override,
        };
        let root_ca = self.root_ca.clone();
        let rules = self.rules.clone();
        let intercept_state = self.intercept_state.clone();
        let data_tx = self.data_tx.clone();
        let diagnostic_tx = self.diagnostic_tx.clone();

        let handle = self.rt.spawn(async move {
            if let Err(e) = proxy::run(config, root_ca, rules, intercept_state, data_tx, diagnostic_tx.clone()).await {
                let _ = diagnostic_tx.send(format!("proxy stopped with error: {e:#}")).await;
            }
        });
        self.proxy_handle = Some(handle);
        self.push_diagnostic(format!(
            "proxy listening on 127.0.0.1:{listen_port}, forwarding to <SNI>:{upstream_port}"
        ));
    }

    fn stop_proxy(&mut self) {
        if let Some(handle) = self.proxy_handle.take() {
            handle.abort();
            self.push_diagnostic("proxy stopped".to_string());
        }
        self.edit_buffers.clear();
    }

    /// Resolves and caches whether `self.inject_target_text` currently
    /// names a real JVM, for the "?" hint next to the Inject field — see
    /// `inject_target_java_hint`'s doc comment for why this is cached
    /// rather than recomputed every frame.
    fn inject_target_is_java(&mut self) -> bool {
        let target = self.inject_target_text.trim();
        if self.inject_target_java_hint.0 == target {
            return self.inject_target_java_hint.1;
        }
        let pid: Option<u32> = target
            .parse()
            .ok()
            .or_else(|| crate::injector::find_process_by_name(target).ok().flatten());
        let is_java = pid.map(crate::injector::is_java_process).unwrap_or(false);
        self.inject_target_java_hint = (target.to_string(), is_java);
        is_java
    }

    /// Resolves `self.inject_target_text` (a PID or a process name) and
    /// injects into it — the manual-entry fallback alongside the process
    /// browser (`show_process_browser`), which calls `inject_pid`
    /// directly once a specific row is picked.
    fn inject_into_target(&mut self) {
        let target = self.inject_target_text.trim().to_string();
        if target.is_empty() {
            return;
        }
        let pid: Option<u32> = target.parse().ok().or_else(|| {
            crate::injector::find_process_by_name(&target).ok().flatten()
        });
        let Some(pid) = pid else {
            self.push_diagnostic(format!("could not resolve '{target}' to a running process"));
            return;
        };
        self.inject_pid(pid);
    }

    /// The Settings tab's "Injected PIDs" list "Close" button — there's
    /// no clean way to detach an in-process hook or a Java agent once
    /// attached (see `injector::kill_process`'s own doc comment), so this
    /// terminates the process outright, then cleans up every piece of
    /// state that was tracking it: the Injected PID/cleartext rules'
    /// matchers, the cosmetic name map, and any still-open
    /// Intercept/HTTP2/QUIC/pending-feed state for it (the exact same
    /// cleanup a fresh `Hello` for a reused pid already does, since a
    /// killed-then-reused pid needs it for the same reason).
    fn close_injected_pid(&mut self, pid: u32) {
        if let Err(e) = crate::injector::kill_process(pid) {
            self.push_diagnostic(format!("failed to close pid {pid}: {e:#}"));
            // Still proceed to untrack it below — if the process is
            // already gone (most likely reason `kill_process` failed),
            // leaving it in the Injected PID list forever would be worse
            // than untracking a pid that happened to still be alive.
        } else {
            self.push_diagnostic(format!("closed pid {pid}"));
        }
        self.intercept_state.discard_for_process(pid);
        self.edit_buffers.retain(|key, _| key.process_id != pid);
        self.http2.forget_process(pid);
        self.quic.forget_process(pid);
        self.websocket.forget_process(pid);
        self.injected_pid_names.remove(&pid);
        let changed = self.rules.write().unwrap().remove_injected_pid(pid);
        if changed {
            let updated = self.rules.read().unwrap().list().to_vec();
            let senders = self.hook_senders.clone();
            self.rt.spawn(async move {
                crate::ipc::broadcast(&senders, EngineToHook::SyncRules(updated)).await;
            });
        }
    }

    /// Injects `hookcore.dll` into `pid` — the in-process hooking path,
    /// entirely separate from the MITM proxy above. The shared IPC
    /// listener (one for the engine's whole lifetime, not one per pid —
    /// see `ipc.rs`) is already up by the time this ever runs, started
    /// unconditionally in `App::new()`.
    fn inject_pid(&mut self, pid: u32) {
        if crate::injector::is_java_process(pid) {
            self.attach_java_pid(pid);
            return;
        }
        let dll_path = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|dir| dir.join("hookcore.dll")));
        let Some(dll_path) = dll_path.filter(|p| p.exists()) else {
            self.push_diagnostic("hookcore.dll not found next to reflecthook.exe".to_string());
            return;
        };
        let dll_path_str = dll_path.to_string_lossy().into_owned();

        // Mark this pid as an in-flight injection *before* actually
        // injecting — see `pending_injections`'s doc comment: hookcore's
        // `Hello` can (and routinely does) arrive before this method's
        // own `add_injected_pid` call below ever runs, and without this,
        // the `Hello` handler's stale-pid cleanup would wrongly treat
        // that as an unrelated process reusing the pid and strip the
        // rule entry straight back out.
        self.pending_injections.lock().unwrap().insert(pid);

        let diagnostic_tx = self.diagnostic_tx.clone();
        let rules = self.rules.clone();
        let hook_senders = self.hook_senders.clone();
        let pending_injections = self.pending_injections.clone();
        self.rt.spawn(async move {
            let result = tokio::task::spawn_blocking(move || crate::injector::inject(pid, &dll_path_str)).await;
            match result {
                Ok(Ok(())) => {
                    let _ = diagnostic_tx.send(format!("injected hookcore into pid {pid}")).await;
                    // Auto-create the Injected PID rule if it doesn't
                    // exist yet, then grow its matcher — previously
                    // required clicking "+ Add Injected PID rule" first,
                    // or the pid silently never got tracked (a
                    // documented no-op, not a bug, but an easy trap to
                    // fall into and a real source of "the rule doesn't
                    // work" reports). Broadcasting only when something
                    // actually changed avoids spamming every connected
                    // hookcore instance with an identical ruleset on
                    // every single injection.
                    let changed = {
                        let mut rules = rules.write().unwrap();
                        rules.add_injected_pid_rule();
                        rules.add_injected_pid(pid)
                    };
                    if changed {
                        let updated = rules.read().unwrap().list().to_vec();
                        crate::ipc::broadcast(&hook_senders, EngineToHook::SyncRules(updated)).await;
                    }
                }
                Ok(Err(e)) => {
                    pending_injections.lock().unwrap().remove(&pid);
                    let _ = diagnostic_tx.send(format!("injection into pid {pid} failed: {e:#}")).await;
                }
                Err(e) => {
                    pending_injections.lock().unwrap().remove(&pid);
                    let _ = diagnostic_tx.send(format!("injection task panicked: {e}")).await;
                }
            }
        });
        self.push_diagnostic(format!("starting injection into pid {pid}…"));
    }

    /// Java counterpart to `inject_pid`, taken when `is_java_process`
    /// finds `jvm.dll` loaded in `pid` -- attaches via the JDK Attach API
    /// (`java -jar reflecthook-agent.jar <pid>`) instead of CreateRemoteThread.
    /// JSSE/TLS traffic only: a dynamic attach onto an already-running JVM
    /// can't safely retransform plain-socket classes too (see
    /// `injector::attach_java_agent`'s doc comment) -- full plain-socket
    /// coverage needs `launch_and_intercept`'s Java branch instead, which
    /// starts the JVM with the agent present from the beginning.
    fn attach_java_pid(&mut self, pid: u32) {
        let Some(jar_path) = crate::injector::java_agent_jar_path() else {
            self.push_diagnostic("reflecthook-agent.jar not found next to reflecthook.exe".to_string());
            return;
        };
        let jar_path_str = jar_path.to_string_lossy().into_owned();

        // Same in-flight race as native injection — see `inject_pid`'s
        // `pending_injections` comment; the Java agent sends a real
        // `Hello` just like hookcore does (see `IpcClient.connect`).
        self.pending_injections.lock().unwrap().insert(pid);

        let diagnostic_tx = self.diagnostic_tx.clone();
        let rules = self.rules.clone();
        let hook_senders = self.hook_senders.clone();
        let pending_injections = self.pending_injections.clone();
        self.rt.spawn(async move {
            let result =
                tokio::task::spawn_blocking(move || crate::injector::attach_java_agent(pid, &jar_path_str)).await;
            match result {
                Ok(Ok(())) => {
                    let _ = diagnostic_tx
                        .send(format!(
                            "attached Java agent to pid {pid} (TLS traffic only — plain-socket traffic on an \
                             already-running JVM needs Launch & Intercept instead)"
                        ))
                        .await;
                    let changed = {
                        let mut rules = rules.write().unwrap();
                        rules.add_injected_pid_rule();
                        rules.add_injected_pid(pid)
                    };
                    if changed {
                        let updated = rules.read().unwrap().list().to_vec();
                        crate::ipc::broadcast(&hook_senders, EngineToHook::SyncRules(updated)).await;
                    }
                }
                Ok(Err(e)) => {
                    pending_injections.lock().unwrap().remove(&pid);
                    let _ = diagnostic_tx.send(format!("Java agent attach to pid {pid} failed: {e:#}")).await;
                }
                Err(e) => {
                    pending_injections.lock().unwrap().remove(&pid);
                    let _ = diagnostic_tx.send(format!("Java agent attach task panicked: {e}")).await;
                }
            }
        });
        self.push_diagnostic(format!("attaching Java agent to pid {pid}…"));
    }

    /// Launches `self.launch_exe_text` fresh and injects into it (or a
    /// matching descendant, for multi-process targets) the moment it's
    /// found — the automated counterpart to `inject_into_target`/
    /// `inject_pid` above, for targets that aren't running yet rather
    /// than ones already up. Winning the race against the target's own
    /// real connection establishment is the entire point (see
    /// `injector::launch_and_find_target`'s doc comment) — manual
    /// find-then-click injection is routinely too slow for that, a human
    /// round trip in the middle of the exact window that matters.
    fn launch_and_intercept(&mut self) {
        let exe_path = self.launch_exe_text.trim().to_string();
        if exe_path.is_empty() {
            self.push_diagnostic("Launch & Intercept: no executable path given".to_string());
            return;
        }
        if launch_exe_is_java(&exe_path) {
            self.launch_and_intercept_java(exe_path);
            return;
        }
        let dll_path = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|dir| dir.join("hookcore.dll")));
        let Some(dll_path) = dll_path.filter(|p| p.exists()) else {
            self.push_diagnostic("hookcore.dll not found next to reflecthook.exe".to_string());
            return;
        };
        let dll_path_str = dll_path.to_string_lossy().into_owned();

        let non_empty = |s: &str| {
            let t = s.trim();
            (!t.is_empty()).then(|| t.to_string())
        };
        let spec = crate::injector::LaunchSpec {
            exe_path,
            args: self.launch_args_text.trim().to_string(),
            child_name: non_empty(&self.launch_child_name_text),
            child_cmdline_contains: non_empty(&self.launch_child_cmdline_text),
        };

        let diagnostic_tx = self.diagnostic_tx.clone();
        let rules = self.rules.clone();
        let hook_senders = self.hook_senders.clone();
        let pending_injections = self.pending_injections.clone();
        self.rt.spawn(async move {
            let find_result = tokio::task::spawn_blocking(move || {
                crate::injector::launch_and_find_target(&spec, std::time::Duration::from_secs(15))
            })
            .await;
            let pid = match find_result {
                Ok(Ok(pid)) => pid,
                Ok(Err(e)) => {
                    let _ = diagnostic_tx.send(format!("Launch & Intercept failed: {e:#}")).await;
                    return;
                }
                Err(e) => {
                    let _ = diagnostic_tx.send(format!("Launch & Intercept task panicked: {e}")).await;
                    return;
                }
            };
            let _ = diagnostic_tx
                .send(format!("launched target, found injection target pid {pid}, injecting…"))
                .await;

            // Same race as `inject_pid` (see `pending_injections`'s doc
            // comment) — mark it in-flight before the DLL actually loads
            // and hookcore's own `Hello` can possibly arrive.
            pending_injections.lock().unwrap().insert(pid);

            let inject_result = tokio::task::spawn_blocking(move || crate::injector::inject(pid, &dll_path_str)).await;
            match inject_result {
                Ok(Ok(())) => {
                    let _ = diagnostic_tx.send(format!("injected hookcore into pid {pid}")).await;
                    // Auto-create the rule first — see the matching
                    // comment in `inject_pid`'s success arm.
                    let changed = {
                        let mut rules = rules.write().unwrap();
                        rules.add_injected_pid_rule();
                        rules.add_injected_pid(pid)
                    };
                    if changed {
                        let updated = rules.read().unwrap().list().to_vec();
                        crate::ipc::broadcast(&hook_senders, EngineToHook::SyncRules(updated)).await;
                    }
                }
                Ok(Err(e)) => {
                    pending_injections.lock().unwrap().remove(&pid);
                    let _ = diagnostic_tx.send(format!("injection into pid {pid} failed: {e:#}")).await;
                }
                Err(e) => {
                    pending_injections.lock().unwrap().remove(&pid);
                    let _ = diagnostic_tx.send(format!("injection task panicked: {e}")).await;
                }
            }
        });
        self.push_diagnostic("launching target and racing to inject…".to_string());
    }

    /// Java counterpart to `launch_and_intercept`, taken when the launched
    /// exe is `java.exe`/`javaw.exe`. Instead of launching plain and
    /// racing a separate inject step, puts `-javaagent:reflecthook-agent.jar`
    /// on the command line itself so `ReflectHookAgent.premain` runs before the
    /// target's own `main()` — the only path with full plain-socket
    /// coverage (see `ReflectHookAgent.premain`'s doc comment), since dynamic
    /// attach (`attach_java_pid`) is JSSE-only. There's no race to win and
    /// no separate `inject()` call needed at all: the `-javaagent:` flag
    /// *is* the injection, present from JVM startup.
    fn launch_and_intercept_java(&mut self, exe_path: String) {
        let Some(jar_path) = crate::injector::java_agent_jar_path() else {
            self.push_diagnostic("reflecthook-agent.jar not found next to reflecthook.exe".to_string());
            return;
        };
        let jar_path_str = jar_path.to_string_lossy().into_owned();

        let non_empty = |s: &str| {
            let t = s.trim();
            (!t.is_empty()).then(|| t.to_string())
        };
        let user_args = self.launch_args_text.trim();
        let args = if user_args.is_empty() {
            format!("-javaagent:{jar_path_str}")
        } else {
            format!("-javaagent:{jar_path_str} {user_args}")
        };
        let spec = crate::injector::LaunchSpec {
            exe_path,
            args,
            child_name: non_empty(&self.launch_child_name_text),
            child_cmdline_contains: non_empty(&self.launch_child_cmdline_text),
        };

        let diagnostic_tx = self.diagnostic_tx.clone();
        let rules = self.rules.clone();
        let hook_senders = self.hook_senders.clone();
        let pending_injections = self.pending_injections.clone();
        self.rt.spawn(async move {
            let find_result = tokio::task::spawn_blocking(move || {
                crate::injector::launch_and_find_target(&spec, std::time::Duration::from_secs(15))
            })
            .await;
            let pid = match find_result {
                Ok(Ok(pid)) => pid,
                Ok(Err(e)) => {
                    let _ = diagnostic_tx.send(format!("Launch & Intercept failed: {e:#}")).await;
                    return;
                }
                Err(e) => {
                    let _ = diagnostic_tx.send(format!("Launch & Intercept task panicked: {e}")).await;
                    return;
                }
            };

            // Same in-flight race as `attach_java_pid` — the agent sends
            // a real `Hello` once premain runs, which can beat this task
            // to the rule-registration step below.
            pending_injections.lock().unwrap().insert(pid);
            let _ = diagnostic_tx
                .send(format!("launched Java target pid {pid}, agent active from startup (full TLS + plain-socket coverage)"))
                .await;

            let changed = {
                let mut rules = rules.write().unwrap();
                rules.add_injected_pid_rule();
                rules.add_injected_pid(pid)
            };
            if changed {
                let updated = rules.read().unwrap().list().to_vec();
                crate::ipc::broadcast(&hook_senders, EngineToHook::SyncRules(updated)).await;
            }
        });
        self.push_diagnostic("launching Java target with agent attached from startup…".to_string());
    }

    fn refresh_process_list(&mut self) {
        match crate::injector::list_processes() {
            Ok(list) => self.process_list = list,
            Err(e) => {
                self.push_diagnostic(format!("failed to list processes: {e:#}"));
                self.process_list.clear();
            }
        }
    }

    /// The process picker — the same role Echo Mirage's own "Inject into
    /// a currently running process..." dialog played. Lists everything
    /// `list_processes` didn't already filter out as a Windows-internal
    /// process, with a text filter since a real machine can easily have
    /// 100+ processes running.
    fn show_process_browser_window(&mut self, ctx: &egui::Context) {
        if !self.show_process_browser {
            return;
        }
        let mut open = true;
        let mut picked: Option<u32> = None;

        egui::Window::new("Select a process to inject into")
            .open(&mut open)
            .default_width(480.0)
            .default_height(420.0)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label("Filter:");
                    ui.text_edit_singleline(&mut self.process_filter_text);
                    if ui.button("Refresh").clicked() {
                        self.refresh_process_list();
                    }
                });
                ui.separator();

                let filter = self.process_filter_text.to_ascii_lowercase();
                egui::ScrollArea::vertical().show(ui, |ui| {
                    for proc in &self.process_list {
                        if !filter.is_empty()
                            && !proc.name.to_ascii_lowercase().contains(&filter)
                            && !proc.pid.to_string().contains(&filter)
                        {
                            continue;
                        }
                        ui.horizontal(|ui| {
                            if ui.button(format!("{} ({})", proc.name, proc.pid)).clicked() {
                                picked = Some(proc.pid);
                            }
                            if let Some(path) = &proc.path {
                                ui.label(egui::RichText::new(path).weak().small());
                            }
                        });
                    }
                });
            });

        if let Some(pid) = picked {
            self.inject_pid(pid);
            self.show_process_browser = false;
        } else {
            self.show_process_browser = open;
        }
    }

    fn ca_fingerprint_hex(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(self.root_ca.cert_der.as_ref());
        hex::encode(hasher.finalize())
    }

    /// The bug-report text behind "Copy system info". Facts about the setup
    /// and which hooks did what; never traffic content, URLs or host names.
    fn system_info_text(&self) -> String {
        use std::fmt::Write as _;
        let windows = {
            use std::os::windows::process::CommandExt;
            std::process::Command::new("cmd")
                .args(["/C", "ver"])
                .creation_flags(0x0800_0000)
                .output()
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                .unwrap_or_else(|_| "unknown".into())
        };
        let mut out = String::new();
        let _ = writeln!(out, "## ReflectHook system info (report format 1)");
        let _ = writeln!(out, "- version: {}", app_version());
        let _ = writeln!(out, "- windows: {windows}");
        let _ = writeln!(out, "- arch: {}", std::env::consts::ARCH);
        let _ = writeln!(out, "- renderer: {}{}", crate::RENDERER.get().map(|s| s.as_str()).unwrap_or("unknown"), if crate::software_forced() { " [software render forced]" } else { "" });

        let injected = self.rules.read().unwrap().injected_pids();
        let _ = writeln!(out, "\n### Hooked processes ({})", injected.len());
        for pid in &injected {
            let name = self.injected_pid_names.get(pid).map(|s| s.as_str()).unwrap_or("unknown");
            let _ = writeln!(out, "- {pid} {name}");
        }

        let _ = writeln!(out, "\n### Settings");
        let _ = writeln!(out, "- auto-inject children: {}", self.auto_inject_children);
        let _ = writeln!(out, "- fixed length edits only: {}", self.fixed_length_edits);
        let _ = writeln!(out, "- capture paused: {}", self.capture_paused);
        let _ = writeln!(out, "- proxy running: {}", self.proxy_handle.is_some());
        let _ = writeln!(out, "- rules: {}", self.rules.read().unwrap().list().len());
        let _ = writeln!(out, "- recording size: {} bytes", self.recorder.bytes_written());

        let mut by_source: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
        for event in &self.events {
            *by_source.entry(format!("{:?}", event.source)).or_default() += 1;
        }
        let _ = writeln!(out, "\n### Traffic seen this session (chunks per capture method)");
        if by_source.is_empty() {
            let _ = writeln!(out, "- none");
        }
        for (source, count) in &by_source {
            let _ = writeln!(out, "- {source}: {count}");
        }

        let _ = writeln!(out, "\n### Diagnostics (latest 80)");
        let start = self.diagnostics.len().saturating_sub(80);
        for line in &self.diagnostics[start..] {
            let _ = writeln!(out, "{line}");
        }
        redact_for_report(&out)
    }

    fn add_rule(&mut self) {
        if self.new_rule_op == RuleOp::Includes && !self.new_rule_field.supports_includes() {
            self.new_rule_op = RuleOp::Matches;
        }
        match build_matcher(self.new_rule_field, self.new_rule_op, self.new_rule_value.trim()) {
            Ok(matcher) => {
                let rule = Rule {
                    id: uuid_like_id(),
                    enabled: true,
                    description: format!(
                        "{} {} \"{}\" -> {}",
                        self.new_rule_field.label(),
                        self.new_rule_op.label(),
                        self.new_rule_value.trim(),
                        self.new_rule_action.label()
                    ),
                    matcher,
                    action: self.new_rule_action.build(),
                };
                self.rules.write().unwrap().push(rule);
                self.broadcast_rules();
                self.new_rule_value.clear();
                self.new_rule_error = None;
            }
            Err(e) => self.new_rule_error = Some(e),
        }
    }
}

/// Good enough for a locally-unique rule id — not a real UUID, just needs
/// to not collide within one running engine instance.
fn uuid_like_id() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(1);
    format!("rule-{}", COUNTER.fetch_add(1, Ordering::Relaxed))
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        crate::FIRST_FRAME_DRAWN.store(true, std::sync::atomic::Ordering::Relaxed);
        self.drain_channels();
        // Background tasks (proxy, future hookcore pipes) can produce new
        // events with no mouse/keyboard input happening, so repaint on a
        // timer rather than only on user interaction.
        ui.ctx().request_repaint_after(std::time::Duration::from_millis(200));

        if let Some(err) = &self.startup_error {
            egui::Panel::top("startup-error-banner").show(ui, |ui| {
                ui.colored_label(egui::Color32::RED, format!("Startup problem: {err}"));
            });
        }

        egui::Panel::top("tabs").show(ui, |ui| {
            ui.horizontal(|ui| {
                if crate::theme::tab_button(ui, self.active_tab == Tab::Connections, "Connections").clicked() {
                    self.active_tab = Tab::Connections;
                }
                let pending_count = self.intercept_state.snapshot().len();
                let intercept_label = if pending_count > 0 {
                    format!("Intercept ({pending_count})")
                } else {
                    "Intercept".to_string()
                };
                if crate::theme::tab_button(ui, self.active_tab == Tab::Intercept, &intercept_label).clicked() {
                    self.active_tab = Tab::Intercept;
                }
                if crate::theme::tab_button(ui, self.active_tab == Tab::Rules, "Rules").clicked() {
                    self.active_tab = Tab::Rules;
                }
                if crate::theme::tab_button(ui, self.active_tab == Tab::Diagnostics, "Diagnostics").clicked() {
                    self.active_tab = Tab::Diagnostics;
                }
                if crate::theme::tab_button(ui, self.active_tab == Tab::Settings, "Settings").clicked() {
                    self.active_tab = Tab::Settings;
                }
                if crate::theme::tab_button(ui, self.active_tab == Tab::About, "About").clicked() {
                    self.active_tab = Tab::About;
                }
            });
        });

        egui::CentralPanel::default().show(ui, |ui| match self.active_tab {
            Tab::Connections => {
                ui.horizontal(|ui| {
                    ui.heading("Connections");
                    if ui.button("Clear").clicked() {
                        self.events.clear();
                        self.event_decoded.clear();
                        self.recorder.clear();
                        self.edit_originals.clear();
                        self.export_status = None;
                    }
                    ui.separator();
                    self.recording_controls(ui);
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let (arrows, tip) = if self.show_raw_traffic {
                            ("»", "Hide raw / Winsock-level traffic")
                        } else {
                            ("«", "Show raw / Winsock-level traffic")
                        };
                        if ui.small_button(arrows).on_hover_text(tip).clicked() {
                            self.show_raw_traffic = !self.show_raw_traffic;
                        }
                    });
                });
                if self.events.is_empty() {
                    ui.label("No traffic observed yet. Inject into a process to start.");
                } else {
                    let format_event = |event: &DataEvent| -> String {
                        let dir = match event.direction {
                            shared::Direction::ClientToServer => "-->",
                            shared::Direction::ServerToClient => "<--",
                        };
                        let preview = String::from_utf8_lossy(&event.bytes);
                        let preview = preview.trim_end();
                        let preview = if preview.chars().count() > 120 {
                            let truncated: String = preview.chars().take(120).collect();
                            format!("{truncated}…")
                        } else {
                            preview.to_string()
                        };
                        format!(
                            "[{:?}] {} ({}) {} {} {}",
                            event.source, event.connection.process_id, event.connection.process_name,
                            event.connection.remote_addr, dir, preview
                        )
                    };

                    // Split by source rather than one mixed list: a hook
                    // target that's TLS-encrypted (e.g. OpenSSL) still
                    // fires the plain Winsock hooks too, since those sit
                    // one layer below the TLS seam — the bytes they see
                    // there are ciphertext, not content, and mixed in with
                    // the real decrypted lines they're just noise. Split
                    // out, "Raw" is still useful: for a genuinely plain-
                    // TCP app (no TLS at all) it's where the real content
                    // actually shows up instead.
                    let draw_decrypted = |ui: &mut egui::Ui| {
                        ui.heading("Decrypted / application content");
                        ui.label("OpenSSL and MITM-proxy traffic — the readable layer.");
                        egui::ScrollArea::vertical().id_salt("decrypted-scroll").show(ui, |ui| {
                            for (index, event) in self
                                .events
                                .iter()
                                .enumerate()
                                .rev()
                                .filter(|(_, e)| !matches!(e.source, shared::Source::PlainSocket))
                                .take(200)
                            {
                                match self.event_decoded.get(index).and_then(|d| d.as_ref()) {
                                    // HTTP/2: the raw bytes are genuine
                                    // binary framing + HPACK — always show
                                    // the decoded form instead, never the
                                    // lossy-UTF8 raw preview, which is
                                    // indistinguishable from corruption.
                                    Some(decoded) => {
                                        ui.monospace(format!(
                                            "[{:?}] {} ({}) {} {}",
                                            event.source,
                                            event.connection.process_id,
                                            event.connection.process_name,
                                            event.connection.remote_addr,
                                            match event.direction {
                                                shared::Direction::ClientToServer => "-->",
                                                shared::Direction::ServerToClient => "<--",
                                            }
                                        ));
                                        ui.monospace(decoded);
                                    }
                                    None => {
                                        ui.monospace(format_event(event));
                                    }
                                }
                            }
                        });

                    };
                    let draw_raw = |ui: &mut egui::Ui| {
                        ui.heading("Raw / Winsock-level");
                        ui.label(
                            "send/recv/WSASend/WSARecv traffic. Ciphertext (expect garbled \
                             text) for an encrypted connection; the real content for a \
                             genuinely plain-TCP one.",
                        );
                        egui::ScrollArea::vertical().id_salt("raw-scroll").show(ui, |ui| {
                            for event in self
                                .events
                                .iter()
                                .rev()
                                .filter(|e| matches!(e.source, shared::Source::PlainSocket))
                                .take(200)
                            {
                                ui.monospace(format_event(event));
                            }
                        });
                    };
                    if self.show_raw_traffic {
                        // Both layers side by side, 50/50.
                        ui.columns(2, |columns| {
                            draw_decrypted(&mut columns[0]);
                            draw_raw(&mut columns[1]);
                        });
                    } else {
                        // Default: the readable layer gets the whole width.
                        draw_decrypted(ui);
                    }
                }
            }
            Tab::Intercept => {
                ui.heading("Intercept");
                let pending = self.intercept_state.snapshot();
                if pending.is_empty() {
                    ui.label(
                        "Nothing held right now. Add a Rules entry with action \"Intercept\" \
                         matching the traffic you want to stop and edit here.",
                    );
                } else {
                    // One-shot, consumed so it never also lands in
                    // whatever text box currently has focus — added
                    // 2026-11-02 specifically for QUIC's ~10s handshake
                    // timeout (see the `?` button next to Forward/Drop):
                    // reaching for the mouse to click Forward cost enough
                    // time on its own to blow through that window. Ctrl
                    // rather than a bare key since the Raw/Structured
                    // edit boxes are live `TextEdit`s a person is actively
                    // typing into right up until the moment they forward
                    // — a bare Enter would just insert a newline instead.
                    // Only ever acts on the *first* (oldest/topmost)
                    // pending chunk, matching what's visually at the top
                    // of the list.
                    let forward_shortcut =
                        ui.input_mut(|i| i.consume_key(egui::Modifiers::CTRL, egui::Key::Enter));
                    ui.label(
                        egui::RichText::new("Ctrl+Enter forwards the first held chunk below (if its length is allowed).")
                            .weak()
                            .small(),
                    );
                    // Outer scroll area for the whole pending list — without
                    // it, a single large chunk's edit box (or just enough
                    // held chunks) can push the Forward/Drop buttons below
                    // the visible area with no way to reach them at all.
                    // Found by actually hitting it: a ~7KB chunk's TextEdit
                    // word-wraps into dozens of lines and, with no scroll
                    // container at all above it, that's as big as it gets.
                    egui::ScrollArea::vertical().id_salt("intercept-list-scroll").show(ui, |ui| {
                        for (i, (key, event)) in pending.iter().enumerate() {
                            ui.separator();
                            let dir = match event.direction {
                                shared::Direction::ClientToServer => "client -> server",
                                shared::Direction::ServerToClient => "server -> client",
                            };
                            // The source tag matters here specifically:
                            // a rule that doesn't filter by source (e.g.
                            // "process name equals") holds *every*
                            // capture of the same logical traffic — both
                            // the plaintext OpenSSL one and the
                            // raw Winsock-level ciphertext one of the
                            // exact same bytes. Without this tag visible,
                            // a held PlainSocket (ciphertext) chunk is
                            // indistinguishable from an OpenSsl one and
                            // looks like corrupted capture instead of
                            // correctly-encrypted wire data — found by
                            // actually hitting that confusion.
                            // chunk_seq is shown so the list's order is
                            // visibly, not just actually, correct —
                            // forwarding these out of this order can
                            // desync anything that depends on byte-stream
                            // continuity across chunks (see `snapshot`'s
                            // doc comment in `intercept.rs`).
                            ui.label(format!(
                                "[{:?}] {} ({}) {} ({dir}, chunk {})",
                                event.source, event.connection.process_id, event.connection.process_name,
                                event.connection.remote_addr, key.chunk_seq
                            ));
                            let original_len = event.bytes.len();

                            // Read fresh, right here (not cached from
                            // preview time, which could go stale) — see
                            // `current_decoder_and_history`'s own doc
                            // comment for why reading it at this exact
                            // point is safe. Computed before touching
                            // `self.edit_buffers` below for the same
                            // borrow-splitting reason as the seeding step
                            // just under it.
                            let known =
                                self.http2.current_decoder_and_history(key.process_id, key.connection_seq, event.direction);

                            // Seed on first sight: structured (readable,
                            // editable HTTP/2 frames) whenever `preview`
                            // can safely decode this chunk, the existing
                            // byte-level Latin-1 editor otherwise (not
                            // HTTP/2, or this chunk doesn't start at a
                            // clean frame boundary — see `preview`'s own
                            // doc comment). Computed in its own statement,
                            // before touching `edit_buffers`, so the
                            // (immutable) borrow of `self.http2` and the
                            // (mutable) borrow of `self.edit_buffers`
                            // never overlap.
                            if !self.edit_buffers.contains_key(key) {
                                // `Quic` deliberately never goes through
                                // `http2::Registry::preview` — found live
                                // 2026-11-02 that QUIC's own frame-encoded
                                // bytes pass the plaintext-vs-binary
                                // classifier as "binary" often enough to
                                // get walked as HTTP/2 frames, producing a
                                // confidently-wrong `Structured` edit
                                // buffer instead of an honest one. Routed
                                // to its own `quic::Registry::preview`
                                // instead, always `QuicStructured` (never
                                // `Raw`) — individual QUIC frames that
                                // aren't HTTP/3-decodable still show up
                                // readably inside it (as `Other`/`StreamRaw`
                                // entries), same as `http2`'s own
                                // `Structured` buffer already does for its
                                // non-HEADERS frame types.
                                let seed = if event.source == shared::Source::Quic {
                                    let frames = self.quic.preview(key.process_id, key.connection_seq, event.direction, &event.bytes);
                                    EditBuffer::QuicStructured { frames: frames.into_iter().map(EditableQuicFrameBuffer::seed).collect() }
                                } else {
                                    // Checked before HTTP/2, same precedence as
                                    // the read-only `feed` path in `push_event`
                                    // — a WebSocket-upgraded connection's bytes
                                    // must never be walked as HTTP/2 frames,
                                    // even for the `Raw` (carried-over partial
                                    // frame) case, which is handled directly
                                    // here rather than falling through to
                                    // `http2.preview` at all.
                                    match self.websocket.preview(key.process_id, key.connection_seq, event.direction, &event.bytes) {
                                        crate::websocket::PreviewedChunk::Frames(frames) => EditBuffer::WebSocketStructured {
                                            frames: frames.into_iter().map(EditableWebSocketFrameBuffer::seed).collect(),
                                        },
                                        crate::websocket::PreviewedChunk::Raw => EditBuffer::Raw(bytes_to_text(&event.bytes)),
                                        crate::websocket::PreviewedChunk::NotWebSocket => {
                                            match self.http2.preview(key.process_id, key.connection_seq, event.direction, &event.bytes) {
                                                crate::http2::PreviewedChunk::Frames { leading_raw, frames } => EditBuffer::Structured {
                                                    leading_raw,
                                                    frames: frames.into_iter().map(EditableFrameBuffer::seed).collect(),
                                                },
                                                _ => EditBuffer::Raw(bytes_to_text(&event.bytes)),
                                            }
                                        }
                                    }
                                };
                                self.edit_buffers.insert(*key, seed);
                            }

                            let unedited;
                            let final_bytes;
                            // Populated only by the `Structured` arm below,
                            // only when something was actually edited —
                            // surfaced to Diagnostics once, from the
                            // Forward click handler, not on every render.
                            let mut content_length_fixes: Vec<(u32, String, String)> = Vec::new();
                            // Populated only by the `Structured` arm below:
                            // `Some((stream_id, declared_len, current_len))`
                            // when this chunk holds a DATA frame for a
                            // stream whose `content-length` was already
                            // declared (and sent) in an earlier, separate
                            // chunk's HEADERS — the one case
                            // `content_length_fixes` above can't help with,
                            // since there's no HEADERS frame left in *this*
                            // chunk to silently correct. Forward gets
                            // disabled outright in that case rather than
                            // silently sending a body the real peer will
                            // reject.
                            let mut content_length_lock: Option<(u32, usize, usize)> = None;
                            // Populated only by the `Raw` arm below, only
                            // when something was actually edited and the
                            // chunk is a `Content-Length`-framed HTTP/1.1
                            // message — the HTTP/1.1 equivalent of
                            // `content_length_fixes` above (HTTP/2 has its
                            // own structural frame parse to work from;
                            // HTTP/1.1 chunks here are raw bytes, so
                            // `http1::fix_content_length` reads/rewrites
                            // the header textually instead).
                            let mut http1_content_length_fix: Option<(String, String)> = None;
                            match self.edit_buffers.get_mut(key).expect("just seeded above") {
                                EditBuffer::Raw(buffer) => {
                                    // Fixed-height, independently
                                    // scrollable from the hex mirror below
                                    // it — see `fixed_rows_height`'s doc
                                    // comment. A large chunk no longer
                                    // grows the page past the Forward/Drop
                                    // buttons; scroll *inside* this box
                                    // instead.
                                    text_box(ui, ("intercept-edit", key.process_id, key.connection_seq, key.chunk_seq), buffer);
                                    // Read-only hex mirror of what's
                                    // currently parsed — reference only,
                                    // never itself edited (same
                                    // relationship as Echo Mirage's own
                                    // hex/ASCII pair). Same fixed-height
                                    // treatment, in its own scroll area so
                                    // scrolling one doesn't move the
                                    // other.
                                    let current_bytes = text_to_bytes(buffer);
                                    hex_box(ui, ("intercept-hex", key.process_id, key.connection_seq, key.chunk_seq), &current_bytes);
                                    unedited = current_bytes == event.bytes;
                                    // Unedited: forward the real original
                                    // bytes verbatim rather than whatever
                                    // `current_bytes` re-parsed to — pure
                                    // belt-and-suspenders, since Latin-1
                                    // round-trips exactly anyway, but costs
                                    // nothing and matches the same
                                    // "untouched means untouched"
                                    // guarantee as the structured path.
                                    final_bytes = if unedited {
                                        event.bytes.clone()
                                    } else {
                                        let (fixed, fix) = crate::http1::fix_content_length(&current_bytes);
                                        http1_content_length_fix = fix;
                                        fixed
                                    };
                                }
                                EditBuffer::Structured { leading_raw, frames } => {
                                    for (i, frame) in frames.iter_mut().enumerate() {
                                        frame.render(ui, ("intercept-frame", key.process_id, key.connection_seq, key.chunk_seq, i));
                                        ui.add_space(4.0);
                                    }
                                    unedited = frames.iter().all(|f| !f.is_edited());

                                    // Streams whose HEADERS is also in
                                    // *this* chunk get their content-length
                                    // silently kept correct by
                                    // `content_length_fixes` below instead
                                    // — only a DATA frame with no sibling
                                    // HEADERS in this same chunk needs the
                                    // lock, since that's the only case
                                    // where the real content-length was
                                    // already sent and can no longer be
                                    // corrected here.
                                    let headers_stream_ids: std::collections::HashSet<u32> = frames
                                        .iter()
                                        .filter_map(|f| match f {
                                            EditableFrameBuffer::Headers { stream_id, .. } => Some(*stream_id),
                                            _ => None,
                                        })
                                        .collect();
                                    for frame in frames.iter() {
                                        if let EditableFrameBuffer::Data { stream_id, current, .. } = frame {
                                            if headers_stream_ids.contains(stream_id) {
                                                continue;
                                            }
                                            if let Some(declared) = self.http2.declared_content_length(
                                                key.process_id,
                                                key.connection_seq,
                                                event.direction,
                                                *stream_id,
                                            ) {
                                                let current_len = text_to_bytes(current).len();
                                                if current_len != declared {
                                                    content_length_lock = Some((*stream_id, declared, current_len));
                                                }
                                            }
                                        }
                                    }
                                    // Unedited: forward the real original
                                    // bytes verbatim — HPACK's
                                    // literal-never-indexed re-encoding
                                    // (deliberately safe against
                                    // dynamic-table desync, see
                                    // `http2::reencode_frames`'s doc
                                    // comment) isn't byte-identical to
                                    // whatever encoding the real traffic
                                    // originally used, even when nothing
                                    // semantic changed, so reencoding is
                                    // only ever done when something
                                    // actually did.
                                    final_bytes = if unedited {
                                        event.bytes.clone()
                                    } else {
                                        let editable: Vec<_> = frames.iter().map(|f| f.to_editable_frame()).collect();
                                        content_length_fixes = crate::http2::content_length_corrections(&editable);
                                        crate::http2::reencode_frames(leading_raw, &editable, known.as_ref())
                                    };
                                }
                                EditBuffer::WebSocketStructured { frames } => {
                                    for (i, frame) in frames.iter_mut().enumerate() {
                                        frame.render(ui, ("intercept-ws-frame", key.process_id, key.connection_seq, key.chunk_seq, i));
                                        ui.add_space(4.0);
                                    }
                                    unedited = frames.iter().all(|f| !f.is_edited());
                                    // Unedited: forward the real original bytes
                                    // verbatim -- same "don't re-encode what
                                    // nobody touched" reasoning as every other
                                    // structured path, though there's a REAL
                                    // reason it matters here too: reencoding
                                    // always re-masks fresh from the real key,
                                    // which happens to byte-for-byte match the
                                    // original anyway for an unedited payload,
                                    // but skipping it when nothing changed
                                    // costs nothing and matches the pattern.
                                    final_bytes = if unedited {
                                        event.bytes.clone()
                                    } else {
                                        let editable: Vec<_> = frames.iter().map(|f| f.to_editable_frame()).collect();
                                        crate::websocket::reencode_frames(&editable)
                                    };
                                }
                                EditBuffer::QuicStructured { frames } => {
                                    for (i, frame) in frames.iter_mut().enumerate() {
                                        frame.render(ui, ("intercept-quic-frame", key.process_id, key.connection_seq, key.chunk_seq, i));
                                        ui.add_space(4.0);
                                    }
                                    unedited = frames.iter().all(|f| !f.is_edited());
                                    // Unedited: forward the real original
                                    // bytes verbatim — same "don't
                                    // re-encode what nobody touched"
                                    // reasoning as the HTTP/2 path, though
                                    // for a different underlying reason:
                                    // `write_stream_frame` always emits
                                    // explicit OFF+LEN bits regardless of
                                    // how the original frame encoded
                                    // those (e.g. an implicit
                                    // "rest-of-packet" length), so
                                    // reencoding an untouched chunk can
                                    // produce different-but-equivalent
                                    // bytes rather than a true byte-for-
                                    // byte match.
                                    final_bytes = if unedited {
                                        event.bytes.clone()
                                    } else {
                                        let editable: Vec<_> = frames.iter().map(|f| f.to_editable_frame()).collect();
                                        crate::quic::reencode_quic_frames(&editable)
                                    };
                                }
                            }

                            let current_len = final_bytes.len();
                            let delta = current_len as i64 - original_len as i64;
                            let length_ok = delta == 0;
                            // rustls's QUIC packet-protection anchors
                            // (`hookcore::rustls_quic`): the encrypt/
                            // request direction has NO safe growth
                            // headroom at all (the caller already sized
                            // this buffer for exactly the original
                            // length, with the AEAD tag appended
                            // separately afterward) -- hookcore declines
                            // any growing edit outright rather than risk
                            // corrupting the connection, so block Forward
                            // here too instead of letting a user believe
                            // a grown edit will actually apply. The
                            // decrypt/response direction DOES have real
                            // headroom (the already-stripped 16-byte AEAD
                            // tag's own space, confirmed live), so only
                            // growth PAST that 16 bytes is blocked there
                            // -- anything within it is genuinely safe and
                            // already confirmed working.
                            // `ngtcp2.rs`/`neqo.rs` specifically (tagged
                            // via `event.quic_impl`, not just `Source::
                            // Quic` generically -- see that field's own
                            // doc comment) get a STRICTER, separate lock:
                            // confirmed live 2026-12-08, against curl's
                            // own ngtcp2 HTTP/3 stack hitting this
                            // project's own `h3-echo-server` fixture, that
                            // ANY length change on EITHER direction can
                            // desync a LATER, separately-encrypted QUIC
                            // packet's own already-committed stream byte-
                            // offset (e.g. a stream-closing frame the
                            // peer already computed and sent before this
                            // edit ever happened) -- hookcore only ever
                            // sees one packet at a time and has no way to
                            // retroactively fix up that later packet, so
                            // there is currently no edit-time check that
                            // can tell growth or shrink apart as "safe"
                            // here the way the other QUIC implementations
                            // below can. Blocking unconditionally rather
                            // than letting a human discover this failure
                            // live. `rustls_quic.rs`/`quic_go.rs`/`quic_
                            // aead.rs` are NOT affected (their own
                            // separately-confirmed-safe track record
                            // against real apps stands) -- the `.is_none
                            // ()` guards below exclude them from the
                            // narrower, implementation-agnostic rules
                            // that already existed for `Source::Quic`.
                            let quic_impl_length_lock = matches!(
                                event.quic_impl,
                                Some(shared::QuicImpl::Ngtcp2) | Some(shared::QuicImpl::Neqo)
                            ) && delta != 0;
                            let quic_request_growth_blocked = event.source == shared::Source::Quic
                                && event.quic_impl.is_none()
                                && event.direction == shared::Direction::ClientToServer
                                && delta > 0;
                            let quic_decrypt_growth_exceeds_slack = event.source == shared::Source::Quic
                                && event.quic_impl.is_none()
                                && event.direction == shared::Direction::ServerToClient
                                && delta > 16;
                            // `hookcore::libcurl`'s `gcm_cipher_update`
                            // fallback (`Source::OpenSslGcmRecord`,
                            // libcurl's TLS-1.3 record-decrypt boundary
                            // on the one curl/LibreSSL build that needs
                            // it): `out_buf` is sized for exactly the
                            // original record length by the real caller,
                            // with no return-value channel to report a
                            // changed length through -- confirmed live
                            // there's no hidden slack here the way
                            // QUIC's/rustls's stripped-AEAD-tag space
                            // gives those other decrypt directions.
                            // Hookcore's own hook already fails safe if
                            // this is somehow bypassed (truncates to a
                            // structurally valid, correctly-terminated
                            // TLS 1.3 record rather than corrupting the
                            // connection), but block Forward here too --
                            // a successful-looking Forward that quietly
                            // delivered truncated bytes is a worse
                            // outcome than a clear block. Shrinking is
                            // genuinely safe and fully supported
                            // (confirmed live), unlike QUIC's request
                            // direction above, so unlike that one this
                            // is growth-only, not a blanket "no editing
                            // this direction" rule.
                            let libcurl_gcm_growth_blocked = event.source == shared::Source::OpenSslGcmRecord && delta > 0;
                            // netty-tcnative's `writeToSSL` growth is NOT
                            // blocked (unlike QUIC's own request direction
                            // above): `hookcore::netty_tcnative`'s hook
                            // writes the edit from its own buffer and loops
                            // the real call rather than writing back into
                            // the caller's fixed-size `address`, the exact
                            // same real-world-safe pattern `openssl.rs`'s
                            // own `hooked_ssl_write` already uses — a
                            // growing edit there is fully supported, same
                            // as `BoringSsl`'s.
                            ui.horizontal(|ui| {
                                if unedited {
                                    ui.colored_label(egui::Color32::from_rgb(80, 180, 80), format!("= {original_len} bytes (unedited)"));
                                } else if length_ok {
                                    ui.colored_label(egui::Color32::from_rgb(80, 180, 80), format!("= {current_len} bytes (same length)"));
                                } else {
                                    ui.colored_label(
                                        egui::Color32::from_rgb(220, 140, 40),
                                        format!("{}{delta} bytes ({current_len} total, original {original_len})", if delta > 0 { "+" } else { "" }),
                                    );
                                }
                            });

                            ui.horizontal(|ui| {
                                let forward_allowed = (length_ok || !self.fixed_length_edits)
                                    && content_length_lock.is_none()
                                    && !quic_impl_length_lock
                                    && !quic_request_growth_blocked
                                    && !quic_decrypt_growth_exceeds_slack
                                    && !libcurl_gcm_growth_blocked;
                                let forward_clicked = ui.add_enabled(forward_allowed, egui::Button::new("Forward")).clicked();
                                if forward_clicked || (i == 0 && forward_shortcut && forward_allowed) {
                                    let bytes = final_bytes.clone();
                                    if let Some((old_value, new_value)) = &http1_content_length_fix {
                                        self.push_diagnostic(format!(
                                            "content-length auto-corrected: {old_value} -> {new_value}"
                                        ));
                                    }
                                    for (stream_id, old_value, new_value) in &content_length_fixes {
                                        self.push_diagnostic(format!(
                                            "content-length auto-corrected for stream {stream_id}: {old_value} -> {new_value}"
                                        ));
                                    }
                                    // A growing edit on a `BoringSsl` chunk
                                    // might not actually apply as sent —
                                    // `tls_seal_record` can reject it
                                    // outright, `tls_open_record` can
                                    // silently truncate it — and that's
                                    // only known *after* an async round
                                    // trip through hookcore (see
                                    // `shared::HookToEngine::EditOutcome`'s
                                    // doc comment). Feeding the decoder/
                                    // display here regardless, optimistically,
                                    // is exactly the bug found live: the
                                    // real outcome arrives later, after
                                    // other traffic on this same connection
                                    // has already raced ahead of it into
                                    // the decoder. So for this one case,
                                    // skip the immediate feed entirely —
                                    // `feed_in_order` runs later instead,
                                    // once `EditOutcome` reports what
                                    // actually happened, and correctly
                                    // holds back anything after it on the
                                    // same connection until then. `Quic`
                                    // has the exact same bounded-output-
                                    // buffer truncation risk as `BoringSsl`
                                    // (`max_output_length` in
                                    // `quic_aead.rs`), so it gets the same
                                    // treatment. `Rustls` too, on both
                                    // directions: the response/decrypt
                                    // hook can grow into real but small,
                                    // per-record-varying slack (the AEAD
                                    // tag + TLS 1.3's trailing real-
                                    // `ContentType` byte, confirmed live
                                    // to be consistently 17 bytes for a
                                    // GCM/ChaCha20Poly1305 suite, but not
                                    // knowable by this UI in advance) —
                                    // same "might not fully apply, only
                                    // known after a round trip through
                                    // hookcore" shape as the other two.
                                    // The request/encrypt direction is
                                    // split across several different
                                    // hookcore anchors depending on what
                                    // the connection actually negotiated
                                    // — this UI has no way to tell which
                                    // one in advance, but shrinking is
                                    // now safe on every one of them
                                    // (confirmed live, including `ring`
                                    // TLS 1.3, once its anchor moved up
                                    // to the real `Tls13MessageEncrypter
                                    // ::encrypt` trait method itself —
                                    // see `hooked_ring_tls13_encrypt`'s
                                    // own doc comment). Only `aws_lc_rs`
                                    // TLS 1.3 (`hooked_seal_append_tag`)
                                    // still has an asymmetric limitation
                                    // — shrink/same-length apply in full,
                                    // growth is declined — so, same as
                                    // `BoringSsl`/`Quic`, only growth
                                    // needs the optimistic-reserve-then-
                                    // confirm treatment.
                                    let awaits_confirmation = !unedited
                                        && delta > 0
                                        && matches!(
                                            event.source,
                                            shared::Source::BoringSsl | shared::Source::Quic | shared::Source::Rustls | shared::Source::NettyTcnative
                                        );
                                    if awaits_confirmation {
                                        self.reserve_feed_slot(key.process_id, key.connection_seq, key.chunk_seq);
                                    }
                                    if !unedited {
                                        self.edit_originals.insert(
                                            (key.process_id, key.connection_seq, key.client_to_server, key.chunk_seq),
                                            event.bytes.clone(),
                                        );
                                    }
                                    // `Source::MitmProxy` chunks skip
                                    // feeding entirely: `proxy::relay_direction`
                                    // is a single sequential loop per
                                    // connection/direction that already
                                    // displays them correctly as a side
                                    // effect of resolving in place —
                                    // feeding here too would show every
                                    // proxy-held chunk twice.
                                    if event.source != shared::Source::MitmProxy && !awaits_confirmation {
                                        self.feed_in_order(DataEvent {
                                            connection: event.connection.clone(),
                                            source: event.source,
                                            direction: event.direction,
                                            bytes: bytes.clone(),
                                            chunk_seq: key.chunk_seq,
                                            quic_impl: event.quic_impl,
                                            transport: event.transport,
                                        });
                                    }
                                    self.intercept_state.resolve(key, InterceptDecision::Forward { bytes });
                                    self.edit_buffers.remove(key);
                                }
                                if ui.button("Drop").clicked() {
                                    self.intercept_state.resolve(key, InterceptDecision::Drop);
                                    self.edit_buffers.remove(key);
                                }
                                if let Some((stream_id, declared, current_len)) = content_length_lock {
                                    ui.colored_label(
                                        egui::Color32::from_rgb(200, 60, 60),
                                        format!(
                                            "Content-Length lock: stream {stream_id} must stay exactly \
                                             {declared} bytes (currently {current_len})"
                                        ),
                                    );
                                    ui.small_button("?").on_hover_text(format!(
                                        "This stream's HEADERS already went out with content-length: \
                                         {declared}, in an earlier, separate chunk — there's no HEADERS \
                                         left in this chunk to silently correct, so forwarding a body of \
                                         a different length would send a request/response the real peer \
                                         will reject (the content-length no longer matches the body).\n\n\
                                         To bypass this: decide the exact byte count you want *before* \
                                         forwarding this stream's HEADERS. While that HEADERS chunk is \
                                         still held (not yet forwarded), edit its content-length header \
                                         to that number. Once it's forwarded with the new value, this \
                                         DATA edit will be allowed to match it."
                                    ));
                                } else if quic_impl_length_lock {
                                    ui.colored_label(
                                        egui::Color32::from_rgb(200, 60, 60),
                                        format!("QUIC (curl/Firefox HTTP-3) lock: must stay at exactly {original_len} bytes (currently {current_len})"),
                                    );
                                    ui.small_button("?").on_hover_text(
                                        "curl's HTTP/3 transport (ngtcp2) and Firefox's own native HTTP/3 \
                                         (neqo) found a real, confirmed case where ANY length change here \
                                         — growing or shrinking — can desync a LATER, separately-encrypted \
                                         QUIC packet's own already-committed stream byte offset (e.g. a \
                                         stream-closing frame the peer already computed and sent before \
                                         this edit ever happened). There's no way to tell in advance \
                                         whether THIS specific packet is safe to edit this way, so Forward \
                                         is blocked for any length change on either direction, for this \
                                         stack specifically, until a real fix exists.\n\n\
                                         To bypass this: keep the edit at exactly the original byte count \
                                         (same-length content substitutions are unaffected — only the \
                                         byte count matters here, confirmed live).",
                                    );
                                } else if quic_request_growth_blocked {
                                    ui.colored_label(
                                        egui::Color32::from_rgb(200, 60, 60),
                                        format!("QUIC request lock: must stay at or under {original_len} bytes (currently {current_len})"),
                                    );
                                    ui.small_button("?").on_hover_text(
                                        "rustls's QUIC packet-protection encrypt call has no safe room to \
                                         grow into on this direction: the caller already sized this \
                                         buffer for exactly the original payload length before calling \
                                         encrypt, with the AEAD tag appended separately afterward — unlike \
                                         the decrypt/response direction, there's no already-stripped tag \
                                         region to reclaim here. Forward is blocked rather than risk a \
                                         mismatch between the outer QUIC packet's own committed length and \
                                         what actually gets encrypted.\n\n\
                                         To bypass this: shrink or keep this edit at the original byte \
                                         count (shrinking is safe — it's padded back out with real QUIC \
                                         PADDING frames, not truncated).",
                                    );
                                } else if quic_decrypt_growth_exceeds_slack {
                                    ui.colored_label(
                                        egui::Color32::from_rgb(200, 60, 60),
                                        format!("QUIC decrypt lock: can grow by at most 16 bytes (currently +{delta})"),
                                    );
                                    ui.small_button("?").on_hover_text(
                                        "rustls's QUIC decrypt call strips a 16-byte AEAD tag from the end \
                                         of the packet buffer after a successful decrypt — that now-unused \
                                         space is safe to grow an edit into (confirmed live), but there's no \
                                         more room than that: anything past it could belong to a coalesced \
                                         second packet in the same UDP datagram. Forward is blocked rather \
                                         than risk corrupting whatever comes after this packet.\n\n\
                                         To bypass this: shrink this edit to within 16 bytes of the \
                                         original length.",
                                    );
                                } else if libcurl_gcm_growth_blocked {
                                    ui.colored_label(
                                        egui::Color32::from_rgb(200, 60, 60),
                                        format!("libcurl TLS 1.3 decrypt lock: must stay at or under {original_len} bytes (currently {current_len})"),
                                    );
                                    ui.small_button("?").on_hover_text(
                                        "This connection's TLS 1.3 record decrypt has no safe room to grow \
                                         into: the real caller sized this buffer for exactly the original \
                                         record length, with no way to report a different length back. \
                                         Forward is blocked rather than let a grown edit look like it \
                                         applied when it would actually get silently truncated.\n\n\
                                         To bypass this: shrink or keep this edit at the original byte \
                                         count (shrinking is fully safe here, unlike most other fixed-\
                                         length boundaries — confirmed live).",
                                    );
                                } else if !forward_allowed {
                                    ui.colored_label(
                                        egui::Color32::from_rgb(200, 60, 60),
                                        "Fixed length edits only is on — match the original length to Forward",
                                    );
                                }
                                // QUIC enforces its own hard handshake
                                // timeout (10s, confirmed live 2026-11-02
                                // via a real CONNECTION_CLOSE frame's
                                // reason phrase: "Handshake timeout
                                // expired after ...us. Timeout:10s") —
                                // independent of, and much tighter than,
                                // anything TCP/TLS enforces. Holding a
                                // handshake-phase QUIC chunk in Intercept
                                // past that deadline kills the connection
                                // client-side before a human ever gets to
                                // Forward it.
                                //
                                // Added 2026-11-02: `quic::Registry` now
                                // tracks whether a real `HANDSHAKE_DONE`
                                // frame has actually been seen on this
                                // connection (the authoritative signal,
                                // not a guess), so this can give a real
                                // heads-up instead of a blanket warning —
                                // not a hard restriction either way, a
                                // human can still edit a not-yet-confirmed
                                // chunk if they want to, same "nudge, not
                                // a block" philosophy as every other hint
                                // in this tab.
                                if event.source == shared::Source::Quic {
                                    if self.quic.handshake_confirmed(key.process_id, key.connection_seq) {
                                        ui.colored_label(egui::Color32::from_rgb(80, 180, 80), "Handshake confirmed — edit freely")
                                            .on_hover_text(
                                                "A real HANDSHAKE_DONE frame has been seen on this connection, so \
                                                 it's past QUIC's ~10-second handshake timeout — no more rush to \
                                                 forward/drop this one specifically.",
                                            );
                                    } else {
                                        ui.colored_label(egui::Color32::from_rgb(220, 140, 40), "Handshake not yet confirmed").on_hover_text(
                                            "This connection hasn't shown a HANDSHAKE_DONE frame yet, so it may \
                                             still be subject to QUIC's own ~10-second handshake timeout — \
                                             independent of, and much tighter than, anything TCP/TLS enforces. \
                                             If this chunk is part of that handshake, forward or drop it \
                                             quickly: holding it too long kills the connection client-side \
                                             before your decision ever takes effect (you'll see a \
                                             CONNECTION_CLOSE chunk with a \"Handshake timeout expired\" reason \
                                             show up on its own). This is a heads-up, not a restriction — \
                                             nothing stops you from editing it anyway.",
                                        );
                                    }
                                }
                            });
                        }
                    });
                }

            }
            Tab::Rules => {
                ui.horizontal(|ui| {
                    ui.heading("Rules");
                    help_icon(
                        ui,
                        "First enabled rule that matches a chunk wins. No matching rule = forwarded \
                         untouched (interception is opt-in per rule, never on by default).",
                    );
                });
                ui.label("The first matching rule decides what happens.");
                ui.separator();

                let mut to_remove: Option<String> = None;
                let mut rules_changed = false;
                {
                    let mut rules = self.rules.write().unwrap();
                    if !rules.contains(crate::rules::INJECTED_PID_RULE_ID)
                        && ui
                            .button("+ Add \"Injected PID\" rule")
                            .on_hover_text(
                                "Adds two rules at the top: one that always intercepts decrypted traffic \
                                 from whatever you're currently injected into, and a second, unticked one \
                                 right below it that intercepts raw/cleartext traffic from the same \
                                 processes instead — for an app that doesn't encrypt at all. Both grow \
                                 automatically as you inject into more processes, no further clicks \
                                 needed. Only one of the two should ever be ticked at once; ticking one \
                                 automatically unticks the other.",
                            )
                            .clicked()
                    {
                        rules.add_injected_pid_rule();
                        rules_changed = true;
                    }
                    if rules.list().is_empty() {
                        ui.label("No rules yet.");
                    }
                    for rule in rules.list().to_vec() {
                        // One line per rule: tick box, Remove, a short summary,
                        // and (for the built-in rules) a "?" with the full story.
                        let (summary, help): (&str, Option<&str>) = if rule.id == crate::rules::INJECTED_PID_RULE_ID {
                            (
                                "Intercept decrypted traffic from injected processes",
                                Some(
                                    "\"Injected PID\" rule — decrypted traffic from every process you inject \
                                     into is intercepted automatically. A second rule right below it (unticked \
                                     by default) can intercept raw/cleartext traffic instead, for an app that \
                                     doesn't encrypt at all — tick at most one of the two at a time; ticking \
                                     one automatically unticks the other.",
                                ),
                            )
                        } else if rule.id == crate::rules::CLEARTEXT_RULE_ID {
                            (
                                "Intercept cleartext traffic from injected processes",
                                Some(
                                    "Also intercept raw/cleartext traffic from the same processes (for apps \
                                     that don't encrypt at all — mutually exclusive with the rule above, since \
                                     enabling both means every TLS connection's ClientHello/ciphertext gets \
                                     held too).",
                                ),
                            )
                        } else {
                            (rule.description.as_str(), None)
                        };
                        ui.horizontal(|ui| {
                            let mut enabled = rule.enabled;
                            if ui.checkbox(&mut enabled, "").changed() {
                                rules.set_rule_enabled(&rule.id, enabled);
                                rules_changed = true;
                            }
                            if crate::theme::danger_button(ui, "Remove").clicked() {
                                to_remove = Some(rule.id.clone());
                            }
                            ui.label(summary);
                            if let Some(help) = help {
                                help_icon(ui, help);
                            }
                        });
                    }
                }
                if let Some(id) = to_remove {
                    self.rules.write().unwrap().remove(&id);
                    rules_changed = true;
                }
                if rules_changed {
                    self.broadcast_rules();
                }

                ui.separator();
                ui.heading("Add rule");
                ui.horizontal(|ui| {
                    egui::ComboBox::from_id_salt("rule-field")
                        .selected_text(self.new_rule_field.label())
                        .show_ui(ui, |ui| {
                            for field in RuleField::ALL {
                                ui.selectable_value(&mut self.new_rule_field, field, field.label());
                            }
                        });
                    if self.new_rule_op == RuleOp::Includes && !self.new_rule_field.supports_includes() {
                        self.new_rule_op = RuleOp::Matches;
                    }
                    egui::ComboBox::from_id_salt("rule-op")
                        .selected_text(self.new_rule_op.label())
                        .show_ui(ui, |ui| {
                            for op in RuleOp::ALL {
                                if op == RuleOp::Includes && !self.new_rule_field.supports_includes() {
                                    continue;
                                }
                                ui.selectable_value(&mut self.new_rule_op, op, op.label());
                            }
                        });
                    if self.new_rule_field == RuleField::Source {
                        if !CAPTURE_METHODS.iter().any(|(_, key)| *key == self.new_rule_value) {
                            self.new_rule_value = CAPTURE_METHODS[0].1.to_string();
                        }
                        let selected = CAPTURE_METHODS
                            .iter()
                            .find(|(_, key)| *key == self.new_rule_value)
                            .map(|(label, _)| *label)
                            .unwrap_or("");
                        egui::ComboBox::from_id_salt("rule-capture-method")
                            .selected_text(selected)
                            .show_ui(ui, |ui| {
                                for (label, key) in CAPTURE_METHODS {
                                    ui.selectable_value(&mut self.new_rule_value, key.to_string(), label);
                                }
                            });
                    } else {
                        ui.text_edit_singleline(&mut self.new_rule_value);
                    }
                    ui.label("->");
                    egui::ComboBox::from_id_salt("action-kind")
                        .selected_text(self.new_rule_action.label())
                        .show_ui(ui, |ui| {
                            for kind in ActionKind::ALL {
                                ui.selectable_value(&mut self.new_rule_action, kind, kind.label());
                            }
                        });
                    if crate::theme::primary_button(ui, "Add").clicked() {
                        self.add_rule();
                    }
                });
                if let Some(err) = &self.new_rule_error {
                    ui.colored_label(egui::Color32::RED, err);
                }
            }
            Tab::Diagnostics => {
                ui.horizontal(|ui| {
                    ui.heading("Diagnostics");
                    if !self.diagnostics.is_empty() && ui.button("Clear").clicked() {
                        self.diagnostics.clear();
                    }
                });
                if !self.installing.is_empty() {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label(format!(
                            "still scanning {} process(es) (OpenSSL/Node/Chromium signature checks, etc.)",
                            self.installing.len()
                        ));
                    });
                }
                ui.separator();
                if self.diagnostics.is_empty() {
                    ui.label("Nothing to report yet. Hook status and errors show up here.");
                } else {
                    egui::ScrollArea::vertical().show(ui, |ui| {
                        for diag in self.diagnostics.iter().rev().take(200) {
                            ui.monospace(diag);
                        }
                    });
                }
            }
            Tab::About => {
                egui::ScrollArea::vertical().id_salt("about-scroll").show(ui, |ui| {
                    if self.about_logo.is_none() {
                        if let Ok(icon) = eframe::icon_data::from_png_bytes(include_bytes!("../assets/icon-256.png")) {
                            let image = egui::ColorImage::from_rgba_unmultiplied(
                                [icon.width as usize, icon.height as usize],
                                &icon.rgba,
                            );
                            self.about_logo = Some(ui.ctx().load_texture("about-logo", image, egui::TextureOptions::LINEAR));
                        }
                    }
                    ui.horizontal(|ui| {
                        if let Some(logo) = &self.about_logo {
                            ui.add(egui::Image::new((logo.id(), egui::vec2(72.0, 72.0))));
                        }
                        ui.vertical(|ui| {
                            ui.heading("ReflectHook");
                            ui.label("See and edit the encrypted traffic of Windows apps in real time.");
                            ui.label(format!("Version {}", app_version()));
                            ui.label(format!("Graphics: {}", crate::RENDERER.get().map(|s| s.as_str()).unwrap_or("unknown")));
                            if crate::software_forced() && ui.small_button("Use the GPU again (restart the app)").clicked() {
                                crate::allow_gpu_again();
                            }
                        });
                    });

                    ui.separator();
                    ui.heading("License");
                    ui.label("Apache License 2.0");
                    ui.horizontal(|ui| {
                        let notices = third_party_licenses_path();
                        let button = ui.add_enabled(notices.is_some(), egui::Button::new("Open third-party licenses"));
                        if let Some(path) = notices {
                            if button.clicked() {
                                open_in_shell(&path);
                            }
                        } else {
                            button.on_disabled_hover_text("Only present in the release download (THIRD_PARTY_LICENSES.html next to the exe).");
                        }
                    });
                    egui::CollapsingHeader::new("Full license text").default_open(false).show(ui, |ui| {
                        egui::ScrollArea::vertical().id_salt("license-text").max_height(260.0).show(ui, |ui| {
                            ui.monospace(include_str!("../../../LICENSE"));
                        });
                    });

                    ui.separator();
                    ui.heading("Links");
                    ui.hyperlink_to("Releases (download new versions)", "https://github.com/TheftOfFire/ReflectHook/releases");
                    ui.hyperlink_to("Report an issue", "https://github.com/TheftOfFire/ReflectHook/issues/new/choose");

                    ui.separator();
                    ui.heading("Support a bug report");
                    ui.label("Copies a report to paste into an issue. Nothing is sent anywhere.");
                    ui.horizontal(|ui| {
                        if crate::theme::primary_button(ui, "Copy system info").clicked() {
                            let report = self.system_info_text();
                            ui.ctx().copy_text(report);
                            self.about_copied_at = Some(std::time::Instant::now());
                        }
                        if self.about_copied_at.is_some_and(|t| t.elapsed().as_secs() < 4) {
                            ui.colored_label(egui::Color32::from_rgb(30, 130, 60), "Copied. Review it before posting.");
                            ui.ctx().request_repaint_after(std::time::Duration::from_millis(500));
                        }
                    });
                    ui.horizontal(|ui| {
                        if ui.button("Open log folder").clicked() {
                            if let Some(dir) = app_data_dir() {
                                open_in_shell(&dir);
                            }
                        }
                        if ui.button("Open CA folder").clicked() {
                            open_in_shell(&self.ca_dir);
                        }
                    });

                    ui.separator();
                    ui.heading("Privacy");
                    ui.label(
                        "ReflectHook makes no network connections of its own. Everything stays on your PC, \
                         and recordings are deleted when you close the app.",
                    );

                    ui.separator();
                    ui.heading("Responsible use");
                    ui.label("Use ReflectHook only on traffic and software you are authorized to inspect.");

                    ui.separator();
                    ui.heading("Credits");
                    ui.label("Inspired by Echo Mirage. ReflectHook is an independent project and is not affiliated with it.");
                    ui.label("Includes the hpack HTTP/2 header library (MIT, © 2015 Marko Lalic).");
                });
            }
            Tab::Settings => {
                egui::ScrollArea::vertical().id_salt("settings-scroll").show(ui, |ui| {
                ui.heading("Settings");
                ui.checkbox(&mut self.fixed_length_edits, "Fixed length edits only");
                ui.label("Intercept only forwards edits that keep the original length.");

                ui.separator();
                ui.horizontal(|ui| {
                    let label = if self.capture_paused { "Resume capture" } else { "Pause capture" };
                    if ui.button(label).clicked() {
                        self.capture_paused = !self.capture_paused;
                    }
                    if self.capture_paused {
                        ui.colored_label(egui::Color32::YELLOW, "paused — new traffic is being forwarded through, not shown");
                    }
                });
                ui.label("Paused traffic isn't recorded or replayed.");

                ui.separator();
                ui.heading("Injected PIDs");
                ui.label("Every process currently tracked by the Injected PID rule");
                let injected = self.rules.read().unwrap().injected_pids();
                if injected.is_empty() {
                    ui.label("Nothing currently injected.");
                } else {
                    let mut to_close: Option<u32> = None;
                    for pid in &injected {
                        ui.horizontal(|ui| {
                            let name = self.injected_pid_names.get(pid).map(|s| s.as_str()).unwrap_or("unknown");
                            ui.label(format!("{pid} ({name})"));
                            if crate::theme::danger_button(ui, "Close").clicked() {
                                to_close = Some(*pid);
                            }
                        });
                    }
                    if let Some(pid) = to_close {
                        self.close_injected_pid(pid);
                    }
                }
                ui.label("\"Close\" terminates the process");

                ui.separator();
                ui.heading("Inject hookcore into a process");
                ui.horizontal(|ui| {
                    ui.label("Target (PID or process name):");
                    ui.text_edit_singleline(&mut self.inject_target_text);
                    if crate::theme::primary_button(ui, "Inject").clicked() {
                        self.inject_into_target();
                    }
                    if ui.button("Browse processes…").clicked() {
                        self.refresh_process_list();
                        self.show_process_browser = true;
                    }
                    if !self.inject_target_text.trim().is_empty() && self.inject_target_is_java() {
                        // A small button, not a plain label: egui's
                        // default bundled font doesn't cover U+1F6C8
                        // (🛈), which rendered as an invisible/tofu glyph
                        // (confirmed live 2026-11-06), and a bare "(?)"
                        // text label has no visual framing at all, just
                        // floats next to the field looking like a stray
                        // typo (confirmed live 2026-11-06, separately) --
                        // a small_button gets a real border/background/
                        // hover state for free, reading as an actual
                        // inline-help affordance instead.
                        ui.small_button("?").on_hover_text(
                            "This is a Java process. Injecting into an already-running JVM only \
                             captures TLS/HTTPS traffic (via the JDK Attach API) — new TLS \
                             handshakes made after this point are captured, but plain, \
                             unencrypted sockets on an already-running JVM can't be safely \
                             covered this way. For full coverage of both, close this process \
                             and use \"Launch & Intercept\" below instead, which starts the \
                             agent together with the app from the very beginning.",
                        );
                    }
                });
                ui.checkbox(
                    &mut self.auto_inject_children,
                    "Auto-inject into child processes the target spawns",
                );


                ui.separator();
                ui.heading("Launch & Intercept");
                ui.label("Launches a fresh target and injects the moment it's found");
                ui.horizontal(|ui| {
                    ui.label("Executable path:");
                    ui.text_edit_singleline(&mut self.launch_exe_text);
                    if ui.button("Browse…").clicked() {
                        let mut dialog = rfd::FileDialog::new()
                            .set_title("Choose the program to launch")
                            .add_filter("Programs", &["exe"]);
                        // Start in the folder of whatever is already typed.
                        if let Some(dir) = std::path::Path::new(self.launch_exe_text.trim()).parent() {
                            if dir.is_dir() {
                                dialog = dialog.set_directory(dir);
                            }
                        }
                        if let Some(path) = dialog.pick_file() {
                            self.launch_exe_text = path.display().to_string();
                        }
                    }
                    if launch_exe_is_java(&self.launch_exe_text) {
                        ui.small_button("?").on_hover_text(
                            "This launches a JVM. ReflectHook will add -javaagent: automatically so \
                             the capture agent is present from the very start — this is the \
                             only way to get full coverage of both TLS/HTTPS traffic and plain, \
                             unencrypted sockets for Java, since attaching to an already-running \
                             JVM (the \"Inject\" button above) can only safely cover TLS.",
                        );
                    }
                });
                ui.horizontal(|ui| {
                    ui.label("Arguments (optional):");
                    ui.text_edit_singleline(&mut self.launch_args_text);
                });
                egui::CollapsingHeader::new("Advanced: multi-process apps (Electron, Chromium)")
                    .default_open(false)
                    .show(ui, |ui| {
                        ui.label(
                            "For apps whose network traffic runs in a helper process with the same \
                             exe name: pick that helper by its name and command line. Leave blank \
                             to hook the launched process itself.",
                        );
                    ui.horizontal(|ui| {
                        ui.label("Descendant process name (optional):");
                        ui.text_edit_singleline(&mut self.launch_child_name_text);
                    });
                    ui.horizontal(|ui| {
                        ui.label("Descendant command line contains (optional):");
                        ui.text_edit_singleline(&mut self.launch_child_cmdline_text);
                    });
                    });
                if crate::theme::primary_button(ui, "Launch & Intercept").clicked() {
                    self.launch_and_intercept();
                }


                ui.separator();
                ui.heading("MITM proxy (beta)");
                ui.label(format!("Root CA directory: {}", self.ca_dir.display()));
                ui.label(format!("Root CA SHA-256 fingerprint: {}", self.ca_fingerprint_hex()));
                ui.label(
                    "Trust this CA on your OS before pointing a real application at the proxy \
                     — this app never installs it automatically.",
                );

                ui.separator();
                ui.horizontal(|ui| {
                    ui.label("Listen port:");
                    ui.text_edit_singleline(&mut self.listen_port_text);
                });
                ui.horizontal(|ui| {
                    ui.label("Upstream port:");
                    ui.text_edit_singleline(&mut self.upstream_port_text);
                });
                ui.horizontal(|ui| {
                    ui.label("Upstream connect override (IP, optional):");
                    ui.text_edit_singleline(&mut self.upstream_override_text);
                });
                ui.label(
                    "Leave the override blank for real targets (SNI is resolved normally). \
                     Set it when testing against a local fixture under a synthetic SNI, e.g. \
                     127.0.0.1 for echo-server. Extra trusted upstream CAs are loaded \
                     automatically from extra-trusted-roots.pem in the CA directory above, if present.",
                );

                ui.horizontal(|ui| {
                    if self.proxy_handle.is_none() {
                        if crate::theme::primary_button(ui, "Start proxy").clicked() {
                            self.start_proxy();
                        }
                    } else if ui.button("Stop proxy").clicked() {
                        self.stop_proxy();
                    }
                });

                });
            }
        });

        self.show_process_browser_window(ui.ctx());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_round_trips_every_byte_value() {
        let bytes: Vec<u8> = (0..=255).collect();
        assert_eq!(text_to_bytes(&bytes_to_text(&bytes)), bytes);
    }

    /// The actual bug this replaced: ciphertext/binary data isn't valid
    /// UTF-8, and `String::from_utf8_lossy` → `.into_bytes()` silently
    /// produced different bytes than the original, even completely
    /// unedited (several different invalid byte sequences all collapse
    /// to the same `U+FFFD`, with no way back). Latin-1 mapping must not
    /// have that failure mode — every byte value is its own distinct
    /// codepoint, so there's nothing to collapse.
    #[test]
    fn text_round_trips_bytes_that_are_not_valid_utf8() {
        let bytes: Vec<u8> = vec![0xFF, 0x00, 0xC0, 0x80, 0xFE, 0xFF, 0x8A];
        assert_eq!(text_to_bytes(&bytes_to_text(&bytes)), bytes);
    }

    /// Reproduces a real user-reported bug (2026-11-29): editing a QUIC
    /// STREAM frame's content in the Intercept tab via
    /// `EditableQuicFrameBuffer`'s own `seed`/`render`/`to_editable_frame`
    /// path, then forwarding, delivered the UNEDITED original bytes to
    /// both peers -- confirmed live (the server's own console printed
    /// the original message, not the edited one, and the client's own
    /// strict content assertion against the expected echo never
    /// panicked). Exercises the exact same UI-level types the real
    /// Forward button goes through (not `crate::quic`'s own lower-level
    /// `EditableQuicFrame` directly, which `reencode_preserves_implicit_
    /// length_encoding_through_a_same_length_edit` already covers and
    /// which passes) to isolate whether the bug is in this UI layer
    /// specifically.
    #[test]
    fn quic_stream_raw_edit_is_reflected_in_the_reencoded_bytes() {
        use crate::quic::{EditableQuicFrame, reencode_quic_frames};

        let seeded = EditableQuicFrameBuffer::seed(EditableQuicFrame::StreamRaw {
            stream_id: 6,
            offset: 0,
            fin: false,
            has_len: false,
            data: b"CONN0-MSG-0".to_vec(),
        });
        let EditableQuicFrameBuffer::StreamRaw { current, .. } = &seeded else {
            panic!("expected StreamRaw")
        };
        assert_eq!(current, "CONN0-MSG-0", "seeded text must start out matching the original data exactly");

        let mut edited = seeded;
        let EditableQuicFrameBuffer::StreamRaw { current, .. } = &mut edited else { unreachable!() };
        *current = "CONN8-MSG-3".to_string(); // same length, two digits changed -- what the user actually typed

        assert!(edited.is_edited(), "a changed `current` must be detected as edited");

        let reencoded = reencode_quic_frames(&[edited.to_editable_frame()]);
        let redecoded = crate::quic::Registry::new().preview(1, 1, shared::Direction::ClientToServer, &reencoded);
        let EditableQuicFrame::StreamRaw { data, .. } = &redecoded[0] else { panic!("expected StreamRaw") };
        assert_eq!(data, b"CONN8-MSG-3", "the reencoded bytes must decode back to the EDITED content, not the original");
    }

    #[test]
    fn text_edit_preserves_untouched_bytes_around_the_edit() {
        // Simulates a human retyping just the readable part of a chunk —
        // the non-printable bytes around it must survive unchanged.
        let original = vec![0x01, b'h', b'i', 0x02];
        let mut text = bytes_to_text(&original);
        text.replace_range(1..3, "yo");
        assert_eq!(text_to_bytes(&text), vec![0x01, b'y', b'o', 0x02]);
    }

    #[test]
    fn text_decode_of_a_character_outside_latin1_becomes_a_placeholder_byte() {
        assert_eq!(text_to_bytes("a\u{1F600}b"), vec![b'a', b'?', b'b']);
    }

    #[test]
    fn protocol_mismatch_is_reported_only_when_versions_differ() {
        use shared::PROTOCOL_VERSION as V;
        assert!(protocol_mismatch_message(V, 7).is_none());
        let old = protocol_mismatch_message(0, 7).expect("an old dll must warn");
        assert!(old.contains("older") && old.contains("pid 7"), "{old}");
        let new = protocol_mismatch_message(V + 1, 7).expect("a newer dll must warn");
        assert!(new.contains("newer"), "{new}");
    }

    #[test]
    fn hello_without_a_protocol_field_still_parses_as_version_zero() {
        // What a DLL from before the field existed sends.
        let old = r#"{"Hello":{"process_id":42,"process_name":"x.exe"}}"#;
        match serde_json::from_str::<HookToEngine>(old).unwrap() {
            HookToEngine::Hello { process_id, protocol, .. } => {
                assert_eq!((process_id, protocol), (42, 0));
            }
            other => panic!("unexpected {other:?}"),
        }
        // And an older engine ignoring the new field: round-trip keeps it.
        let new = serde_json::to_string(&HookToEngine::Hello {
            process_id: 1,
            process_name: "y.exe".into(),
            protocol: shared::PROTOCOL_VERSION,
        })
        .unwrap();
        assert!(new.contains("\"protocol\""));
    }

    #[test]
    fn app_version_reports_the_ci_stamp_or_marks_a_local_build() {
        match option_env!("REFLECTHOOK_VERSION") {
            Some(v) => assert_eq!(app_version(), v.trim_start_matches('v')),
            None => assert!(app_version().ends_with("(local build)"), "{}", app_version()),
        }
    }

    #[test]
    fn report_redaction_masks_user_names_and_ip_addresses() {
        let text = "loaded C:\\Users\\Jane Doe\\AppData\\x.dll\nc:\\users\\bob\\y\nconnect 93.184.216.34:443 and 10.0.0.5\nport 8443 build 1.0.7";
        let out = redact_for_report(text);
        assert!(!out.contains("Jane"), "{out}");
        assert!(!out.contains("bob"), "{out}");
        assert!(!out.contains("93.184"), "{out}");
        assert!(!out.contains("10.0.0.5"), "{out}");
        assert!(out.contains("C:\\Users\\<user>"), "{out}");
        assert!(out.contains("port 8443 build 1.0.7"), "plain numbers/versions must survive: {out}");
    }

    #[test]
    fn hex_mirror_formats_as_space_separated_uppercase_pairs() {
        assert_eq!(bytes_to_hex_text(&[0x4C, 0x0F, 0xFF]), "4C 0F FF");
    }
}

/// Human-readable byte count for the recording size label.
fn format_size(bytes: u64) -> String {
    match bytes {
        b if b >= 1 << 30 => format!("{:.1} GB", b as f64 / (1u64 << 30) as f64),
        b if b >= 1 << 20 => format!("{:.1} MB", b as f64 / (1u64 << 20) as f64),
        b if b >= 1 << 10 => format!("{:.0} KB", b as f64 / (1u64 << 10) as f64),
        b => format!("{b} B"),
    }
}
