//! QUIC frame walking + HTTP/3 framing/QPACK decode, for the Decrypted
//! panel's display — the QUIC-layer counterpart to `http2.rs`. Takes the
//! decrypted packet *payload* `hookcore`'s `quic_aead.rs` captures (QUIC's
//! own frame encoding — STREAM frames etc. — wrapping QPACK-compressed
//! HTTP/3 headers, confirmed real and correctly decrypted live
//! 2026-11-02, see the `electron_ssl_write_read_working` memory) and turns
//! it into readable text, the same role `http2.rs` plays for BoringSSL's
//! already-plaintext HTTP/2 bytes.
//!
//! **Why this is a separate module from `http2.rs`, not an extension of
//! it**: the two protocols don't share a wire format at any layer that
//! would make reuse natural. QUIC frames aren't HTTP/2 frames (different
//! type space, different field encoding — QUIC uses its own
//! variable-length integer format throughout, RFC 9000 §16); QUIC stream
//! reassembly works over explicit per-fragment byte *offsets* within one
//! connection-level packet stream, not implicit TCP byte-stream order;
//! and QPACK (RFC 9204), while conceptually HPACK's sibling, is a
//! different wire format with its own static table and a dynamic-table
//! model built around out-of-order-tolerant insertion counts — genuinely
//! not interchangeable with `hpack-fork`. This module reuses the `qpack`
//! crate (`crates/engine/Cargo.toml`) for the one genuinely hard,
//! bug-prone part (varint/Huffman/static-table parsing) rather than
//! hand-rolling it, the same reasoning `hpack-fork` was vendored for
//! HPACK.
//!
//! **Stateless QPACK only, same gap as `http2.rs`'s original scope**:
//! `qpack::decode_stateless` can decode anything referencing QPACK's
//! *static* table (RFC 9204 Appendix A — `:method`, `:path`, `:status`,
//! common header names, etc. are all in it) and literal/Huffman-coded
//! values, but fails cleanly on any *dynamic*-table reference. Dynamic
//! table state lives on QUIC's separate QPACK encoder/decoder unidirectional
//! streams, which this module doesn't track — degrading that one
//! header's display rather than the whole connection's (same
//! per-block-not-per-connection philosophy `http2.rs`'s own HPACK
//! decode-failure handling uses).
//!
//! **Unknown/"greased" QUIC frame types are expected, not errors**:
//! Chromium deliberately sends QUIC frame types from the reserved
//! `31*N+27` range (RFC 9287) that have no defined structure at all — no
//! length field, nothing — specifically so real implementations are
//! forced to handle an unrecognized frame type gracefully. Since an
//! unknown frame type's length can never be known, hitting one means the
//! *rest of that packet* is left unparsed (not an error for what came
//! before it), the same "stop and show what we got" philosophy
//! `collect_editable_frames` (`http2.rs`) already uses for a HEADERS
//! block split across a CONTINUATION this chunk doesn't carry.
//!
//! **Only client-initiated bidirectional streams (`stream_id % 4 == 0`)
//! get HTTP/3-framed/QPACK decoding** — the only stream type HTTP/3
//! requests and responses use (RFC 9114 never uses server-initiated
//! bidirectional streams at all). Unidirectional streams (control,
//! QPACK encoder, QPACK decoder — distinguished by the first byte of the
//! stream, RFC 9114 §6.2) are labeled, not parsed — their own
//! sub-protocols aren't needed to show request/response content.
//!
//! **WebTransport** (`new WebTransport(url)`, a standard Electron/
//! Chromium JS API — the one other way to drive QUIC from Electron
//! besides `fetch()`, see `quic_http3_support_working` memory) tunnels
//! raw, application-defined bytes over its own QUIC streams instead of
//! standard HTTP/3 framing, and would otherwise get misread by this
//! module (`try_detect_webtransport`/`StreamState::drain`): a
//! WebTransport bidi stream's very first "frame type" is `0x41`
//! (`WEBTRANSPORT_BIDI`), a uni stream's first stream-type byte is
//! `0x54` (`WEBTRANSPORT_UNI`) — both followed immediately by a
//! session-id varint, then raw data for the rest of the stream, never
//! HTTP/3 framing again (Chromium's own `QuicSpdyStream::
//! ConvertToWebTransportDataStream` is a one-way conversion). These two
//! byte values are **not** taken from the IETF draft's prose (the
//! WebTransport-over-HTTP/3 spec is still an evolving draft, and its
//! framing has changed across revisions) — they're confirmed three ways:
//! direct disassembly of Electron's real `WebTransportHttp3UnidirectionalStream
//! ::WritePreamble` (the `0x54` case, byte-for-byte), the independent
//! `webtrans-proto` crate's own constant, and the `h3`/`h3-webtransport`
//! crates' own real, working implementation (`StreamType::WEBTRANSPORT_BIDI
//! = 0x41`/`WEBTRANSPORT_UNI = 0x54` in `h3`'s `proto/stream.rs`) — the
//! same "verify against something real, not a draft's changing prose"
//! discipline this whole project uses. Also found real in the same
//! binary: a *separate* Capsule-Protocol (RFC 9297) mechanism
//! (`WebTransportStreamDataCapsule`, `CloseWebTransportSessionCapsule`,
//! etc.) sent on the CONNECT stream itself, after its HEADERS frame —
//! session-control-plane signaling, not the bulk data path above, and
//! using a completely *separate* frame-type registry from ordinary
//! HTTP/3 (confirmed live 2026-11-05: Capsule type `0x0` is a real
//! `DatagramCapsule`, colliding with HTTP/3's own `DATA` frame type).
//! `StreamState::capsule_only` tracks this per stream; `capsule_type_name`
//! labels the values confirmed by disassembly so far — see that
//! function's own doc for the two-pass story of getting the mapping
//! right (a flawed assumption about dispatcher-thunk memory layout
//! briefly produced a wrong "correction" of an already-right value).
//!
//! WebTransport session *establishment* (the HTTP/3 `CONNECT` request
//! with `:protocol: webtransport`) is ordinary HTTP/3 HEADERS framing on
//! a normal bidi stream, decoded correctly by the existing H3 path
//! above — but *everything after* that HEADERS frame, on that same
//! CONNECT stream, switches to Capsule framing, not more HTTP/3 frames.

use std::collections::{BTreeMap, HashMap};

/// Reads one QUIC variable-length integer (RFC 9000 §16) from the front
/// of `buf` — the top 2 bits of the first byte select the encoded
/// length (1/2/4/8 bytes), the remaining 6 bits plus any following bytes
/// are the value. Returns `(value, bytes_consumed)`, or `None` if `buf`
/// doesn't hold the full length its own first byte declares.
fn read_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let &first = buf.first()?;
    let len = 1usize << (first >> 6);
    if buf.len() < len {
        return None;
    }
    let mut value = (first & 0x3f) as u64;
    for &b in &buf[1..len] {
        value = (value << 8) | b as u64;
    }
    Some((value, len))
}

/// A small forward-only cursor over a byte slice — every QUIC frame
/// field is either a varint, a fixed-size run of bytes, or "the rest of
/// the packet," and every one of this type's accessors returns `None`
/// (never panics) the moment `buf` runs out, so a truncated/malformed
/// frame degrades to "stop parsing, show what came before" rather than
/// crashing the Connections tab.
struct Cur<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cur<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Cur { buf, pos: 0 }
    }
    fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }
    fn varint(&mut self) -> Option<u64> {
        let (v, n) = read_varint(&self.buf[self.pos..])?;
        self.pos += n;
        Some(v)
    }
    fn byte(&mut self) -> Option<u8> {
        let b = *self.buf.get(self.pos)?;
        self.pos += 1;
        Some(b)
    }
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.remaining() < n {
            return None;
        }
        let s = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Some(s)
    }
    fn rest(&mut self) -> &'a [u8] {
        let s = &self.buf[self.pos..];
        self.pos = self.buf.len();
        s
    }
}

/// One parsed QUIC frame, structural enough to both describe (Connections
/// tab) and reencode (Intercept tab) — `Stream` for the one frame type
/// this module does anything deeper with, `Other` holding the *exact*
/// original bytes (including its own type-byte varint) for every other
/// frame type, forwarded byte-for-byte unchanged on reencode since
/// there's nothing in this module that ever has a reason to edit a
/// PADDING/ACK/CRYPTO/etc. frame.
enum QuicFrame {
    /// `has_len`: whether the ORIGINAL frame encoded an explicit Length
    /// field (frame type bit `0x02`) rather than relying on implicit
    /// "data extends to the end of the packet" -- preserved through to
    /// `write_stream_frame` so reencoding an untouched (or same-length-
    /// edited) frame doesn't spuriously grow it by forcing an explicit
    /// Length varint the original never had. See `write_stream_frame`'s
    /// own doc comment for the full history (this is the LEN-bit sibling
    /// of the OFF-bit fix already done there).
    Stream { stream_id: u64, offset: u64, fin: bool, has_len: bool, data: Vec<u8> },
    /// A `DATAGRAM` frame (RFC 9221) — unlike `Stream`, never needs
    /// reassembly (one frame is always one complete logical datagram),
    /// so `Registry::preview` can turn this straight into an
    /// `EditableQuicFrame::Datagram` with no connection-state lookup.
    /// `frame_type` (`0x30` or `0x31`) is kept so an unedited reencode
    /// reproduces the exact original framing style — `0x30` has no
    /// explicit Length and must stay the last frame in its packet, true
    /// both before and after any edit since frames are never
    /// reordered/inserted. `context_id` is `None` only if this frame's
    /// own bytes don't even hold one complete varint (an empty or
    /// truncated datagram) — `payload` is then the whole raw frame
    /// content, nothing split out.
    Datagram { frame_type: u64, context_id: Option<u64>, payload: Vec<u8> },
    Other { raw: Vec<u8> },
}

/// Whether a decrypted QUIC packet payload contains a CONNECTION_CLOSE
/// frame (`0x1c`/`0x1d`, RFC 9000 §19.19) — the engine's only reliable
/// signal that a *QUIC* connection has ended. Unlike every other protocol
/// this project hooks, QUIC multiplexes many logical connections over one
/// long-lived UDP socket, so `hookcore`'s `closesocket`-driven
/// `HookToEngine::ConnectionClosed` (built for one-socket-per-connection
/// TCP/TLS) never fires per QUIC connection at all — confirmed live
/// 2026-11-29: a quic-go-echo-server test's pending Intercept chunks
/// stayed forever even after the client that owned their connection had
/// already exited and the exchange had completed successfully, because
/// nothing ever told the engine that connection was gone. Checked the
/// same way `feed` already checks for `HANDSHAKE_DONE` (a text search
/// over `walk_quic_frames`'s human-readable output) rather than adding a
/// dedicated `QuicFrame` variant, for the same reason: nothing structural
/// is ever done with a CONNECTION_CLOSE frame beyond noticing it happened.
pub fn contains_connection_close(payload: &[u8]) -> bool {
    let mut out = String::new();
    walk_quic_frames(payload, &mut out);
    out.contains("CONNECTION_CLOSE")
}

/// Walks every QUIC frame in one decrypted packet payload, appending a
/// short human-readable line per frame (mirroring `http2.rs`'s
/// `describe_frame`) to `out`, and returning every frame found as a
/// `QuicFrame` — used both to drive `Registry::feed`'s stream reassembly
/// (filtering for `Stream`) and, separately, `Registry::preview`'s
/// structural/editable view (needs every frame, `Other` included, to
/// reencode a held chunk byte-for-byte when nothing in it was touched).
///
/// Stops the moment it can't determine a frame's length — either an
/// unrecognized/"greased" frame type (see module doc) or a malformed/
/// truncated field within an otherwise-recognized frame — since neither
/// case leaves any way to know where the *next* frame would start. The
/// remaining, unparsed tail still becomes one final `Other` frame (not
/// discarded) so reencoding an untouched chunk always reproduces it
/// exactly regardless of where parsing had to give up.
fn walk_quic_frames(buf: &[u8], out: &mut String) -> Vec<QuicFrame> {
    let mut c = Cur::new(buf);
    let mut frames = Vec::new();
    let mut padding_run = 0usize;
    let mut padding_start = 0usize;
    loop {
        if c.remaining() == 0 {
            break;
        }
        let frame_start = c.pos;
        let Some(frame_type) = c.varint() else { break };
        if frame_type != 0x00 && padding_run > 0 {
            // Flush the just-ended PADDING run as one coalesced `Other`
            // frame (its exact bytes, for byte-for-byte reencode) before
            // processing whatever comes next.
            frames.push(QuicFrame::Other { raw: buf[padding_start..frame_start].to_vec() });
            out.push_str(&format!("PADDING x{padding_run}\n"));
            padding_run = 0;
        }
        // Every arm either fully consumes its frame's fields or returns
        // early via this flag, treating the rest of the packet (from
        // `frame_start` on) as unparsed.
        let mut desynced = false;
        // Set by the `STREAM` arm, which pushes its own structured
        // `QuicFrame::Stream` rather than falling into the generic
        // "push the raw bytes as `Other`" handling below.
        let mut pushed_this_frame = false;
        match frame_type {
            0x00 => {
                if padding_run == 0 {
                    padding_start = frame_start;
                }
                padding_run += 1;
                continue;
            }
            0x01 => out.push_str("PING\n"),
            0x02 | 0x03 => {
                // ACK / ACK_ECN -- Largest Acked, ACK Delay, Range Count,
                // First Range, then Range Count * (Gap, Range Length),
                // plus three more varints (ECT0/ECT1/ECN-CE counts) if
                // ACK_ECN.
                (|| -> Option<()> {
                    c.varint()?; // largest acknowledged
                    c.varint()?; // ack delay
                    let range_count = c.varint()?;
                    c.varint()?; // first ack range
                    for _ in 0..range_count {
                        c.varint()?; // gap
                        c.varint()?; // ack range length
                    }
                    if frame_type == 0x03 {
                        c.varint()?;
                        c.varint()?;
                        c.varint()?;
                    }
                    Some(())
                })()
                .map_or_else(|| desynced = true, |_| out.push_str("ACK\n"));
            }
            0x04 => {
                // RESET_STREAM
                (|| -> Option<()> {
                    let sid = c.varint()?;
                    let err = c.varint()?;
                    let final_size = c.varint()?;
                    out.push_str(&format!("RESET_STREAM stream={sid} error={err:#x} final_size={final_size}\n"));
                    Some(())
                })()
                .map_or_else(|| desynced = true, |_| {});
            }
            0x05 => {
                // STOP_SENDING
                (|| -> Option<()> {
                    let sid = c.varint()?;
                    let err = c.varint()?;
                    out.push_str(&format!("STOP_SENDING stream={sid} error={err:#x}\n"));
                    Some(())
                })()
                .map_or_else(|| desynced = true, |_| {});
            }
            0x06 => {
                // CRYPTO -- TLS handshake data, same role as `SSL_write`'s
                // ClientHello/etc. bytes; never shown in full (would just
                // be the raw TLS handshake, not application content),
                // just acknowledged so later frames in the same packet
                // still parse correctly.
                (|| -> Option<()> {
                    let offset = c.varint()?;
                    let len = c.varint()? as usize;
                    c.take(len)?;
                    out.push_str(&format!("CRYPTO offset={offset} len={len}\n"));
                    Some(())
                })()
                .map_or_else(|| desynced = true, |_| {});
            }
            0x07 => {
                // NEW_TOKEN
                (|| -> Option<()> {
                    let len = c.varint()? as usize;
                    c.take(len)?;
                    out.push_str("NEW_TOKEN\n");
                    Some(())
                })()
                .map_or_else(|| desynced = true, |_| {});
            }
            0x08..=0x0f => {
                let has_offset = frame_type & 0x04 != 0;
                let has_len = frame_type & 0x02 != 0;
                let fin = frame_type & 0x01 != 0;
                let parsed = (|| -> Option<(u64, u64, Vec<u8>)> {
                    let stream_id = c.varint()?;
                    let offset = if has_offset { c.varint()? } else { 0 };
                    let data = if has_len {
                        let len = c.varint()? as usize;
                        c.take(len)?.to_vec()
                    } else {
                        c.rest().to_vec()
                    };
                    Some((stream_id, offset, data))
                })();
                match parsed {
                    Some((stream_id, offset, data)) => {
                        out.push_str(&format!("STREAM stream={stream_id} offset={offset} len={} fin={fin}\n", data.len()));
                        frames.push(QuicFrame::Stream { stream_id, offset, fin, has_len, data });
                        pushed_this_frame = true;
                    }
                    None => desynced = true,
                }
            }
            0x10 => {
                if c.varint().is_some() {
                    out.push_str("MAX_DATA\n");
                } else {
                    desynced = true;
                }
            }
            0x11 => {
                (|| -> Option<()> {
                    c.varint()?;
                    c.varint()?;
                    Some(())
                })()
                .map_or_else(|| desynced = true, |_| out.push_str("MAX_STREAM_DATA\n"));
            }
            0x12 | 0x13 => {
                if c.varint().is_some() {
                    out.push_str("MAX_STREAMS\n");
                } else {
                    desynced = true;
                }
            }
            0x14 => {
                if c.varint().is_some() {
                    out.push_str("DATA_BLOCKED\n");
                } else {
                    desynced = true;
                }
            }
            0x15 => {
                (|| -> Option<()> {
                    c.varint()?;
                    c.varint()?;
                    Some(())
                })()
                .map_or_else(|| desynced = true, |_| out.push_str("STREAM_DATA_BLOCKED\n"));
            }
            0x16 | 0x17 => {
                if c.varint().is_some() {
                    out.push_str("STREAMS_BLOCKED\n");
                } else {
                    desynced = true;
                }
            }
            0x18 => {
                // NEW_CONNECTION_ID -- note the Connection ID Length field
                // is one raw byte, *not* a varint (RFC 9000 §19.15).
                (|| -> Option<()> {
                    c.varint()?; // sequence number
                    c.varint()?; // retire prior to
                    let id_len = c.byte()? as usize;
                    c.take(id_len)?;
                    c.take(16)?; // stateless reset token, fixed width
                    Some(())
                })()
                .map_or_else(|| desynced = true, |_| out.push_str("NEW_CONNECTION_ID\n"));
            }
            0x19 => {
                if c.varint().is_some() {
                    out.push_str("RETIRE_CONNECTION_ID\n");
                } else {
                    desynced = true;
                }
            }
            0x1a => {
                if c.take(8).is_some() {
                    out.push_str("PATH_CHALLENGE\n");
                } else {
                    desynced = true;
                }
            }
            0x1b => {
                if c.take(8).is_some() {
                    out.push_str("PATH_RESPONSE\n");
                } else {
                    desynced = true;
                }
            }
            0x1c | 0x1d => {
                // CONNECTION_CLOSE -- the transport variant (0x1c) has an
                // extra "triggering frame type" field the application
                // variant (0x1d) doesn't.
                (|| -> Option<()> {
                    let err = c.varint()?;
                    if frame_type == 0x1c {
                        c.varint()?;
                    }
                    let reason_len = c.varint()? as usize;
                    let reason = c.take(reason_len)?;
                    out.push_str(&format!(
                        "CONNECTION_CLOSE error={err:#x} reason={}\n",
                        preview_bytes(reason)
                    ));
                    Some(())
                })()
                .map_or_else(|| desynced = true, |_| {});
            }
            0x1e => out.push_str("HANDSHAKE_DONE\n"),
            0x30 | 0x31 => {
                // DATAGRAM (RFC 9221) -- connection-scoped, not tied to
                // any STREAM id, so a QUIC-level sibling of STREAM rather
                // than something WebTransport invented. `0x31` carries an
                // explicit Length (more frames can follow in the same
                // packet); `0x30` has none and always takes the rest of
                // the packet.
                let parsed = if frame_type == 0x31 {
                    (|| -> Option<Vec<u8>> {
                        let len = c.varint()? as usize;
                        Some(c.take(len)?.to_vec())
                    })()
                } else {
                    Some(c.rest().to_vec())
                };
                match parsed {
                    Some(data) => {
                        // HTTP/3 Datagrams (RFC 9297/9298, which
                        // WebTransport datagrams use) always prepend a
                        // Context ID varint identifying which flow/session
                        // within the connection a datagram belongs to --
                        // confirmed live 2026-11-03 against a real
                        // Electron WebTransport datagram: the frame's
                        // reported length was exactly one byte more than
                        // the actual UTF-8 text sent (len=30 for a
                        // 29-byte string), matching a single-byte Context
                        // ID varint (value 0, the only context this
                        // connection ever registers) ahead of the real
                        // payload -- not guessed from draft text alone.
                        // Unconditional, not gated on "does the rest look
                        // printable": this module is scoped to HTTP/3-only
                        // QUIC connections throughout (see module doc), so
                        // every real DATAGRAM frame it ever sees is an
                        // HTTP/3 Datagram and genuinely has this layer,
                        // whether or not its payload happens to be text.
                        let mut dc = Cur::new(&data);
                        let (context_id, payload) = match dc.varint() {
                            Some(id) => (Some(id), data[dc.pos..].to_vec()),
                            None => (None, data.clone()),
                        };
                        match context_id {
                            Some(id) => out.push_str(&format!("DATAGRAM len={} (context={id})\n{}\n", data.len(), preview_bytes(&payload))),
                            None => out.push_str(&format!("DATAGRAM len={}\n{}\n", data.len(), preview_bytes(&payload))),
                        }
                        frames.push(QuicFrame::Datagram { frame_type, context_id, payload });
                        pushed_this_frame = true;
                    }
                    None => desynced = true,
                }
            }
            other => {
                out.push_str(&format!(
                    "(unrecognized/greased frame type {other:#x} -- {} remaining byte(s) in this packet left unparsed)\n",
                    buf.len() - frame_start
                ));
                frames.push(QuicFrame::Other { raw: buf[frame_start..].to_vec() });
                break;
            }
        }
        if desynced {
            out.push_str(&format!(
                "(malformed/truncated frame -- {} remaining byte(s) in this packet left unparsed)\n",
                buf.len() - frame_start
            ));
            frames.push(QuicFrame::Other { raw: buf[frame_start..].to_vec() });
            break;
        }
        if !pushed_this_frame {
            frames.push(QuicFrame::Other { raw: buf[frame_start..c.pos].to_vec() });
        }
    }
    if padding_run > 0 {
        frames.push(QuicFrame::Other { raw: buf[padding_start..c.pos].to_vec() });
        out.push_str(&format!("PADDING x{padding_run}\n"));
    }
    frames
}

/// Fraction-printable heuristic + lossy preview, same role as
/// `http2.rs`'s own `preview_bytes`/`printable_ratio` — duplicated
/// rather than shared since that pair isn't `pub` from `http2.rs` and
/// this module's independence is deliberate (see module doc).
fn preview_bytes(data: &[u8]) -> String {
    if data.is_empty() {
        return String::new();
    }
    let text = String::from_utf8_lossy(data);
    let total = text.chars().count().max(1);
    let printable = text.chars().filter(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t')).count();
    if printable as f64 / total as f64 > 0.85 {
        text.into_owned()
    } else {
        format!("(binary, {} bytes)", data.len())
    }
}

/// One QUIC stream's reassembly state, for one direction — QUIC stream
/// data arrives as independently-offset fragments (possibly out of
/// order, possibly overlapping on retransmission) rather than already
/// in TCP-byte-stream order, so this tracks exactly how much of the
/// logical stream is contiguously known starting from offset 0, holding
/// anything that arrived ahead of that point until the gap closes.
#[derive(Default)]
struct StreamState {
    /// Contiguous bytes of this stream, from offset 0, with no gaps.
    reassembled: Vec<u8>,
    /// How many bytes of `reassembled` have already been walked as HTTP/3
    /// frames — avoids re-parsing the same bytes into duplicate frames
    /// on every new fragment.
    h3_parsed: usize,
    /// Fragments that arrived ahead of `reassembled.len()` — keyed by
    /// their own offset, drained into `reassembled` as soon as the gap
    /// before them closes (possibly cascading through several at once).
    out_of_order: BTreeMap<u64, Vec<u8>>,
    /// Set once a FIN-flagged fragment's data has been fully placed —
    /// informational only (shown once in the log), not currently used to
    /// change parsing behavior.
    fin_at: Option<u64>,
    /// Set the moment this stream is confirmed to be a WebTransport
    /// stream (see `try_detect_webtransport`) — once set, every later
    /// byte on this stream is raw WebTransport application data, never
    /// parsed as HTTP/3 framing again, matching Chromium's own
    /// `QuicSpdyStream::ConvertToWebTransportDataStream`'s one-way
    /// conversion (confirmed via disassembly — see module doc).
    webtransport_session: Option<u64>,
    /// Set the moment this stream's own `:protocol: webtransport` CONNECT
    /// HEADERS frame has been parsed (request side) or propagated across
    /// from the opposite direction (response side never carries that
    /// pseudo-header itself, same reasoning as `webtransport_session`'s
    /// own cross-direction propagation) — RFC 9297: once a stream
    /// becomes an established WebTransport CONNECT/capsule-protocol
    /// stream, *everything* after that HEADERS frame is a Capsule, using
    /// a completely separate type registry from ordinary HTTP/3 frame
    /// types (confirmed live 2026-11-05: a real Capsule Protocol
    /// `DatagramCapsule`'s type, `0x0`, collides with HTTP/3's own
    /// `DATA` frame type and was being misread as one before this field
    /// existed). One-way, like `webtransport_session`: a capsule stream
    /// never goes back to ordinary H3 framing.
    capsule_only: bool,
}

impl StreamState {
    fn ingest(&mut self, offset: u64, data: Vec<u8>, fin: bool) {
        let next = self.reassembled.len() as u64;
        if offset <= next {
            // Starts at-or-before the known frontier -- the part of
            // `data` from `next` onward is new; anything before that is
            // an overlapping retransmission of bytes already held,
            // trusted to match rather than diffed (real QUIC guarantees
            // retransmitted bytes at a given offset never change).
            let already_have = (next - offset) as usize;
            if already_have < data.len() {
                self.reassembled.extend_from_slice(&data[already_have..]);
            }
            // Adding new contiguous bytes may have closed the gap before
            // one or more out-of-order fragments -- drain every one that
            // now starts at (or before) the new frontier, cascading.
            loop {
                let Some((&front_offset, _)) = self.out_of_order.iter().next() else { break };
                let frontier = self.reassembled.len() as u64;
                if front_offset > frontier {
                    break;
                }
                let buffered = self.out_of_order.remove(&front_offset).expect("just peeked");
                let already_have = (frontier - front_offset) as usize;
                if already_have < buffered.len() {
                    self.reassembled.extend_from_slice(&buffered[already_have..]);
                }
            }
        } else {
            self.out_of_order.insert(offset, data);
        }
        if fin {
            self.fin_at = Some(offset);
        }
    }

    /// Checks whether `reassembled[h3_parsed..]` begins with a real
    /// WebTransport stream-type marker — `0x41` (`WEBTRANSPORT_BIDI`,
    /// read as an ordinary HTTP/3 frame-type varint on a bidi stream) or
    /// `0x54` (`WEBTRANSPORT_UNI`, read as the stream-type varint on a
    /// brand-new uni stream), both confirmed byte values (not guessed
    /// from draft text — see module doc), followed immediately by a
    /// session-id varint. Only ever worth calling once, at the very
    /// start of a stream (`h3_parsed == 0`) — the real marker can only
    /// ever be the first thing on a stream, never appear later.
    ///
    /// Consumes both varints and latches `webtransport_session`
    /// permanently on success. Leaves everything untouched and returns
    /// `None` either when the marker doesn't match (the caller's normal
    /// H3/unidirectional-stream handling applies instead) or when it
    /// matches but the session-id varint isn't fully buffered yet (safe
    /// to call again once more data arrives — re-reads the same,
    /// still-unconsumed bytes).
    fn try_detect_webtransport(&mut self, expected_stream_type: u64) -> Option<u64> {
        let tail = &self.reassembled[self.h3_parsed..];
        let mut c = Cur::new(tail);
        let stream_type = c.varint()?;
        if stream_type != expected_stream_type {
            return None;
        }
        let session_id = c.varint()?;
        self.h3_parsed += c.pos;
        self.webtransport_session = Some(session_id);
        Some(session_id)
    }

    /// Drains everything newly available on this stream into `out` —
    /// WebTransport-aware front end for `drain_h3_frames`. A confirmed
    /// (or just-detected, see `try_detect_webtransport`) WebTransport
    /// stream shows its raw application data instead of ever attempting
    /// HTTP/3 framing on it again; everything else keeps the exact
    /// behavior this had before WebTransport support existed (full H3
    /// framing for a client-initiated bidi stream, the generic
    /// "unidirectional, not parsed" note — deduplicated the same way —
    /// for anything else).
    fn drain(&mut self, is_bidi_client_initiated: bool, stream_id: u64, out: &mut String) {
        if self.webtransport_session.is_none() && self.h3_parsed == 0 {
            let expected = if is_bidi_client_initiated { 0x41 } else { 0x54 };
            if let Some(session_id) = self.try_detect_webtransport(expected) {
                out.push_str(&format!(
                    "WEBTRANSPORT {} stream, session={session_id}\n",
                    if is_bidi_client_initiated { "bidi" } else { "uni" }
                ));
            }
        }
        if let Some(session_id) = self.webtransport_session {
            let tail = &self.reassembled[self.h3_parsed..];
            if !tail.is_empty() {
                out.push_str(&format!("WEBTRANSPORT DATA session={session_id} len={}\n{}\n", tail.len(), preview_bytes(tail)));
            }
            self.h3_parsed = self.reassembled.len();
            return;
        }
        if is_bidi_client_initiated {
            self.drain_h3_frames(out);
        } else if !out.ends_with("not parsed)\n") {
            out.push_str(&format!(
                "(stream {stream_id} is unidirectional -- control/QPACK-instruction stream, not parsed)\n"
            ));
        }
    }

    /// Walks every complete HTTP/3 frame available in the
    /// not-yet-parsed tail of `reassembled`, appending a description of
    /// each to `out`. Stops at the first incomplete frame (not enough
    /// bytes yet for its declared length) rather than erroring — more
    /// will very likely arrive in a later packet.
    fn drain_h3_frames(&mut self, out: &mut String) {
        loop {
            // Checked every iteration, not just once: the HEADERS frame
            // that flips this flag (below) and the Capsules that follow
            // it can arrive in the very same chunk -- confirmed live
            // 2026-11-05, a single 138-byte STREAM fragment carrying both
            // the CONNECT request's HEADERS *and* its first Capsule.
            if self.capsule_only {
                self.drain_capsules(out);
                return;
            }
            let tail = &self.reassembled[self.h3_parsed..];
            let mut c = Cur::new(tail);
            let Some(frame_type) = c.varint() else { break };
            let Some(len) = c.varint() else { break };
            let Some(payload) = c.take(len as usize) else { break };
            match frame_type {
                0x0 => out.push_str(&format!("H3 DATA len={len}\n{}\n", preview_bytes(payload))),
                0x1 => {
                    out.push_str(&format!("H3 HEADERS len={len}\n"));
                    if append_decoded_qpack(payload, out) {
                        self.capsule_only = true;
                    }
                }
                0x4 => out.push_str(&format!("H3 SETTINGS len={len}\n")),
                0x3 => out.push_str("H3 CANCEL_PUSH\n"),
                0x5 => out.push_str("H3 PUSH_PROMISE\n"),
                0x7 => out.push_str("H3 GOAWAY\n"),
                0xd => out.push_str("H3 MAX_PUSH_ID\n"),
                other => out.push_str(&format!("H3 (frame type {other:#x}) len={len}\n")),
            }
            self.h3_parsed += c.pos;
        }
    }

    /// Walks every complete Capsule (RFC 9297) available in the
    /// not-yet-parsed tail of `reassembled` -- same Type+Length+Value
    /// shape as `drain_h3_frames` walks for ordinary HTTP/3 frames (so
    /// the same stops-at-first-incomplete-one reasoning applies), but a
    /// *separate* type registry: Capsule type `0x0` is a real
    /// `DatagramCapsule`, not HTTP/3's `DATA` frame, even though they
    /// share the same wire encoding -- confirmed live 2026-11-05 (see
    /// `StreamState::capsule_only`'s own doc for how this was found).
    fn drain_capsules(&mut self, out: &mut String) {
        loop {
            let tail = &self.reassembled[self.h3_parsed..];
            let mut c = Cur::new(tail);
            let Some(capsule_type) = c.varint() else { break };
            let Some(len) = c.varint() else { break };
            let Some(payload) = c.take(len as usize) else { break };
            match capsule_type_name(capsule_type) {
                Some(name) => out.push_str(&format!("CAPSULE {name} (type {capsule_type:#x}) len={len}\n{}\n", preview_bytes(payload))),
                None => out.push_str(&format!("CAPSULE (type {capsule_type:#x}) len={len}\n{}\n", preview_bytes(payload))),
            }
            self.h3_parsed += c.pos;
        }
    }
}

/// Labels a Capsule (RFC 9297) type, for the three values confirmed by
/// direct disassembly of `quiche::Capsule::capsule_type()`'s per-variant
/// dispatcher thunks in a real Electron binary (2026-11-05,
/// `electron.exe`). **Not** taken from draft/registry text — and this
/// took *two* disassembly passes to get right, worth remembering why:
/// the first pass assumed the `std::variant` alternatives' dispatcher
/// thunks were laid out in `std::variant`-declaration order in memory
/// (they happened to be adjacent for several in a row, which looked like
/// confirmation but wasn't) and read off the wrong constant for
/// `CloseWebTransportSessionCapsule` as a result. The *real* order came
/// from the visitor's actual function-pointer jump table
/// (`__fmatrix@...`, a `const` array of absolute VAs in `.rdata`, one
/// slot per `std::variant::index()`) — ground truth with no
/// mangled-name-encoding guesswork needed, since each slot's target
/// address could just be disassembled directly:
/// - `DatagramCapsule` (variant index 0) = `0x0` — collides with HTTP/3's
///   own `DATA` frame type, which is exactly why a stream needs to stop
///   using the HTTP/3 frame registry entirely once it's confirmed to be
///   a Capsule stream (see `StreamState::capsule_only`) rather than
///   trying to special-case individual colliding type numbers.
/// - `CloseWebTransportSessionCapsule` (index 3) = `0x2843` — real after
///   all; an earlier session's *reasoning* for this exact value (recalled
///   from draft prose, never checked against anything real) was wrong
///   even though the conclusion coincidentally wasn't, and a later
///   "correction" built on the first disassembly pass's flawed ordering
///   assumption made it wrong for one session in between.
/// - `DrainWebTransportSessionCapsule` (index 4) = `0x78ae` (never yet
///   observed in captured traffic — sessions end via `close()`, not
///   `drain()`, in every test so far).
fn capsule_type_name(frame_type: u64) -> Option<&'static str> {
    match frame_type {
        0x0 => Some("DATAGRAM"),
        0x2843 => Some("CLOSE_WEBTRANSPORT_SESSION"),
        0x78ae => Some("DRAIN_WEBTRANSPORT_SESSION"),
        _ => None,
    }
}

/// Runs `block` through QPACK's stateless decoder (static table +
/// literal representations only — see module doc) and appends either
/// the decoded `name: value` lines or a clear note that this block
/// needs dynamic-table state this module doesn't track.
/// Returns whether this header block is a `:protocol: webtransport`
/// extended-CONNECT request — the signal `drain_h3_frames` uses to mark
/// a stream as capsule-protocol-only from this HEADERS frame on (see
/// `StreamState::capsule_only`'s own doc).
fn append_decoded_qpack(block: &[u8], out: &mut String) -> bool {
    let mut cursor: &[u8] = block;
    // 64 KiB: generous enough for any real header block this tool is
    // ever likely to see; `qpack`'s own size accounting exists to catch
    // deliberately pathological input, not legitimate traffic.
    match qpack::decode_stateless(&mut cursor, 64 * 1024) {
        Ok(decoded) => {
            let mut is_webtransport_connect = false;
            for field in decoded.fields {
                if field.name == b":protocol" as &[u8] && field.value == b"webtransport" as &[u8] {
                    is_webtransport_connect = true;
                }
                out.push_str("  ");
                out.push_str(&String::from_utf8_lossy(&field.name));
                out.push_str(": ");
                out.push_str(&String::from_utf8_lossy(&field.value));
                out.push('\n');
            }
            is_webtransport_connect
        }
        Err(_) => {
            out.push_str(
                "  (QPACK dynamic-table reference -- this header block can't be decoded without \
                 tracking the QPACK encoder stream, which this module doesn't do yet)\n",
            );
            false
        }
    }
}

#[derive(Default)]
struct ConnState {
    /// Keyed by QUIC stream ID — separate per direction since a client
    /// writing to stream N and a server writing to the *same* stream N
    /// are two independent byte flows (QUIC's streams are bidirectional
    /// in name only for id%4==0; each side's bytes have their own offset
    /// space).
    client_streams: HashMap<u64, StreamState>,
    server_streams: HashMap<u64, StreamState>,
    /// Set once a real `HANDSHAKE_DONE` frame (RFC 9000 §19.20, sent
    /// server -> client only, exactly once, the moment the server has
    /// confirmed the handshake) has been seen on this connection — the
    /// authoritative signal that the ~10s handshake-timeout risk (see
    /// `ui.rs`'s Quic `?` hint) no longer applies here. Added
    /// specifically so the Intercept tab can tell a person "this is
    /// still handshake-phase, don't bother editing it" from "this is
    /// real application traffic now."
    handshake_done: bool,
}

/// Per-connection QUIC/HTTP-3 decode state, keyed the same way
/// `http2::Registry` keys its own connections.
#[derive(Default)]
pub struct Registry {
    conns: HashMap<(u32, u64), ConnState>,
}

impl Registry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feeds one decrypted QUIC packet payload (exactly what
    /// `quic_aead.rs`'s hooks capture) and returns a human-readable
    /// description — every QUIC frame found, plus HTTP/3-framed/
    /// QPACK-decoded content for any client-initiated bidirectional
    /// stream (`stream_id % 4 == 0`) data it carries. Unlike
    /// `http2::Registry::feed`, this never returns `None`/needs no
    /// classification step: every call is already known to be QUIC (the
    /// hook that produced it only ever fires on real QUIC packet
    /// payloads), so there's no plaintext-vs-binary ambiguity to resolve
    /// first.
    pub fn feed(&mut self, process_id: u32, connection_seq: u64, direction: shared::Direction, payload: &[u8]) -> String {
        let mut out = String::new();
        let parsed = walk_quic_frames(payload, &mut out);
        // Checked via the text log rather than a dedicated `QuicFrame`
        // variant — `HANDSHAKE_DONE` has no fields and nothing
        // structural to ever do with it beyond noticing it happened, so
        // a string check here is simpler than threading a new frame
        // kind through the whole walker for one flag. See
        // `ConnState::handshake_done`'s own doc comment for why this
        // matters at all.
        let handshake_done_seen = out.contains("HANDSHAKE_DONE");
        let stream_frames: Vec<_> = parsed
            .into_iter()
            .filter_map(|f| match f {
                QuicFrame::Stream { stream_id, offset, fin, data, .. } => Some((stream_id, offset, fin, data)),
                QuicFrame::Datagram { .. } | QuicFrame::Other { .. } => None,
            })
            .collect();
        if !handshake_done_seen && stream_frames.is_empty() {
            return out;
        }
        let state = self.conns.entry((process_id, connection_seq)).or_default();
        if handshake_done_seen {
            state.handshake_done = true;
        }
        for (stream_id, offset, fin, data) in stream_frames {
            let bidi_client_initiated = stream_id % 4 == 0;
            // The `0x41`/`0x54` WebTransport marker is only ever sent once,
            // by whichever side opened this stream -- the reply direction
            // of a bidi WebTransport stream never sees one (it's just raw
            // data from the first byte), so it would otherwise never learn
            // the stream is WebTransport and fall through to a failed H3
            // frame parse that silently produces nothing. Confirmed live
            // 2026-11-03: a WebTransport echo reply showed no decoded
            // content at all until this propagation was added. Each
            // direction's `StreamState` is independent (`client_streams`
            // vs `server_streams`), so carry the session id across once
            // either direction has confirmed it.
            let known_session = match direction {
                shared::Direction::ClientToServer => state.server_streams.get(&stream_id).and_then(|s| s.webtransport_session),
                shared::Direction::ServerToClient => state.client_streams.get(&stream_id).and_then(|s| s.webtransport_session),
            };
            // Same cross-direction propagation reasoning as
            // `webtransport_session` just above, for the CONNECT stream
            // itself rather than a data stream: the response HEADERS
            // never carries `:protocol: webtransport` (that's a
            // request-only pseudo-header), so the response direction
            // would otherwise never learn its own stream just became
            // Capsule-only.
            let known_capsule_only = match direction {
                shared::Direction::ClientToServer => state.server_streams.get(&stream_id).is_some_and(|s| s.capsule_only),
                shared::Direction::ServerToClient => state.client_streams.get(&stream_id).is_some_and(|s| s.capsule_only),
            };
            let per_stream = match direction {
                shared::Direction::ClientToServer => state.client_streams.entry(stream_id).or_default(),
                shared::Direction::ServerToClient => state.server_streams.entry(stream_id).or_default(),
            };
            if per_stream.webtransport_session.is_none() {
                per_stream.webtransport_session = known_session;
            }
            per_stream.capsule_only |= known_capsule_only;
            per_stream.ingest(offset, data, fin);
            per_stream.drain(bidi_client_initiated, stream_id, &mut out);
        }
        out
    }

    /// Drops all state for one connection — same cleanup contract as
    /// `http2::Registry::forget`.
    pub fn forget(&mut self, process_id: u32, connection_seq: u64) {
        self.conns.remove(&(process_id, connection_seq));
    }

    /// Drops all state for every connection belonging to one process —
    /// same reasoning as `http2::Registry::forget_process`.
    pub fn forget_process(&mut self, process_id: u32) {
        self.conns.retain(|key, _| key.0 != process_id);
    }

    /// Whether this connection's QUIC handshake has been confirmed done
    /// (a real `HANDSHAKE_DONE` frame has been observed) — `false` for a
    /// connection with no state yet (nothing fed at all) as well as one
    /// genuinely still mid-handshake, since both cases carry the same
    /// "don't assume this is safe past the ~10s handshake timeout" risk.
    /// Drives the Intercept tab's heads-up next to Forward/Drop, not a
    /// hard restriction on anything.
    pub fn handshake_confirmed(&self, process_id: u32, connection_seq: u64) -> bool {
        self.conns.get(&(process_id, connection_seq)).is_some_and(|c| c.handshake_done)
    }

    /// Structural, editable preview of a held chunk — the QUIC/HTTP-3
    /// counterpart to `http2::Registry::preview`. Always succeeds (every
    /// call is already known to be a real QUIC packet payload — see
    /// `feed`'s own doc comment on why there's no plaintext-vs-binary
    /// classification step here the way `http2`'s has); the only real
    /// decision is, per `STREAM` frame found, whether its data starts at
    /// a *known-clean* HTTP/3 frame boundary (safe to decode
    /// structurally) or not (shown as a raw byte blob instead) — see
    /// `stream_boundary_is_clean`.
    ///
    /// Never mutates `self` — reads the real per-stream reassembly state
    /// only to decide *how* to show this chunk, the same non-mutating
    /// relationship `http2::Registry::preview` has with its own
    /// connection state.
    pub fn preview(&self, process_id: u32, connection_seq: u64, direction: shared::Direction, bytes: &[u8]) -> Vec<EditableQuicFrame> {
        let mut discard = String::new();
        walk_quic_frames(bytes, &mut discard)
            .into_iter()
            .map(|frame| match frame {
                QuicFrame::Other { raw } => EditableQuicFrame::Other { raw },
                QuicFrame::Datagram { frame_type, context_id, payload } => EditableQuicFrame::Datagram { frame_type, context_id, payload },
                QuicFrame::Stream { stream_id, offset, fin, has_len, data } => {
                    // Checked before the HTTP/3 attempt below, and
                    // independent of the bidi-only restriction that one
                    // has -- a WebTransport stream can be unidirectional
                    // too (see module doc), and once converted its bytes
                    // are never HTTP/3 framing again regardless of
                    // direction. Safe to rely on here: `feed` already ran
                    // on these exact same bytes to build the Connections
                    // tab log (interception holds a chunk for *editing*,
                    // it doesn't delay that), so the real per-stream state
                    // this reads is already current.
                    if let Some(session_id) = self.known_webtransport_session(process_id, connection_seq, direction, stream_id) {
                        // The marker (stream-type + session-id varints) is
                        // only ever the leading bytes of the chunk that
                        // opens the stream -- re-parsed from this chunk's
                        // own bytes (not reusing `feed`'s `h3_parsed`,
                        // which tracks the whole reassembled stream, not
                        // this one fragment) since that's all `reencode`
                        // needs to leave it untouched while still letting
                        // the rest be edited freely.
                        let marker_len = if offset == 0 { webtransport_marker_len(&data) } else { 0 };
                        let mut data = data;
                        let payload = data.split_off(marker_len);
                        EditableQuicFrame::WebTransport { stream_id, offset, fin, has_len, session_id, marker: data, payload }
                    } else if stream_id % 4 == 0 && self.stream_boundary_is_clean(process_id, connection_seq, direction, stream_id, offset) {
                        // RFC 9114 never uses server-initiated
                        // bidirectional streams, so only
                        // `stream_id % 4 == 0` is ever worth attempting
                        // structurally — same restriction `feed`'s own
                        // HTTP/3 decoding applies.
                        let already_capsule_only = self.known_capsule_only(process_id, connection_seq, direction, stream_id);
                        EditableQuicFrame::Http3 { stream_id, offset, fin, has_len, frames: collect_editable_h3_frames(&data, already_capsule_only) }
                    } else {
                        EditableQuicFrame::StreamRaw { stream_id, offset, fin, has_len, data }
                    }
                }
            })
            .collect()
    }

    /// Read-only lookup of whatever `feed` already determined about this
    /// stream — `Some` the moment either the marker was seen or an
    /// earlier call propagated it across from the opposite direction
    /// (see `feed`'s own doc comment on why that propagation exists).
    fn known_webtransport_session(&self, process_id: u32, connection_seq: u64, direction: shared::Direction, stream_id: u64) -> Option<u64> {
        let conn = self.conns.get(&(process_id, connection_seq))?;
        let per_stream = match direction {
            shared::Direction::ClientToServer => conn.client_streams.get(&stream_id),
            shared::Direction::ServerToClient => conn.server_streams.get(&stream_id),
        };
        per_stream?.webtransport_session
    }

    /// Read-only lookup mirroring `known_webtransport_session`, for
    /// `StreamState::capsule_only` instead.
    fn known_capsule_only(&self, process_id: u32, connection_seq: u64, direction: shared::Direction, stream_id: u64) -> bool {
        let Some(conn) = self.conns.get(&(process_id, connection_seq)) else { return false };
        let per_stream = match direction {
            shared::Direction::ClientToServer => conn.client_streams.get(&stream_id),
            shared::Direction::ServerToClient => conn.server_streams.get(&stream_id),
        };
        per_stream.is_some_and(|s| s.capsule_only)
    }

    /// Whether a `STREAM` fragment at `offset` can be decoded as HTTP/3
    /// frames *in isolation*, using only its own bytes — true exactly
    /// when the real stream's reassembly is caught up to precisely this
    /// point with nothing pending: `offset` continues right where the
    /// real contiguous data ends (no gap, nothing from a fragment held
    /// for *this* chunk missing), *and* every byte reassembled so far
    /// has already been fully consumed into complete HTTP/3 frames (no
    /// leftover partial-frame tail from an earlier fragment that this
    /// one's bytes would need to be prepended to). Either condition
    /// failing means this fragment's own bytes alone don't determine
    /// where an HTTP/3 frame boundary actually falls — same
    /// chunk-scoped-only philosophy `http2::Registry::preview`'s own
    /// `carry_over_len` check uses, just phrased for QUIC's explicit
    /// offsets instead of TCP's implicit byte-stream order.
    fn stream_boundary_is_clean(&self, process_id: u32, connection_seq: u64, direction: shared::Direction, stream_id: u64, offset: u64) -> bool {
        let Some(conn) = self.conns.get(&(process_id, connection_seq)) else {
            return offset == 0;
        };
        let per_stream = match direction {
            shared::Direction::ClientToServer => conn.client_streams.get(&stream_id),
            shared::Direction::ServerToClient => conn.server_streams.get(&stream_id),
        };
        match per_stream {
            Some(s) => offset == s.reassembled.len() as u64 && s.h3_parsed == s.reassembled.len(),
            None => offset == 0,
        }
    }
}

/// One QUIC frame, decoded structurally for the Intercept tab's editable
/// preview — a different consumer than `walk_quic_frames` (which builds
/// a human-readable *text* log for the read-only Connections tab),
/// mirroring `http2.rs`'s own `EditableFrame`/`describe_frame` split.
/// Reconstructed back into real wire bytes by `reencode_quic_frames`.
pub enum EditableQuicFrame {
    /// A `STREAM` frame whose data starts at a known-clean HTTP/3 frame
    /// boundary (see `Registry::stream_boundary_is_clean`) — decoded
    /// into zero or more HTTP/3 frames.
    Http3 { stream_id: u64, offset: u64, fin: bool, has_len: bool, frames: Vec<EditableH3Frame> },
    /// A `STREAM` frame that doesn't qualify for the above (mid-stream
    /// gap relative to this chunk, or the real stream has leftover
    /// partial-frame bytes this fragment would need to be prepended to)
    /// — shown/edited as its own raw byte blob instead, same fallback
    /// role `http2::EditableFrame::Other`'s "(HEADERS split across
    /// CONTINUATION...)" case plays.
    StreamRaw { stream_id: u64, offset: u64, fin: bool, has_len: bool, data: Vec<u8> },
    /// A `STREAM` frame on a stream `Registry::feed` has already
    /// confirmed (or this very chunk, at offset 0, just confirmed) to be
    /// WebTransport (see module doc and `StreamState::webtransport_session`)
    /// — never HTTP/3 framing, regardless of `stream_boundary_is_clean`.
    /// `marker` holds the `0x41`/`0x54` stream-type varint plus the
    /// session-id varint verbatim, non-empty only on the chunk at offset
    /// 0 that actually opens the stream — never editable, since changing
    /// it would desync the stream-type signaling the peer already parsed
    /// off the wire. `payload` is the real application data, freely
    /// editable like `EditableH3Frame::Data`.
    WebTransport { stream_id: u64, offset: u64, fin: bool, has_len: bool, session_id: u64, marker: Vec<u8>, payload: Vec<u8> },
    /// A `DATAGRAM` frame (RFC 9221) — see `QuicFrame::Datagram`'s own
    /// doc for why `frame_type` is kept and why `context_id` is
    /// `Option`. `context_id`, when present, is never shown as editable
    /// text (same reasoning as `WebTransport`'s `marker`: it identifies
    /// which flow/session the datagram belongs to, and changing it would
    /// desync that) — only `payload` is.
    Datagram { frame_type: u64, context_id: Option<u64>, payload: Vec<u8> },
    /// Every other QUIC frame type (PADDING, ACK, CRYPTO, etc., and a
    /// coalesced padding run) — never structurally editable, forwarded
    /// byte-for-byte unchanged on reencode.
    Other { raw: Vec<u8> },
}

/// Stateless replay of `StreamState::try_detect_webtransport`'s varint
/// parsing, used only to split an offset-0 WebTransport chunk's
/// already-confirmed marker from its payload for `Registry::preview` —
/// never re-validates the stream-type value (the caller already knows
/// this stream is WebTransport via the real connection state), just
/// measures how many leading bytes the two varints occupy. Returns 0
/// (no marker, everything is payload) if `data` doesn't even hold two
/// complete varints — defensive only, shouldn't happen for a real
/// stream-opening chunk.
fn webtransport_marker_len(data: &[u8]) -> usize {
    let mut c = Cur::new(data);
    if c.varint().is_none() || c.varint().is_none() {
        return 0;
    }
    c.pos
}

/// One HTTP/3 frame within a `STREAM` frame's reassembled data,
/// structurally editable where it's safe to be.
pub enum EditableH3Frame {
    /// QPACK-decoded successfully (static table + literal/Huffman
    /// values only — see module doc) — editable name/value pairs.
    Headers { fields: Vec<(String, String)> },
    /// QPACK decode failed — most likely a dynamic-table reference this
    /// module doesn't track, possibly genuinely malformed — shown
    /// read-only, forwarded as the original encoded bytes unchanged
    /// since there's nothing meaningful to rebuild from a block that
    /// couldn't be parsed in the first place (same reasoning
    /// `http2::EditableFrame::HeadersDecodeFailed` already uses).
    HeadersUndecodable { raw: Vec<u8> },
    /// Raw body bytes — editable directly, same as
    /// `http2::EditableFrame::Data`.
    Data { payload: Vec<u8> },
    /// Every other real HTTP/3 frame type (SETTINGS, GOAWAY, an
    /// HTTP/3-level GREASE frame, an unrecognized type) — not editable,
    /// forwarded byte-for-byte unchanged.
    Other { frame_type: u64, raw: Vec<u8> },
    /// Bytes at the tail of this `STREAM` fragment that don't yet form
    /// one complete HTTP/3 frame — expected to be common (an HTTP/3
    /// frame frequently spans more than one QUIC packet/STREAM
    /// fragment), not an error. Forwarded byte-for-byte unchanged.
    IncompleteTail { raw: Vec<u8> },
}

/// Walks one `STREAM` fragment's own bytes (already confirmed to start
/// at a clean HTTP/3 frame boundary by the caller — see
/// `Registry::stream_boundary_is_clean`) into zero or more complete
/// HTTP/3 frames, stopping at the first incomplete one rather than
/// erroring (more of it will very likely arrive in a later fragment).
/// `already_capsule_only`: whether `Registry::feed` already determined
/// (from an earlier chunk) that this stream is Capsule-only before this
/// call even starts — see `StreamState::capsule_only`'s doc. Also
/// re-checks *within* this same call, same reasoning as
/// `StreamState::drain_h3_frames`: a `:protocol: webtransport` HEADERS
/// frame and the Capsules that follow it can arrive in one chunk.
/// Capsule bytes are never structurally decoded (no known Value-field
/// layout to safely edit, for any type) — shown via the same
/// `EditableH3Frame::Other` bucket genuinely-unrecognized HTTP/3 frame
/// types already use (raw/hex-editable, forwarded unchanged if
/// untouched), just reached through a different registry so a Capsule
/// type that happens to collide with an HTTP/3 frame type number (`0x0`
/// is a real `DatagramCapsule`, not `DATA` -- confirmed live 2026-11-05)
/// is never misread as that frame type's own structural format.
fn collect_editable_h3_frames(buf: &[u8], already_capsule_only: bool) -> Vec<EditableH3Frame> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    let mut capsule_only = already_capsule_only;
    while pos < buf.len() {
        let mut c = Cur::new(&buf[pos..]);
        let header = (|| -> Option<(u64, u64, usize)> {
            let frame_type = c.varint()?;
            let len = c.varint()?;
            Some((frame_type, len, c.pos))
        })();
        let Some((frame_type, len, header_len)) = header else {
            out.push(EditableH3Frame::IncompleteTail { raw: buf[pos..].to_vec() });
            break;
        };
        let len = len as usize;
        if buf.len() - pos - header_len < len {
            out.push(EditableH3Frame::IncompleteTail { raw: buf[pos..].to_vec() });
            break;
        }
        let payload = &buf[pos + header_len..pos + header_len + len];
        if capsule_only {
            out.push(EditableH3Frame::Other { frame_type, raw: payload.to_vec() });
        } else {
            match frame_type {
                0x0 => out.push(EditableH3Frame::Data { payload: payload.to_vec() }),
                0x1 => {
                    let mut cursor: &[u8] = payload;
                    match qpack::decode_stateless(&mut cursor, 64 * 1024) {
                        Ok(decoded) => {
                            let fields: Vec<(String, String)> = decoded
                                .fields
                                .into_iter()
                                .map(|f| (String::from_utf8_lossy(&f.name).into_owned(), String::from_utf8_lossy(&f.value).into_owned()))
                                .collect();
                            if fields.iter().any(|(name, value)| name == ":protocol" && value == "webtransport") {
                                capsule_only = true;
                            }
                            out.push(EditableH3Frame::Headers { fields });
                        }
                        Err(_) => out.push(EditableH3Frame::HeadersUndecodable { raw: payload.to_vec() }),
                    }
                }
                other => out.push(EditableH3Frame::Other { frame_type: other, raw: payload.to_vec() }),
            }
        }
        pos += header_len + len;
    }
    out
}

/// Writes one QUIC variable-length integer (RFC 9000 §16) — the inverse
/// of `read_varint`, always choosing the shortest encoding that fits
/// `v` (required by spec: a longer-than-necessary encoding is invalid).
fn write_varint(out: &mut Vec<u8>, v: u64) {
    if v < 64 {
        out.push(v as u8);
    } else if v < 16384 {
        out.extend_from_slice(&((v as u16) | 0x4000).to_be_bytes());
    } else if v < 1_073_741_824 {
        out.extend_from_slice(&((v as u32) | 0x8000_0000).to_be_bytes());
    } else {
        out.extend_from_slice(&(v | 0xC000_0000_0000_0000).to_be_bytes());
    }
}

fn encode_h3_frame(frame: &EditableH3Frame, out: &mut Vec<u8>) {
    match frame {
        EditableH3Frame::Data { payload } => {
            write_varint(out, 0x0);
            write_varint(out, payload.len() as u64);
            out.extend_from_slice(payload);
        }
        EditableH3Frame::Headers { fields } => {
            let mut block = Vec::new();
            let qpack_fields: Vec<qpack::HeaderField> =
                fields.iter().map(|(name, value)| qpack::HeaderField::new(name.clone(), value.clone())).collect();
            // Only fails on a pathologically huge field set (see
            // `qpack::EncoderError`) -- nothing in this editor can
            // produce that from a person typing into a text box, and
            // there's no sensible partial-failure behavior to fall back
            // to, so an error here is silently treated as "nothing
            // encoded" rather than panicking or corrupting the rest of
            // the packet.
            let _ = qpack::encode_stateless(&mut block, qpack_fields);
            write_varint(out, 0x1);
            write_varint(out, block.len() as u64);
            out.extend_from_slice(&block);
        }
        EditableH3Frame::HeadersUndecodable { raw } => {
            write_varint(out, 0x1);
            write_varint(out, raw.len() as u64);
            out.extend_from_slice(raw);
        }
        EditableH3Frame::Other { frame_type, raw } => {
            write_varint(out, *frame_type);
            write_varint(out, raw.len() as u64);
            out.extend_from_slice(raw);
        }
        EditableH3Frame::IncompleteTail { raw } => out.extend_from_slice(raw),
    }
}

fn write_stream_frame(out: &mut Vec<u8>, stream_id: u64, offset: u64, fin: bool, has_len: bool, data: &[u8]) {
    // OFF: omitted whenever `offset == 0`, rather than always set.
    // Confirmed live 2026-11-16 that unconditionally setting OFF (and so
    // encoding a redundant explicit `offset=0` varint) grows the frame
    // by one byte versus the common real-world case (the original
    // omitted it) -- harmless for the Chromium QUIC path
    // (`quic_aead.rs`'s decrypt buffer has independent, generous
    // headroom), but for `rustls_quic.rs`'s in-place `decrypt_in_place`
    // anchor there is no headroom at all: the packet's own ciphertext
    // length is fixed before decryption, so a same-length *content* edit
    // still silently grew the re-encoded frame by one byte, truncating
    // whatever came after it in the packet (padding, or a coalesced
    // frame) and corrupting the connection. Preferring the compact
    // encoding whenever legitimately possible (offset is really 0)
    // removes the spurious growth for the overwhelmingly common case.
    //
    // LEN: the sibling fix, done later (2026-11-29) once a second
    // zero-headroom QUIC encrypt anchor (`quic_go.rs`'s `Seal`) hit the
    // exact same class of problem for the OTHER bit this function
    // controls. `has_len` preserves whatever the ORIGINAL frame decoded
    // to (`QuicFrame::Stream`'s own `has_len`, threaded all the way
    // through `EditableQuicFrame`/`EditableQuicFrameBuffer`) rather than
    // always forcing an explicit Length field — omitting it is always
    // structurally valid regardless of whether the edit changed the
    // data's length, because a STREAM frame with no Length field
    // consumes "the rest of the packet" by definition, and this project
    // never reorders or inserts frames: whichever frame was positionally
    // last in the original packet is still positionally last after any
    // content edit. Confirmed live 2026-11-29: an original
    // implicit-length frame previously grew by exactly one byte (the
    // newly-forced Length varint) on ANY reencode, even an edit that
    // didn't change the content's length at all, spuriously tripping
    // `quic_request_growth_blocked`/`quic_decrypt_growth_exceeds_slack`
    // for same-length edits on a hook with zero growth headroom.
    let has_offset = offset != 0;
    let frame_type = 0x08 | if has_offset { 0x04 } else { 0 } | if has_len { 0x02 } else { 0 } | if fin { 0x01 } else { 0 };
    write_varint(out, frame_type);
    write_varint(out, stream_id);
    if has_offset {
        write_varint(out, offset);
    }
    if has_len {
        write_varint(out, data.len() as u64);
    }
    out.extend_from_slice(data);
}

/// Reconstructs real QUIC packet-payload bytes from a (possibly
/// human-edited) `Vec<EditableQuicFrame>` — the Intercept tab's Forward
/// handler calls this on whatever it's holding, edited or not, to
/// produce the bytes actually sent back to hookcore's blocked hook call.
/// Mirrors `http2::reencode_frames`'s role exactly, but notably
/// *simpler* in one real way: QPACK's stateless encoding (the only mode
/// this module ever produces) references no dynamic-table state at all,
/// so unlike HPACK there's no `known`-decoder-state parameter needed
/// here to safely re-reference anything.
pub fn reencode_quic_frames(frames: &[EditableQuicFrame]) -> Vec<u8> {
    let mut out = Vec::new();
    for frame in frames {
        match frame {
            EditableQuicFrame::Http3 { stream_id, offset, fin, has_len, frames: h3_frames } => {
                let mut stream_data = Vec::new();
                for h3 in h3_frames {
                    encode_h3_frame(h3, &mut stream_data);
                }
                write_stream_frame(&mut out, *stream_id, *offset, *fin, *has_len, &stream_data);
            }
            EditableQuicFrame::StreamRaw { stream_id, offset, fin, has_len, data } => {
                write_stream_frame(&mut out, *stream_id, *offset, *fin, *has_len, data);
            }
            EditableQuicFrame::WebTransport { stream_id, offset, fin, has_len, marker, payload, .. } => {
                let mut stream_data = marker.clone();
                stream_data.extend_from_slice(payload);
                write_stream_frame(&mut out, *stream_id, *offset, *fin, *has_len, &stream_data);
            }
            EditableQuicFrame::Datagram { frame_type, context_id, payload } => {
                let mut body = Vec::new();
                if let Some(id) = context_id {
                    write_varint(&mut body, *id);
                }
                body.extend_from_slice(payload);
                write_varint(&mut out, *frame_type);
                if *frame_type == 0x31 {
                    write_varint(&mut out, body.len() as u64);
                }
                out.extend_from_slice(&body);
            }
            EditableQuicFrame::Other { raw } => out.extend_from_slice(raw),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use qpack::HeaderField;

    fn varint(v: u64) -> Vec<u8> {
        let mut buf = Vec::new();
        write_varint(&mut buf, v);
        buf
    }

    fn h3_frame(frame_type: u64, payload: &[u8]) -> Vec<u8> {
        let mut out = varint(frame_type);
        out.extend(varint(payload.len() as u64));
        out.extend_from_slice(payload);
        out
    }

    fn stream_frame(stream_id: u64, offset: u64, data: &[u8], fin: bool) -> Vec<u8> {
        // Delegates to the real `write_stream_frame` rather than
        // hand-rolling its own encoding -- keeps this test fixture
        // helper from drifting out of sync with production's own
        // OFF-bit-omitted-when-zero compaction (see that function's own
        // doc comment for why it matters: a hand-rolled "always
        // explicit OFF" helper here previously disagreed byte-for-byte
        // with real reencoded output for every offset=0 case, breaking
        // round-trip assertions that have nothing to do with the
        // feature actually being tested).
        let mut out = Vec::new();
        write_stream_frame(&mut out, stream_id, offset, fin, true, data);
        out
    }

    /// Same as `stream_frame`, but with the original frame explicitly
    /// NOT carrying a Length field (implicit "rest of packet" encoding)
    /// -- for the one test that specifically covers this case, see
    /// `write_stream_frame`'s own doc comment for why it matters.
    fn stream_frame_implicit_len(stream_id: u64, offset: u64, data: &[u8], fin: bool) -> Vec<u8> {
        let mut out = Vec::new();
        write_stream_frame(&mut out, stream_id, offset, fin, false, data);
        out
    }

    #[test]
    fn varint_round_trips_all_four_lengths() {
        for v in [0u64, 37, 15293, 2_097_151, 494_878_333, 1u64 << 40] {
            let encoded = varint(v);
            let (decoded, consumed) = read_varint(&encoded).expect("should decode");
            assert_eq!(decoded, v, "value mismatch for {v}");
            assert_eq!(consumed, encoded.len(), "consumed-length mismatch for {v}");
        }
    }

    /// Core happy path: one packet carrying a single STREAM frame on a
    /// client-initiated bidirectional stream, whose payload is one real
    /// HTTP/3 HEADERS frame (QPACK-encoded via the same crate's own
    /// stateless encoder, so this exercises the exact wire format a real
    /// peer would produce) plus one DATA frame.
    #[test]
    fn decodes_a_real_http3_request_on_a_bidi_stream() {
        let mut registry = Registry::new();

        let mut headers_block = Vec::new();
        qpack::encode_stateless(
            &mut headers_block,
            vec![
                HeaderField::new(":method", "GET"),
                HeaderField::new(":path", "/"),
                HeaderField::new(":authority", "example.com"),
            ],
        )
        .expect("encode");

        let mut stream_payload = h3_frame(0x1, &headers_block); // HEADERS
        stream_payload.extend(h3_frame(0x0, b"hello world")); // DATA

        let packet = stream_frame(0, 0, &stream_payload, false);

        let out = registry.feed(1, 1, shared::Direction::ClientToServer, &packet);
        assert!(out.contains("STREAM stream=0"), "got: {out}");
        assert!(out.contains(":method: GET"), "got: {out}");
        assert!(out.contains(":path: /"), "got: {out}");
        assert!(out.contains(":authority: example.com"), "got: {out}");
        assert!(out.contains("hello world"), "got: {out}");
    }

    /// The real reason this module tracks offsets instead of just
    /// concatenating fragments in arrival order: QUIC explicitly permits
    /// (and this project's own live QUIC traffic has shown) reordering.
    /// Feeds the *second* half of a stream before the first and confirms
    /// the HTTP/3 content only decodes correctly once the gap closes.
    #[test]
    fn reassembles_out_of_order_stream_fragments_by_offset() {
        let mut registry = Registry::new();
        let mut headers_block = Vec::new();
        qpack::encode_stateless(&mut headers_block, vec![HeaderField::new(":method", "GET")]).expect("encode");
        let full_payload = h3_frame(0x1, &headers_block);

        let split = full_payload.len() / 2;
        let (first_half, second_half) = full_payload.split_at(split);

        let second_packet = stream_frame(0, split as u64, second_half, false);
        let out = registry.feed(1, 1, shared::Direction::ClientToServer, &second_packet);
        assert!(!out.contains(":method"), "shouldn't decode anything before the gap closes: {out}");

        let first_packet = stream_frame(0, 0, first_half, false);
        let out = registry.feed(1, 1, shared::Direction::ClientToServer, &first_packet);
        assert!(out.contains(":method: GET"), "should decode once reassembled: {out}");
    }

    /// `qpack::decode_stateless` is expected to fail (not panic, not
    /// silently show wrong data) on anything referencing the dynamic
    /// table — this module has no way to track that state (see module
    /// doc) and must say so plainly rather than guess.
    #[test]
    fn dynamic_table_reference_degrades_with_a_clear_note_instead_of_garbage() {
        let mut out = String::new();
        // Indexed, Dynamic(0) representation: prefix byte 0b1000_0000 |
        // index bits -- top bit set (Indexed), next bit 0 (dynamic, not
        // static). A real encoder would never produce this against an
        // empty table, but this module must survive it regardless of
        // whether it ever legitimately occurs.
        let block = vec![0x00, 0x00, 0x80];
        append_decoded_qpack(&block, &mut out);
        assert!(out.contains("dynamic-table"), "got: {out}");
    }

    /// A genuinely unrecognized ("greased") QUIC frame type must stop
    /// parsing *this packet* cleanly rather than treating garbage bytes
    /// as a frame type and misparsing everything after it.
    #[test]
    fn unknown_frame_type_stops_parsing_without_misreading_what_follows() {
        let mut out = String::new();
        // PING (0x01) followed by a frame type from QUIC's reserved
        // grease range (31*1+27 = 58 = 0x3a), followed by bytes that
        // would misparse as a STREAM frame if the walker kept going.
        let packet = [0x01, 0x3a, 0x08, 0x00, 0x00, 0x01, b'x'];
        let frames = walk_quic_frames(&packet, &mut out);
        assert!(out.contains("PING"), "got: {out}");
        assert!(out.contains("unrecognized/greased"), "got: {out}");
        assert!(
            !frames.iter().any(|f| matches!(f, QuicFrame::Stream { .. })),
            "must not have misparsed the trailing bytes as a STREAM frame"
        );
    }

    /// Core structural-editing happy path: a single `STREAM` fragment
    /// starting at offset 0 (a brand-new stream, always a clean
    /// boundary) with one real HEADERS frame inside — confirms `preview`
    /// decodes it structurally rather than falling back to `StreamRaw`.
    #[test]
    fn preview_decodes_a_clean_first_fragment_structurally() {
        let registry = Registry::new();
        let mut headers_block = Vec::new();
        qpack::encode_stateless(&mut headers_block, vec![HeaderField::new(":method", "GET")]).expect("encode");
        let packet = stream_frame(0, 0, &h3_frame(0x1, &headers_block), true);

        let frames = registry.preview(1, 1, shared::Direction::ClientToServer, &packet);
        assert_eq!(frames.len(), 1);
        match &frames[0] {
            EditableQuicFrame::Http3 { stream_id, fin, frames: h3, .. } => {
                assert_eq!(*stream_id, 0);
                assert!(*fin);
                assert_eq!(h3.len(), 1);
                assert!(matches!(&h3[0], EditableH3Frame::Headers { fields } if fields == &[(":method".to_string(), "GET".to_string())]));
            }
            EditableQuicFrame::StreamRaw { .. } => panic!("expected Http3, got StreamRaw -- boundary check must have wrongly rejected offset 0"),
            EditableQuicFrame::WebTransport { .. } => panic!("expected Http3, got WebTransport"),
            EditableQuicFrame::Datagram { .. } => panic!("expected Http3, got Datagram"),
            EditableQuicFrame::Other { .. } => panic!("expected Http3, got Other"),
        }
    }

    /// Investigates a real live observation (2026-11-02): a genuine
    /// Cloudflare response's `H3 DATA` consistently showed up as *two*
    /// boxes in the Intercept tab, the second one empty, for a
    /// Brotli-compressed (`content-encoding: br`) body. Brotli output is
    /// high-entropy binary — including likely runs of `0x00` bytes,
    /// which is exactly the byte value HTTP/3's own DATA frame type
    /// (`0x0`) and a zero-length declaration would both encode as, so a
    /// parser with any off-by-one in how it bounds one frame's payload
    /// could plausibly misread a couple of trailing content bytes as a
    /// second, spurious, empty frame. This generates many different
    /// high-entropy (including runs of `0x00`) bodies at realistic sizes
    /// and confirms `collect_editable_h3_frames` always extracts
    /// *exactly* the two real frames with the *exact* original body
    /// bytes, never conjuring an extra one — i.e. rules out a parsing
    /// bug as the explanation before touching anything, per instruction
    /// not to "fix" this without being sure there's a real bug.
    #[test]
    fn high_entropy_body_with_embedded_zero_bytes_never_produces_a_spurious_extra_frame() {
        // Deterministic xorshift -- no external RNG dependency, just
        // needs to be unpredictable enough to realistically exercise
        // every byte value, including runs of 0x00.
        fn xorshift(state: &mut u64) -> u64 {
            *state ^= *state << 13;
            *state ^= *state >> 7;
            *state ^= *state << 17;
            *state
        }

        for (seed, body_len) in [(1u64, 289usize), (2, 913), (3, 1), (4, 0), (5, 4096), (6, 288), (7, 290)] {
            let mut state = seed.wrapping_mul(0x9E3779B97F4A7C15).max(1);
            let mut body = Vec::with_capacity(body_len);
            while body.len() < body_len {
                let r = xorshift(&mut state);
                for b in r.to_le_bytes() {
                    // Deliberately bias toward 0x00 (~1-in-8) beyond
                    // what pure randomness would give, since that's
                    // specifically the byte value under suspicion.
                    body.push(if r.trailing_zeros() >= 61 { 0 } else { b });
                    if body.len() == body_len {
                        break;
                    }
                }
            }

            let mut headers_block = Vec::new();
            qpack::encode_stateless(&mut headers_block, vec![HeaderField::new(":status", "200")]).expect("encode");
            let mut stream_payload = h3_frame(0x1, &headers_block);
            stream_payload.extend(h3_frame(0x0, &body));

            let h3 = collect_editable_h3_frames(&stream_payload, false);
            assert_eq!(h3.len(), 2, "seed {seed} len {body_len}: expected exactly Headers + one Data frame, got {}", h3.len());
            assert!(matches!(&h3[0], EditableH3Frame::Headers { .. }), "seed {seed} len {body_len}: first frame should be Headers");
            match &h3[1] {
                EditableH3Frame::Data { payload } => {
                    assert_eq!(payload, &body, "seed {seed} len {body_len}: DATA payload must match the real body exactly")
                }
                other => panic!("seed {seed} len {body_len}: expected Data as the second frame, got a different variant instead (discriminant mismatch: {})", matches!(other, EditableH3Frame::Headers{..})),
            }
        }
    }

    /// The real reason `preview` checks real reassembly state instead of
    /// always attempting structural decode: a fragment with a nonzero
    /// offset against a connection `preview` has no prior state for
    /// can't safely be assumed to start at an HTTP/3 frame boundary —
    /// must fall back to `StreamRaw`, not guess.
    #[test]
    fn preview_falls_back_to_raw_for_a_fragment_with_no_known_boundary() {
        let registry = Registry::new();
        let packet = stream_frame(0, 50, b"whatever bytes land here", false);
        let frames = registry.preview(1, 1, shared::Direction::ClientToServer, &packet);
        assert_eq!(frames.len(), 1);
        assert!(matches!(&frames[0], EditableQuicFrame::StreamRaw { offset: 50, .. }));
    }

    /// `write_stream_frame`'s LEN-bit fix (2026-11-29, sibling to the
    /// earlier OFF-bit fix): an original frame with no explicit Length
    /// field must stay that way on reencode, byte-for-byte, even after
    /// a same-length content edit -- NOT regress to always forcing an
    /// explicit Length varint, which would spuriously grow the frame by
    /// one byte on every single reencode regardless of whether the
    /// edit actually changed the content's length. This exact spurious
    /// growth is what tripped `quic_request_growth_blocked` for a
    /// hand-verified same-length edit via the real GUI against
    /// `quic_go.rs`'s `Seal` anchor (which, like `rustls_quic.rs`'s own
    /// encrypt anchor, has zero growth headroom).
    #[test]
    fn reencode_preserves_implicit_length_encoding_through_a_same_length_edit() {
        let registry = Registry::new();
        let packet = stream_frame_implicit_len(6, 0, b"echo: CONN0-MSG-0", false); // 6 % 4 != 0: not bidi-client, never attempted as HTTP/3

        let frames = registry.preview(1, 1, shared::Direction::ClientToServer, &packet);
        let reencoded_untouched = reencode_quic_frames(&frames);
        assert_eq!(reencoded_untouched, packet, "an untouched implicit-length frame must reencode byte-for-byte identical");

        let EditableQuicFrame::StreamRaw { data, .. } = &frames[0] else { panic!("expected StreamRaw") };
        assert_eq!(data, b"echo: CONN0-MSG-0");
        let mut edited = frames;
        let EditableQuicFrame::StreamRaw { data, .. } = &mut edited[0] else { unreachable!() };
        let last = data.len() - 1;
        data[last] = b'9'; // same-length content edit: ...MSG-0 -> ...MSG-9
        let reencoded_edited = reencode_quic_frames(&edited);
        assert_eq!(
            reencoded_edited.len(),
            packet.len(),
            "a same-length content edit on an originally-implicit-length frame must not grow the reencoded bytes at all"
        );
    }

    /// Reencoding an untouched preview must reproduce bytes that decode
    /// back to exactly the same real HTTP/3 content — the "untouched
    /// means untouched" guarantee `http2::reencode_frames` also keeps,
    /// checked here via a full feed -> preview -> reencode -> feed
    /// round trip against a fresh registry.
    #[test]
    fn reencode_round_trips_unedited_structural_content() {
        let registry = Registry::new();
        let mut headers_block = Vec::new();
        qpack::encode_stateless(&mut headers_block, vec![HeaderField::new(":status", "200")]).expect("encode");
        let mut stream_payload = h3_frame(0x1, &headers_block);
        stream_payload.extend(h3_frame(0x0, b"body bytes"));
        let packet = stream_frame(8, 0, &stream_payload, true); // 8 % 4 == 0: client-initiated bidi

        let frames = registry.preview(1, 1, shared::Direction::ServerToClient, &packet);
        let reencoded = reencode_quic_frames(&frames);

        let mut fresh = Registry::new();
        let out = fresh.feed(1, 1, shared::Direction::ServerToClient, &reencoded);
        assert!(out.contains(":status: 200"), "got: {out}");
        assert!(out.contains("body bytes"), "got: {out}");
    }

    /// The actual point of structural editing: change a header's value
    /// and confirm the reencoded bytes carry the *edited* value when
    /// decoded back, not the original.
    #[test]
    fn reencode_reflects_an_edited_header_value() {
        let registry = Registry::new();
        let mut headers_block = Vec::new();
        qpack::encode_stateless(&mut headers_block, vec![HeaderField::new(":path", "/original")]).expect("encode");
        let packet = stream_frame(0, 0, &h3_frame(0x1, &headers_block), true);

        let mut frames = registry.preview(1, 1, shared::Direction::ClientToServer, &packet);
        let EditableQuicFrame::Http3 { frames: h3, .. } = &mut frames[0] else { panic!("expected Http3") };
        let EditableH3Frame::Headers { fields } = &mut h3[0] else { panic!("expected Headers") };
        fields[0].1 = "/edited".to_string();

        let reencoded = reencode_quic_frames(&frames);
        let mut fresh = Registry::new();
        let out = fresh.feed(1, 1, shared::Direction::ClientToServer, &reencoded);
        assert!(out.contains(":path: /edited"), "got: {out}");
        assert!(!out.contains("/original"), "got: {out}");
    }

    /// A dynamic-table-referencing (or otherwise undecodable) HEADERS
    /// block must still round-trip byte-for-byte through preview +
    /// reencode when untouched — it's shown read-only, but "read-only"
    /// must not mean "silently dropped or corrupted."
    #[test]
    fn reencode_forwards_an_undecodable_headers_block_unchanged() {
        let registry = Registry::new();
        let undecodable = vec![0x00, 0x00, 0x80]; // dynamic-table reference, see the decode-failure test above
        let packet = stream_frame(0, 0, &h3_frame(0x1, &undecodable), false);

        let frames = registry.preview(1, 1, shared::Direction::ClientToServer, &packet);
        let EditableQuicFrame::Http3 { frames: h3, .. } = &frames[0] else { panic!("expected Http3") };
        assert!(matches!(&h3[0], EditableH3Frame::HeadersUndecodable { raw } if raw == &undecodable));

        let reencoded = reencode_quic_frames(&frames);
        assert_eq!(reencoded, packet, "untouched undecodable content must round-trip byte-for-byte");
    }

    #[test]
    fn forget_clears_stream_reassembly_state() {
        let mut registry = Registry::new();
        let packet = stream_frame(0, 0, b"partial", false);
        registry.feed(1, 1, shared::Direction::ClientToServer, &packet);
        assert!(registry.conns.contains_key(&(1, 1)));
        registry.forget(1, 1);
        assert!(!registry.conns.contains_key(&(1, 1)));
    }

    #[test]
    fn handshake_confirmed_tracks_a_real_handshake_done_frame() {
        let mut registry = Registry::new();
        assert!(
            !registry.handshake_confirmed(1, 1),
            "no state fed yet must not be mistaken for a confirmed handshake"
        );

        // A packet carrying only PING (0x01) must not flip the flag --
        // only the real HANDSHAKE_DONE frame type (0x1e) should.
        registry.feed(1, 1, shared::Direction::ServerToClient, &[0x01]);
        assert!(!registry.handshake_confirmed(1, 1), "a PING frame must not be mistaken for HANDSHAKE_DONE");

        registry.feed(1, 1, shared::Direction::ServerToClient, &[0x1e]);
        assert!(registry.handshake_confirmed(1, 1), "a real HANDSHAKE_DONE frame must confirm the handshake");
    }

    /// `0x41` (`WEBTRANSPORT_BIDI`) as a brand-new bidi stream's very
    /// first "frame type" must be recognized as WebTransport, not
    /// misread as an unrecognized HTTP/3 frame type — and the bytes
    /// after the session-id varint must show up as raw data, not get run
    /// through QPACK/H3 framing.
    #[test]
    fn detects_a_webtransport_bidi_stream_and_shows_raw_data() {
        let mut registry = Registry::new();
        let mut payload = varint(0x41); // WEBTRANSPORT_BIDI
        payload.extend(varint(7)); // session id
        payload.extend_from_slice(b"hello from webtransport");
        let packet = stream_frame(0, 0, &payload, false);

        let out = registry.feed(1, 1, shared::Direction::ClientToServer, &packet);
        assert!(out.contains("WEBTRANSPORT bidi stream, session=7"), "got: {out}");
        assert!(out.contains("hello from webtransport"), "got: {out}");
        assert!(!out.contains("H3 "), "must not have been misread as HTTP/3 framing: {out}");
    }

    /// Same for a unidirectional stream, using `0x54`
    /// (`WEBTRANSPORT_UNI`) as the stream-type byte — and confirms it's
    /// actually distinguished from an ordinary (non-WebTransport)
    /// unidirectional stream, which must still show the generic
    /// "not parsed" note, not be misread as WebTransport.
    #[test]
    fn detects_a_webtransport_uni_stream_distinctly_from_an_ordinary_one() {
        let mut registry = Registry::new();

        let mut wt_payload = varint(0x54); // WEBTRANSPORT_UNI
        wt_payload.extend(varint(3)); // session id
        wt_payload.extend_from_slice(b"raw uni data");
        // stream 2: 2 % 4 == 2, client-initiated unidirectional.
        let wt_packet = stream_frame(2, 0, &wt_payload, false);
        let out = registry.feed(1, 1, shared::Direction::ClientToServer, &wt_packet);
        assert!(out.contains("WEBTRANSPORT uni stream, session=3"), "got: {out}");
        assert!(out.contains("raw uni data"), "got: {out}");

        // stream 6 (also 6 % 4 == 2): an ordinary QPACK/control stream,
        // first byte 0x02 (QPACK encoder stream type) -- must still fall
        // back to the generic "not parsed" note, not be mistaken for
        // WebTransport just because it's unidirectional.
        let ordinary_packet = stream_frame(6, 0, &[0x02, b'x', b'y'], false);
        let out = registry.feed(1, 1, shared::Direction::ClientToServer, &ordinary_packet);
        assert!(out.contains("unidirectional -- control/QPACK-instruction stream, not parsed"), "got: {out}");
        assert!(!out.contains("WEBTRANSPORT"), "got: {out}");
    }

    /// The real point of latching `webtransport_session` permanently:
    /// once a stream is confirmed WebTransport, *every later fragment*
    /// on it must keep showing as raw data, never fall back to attempting
    /// HTTP/3 framing again, even across multiple separate `feed` calls
    /// (matching Chromium's own one-way stream conversion).
    #[test]
    fn webtransport_conversion_is_permanent_across_later_fragments() {
        let mut registry = Registry::new();
        let mut first = varint(0x41);
        first.extend(varint(1));
        first.extend_from_slice(b"first chunk");
        let packet1 = stream_frame(0, 0, &first, false);
        let out1 = registry.feed(1, 1, shared::Direction::ClientToServer, &packet1);
        assert!(out1.contains("WEBTRANSPORT bidi stream, session=1"));

        // A later fragment on the *same* stream, continuing right where
        // the first left off -- even though its bytes (0x01 0x01...)
        // would look like a plausible HTTP/3 HEADERS frame header if
        // misread, it must still show as raw WebTransport data.
        let second_offset = first.len() as u64;
        let packet2 = stream_frame(0, second_offset, &[0x01, 0x01, b'z'], false);
        let out2 = registry.feed(1, 1, shared::Direction::ClientToServer, &packet2);
        assert!(out2.contains("WEBTRANSPORT DATA session=1"), "got: {out2}");
        assert!(!out2.contains("H3 "), "must never fall back to HTTP/3 framing once converted: {out2}");
    }

    /// Confirmed live 2026-11-03 against real Electron WebTransport
    /// traffic: a server's echo reply on a client-opened bidi stream
    /// carries no `0x41` marker of its own (only the opener ever sends
    /// one) and starts with plain ASCII text that happens to decode as a
    /// *different*, bogus WebTransport session id if naively re-detected
    /// -- it showed up as nothing at all (silently failed H3 framing)
    /// before the session id was propagated across to the opposite
    /// direction's independent `StreamState`.
    #[test]
    fn webtransport_session_propagates_to_the_reply_direction_with_no_marker_of_its_own() {
        let mut registry = Registry::new();
        let mut request = varint(0x41);
        request.extend(varint(0)); // session id 0
        request.extend_from_slice(b"hello from webtransport #4");
        let request_packet = stream_frame(4, 0, &request, false);
        let out = registry.feed(1, 1, shared::Direction::ClientToServer, &request_packet);
        assert!(out.contains("WEBTRANSPORT bidi stream, session=0"), "got: {out}");

        // The reply: no 0x41/session-id preamble at all, just raw bytes,
        // on the *same* stream id but the opposite direction's own
        // independent StreamState.
        let reply = b"echo: hello from webtransport #4";
        let reply_packet = stream_frame(4, 0, reply, false);
        let out = registry.feed(1, 1, shared::Direction::ServerToClient, &reply_packet);
        assert!(out.contains("WEBTRANSPORT DATA session=0"), "got: {out}");
        assert!(out.contains("echo: hello from webtransport #4"), "got: {out}");
        assert!(!out.contains("H3 "), "must not fall back to H3 framing on the reply direction: {out}");
    }

    /// Intercept-tab structural editing (`preview`/`reencode`), not just
    /// the read-only Connections-tab text log tested above. `feed` must
    /// run first (it already does in production the moment a chunk
    /// arrives, whether or not it's also held for interception) so the
    /// real per-stream state `preview` reads is populated, exactly
    /// mirroring how a live intercepted chunk is actually previewed.
    #[test]
    fn preview_splits_the_opening_webtransport_chunk_into_marker_and_editable_payload() {
        let mut registry = Registry::new();
        let mut marker = varint(0x41);
        marker.extend(varint(7)); // session id
        let mut packet_bytes = marker.clone();
        packet_bytes.extend_from_slice(b"hello from webtransport");
        let packet = stream_frame(0, 0, &packet_bytes, false);

        registry.feed(1, 1, shared::Direction::ClientToServer, &packet);
        let frames = registry.preview(1, 1, shared::Direction::ClientToServer, &packet);
        assert_eq!(frames.len(), 1);
        match &frames[0] {
            EditableQuicFrame::WebTransport { stream_id, session_id, marker: got_marker, payload, .. } => {
                assert_eq!(*stream_id, 0);
                assert_eq!(*session_id, 7);
                assert_eq!(got_marker, &marker, "marker bytes must be split out verbatim");
                assert_eq!(payload, b"hello from webtransport");
            }
            other => panic!("expected WebTransport, got a different variant (Http3={}, StreamRaw={})", matches!(other, EditableQuicFrame::Http3 { .. }), matches!(other, EditableQuicFrame::StreamRaw { .. })),
        }

        // Unedited, reencoding must reproduce the exact original bytes --
        // marker + payload concatenated back together.
        assert_eq!(reencode_quic_frames(&frames), packet);
    }

    /// A later fragment on an already-converted WebTransport stream (same
    /// scenario as `webtransport_conversion_is_permanent_across_later_fragments`,
    /// but through the Intercept-tab editing path instead of the
    /// read-only log) carries no marker of its own -- `preview` must show
    /// 100% of its bytes as freely editable payload, and an edit that
    /// *changes length* must reencode cleanly (unlike HTTP/3 framing,
    /// WebTransport data has no length-prefixed structure to desync).
    #[test]
    fn preview_shows_a_later_webtransport_fragment_as_fully_editable_with_no_marker() {
        let mut registry = Registry::new();
        let mut first = varint(0x41);
        first.extend(varint(3));
        first.extend_from_slice(b"first chunk");
        let packet1 = stream_frame(0, 0, &first, false);
        registry.feed(1, 1, shared::Direction::ClientToServer, &packet1);

        let packet2 = stream_frame(0, first.len() as u64, b"second chunk", false);
        registry.feed(1, 1, shared::Direction::ClientToServer, &packet2);
        let mut frames = registry.preview(1, 1, shared::Direction::ClientToServer, &packet2);
        assert_eq!(frames.len(), 1);
        let EditableQuicFrame::WebTransport { session_id, marker, payload, .. } = &frames[0] else {
            panic!("expected WebTransport");
        };
        assert_eq!(*session_id, 3);
        assert!(marker.is_empty(), "a continuation fragment must carry no marker of its own");
        assert_eq!(payload, b"second chunk");

        // Edit to a longer payload -- must reencode as exactly those new
        // bytes, no length constraint to violate.
        let EditableQuicFrame::WebTransport { payload, .. } = &mut frames[0] else { unreachable!() };
        *payload = b"a much longer replacement payload".to_vec();
        let reencoded = reencode_quic_frames(&frames);
        assert_eq!(reencoded, stream_frame(0, first.len() as u64, b"a much longer replacement payload", false));
    }

    /// `0x30` (no explicit Length, takes the rest of the packet) must be
    /// recognized distinctly from the generic "unrecognized/greased"
    /// fallback -- and must round-trip byte-for-byte through
    /// `preview`/`reencode_quic_frames` like every other non-STREAM frame
    /// type, via the same opaque-`Other`-frame fallthrough.
    #[test]
    fn datagram_frame_without_length_is_recognized_and_round_trips() {
        let mut registry = Registry::new();
        let mut packet = varint(0x30);
        packet.extend(varint(0)); // HTTP/3 Datagram Context ID
        packet.extend_from_slice(b"raw datagram payload");

        let out = registry.feed(1, 1, shared::Direction::ClientToServer, &packet);
        assert!(out.contains("DATAGRAM len=21 (context=0)"), "got: {out}");
        assert!(out.contains("raw datagram payload"), "got: {out}");
        assert!(!out.contains("unrecognized/greased"), "got: {out}");

        let frames = registry.preview(1, 1, shared::Direction::ClientToServer, &packet);
        assert_eq!(reencode_quic_frames(&frames), packet);
    }

    /// `0x31` (explicit Length) must only consume its declared length --
    /// confirmed by a second frame (PING) following it in the same
    /// packet still parsing correctly, which would fail if the Length
    /// field were ignored or misread.
    #[test]
    fn datagram_frame_with_length_only_consumes_its_declared_length() {
        let mut registry = Registry::new();
        let mut inner = varint(0); // context id
        inner.extend_from_slice(b"hello");
        let mut packet = varint(0x31);
        packet.extend(varint(inner.len() as u64)); // length
        packet.extend_from_slice(&inner);
        packet.push(0x01); // PING, must still parse as a separate frame after

        let out = registry.feed(1, 1, shared::Direction::ClientToServer, &packet);
        assert!(out.contains("DATAGRAM len=6 (context=0)"), "got: {out}");
        assert!(out.contains("hello"), "got: {out}");
        assert!(out.contains("PING"), "the PING frame after it must still parse: {out}");

        let frames = registry.preview(1, 1, shared::Direction::ClientToServer, &packet);
        assert_eq!(reencode_quic_frames(&frames), packet);
    }

    /// Regression pin for the exact live observation that confirmed the
    /// Context ID layer exists at all (2026-11-03, a real Electron
    /// WebTransport datagram): 29 bytes of UTF-8 text, 1-byte Context ID
    /// (value 0) ahead of it, reported frame length 30.
    #[test]
    fn datagram_context_id_matches_what_was_observed_live() {
        let mut registry = Registry::new();
        let text = b"datagram from webtransport #1";
        assert_eq!(text.len(), 29, "sanity check on the fixture itself");
        let mut packet = varint(0x30);
        packet.extend(varint(0));
        packet.extend_from_slice(text);

        let out = registry.feed(1, 1, shared::Direction::ClientToServer, &packet);
        assert!(out.contains("DATAGRAM len=30 (context=0)"), "got: {out}");
        assert!(out.contains("datagram from webtransport #1"), "got: {out}");
    }

    /// Intercept-tab editing for `DATAGRAM` frames: the payload must be
    /// freely editable (including length-changing, same as WebTransport
    /// stream data — a datagram has no internal length-prefixed
    /// structure to desync), while the context ID ahead of it round-trips
    /// untouched regardless of what the payload becomes.
    #[test]
    fn datagram_payload_is_freely_editable_and_context_id_is_preserved() {
        let registry = Registry::new();
        let mut packet = varint(0x30);
        packet.extend(varint(5)); // context id
        packet.extend_from_slice(b"original");

        let mut frames = registry.preview(1, 1, shared::Direction::ClientToServer, &packet);
        assert_eq!(frames.len(), 1);
        let EditableQuicFrame::Datagram { frame_type, context_id, payload } = &mut frames[0] else {
            panic!("expected Datagram");
        };
        assert_eq!(*frame_type, 0x30);
        assert_eq!(*context_id, Some(5));
        assert_eq!(payload, b"original");
        *payload = b"a much longer edited payload".to_vec();

        let reencoded = reencode_quic_frames(&frames);
        let mut expected = varint(0x30);
        expected.extend(varint(5));
        expected.extend_from_slice(b"a much longer edited payload");
        assert_eq!(reencoded, expected);
    }

    /// The two Capsule type constants confirmed by direct disassembly
    /// (2026-11-05, see `capsule_type_name`'s own doc) must be labeled by
    /// name on the CONNECT stream's H3 framing, with their payload shown
    /// -- and a genuinely unknown/unverified type must fall back to the
    /// old generic, unlabeled display exactly as before (no regression
    /// for every other H3 frame type this doesn't know about).
    #[test]
    fn known_capsule_types_are_labeled_by_name_with_payload_shown() {
        let mut registry = Registry::new();
        // The triggering CONNECT request -- a real WebTransport session
        // establishment, `:protocol: webtransport` included, same as
        // `Registry::feed` requires before treating anything on this
        // stream as a Capsule rather than ordinary HTTP/3 framing.
        let mut connect_headers = Vec::new();
        qpack::encode_stateless(
            &mut connect_headers,
            vec![
                HeaderField::new(":scheme", "https"),
                HeaderField::new(":method", "CONNECT"),
                HeaderField::new(":authority", "127.0.0.1:4433"),
                HeaderField::new(":path", "/wt"),
                HeaderField::new(":protocol", "webtransport"),
            ],
        )
        .expect("encode");
        // Confirmed live 2026-11-05: the triggering HEADERS frame and its
        // first Capsule can arrive in the very same chunk -- exercised
        // here deliberately rather than as two separate `feed` calls.
        let mut payload = h3_frame(0x1, &connect_headers);
        payload.extend(h3_frame(0x0, b"a real DatagramCapsule, not HTTP/3 DATA"));
        payload.extend(h3_frame(0x2843, b"close reason"));
        payload.extend(h3_frame(0x78ae, b"drain reason"));
        payload.extend(h3_frame(0x9999, b"unknown capsule type"));
        let packet = stream_frame(0, 0, &payload, false);

        let out = registry.feed(1, 1, shared::Direction::ClientToServer, &packet);
        assert!(out.contains("CAPSULE DATAGRAM (type 0x0) len=39"), "got: {out}");
        assert!(out.contains("a real DatagramCapsule, not HTTP/3 DATA"), "got: {out}");
        assert!(!out.contains("H3 DATA"), "0x0 must never be read as HTTP/3 DATA once capsule-only: {out}");
        assert!(out.contains("CAPSULE CLOSE_WEBTRANSPORT_SESSION (type 0x2843) len=12"), "got: {out}");
        assert!(out.contains("close reason"), "got: {out}");
        assert!(out.contains("CAPSULE DRAIN_WEBTRANSPORT_SESSION (type 0x78ae) len=12"), "got: {out}");
        assert!(out.contains("drain reason"), "got: {out}");
        assert!(out.contains("CAPSULE (type 0x9999) len=20"), "got: {out}");
        assert!(out.contains("unknown capsule type"), "got: {out}");
    }

    /// Regression guard for the core bug this session's fix addresses: an
    /// *ordinary* (non-WebTransport) request's real `DATA` frame (type
    /// `0x0`) must still decode as `H3 DATA`, not get swept into Capsule
    /// handling just because `0x0` happens to also be a real Capsule
    /// type elsewhere.
    #[test]
    fn ordinary_data_frame_is_unaffected_by_capsule_handling() {
        let mut registry = Registry::new();
        let mut headers_block = Vec::new();
        qpack::encode_stateless(&mut headers_block, vec![HeaderField::new(":method", "GET")]).expect("encode");
        let mut payload = h3_frame(0x1, &headers_block);
        payload.extend(h3_frame(0x0, b"ordinary response body"));
        let packet = stream_frame(0, 0, &payload, true);

        let out = registry.feed(1, 1, shared::Direction::ClientToServer, &packet);
        assert!(out.contains("H3 DATA len=22"), "got: {out}");
        assert!(out.contains("ordinary response body"), "got: {out}");
        assert!(!out.contains("CAPSULE"), "an ordinary request must never trigger Capsule handling: {out}");
    }

    /// The response direction never carries `:protocol: webtransport`
    /// itself (request-only pseudo-header) -- same cross-direction
    /// propagation story as `webtransport_session_propagates_to_the_reply_direction_with_no_marker_of_its_own`,
    /// now for `capsule_only`. Without it, the server's own Capsule
    /// (e.g. a close) sent back on this stream would be misread as
    /// ordinary HTTP/3 framing.
    #[test]
    fn capsule_only_propagates_to_the_reply_direction() {
        let mut registry = Registry::new();
        let mut connect_headers = Vec::new();
        qpack::encode_stateless(&mut connect_headers, vec![HeaderField::new(":protocol", "webtransport")]).expect("encode");
        let request_packet = stream_frame(0, 0, &h3_frame(0x1, &connect_headers), false);
        registry.feed(1, 1, shared::Direction::ClientToServer, &request_packet);

        let mut response_headers = Vec::new();
        qpack::encode_stateless(&mut response_headers, vec![HeaderField::new(":status", "200")]).expect("encode");
        let mut response_payload = h3_frame(0x1, &response_headers);
        response_payload.extend(h3_frame(0x2843, b"server-initiated close"));
        let response_packet = stream_frame(0, 0, &response_payload, false);

        let out = registry.feed(1, 1, shared::Direction::ServerToClient, &response_packet);
        assert!(out.contains("CAPSULE CLOSE_WEBTRANSPORT_SESSION (type 0x2843)"), "got: {out}");
        assert!(out.contains("server-initiated close"), "got: {out}");
    }

    /// Same bug, Intercept-tab editable path: `collect_editable_h3_frames`
    /// must not structurally decode Capsule bytes as `Data`/`Headers`
    /// once the stream is known (or just became, within this same call)
    /// Capsule-only -- shown as the same opaque, hex-editable `Other`
    /// bucket genuinely-unrecognized HTTP/3 frame types already use.
    #[test]
    fn preview_does_not_misread_a_capsule_as_editable_http3_data() {
        let mut connect_headers = Vec::new();
        qpack::encode_stateless(&mut connect_headers, vec![HeaderField::new(":protocol", "webtransport")]).expect("encode");
        let mut payload = h3_frame(0x1, &connect_headers);
        payload.extend(h3_frame(0x0, b"datagram capsule payload"));

        let frames = collect_editable_h3_frames(&payload, false);
        assert_eq!(frames.len(), 2);
        assert!(matches!(&frames[0], EditableH3Frame::Headers { .. }));
        match &frames[1] {
            EditableH3Frame::Other { frame_type, raw } => {
                assert_eq!(*frame_type, 0x0);
                assert_eq!(raw, b"datagram capsule payload");
            }
            other => panic!("expected Other (opaque Capsule), got a different variant (Data={})", matches!(other, EditableH3Frame::Data { .. })),
        }

        // And the `already_capsule_only = true` continuation case (a
        // later chunk on a stream `preview` already knows is Capsule-only
        // from an earlier `feed` call).
        let continuation = h3_frame(0x2843, b"close");
        let frames = collect_editable_h3_frames(&continuation, true);
        assert_eq!(frames.len(), 1);
        assert!(matches!(&frames[0], EditableH3Frame::Other { frame_type: 0x2843, .. }));
    }
}
