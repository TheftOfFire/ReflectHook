//! Always-on pcapng recording of everything the engine shows, for a
//! Wireshark handoff.
//!
//! The hooks capture *plaintext* (that's the whole point of hooking
//! inside the process), so this writes that plaintext wrapped in
//! synthetic IP/TCP/UDP packets using the connection's real addresses.
//! Wireshark then dissects HTTP, SMTP, WebSocket etc. directly, with no
//! TLS keys involved -- the same idea as friTap's "plaintext pcap".
//!
//! Design points (each one decided deliberately, see the module tests):
//! - One pcapng *interface* per process (plus one for the MITM proxy), so
//!   Wireshark's "Interface" column shows which process sent what.
//! - The socket hook (`Source::PlainSocket`) and a TLS hook both report
//!   the same TCP connection: ciphertext and plaintext with identical
//!   addresses. Mixing both into one synthetic stream would corrupt it,
//!   so raw socket bytes that look like TLS/DTLS/QUIC records are never
//!   written, and once a stream has seen decrypted data, no raw bytes are
//!   written to it again. Raw bytes that *don't* look encrypted (an app
//!   that never encrypts, or the cleartext half of a STARTTLS connection)
//!   are written, which is what merges a STARTTLS connection's two halves
//!   into one stream.
//! - Well-known TLS ports are rewritten to their plaintext equivalents
//!   (443 -> 80, ...) when `rewrite_tls_ports` is on, since Wireshark
//!   otherwise tries to dissect our plaintext as TLS. The real port is
//!   kept in a packet comment.
//! - Missing or non-IP addresses (some hooks can't resolve the socket;
//!   the MITM proxy records `hostname:port`) get stable placeholder IPs
//!   from 198.18.0.0/15, the range reserved for benchmarking/testing
//!   (RFC 2544), with the real hostname in a comment.
//! - An edited chunk is written once, as what was actually sent; the
//!   original goes into that packet's comment ("EDITED by ReflectHook"),
//!   never as a second packet, which would corrupt TCP reassembly.
//!
//! The file lives under `%LOCALAPPDATA%\ReflectHook\recording\`, holds
//! decrypted secrets, and is deleted when the recorder is dropped (app
//! exit). Leftovers from a crashed run are deleted on the next startup.

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Seek, SeekFrom, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use shared::{DataEvent, Direction, Source, Transport};

/// Name used in the file itself (the application string in the section
/// header, comments) and for the recording folder.
const PRODUCT: &str = "ReflectHook";

/// LINKTYPE_RAW: every packet starts directly with an IPv4 or IPv6 header.
const LINKTYPE_RAW: u16 = 101;

/// Largest TCP payload per synthetic segment. Below the IPv4 limit
/// (65535 total length - 20 IP - 20 TCP), so one value works for both
/// address families.
const MAX_TCP_SEGMENT: usize = 65_000;
/// Largest UDP payload per synthetic datagram (IPv4 limit).
const MAX_UDP_PAYLOAD: usize = 65_507;
/// Cap on how much of an edited chunk's original is copied into its
/// packet comment. A pcapng option is at most 65535 bytes and escaping
/// can grow a byte to four characters.
const MAX_ORIGINAL_IN_COMMENT: usize = 12_000;

/// Encrypted port -> the plaintext protocol's usual port, so Wireshark
/// picks the right dissector for decrypted data without "Decode As".
const TLS_PORT_REWRITES: &[(u16, u16)] = &[
    (443, 80),    // HTTPS -> HTTP
    (8443, 8080), // alt HTTPS -> alt HTTP
    (993, 143),   // IMAPS -> IMAP
    (995, 110),   // POP3S -> POP3
    (465, 25),    // SMTPS -> SMTP
    (636, 389),   // LDAPS -> LDAP
    (853, 53),    // DNS over TLS -> DNS over TCP (same 2-byte length framing)
    (990, 21),    // FTPS (implicit) -> FTP
    (992, 23),    // Telnet over TLS -> Telnet
    (5061, 5060), // SIP over TLS -> SIP
    (6697, 6667), // IRC over TLS -> IRC
];

fn rewritten_port(port: u16) -> Option<u16> {
    TLS_PORT_REWRITES.iter().find(|(from, _)| *from == port).map(|(_, to)| *to)
}

/// Which interface (pcapng IDB) a packet belongs to.
#[derive(Clone, PartialEq, Eq, Hash)]
struct InterfaceKey {
    process_id: u32,
    process_name: String,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct StreamKey {
    interface: u32,
    transport: Transport,
    local: SocketAddr,
    remote: SocketAddr,
}

struct Stream {
    /// Ports as written into packets (after any TLS-port rewrite).
    local: SocketAddr,
    remote: SocketAddr,
    /// Set once decrypted data or an encrypted-looking raw chunk has been
    /// seen: from then on raw socket bytes on this stream are ciphertext
    /// (or would duplicate decrypted data) and are never written.
    encrypted: bool,
    /// TCP only: synthetic handshake already written.
    opened: bool,
    closed: bool,
    /// Next sequence number each side will send (TCP only).
    local_seq: u32,
    remote_seq: u32,
    /// Comment repeated on every data packet when a port was rewritten.
    port_note: Option<String>,
}

pub struct Recorder {
    path: PathBuf,
    writer: Option<BufWriter<File>>,
    error: Option<String>,
    bytes_written: u64,
    interfaces: HashMap<InterfaceKey, u32>,
    streams: HashMap<StreamKey, Stream>,
    /// `(process_id, connection_seq)` -> streams it wrote to, so a
    /// `ConnectionClosed` can close exactly those.
    by_connection: HashMap<(u32, u64), Vec<StreamKey>>,
    ip_id: u16,
    pub rewrite_tls_ports: bool,
}

impl Recorder {
    /// Default location: `%LOCALAPPDATA%\ReflectHook\recording\`.
    pub fn default_dir() -> PathBuf {
        let base = std::env::var_os("LOCALAPPDATA").map(PathBuf::from).unwrap_or_else(std::env::temp_dir);
        base.join(PRODUCT).join("recording")
    }

    /// Creates the recording file in `dir`, first deleting leftover
    /// recordings from earlier runs that crashed before they could clean
    /// up. A recording that another running instance still has open
    /// can't be deleted (see `open_exclusive`), so it's left alone.
    /// Never fails: a problem is kept in `error()` for the UI to show,
    /// and recording is simply off.
    pub fn new(dir: &Path) -> Self {
        let path = dir.join(format!("recording-{}.pcapng", std::process::id()));
        let mut recorder = Recorder {
            path,
            writer: None,
            error: None,
            bytes_written: 0,
            interfaces: HashMap::new(),
            streams: HashMap::new(),
            by_connection: HashMap::new(),
            ip_id: 0,
            rewrite_tls_ports: true,
        };
        if let Err(e) = std::fs::create_dir_all(dir) {
            recorder.error = Some(format!("can't create recording folder {}: {e}", dir.display()));
            return recorder;
        }
        if let Ok(entries) = std::fs::read_dir(dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.extension().is_some_and(|e| e == "pcapng") {
                    let _ = std::fs::remove_file(&p);
                }
            }
        }
        match open_exclusive(&recorder.path) {
            Ok(file) => {
                recorder.writer = Some(BufWriter::new(file));
                recorder.write_section_header();
            }
            Err(e) => recorder.error = Some(format!("can't create recording file {}: {e}", recorder.path.display())),
        }
        recorder
    }

    pub fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }

    pub fn bytes_written(&self) -> u64 {
        self.bytes_written
    }

    /// Records one chunk exactly as it was delivered. `original` is the
    /// pre-edit content when the chunk was edited in the Intercept tab.
    pub fn record(&mut self, event: &DataEvent, original: Option<&[u8]>) {
        if self.writer.is_none() || event.bytes.is_empty() {
            return;
        }
        // Protobuf hook events are messages already carried inside the
        // connection's HTTP/2 / gRPC stream; writing them too would
        // duplicate that data.
        if event.source == Source::Protobuf {
            return;
        }
        let interface = self.interface_for(event);
        let (local, remote, synthetic) = endpoints(event);
        let key = StreamKey { interface, transport: event.transport, local, remote };
        let rewrite = self.rewrite_tls_ports;

        let is_raw = event.source == Source::PlainSocket;
        let stream = self.streams.entry(key).or_insert_with(|| new_stream(local, remote, event.transport, rewrite));
        if stream.closed {
            // Same addresses reused after a close (or after the process
            // reused a pid): start a fresh synthetic connection.
            *stream = new_stream(local, remote, event.transport, rewrite);
        }
        if is_raw {
            if stream.encrypted {
                return;
            }
            if looks_encrypted(&event.bytes, event.transport) {
                stream.encrypted = true;
                return;
            }
        } else {
            stream.encrypted = true;
        }

        let conn_key = (event.connection.process_id, event.connection.seq);
        let keys = self.by_connection.entry(conn_key).or_default();
        if !keys.contains(&key) {
            keys.push(key);
        }

        let mut comments = Vec::new();
        if let Some(note) = &self.streams[&key].port_note {
            comments.push(note.clone());
        }
        if let Some(original) = original {
            if original != event.bytes.as_slice() {
                comments.push(edited_comment(original));
            }
        }

        match event.transport {
            Transport::Tcp => {
                if !self.streams[&key].opened {
                    let summary = connection_summary(event, &self.streams[&key], synthetic);
                    self.write_tcp_handshake(interface, key, summary);
                }
                self.write_tcp_data(interface, key, event.direction, &event.bytes, &comments);
            }
            Transport::Udp => {
                if !self.streams[&key].opened {
                    let summary = connection_summary(event, &self.streams[&key], synthetic);
                    comments.insert(0, summary);
                    self.streams.get_mut(&key).unwrap().opened = true;
                }
                self.write_udp(interface, key, event.direction, &event.bytes, &comments);
            }
        }
        self.flush();
    }

    /// Writes a synthetic FIN exchange for every TCP stream this
    /// connection wrote to.
    pub fn close_connection(&mut self, process_id: u32, connection_seq: u64) {
        let Some(keys) = self.by_connection.remove(&(process_id, connection_seq)) else {
            return;
        };
        for key in keys {
            self.close_stream(key);
        }
        self.flush();
    }

    /// Closes every stream belonging to `process_id` (its hook is gone,
    /// or the pid is being reused by a new process).
    pub fn close_process(&mut self, process_id: u32) {
        let conns: Vec<(u32, u64)> = self.by_connection.keys().filter(|(pid, _)| *pid == process_id).copied().collect();
        for (pid, seq) in conns {
            self.close_connection(pid, seq);
        }
    }

    /// Empties the recording (the Connections tab's Clear button).
    pub fn clear(&mut self) {
        self.interfaces.clear();
        self.streams.clear();
        self.by_connection.clear();
        self.bytes_written = 0;
        let Some(writer) = self.writer.as_mut() else {
            return;
        };
        let result = writer.flush().and_then(|_| {
            let file = writer.get_mut();
            file.set_len(0)?;
            file.seek(SeekFrom::Start(0)).map(|_| ())
        });
        if let Err(e) = result {
            self.fail(e);
            return;
        }
        self.write_section_header();
        self.flush();
    }

    /// Copies everything recorded so far to `dest`. Recording continues.
    pub fn export_to(&mut self, dest: &Path) -> std::io::Result<()> {
        if let Some(e) = &self.error {
            return Err(std::io::Error::other(e.clone()));
        }
        if let Some(writer) = self.writer.as_mut() {
            writer.flush()?;
        }
        std::fs::copy(&self.path, dest).map(|_| ())
    }

    #[cfg(test)]
    fn path(&self) -> &Path {
        &self.path
    }

    // ---- internals -------------------------------------------------

    fn interface_for(&mut self, event: &DataEvent) -> u32 {
        let key = InterfaceKey {
            process_id: event.connection.process_id,
            process_name: event.connection.process_name.clone(),
        };
        if let Some(id) = self.interfaces.get(&key) {
            return *id;
        }
        let id = self.interfaces.len() as u32;
        let (name, description) = if event.source == Source::MitmProxy || key.process_id == 0 {
            ("MITM proxy".to_string(), format!("{PRODUCT} local TLS proxy"))
        } else {
            let process = if key.process_name.is_empty() { "process".to_string() } else { key.process_name.clone() };
            (format!("{process} (pid {})", key.process_id), format!("{PRODUCT} in-process hooks"))
        };
        self.interfaces.insert(key, id);
        self.write_interface_description(&name, &description);
        id
    }

    fn close_stream(&mut self, key: StreamKey) {
        let Some(stream) = self.streams.get(&key) else {
            return;
        };
        if stream.closed {
            return;
        }
        if key.transport == Transport::Tcp && stream.opened {
            let (l, r) = (stream.local, stream.remote);
            let (ls, rs) = (stream.local_seq, stream.remote_seq);
            let ts = now_micros();
            // FIN from local, FIN from remote, final ACK.
            self.write_tcp_packet(key.interface, ts, l, r, ls, rs, TCP_FIN | TCP_ACK, &[], &[]);
            self.write_tcp_packet(key.interface, ts, r, l, rs, ls.wrapping_add(1), TCP_FIN | TCP_ACK, &[], &[]);
            self.write_tcp_packet(key.interface, ts, l, r, ls.wrapping_add(1), rs.wrapping_add(1), TCP_ACK, &[], &[]);
        }
        if let Some(stream) = self.streams.get_mut(&key) {
            stream.closed = true;
        }
    }

    fn write_tcp_handshake(&mut self, interface: u32, key: StreamKey, summary: String) {
        let stream = &self.streams[&key];
        let (l, r) = (stream.local, stream.remote);
        let isn_l = stream.local_seq.wrapping_sub(1);
        let isn_r = stream.remote_seq.wrapping_sub(1);
        let ts = now_micros();
        self.write_tcp_packet(interface, ts, l, r, isn_l, 0, TCP_SYN, &[], &[summary]);
        self.write_tcp_packet(interface, ts, r, l, isn_r, isn_l.wrapping_add(1), TCP_SYN | TCP_ACK, &[], &[]);
        self.write_tcp_packet(interface, ts, l, r, isn_l.wrapping_add(1), isn_r.wrapping_add(1), TCP_ACK, &[], &[]);
        self.streams.get_mut(&key).unwrap().opened = true;
    }

    fn write_tcp_data(&mut self, interface: u32, key: StreamKey, direction: Direction, bytes: &[u8], comments: &[String]) {
        let ts = now_micros();
        for (i, segment) in bytes.chunks(MAX_TCP_SEGMENT).enumerate() {
            let stream = &self.streams[&key];
            let (src, dst, seq, ack) = match direction {
                Direction::ClientToServer => (stream.local, stream.remote, stream.local_seq, stream.remote_seq),
                Direction::ServerToClient => (stream.remote, stream.local, stream.remote_seq, stream.local_seq),
            };
            // Comments go on the first segment of the chunk only.
            let segment_comments: &[String] = if i == 0 { comments } else { &[] };
            self.write_tcp_packet(interface, ts, src, dst, seq, ack, TCP_PSH | TCP_ACK, segment, segment_comments);
            let stream = self.streams.get_mut(&key).unwrap();
            match direction {
                Direction::ClientToServer => stream.local_seq = stream.local_seq.wrapping_add(segment.len() as u32),
                Direction::ServerToClient => stream.remote_seq = stream.remote_seq.wrapping_add(segment.len() as u32),
            }
        }
    }

    fn write_udp(&mut self, interface: u32, key: StreamKey, direction: Direction, bytes: &[u8], comments: &[String]) {
        let ts = now_micros();
        let stream = &self.streams[&key];
        let (src, dst) = match direction {
            Direction::ClientToServer => (stream.local, stream.remote),
            Direction::ServerToClient => (stream.remote, stream.local),
        };
        for (i, datagram) in bytes.chunks(MAX_UDP_PAYLOAD).enumerate() {
            let mut udp = Vec::with_capacity(8 + datagram.len());
            udp.extend_from_slice(&src.port().to_be_bytes());
            udp.extend_from_slice(&dst.port().to_be_bytes());
            udp.extend_from_slice(&((8 + datagram.len()) as u16).to_be_bytes());
            udp.extend_from_slice(&[0, 0]);
            udp.extend_from_slice(datagram);
            let sum = transport_checksum(src.ip(), dst.ip(), IPPROTO_UDP, &udp);
            let sum = if sum == 0 { 0xFFFF } else { sum };
            udp[6..8].copy_from_slice(&sum.to_be_bytes());
            let packet = self.ip_packet(src.ip(), dst.ip(), IPPROTO_UDP, &udp);
            let packet_comments: &[String] = if i == 0 { comments } else { &[] };
            self.write_enhanced_packet(interface, ts, &packet, packet_comments);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn write_tcp_packet(
        &mut self,
        interface: u32,
        ts: u64,
        src: SocketAddr,
        dst: SocketAddr,
        seq: u32,
        ack: u32,
        flags: u8,
        payload: &[u8],
        comments: &[String],
    ) {
        let mut tcp = Vec::with_capacity(20 + payload.len());
        tcp.extend_from_slice(&src.port().to_be_bytes());
        tcp.extend_from_slice(&dst.port().to_be_bytes());
        tcp.extend_from_slice(&seq.to_be_bytes());
        tcp.extend_from_slice(&ack.to_be_bytes());
        tcp.push(5 << 4); // data offset: 5 words, no options
        tcp.push(flags);
        tcp.extend_from_slice(&65535u16.to_be_bytes()); // window
        tcp.extend_from_slice(&[0, 0]); // checksum, filled below
        tcp.extend_from_slice(&[0, 0]); // urgent pointer
        tcp.extend_from_slice(payload);
        let sum = transport_checksum(src.ip(), dst.ip(), IPPROTO_TCP, &tcp);
        tcp[16..18].copy_from_slice(&sum.to_be_bytes());
        let packet = self.ip_packet(src.ip(), dst.ip(), IPPROTO_TCP, &tcp);
        self.write_enhanced_packet(interface, ts, &packet, comments);
    }

    fn ip_packet(&mut self, src: IpAddr, dst: IpAddr, protocol: u8, payload: &[u8]) -> Vec<u8> {
        match (src, dst) {
            (IpAddr::V4(s), IpAddr::V4(d)) => {
                self.ip_id = self.ip_id.wrapping_add(1);
                let mut h = Vec::with_capacity(20 + payload.len());
                h.push(0x45);
                h.push(0);
                h.extend_from_slice(&((20 + payload.len()) as u16).to_be_bytes());
                h.extend_from_slice(&self.ip_id.to_be_bytes());
                h.extend_from_slice(&0x4000u16.to_be_bytes()); // don't fragment
                h.push(64);
                h.push(protocol);
                h.extend_from_slice(&[0, 0]);
                h.extend_from_slice(&s.octets());
                h.extend_from_slice(&d.octets());
                let sum = finish_checksum(sum_words(&h[..20], 0));
                h[10..12].copy_from_slice(&sum.to_be_bytes());
                h.extend_from_slice(payload);
                h
            }
            _ => {
                let (s, d) = (to_v6(src), to_v6(dst));
                let mut h = Vec::with_capacity(40 + payload.len());
                h.extend_from_slice(&0x6000_0000u32.to_be_bytes());
                h.extend_from_slice(&(payload.len() as u16).to_be_bytes());
                h.push(protocol);
                h.push(64);
                h.extend_from_slice(&s.octets());
                h.extend_from_slice(&d.octets());
                h.extend_from_slice(payload);
                h
            }
        }
    }

    fn write_section_header(&mut self) {
        let mut body = Vec::new();
        body.extend_from_slice(&0x1A2B_3C4Du32.to_le_bytes()); // byte-order magic
        body.extend_from_slice(&1u16.to_le_bytes()); // major
        body.extend_from_slice(&0u16.to_le_bytes()); // minor
        body.extend_from_slice(&(-1i64).to_le_bytes()); // section length: unknown
        push_option(&mut body, 4, PRODUCT.as_bytes()); // shb_userappl
        push_end_of_options(&mut body);
        self.write_block(0x0A0D_0D0A, &body);
    }

    fn write_interface_description(&mut self, name: &str, description: &str) {
        let mut body = Vec::new();
        body.extend_from_slice(&LINKTYPE_RAW.to_le_bytes());
        body.extend_from_slice(&0u16.to_le_bytes()); // reserved
        body.extend_from_slice(&0u32.to_le_bytes()); // snaplen: no limit
        push_option(&mut body, 2, name.as_bytes()); // if_name
        push_option(&mut body, 3, description.as_bytes()); // if_description
        push_option(&mut body, 9, &[6]); // if_tsresol: microseconds
        push_end_of_options(&mut body);
        self.write_block(1, &body);
    }

    fn write_enhanced_packet(&mut self, interface: u32, ts_micros: u64, packet: &[u8], comments: &[String]) {
        let mut body = Vec::with_capacity(20 + packet.len() + 8);
        body.extend_from_slice(&interface.to_le_bytes());
        body.extend_from_slice(&((ts_micros >> 32) as u32).to_le_bytes());
        body.extend_from_slice(&(ts_micros as u32).to_le_bytes());
        body.extend_from_slice(&(packet.len() as u32).to_le_bytes()); // captured
        body.extend_from_slice(&(packet.len() as u32).to_le_bytes()); // original
        body.extend_from_slice(packet);
        pad4(&mut body);
        if !comments.is_empty() {
            for comment in comments {
                push_option(&mut body, 1, comment.as_bytes()); // opt_comment
            }
            push_end_of_options(&mut body);
        }
        self.write_block(6, &body);
    }

    fn write_block(&mut self, block_type: u32, body: &[u8]) {
        let Some(writer) = self.writer.as_mut() else {
            return;
        };
        let total = (12 + body.len()) as u32;
        let result = writer
            .write_all(&block_type.to_le_bytes())
            .and_then(|_| writer.write_all(&total.to_le_bytes()))
            .and_then(|_| writer.write_all(body))
            .and_then(|_| writer.write_all(&total.to_le_bytes()));
        match result {
            Ok(()) => self.bytes_written += total as u64,
            Err(e) => self.fail(e),
        }
    }

    /// Flushed after every recorded chunk so an export (a plain file
    /// copy) always sees whole blocks.
    fn flush(&mut self) {
        if let Some(writer) = self.writer.as_mut() {
            if let Err(e) = writer.flush() {
                self.fail(e);
            }
        }
    }

    fn fail(&mut self, e: std::io::Error) {
        self.error = Some(format!("recording stopped: {e}"));
        self.writer = None;
    }
}

impl Drop for Recorder {
    /// The file holds decrypted traffic: never leave it behind. An export
    /// is a separate copy, so it's unaffected.
    fn drop(&mut self) {
        self.writer = None; // close the handle before deleting
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Opens the recording file so other processes can read it but can't
/// delete it, which is what stops a second running instance's startup
/// cleanup from deleting this live recording. (Rust's default share mode
/// on Windows allows deletion.)
fn open_exclusive(path: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true).truncate(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_SHARE_READ: u32 = 0x1;
        options.share_mode(FILE_SHARE_READ);
    }
    options.open(path)
}

fn new_stream(local: SocketAddr, remote: SocketAddr, transport: Transport, rewrite: bool) -> Stream {
    let mut shown_local = local;
    let mut shown_remote = remote;
    let mut notes = Vec::new();
    // Only TCP: the encrypted-port convention doesn't carry over to UDP
    // the same way (443/udp is QUIC, which this doesn't handle yet).
    if rewrite && transport == Transport::Tcp {
        for (real, shown) in [(local, &mut shown_local), (remote, &mut shown_remote)] {
            if let Some(port) = rewritten_port(real.port()) {
                shown.set_port(port);
                notes.push(format!("real port {} (shown as {port} so Wireshark decodes the plaintext)", real.port()));
            }
        }
    }
    let seed = fnv1a(format!("{local}{remote}{}", now_micros()).as_bytes());
    Stream {
        local: shown_local,
        remote: shown_remote,
        encrypted: false,
        opened: false,
        closed: false,
        local_seq: (seed as u32).wrapping_add(1),
        remote_seq: ((seed >> 32) as u32).wrapping_add(1),
        port_note: if notes.is_empty() { None } else { Some(notes.join("; ")) },
    }
}

/// Real addresses where they parse, stable placeholders otherwise.
/// Returns whether any placeholder was used.
fn endpoints(event: &DataEvent) -> (SocketAddr, SocketAddr, bool) {
    let conn = &event.connection;
    let local = parse_addr(&conn.local_addr);
    let remote = parse_addr(&conn.remote_addr);
    let mut synthetic = false;

    let local = match local {
        Some(addr) => addr,
        None => {
            synthetic = true;
            let h = fnv1a(format!("{}:{}", conn.process_id, conn.seq).as_bytes());
            let port = parse_port(&conn.local_addr).unwrap_or(49152 + (conn.seq % 16384) as u16);
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 18, (h >> 8) as u8, (h as u8).max(1))), port)
        }
    };
    let remote = match remote {
        Some(addr) => addr,
        None => {
            synthetic = true;
            // Keyed by hostname when known, so every connection to the
            // same host shares one placeholder IP.
            let seed = match &conn.remote_host {
                Some(host) => host.clone(),
                None => host_part(&conn.remote_addr).unwrap_or_else(|| format!("{}:{}", conn.process_id, conn.seq)),
            };
            let h = fnv1a(seed.as_bytes());
            let port = parse_port(&conn.remote_addr).unwrap_or(0);
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 19, (h >> 8) as u8, (h as u8).max(1))), port)
        }
    };
    // One packet can't mix address families.
    if local.is_ipv4() != remote.is_ipv4() {
        let to6 = |a: SocketAddr| SocketAddr::new(IpAddr::V6(to_v6(a.ip())), a.port());
        return (to6(local), to6(remote), synthetic);
    }
    (local, remote, synthetic)
}

/// Accepts `1.2.3.4:80`, `[::1]:80`, and the bracket-less IPv6 form the
/// Java agent produces (`0:0:0:0:0:0:0:1:80`). IPv4-mapped IPv6 becomes
/// plain IPv4.
fn parse_addr(s: &str) -> Option<SocketAddr> {
    let s = s.trim().trim_start_matches('/');
    let addr = s.parse::<SocketAddr>().ok().or_else(|| {
        let (host, port) = s.rsplit_once(':')?;
        let ip: IpAddr = host.trim_start_matches('[').trim_end_matches(']').parse().ok()?;
        Some(SocketAddr::new(ip, port.parse().ok()?))
    })?;
    Some(SocketAddr::new(addr.ip().to_canonical(), addr.port()))
}

fn parse_port(s: &str) -> Option<u16> {
    s.rsplit_once(':').and_then(|(_, port)| port.parse().ok())
}

fn host_part(s: &str) -> Option<String> {
    let (host, _) = s.rsplit_once(':')?;
    if host.is_empty() || host == "unknown" {
        None
    } else {
        Some(host.to_string())
    }
}

/// Raw socket bytes that start like an encrypted record: TLS (TCP),
/// DTLS or a QUIC long-header packet with a known version (UDP).
fn looks_encrypted(bytes: &[u8], transport: Transport) -> bool {
    match transport {
        Transport::Tcp => bytes.len() >= 3 && (0x14..=0x17).contains(&bytes[0]) && bytes[1] == 0x03 && bytes[2] <= 0x04,
        Transport::Udp => {
            let dtls = bytes.len() >= 3 && (0x14..=0x19).contains(&bytes[0]) && bytes[1] == 0xFE && bytes[2] >= 0xFC;
            let quic = bytes.len() >= 7 && bytes[0] & 0xC0 == 0xC0 && {
                let version = u32::from_be_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]);
                version == 1 || version == 0x6b33_43cf || version & 0xFFFF_FF00 == 0xFF00_0000
            };
            dtls || quic
        }
    }
}

fn connection_summary(event: &DataEvent, stream: &Stream, synthetic: bool) -> String {
    let conn = &event.connection;
    let mut parts = vec![if conn.process_id == 0 {
        format!("{PRODUCT}: MITM proxy, captured via {:?}", event.source)
    } else {
        let name = if conn.process_name.is_empty() { "process" } else { conn.process_name.as_str() };
        format!("{PRODUCT}: {name} (pid {}), captured via {:?}", conn.process_id, event.source)
    }];
    if let Some(host) = &conn.remote_host {
        parts.push(format!("host {host}"));
    }
    if synthetic {
        parts.push(format!(
            "placeholder IPs (198.18.0.0/15); real local \"{}\", remote \"{}\"",
            conn.local_addr, conn.remote_addr
        ));
    }
    if let Some(note) = &stream.port_note {
        parts.push(note.clone());
    }
    parts.join(" | ")
}

fn edited_comment(original: &[u8]) -> String {
    let shown = &original[..original.len().min(MAX_ORIGINAL_IN_COMMENT)];
    let mut out = format!("EDITED by {PRODUCT}. Original {} bytes: ", original.len());
    for &b in shown {
        match b {
            b'\\' => out.push_str("\\\\"),
            b'\r' => out.push_str("\\r"),
            b'\n' => out.push_str("\\n"),
            b'\t' => out.push_str("\\t"),
            0x20..=0x7E => out.push(b as char),
            _ => out.push_str(&format!("\\x{b:02x}")),
        }
    }
    if original.len() > shown.len() {
        out.push_str(&format!(" ... ({} more bytes)", original.len() - shown.len()));
    }
    out
}

// ---- packet helpers ------------------------------------------------

const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;
const TCP_FIN: u8 = 0x01;
const TCP_SYN: u8 = 0x02;
const TCP_PSH: u8 = 0x08;
const TCP_ACK: u8 = 0x10;

fn to_v6(ip: IpAddr) -> Ipv6Addr {
    match ip {
        IpAddr::V4(v4) => v4.to_ipv6_mapped(),
        IpAddr::V6(v6) => v6,
    }
}

fn sum_words(data: &[u8], mut sum: u32) -> u32 {
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        sum += u16::from_be_bytes([c[0], c[1]]) as u32;
    }
    if let [last] = chunks.remainder() {
        sum += (*last as u32) << 8;
    }
    sum
}

fn finish_checksum(mut sum: u32) -> u16 {
    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

fn transport_checksum(src: IpAddr, dst: IpAddr, protocol: u8, segment: &[u8]) -> u16 {
    let mut pseudo = Vec::with_capacity(40);
    match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            pseudo.extend_from_slice(&s.octets());
            pseudo.extend_from_slice(&d.octets());
            pseudo.push(0);
            pseudo.push(protocol);
            pseudo.extend_from_slice(&(segment.len() as u16).to_be_bytes());
        }
        _ => {
            pseudo.extend_from_slice(&to_v6(src).octets());
            pseudo.extend_from_slice(&to_v6(dst).octets());
            pseudo.extend_from_slice(&(segment.len() as u32).to_be_bytes());
            pseudo.extend_from_slice(&[0, 0, 0, protocol]);
        }
    }
    finish_checksum(sum_words(segment, sum_words(&pseudo, 0)))
}

fn push_option(body: &mut Vec<u8>, code: u16, value: &[u8]) {
    let value = &value[..value.len().min(u16::MAX as usize)];
    body.extend_from_slice(&code.to_le_bytes());
    body.extend_from_slice(&(value.len() as u16).to_le_bytes());
    body.extend_from_slice(value);
    pad4(body);
}

fn push_end_of_options(body: &mut Vec<u8>) {
    body.extend_from_slice(&[0, 0, 0, 0]);
}

fn pad4(body: &mut Vec<u8>) {
    while body.len() % 4 != 0 {
        body.push(0);
    }
}

fn now_micros() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_micros() as u64).unwrap_or(0)
}

fn fnv1a(data: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in data {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01B3);
    }
    h
}

#[cfg(test)]
mod tests {
    use super::*;
    use shared::ConnectionId;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("reflecthook-pcap-test-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    fn event(seq: u64, local: &str, remote: &str, source: Source, dir: Direction, bytes: &[u8]) -> DataEvent {
        DataEvent {
            connection: ConnectionId {
                process_id: 4242,
                process_name: "client.exe".into(),
                local_addr: local.into(),
                remote_addr: remote.into(),
                remote_host: None,
                seq,
            },
            source,
            direction: dir,
            bytes: bytes.to_vec(),
            chunk_seq: 0,
            quic_impl: None,
            transport: Transport::Tcp,
        }
    }

    /// Parses the file back block by block: checks every block's two
    /// length fields agree and returns (block type, body) pairs.
    fn blocks(path: &Path) -> Vec<(u32, Vec<u8>)> {
        let data = std::fs::read(path).unwrap();
        let mut out = Vec::new();
        let mut i = 0;
        while i < data.len() {
            let block_type = u32::from_le_bytes(data[i..i + 4].try_into().unwrap());
            let len = u32::from_le_bytes(data[i + 4..i + 8].try_into().unwrap()) as usize;
            assert_eq!(len % 4, 0, "block length must be 4-aligned");
            let trailer = u32::from_le_bytes(data[i + len - 4..i + len].try_into().unwrap()) as usize;
            assert_eq!(len, trailer, "leading and trailing block lengths differ");
            out.push((block_type, data[i + 8..i + len - 4].to_vec()));
            i += len;
        }
        out
    }

    fn packets(path: &Path) -> Vec<Vec<u8>> {
        blocks(path)
            .into_iter()
            .filter(|(t, _)| *t == 6)
            .map(|(_, b)| {
                let caplen = u32::from_le_bytes(b[12..16].try_into().unwrap()) as usize;
                b[20..20 + caplen].to_vec()
            })
            .collect()
    }

    /// TCP payload of an IPv4 packet.
    fn tcp_payload(packet: &[u8]) -> &[u8] {
        let ihl = (packet[0] & 0x0F) as usize * 4;
        let doff = (packet[ihl + 12] >> 4) as usize * 4;
        &packet[ihl + doff..]
    }

    fn all_payload(path: &Path) -> Vec<u8> {
        packets(path).iter().flat_map(|p| tcp_payload(p).to_vec()).collect()
    }

    #[test]
    fn writes_valid_blocks_with_handshake_and_data() {
        let dir = temp_dir("basic");
        let mut rec = Recorder::new(&dir);
        assert!(rec.error().is_none(), "{:?}", rec.error());
        rec.record(&event(1, "10.0.0.2:50000", "93.184.216.34:443", Source::OpenSsl, Direction::ClientToServer, b"GET / HTTP/1.1\r\n\r\n"), None);
        let b = blocks(rec.path());
        assert_eq!(b[0].0, 0x0A0D_0D0A);
        assert_eq!(b[1].0, 1, "interface description before first packet");
        let p = packets(rec.path());
        assert_eq!(p.len(), 4, "SYN, SYN-ACK, ACK, data");
        assert_eq!(tcp_payload(&p[3]), b"GET / HTTP/1.1\r\n\r\n");
        // Port 443 rewritten to 80 (destination port of the data packet).
        assert_eq!(u16::from_be_bytes([p[3][22], p[3][23]]), 80);
        assert_eq!(rec.bytes_written(), std::fs::metadata(rec.path()).unwrap().len());
    }

    #[test]
    fn raw_ciphertext_is_dropped_when_decrypted_data_exists() {
        let dir = temp_dir("dedup");
        let mut rec = Recorder::new(&dir);
        let (l, r) = ("10.0.0.2:50001", "93.184.216.34:443");
        rec.record(&event(1, l, r, Source::PlainSocket, Direction::ClientToServer, &[0x16, 0x03, 0x01, 0x00, 0x05, 1, 2, 3, 4, 5]), None);
        rec.record(&event(2, l, r, Source::OpenSsl, Direction::ClientToServer, b"GET /a HTTP/1.1\r\n\r\n"), None);
        rec.record(&event(1, l, r, Source::PlainSocket, Direction::ClientToServer, &[0x17, 0x03, 0x03, 0x00, 0x02, 9, 9]), None);
        rec.record(&event(1, l, r, Source::PlainSocket, Direction::ClientToServer, b"\x01\x02 continuation of a record"), None);
        assert_eq!(all_payload(rec.path()), b"GET /a HTTP/1.1\r\n\r\n");
    }

    #[test]
    fn starttls_halves_merge_into_one_stream() {
        let dir = temp_dir("starttls");
        let mut rec = Recorder::new(&dir);
        let (l, r) = ("10.0.0.2:50002", "10.0.0.9:587");
        rec.record(&event(1, l, r, Source::PlainSocket, Direction::ClientToServer, b"EHLO me\r\n"), None);
        rec.record(&event(1, l, r, Source::PlainSocket, Direction::ClientToServer, b"STARTTLS\r\n"), None);
        rec.record(&event(1, l, r, Source::PlainSocket, Direction::ClientToServer, &[0x16, 0x03, 0x01, 0, 1, 0]), None);
        rec.record(&event(1, l, r, Source::OpenSsl, Direction::ClientToServer, b"MAIL FROM:<a@b>\r\n"), None);
        assert_eq!(all_payload(rec.path()), b"EHLO me\r\nSTARTTLS\r\nMAIL FROM:<a@b>\r\n");
        // One handshake only: the halves share one connection.
        let syns = packets(rec.path()).iter().filter(|p| p[33] == TCP_SYN).count();
        assert_eq!(syns, 1);
    }

    #[test]
    fn placeholder_addresses_and_comments() {
        let dir = temp_dir("synthetic");
        let mut rec = Recorder::new(&dir);
        let mut e = event(7, "", "example.com:443", Source::MitmProxy, Direction::ClientToServer, b"GET / HTTP/1.1\r\n\r\n");
        e.connection.process_id = 0;
        e.connection.remote_host = Some("example.com".into());
        rec.record(&e, Some(b"GET /original HTTP/1.1\r\n\r\n"));
        let p = packets(rec.path());
        assert_eq!(p[0][12..14], [198, 18]);
        assert_eq!(p[0][16..18], [198, 19]);
        let text = String::from_utf8_lossy(&std::fs::read(rec.path()).unwrap()).to_string();
        assert!(text.contains("MITM proxy"));
        assert!(text.contains("host example.com"));
        assert!(text.contains("real port 443"));
        assert!(text.contains("EDITED by ReflectHook. Original 26 bytes: GET /original HTTP/1.1\\r\\n\\r\\n"));
    }

    #[test]
    fn parses_address_formats() {
        assert_eq!(parse_addr("1.2.3.4:80"), Some("1.2.3.4:80".parse().unwrap()));
        assert_eq!(parse_addr("[::1]:443"), Some("[::1]:443".parse().unwrap()));
        assert_eq!(parse_addr("0:0:0:0:0:0:0:1:8080"), Some("[::1]:8080".parse().unwrap()));
        assert_eq!(parse_addr("[::ffff:10.0.0.1]:25"), Some("10.0.0.1:25".parse().unwrap()));
        assert_eq!(parse_addr("unknown"), None);
        assert_eq!(parse_addr("example.com:443"), None);
        assert_eq!(parse_addr(""), None);
    }

    #[test]
    fn clear_restarts_the_file_and_export_copies_it() {
        let dir = temp_dir("clear");
        let mut rec = Recorder::new(&dir);
        rec.record(&event(1, "10.0.0.2:50003", "10.0.0.9:80", Source::PlainSocket, Direction::ClientToServer, b"hello"), None);
        rec.clear();
        let b = blocks(rec.path());
        assert_eq!(b.len(), 1, "only the section header after Clear");
        rec.record(&event(1, "10.0.0.2:50003", "10.0.0.9:80", Source::PlainSocket, Direction::ClientToServer, b"again"), None);
        let dest = dir.join("export.pcapng");
        rec.export_to(&dest).unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), std::fs::read(rec.path()).unwrap());
    }

    #[test]
    fn file_is_deleted_on_drop_and_leftovers_on_startup() {
        let dir = temp_dir("cleanup");
        std::fs::create_dir_all(&dir).unwrap();
        let leftover = dir.join("recording-1.pcapng");
        std::fs::write(&leftover, b"old").unwrap();
        let rec = Recorder::new(&dir);
        assert!(!leftover.exists(), "leftover from a crashed run must be deleted");
        let path = rec.path().to_path_buf();
        assert!(path.exists());
        drop(rec);
        assert!(!path.exists(), "recording must be deleted on exit");
    }

    // ---- Wireshark round trips -----------------------------------------
    //
    // These run the real `tshark` against our output, which is the only
    // meaningful check that the file decodes the way users will see it.
    // Skipped (with a message) when Wireshark isn't installed.

    fn tshark() -> Option<PathBuf> {
        let candidates = [PathBuf::from(r"C:\Program Files\Wireshark\tshark.exe"), PathBuf::from("tshark")];
        candidates.into_iter().find(|c| std::process::Command::new(c).arg("--version").output().is_ok_and(|o| o.status.success()))
    }

    fn tshark_fields(path: &Path, filter: &str, fields: &[&str]) -> Option<Vec<String>> {
        let Some(tshark) = tshark() else {
            eprintln!("tshark not found; skipping Wireshark round-trip check");
            return None;
        };
        let mut cmd = std::process::Command::new(tshark);
        cmd.arg("-r").arg(path).args(["-Y", filter, "-T", "fields"]);
        for f in fields {
            cmd.args(["-e", f]);
        }
        let out = cmd.output().unwrap();
        assert!(out.status.success(), "tshark failed: {}", String::from_utf8_lossy(&out.stderr));
        Some(String::from_utf8_lossy(&out.stdout).lines().map(str::to_string).collect())
    }

    #[test]
    fn wireshark_decodes_https_plaintext_as_http() {
        let dir = temp_dir("ws-http");
        let mut rec = Recorder::new(&dir);
        let (l, r) = ("10.0.0.2:50010", "93.184.216.34:443");
        rec.record(&event(1, l, r, Source::PlainSocket, Direction::ClientToServer, &[0x16, 0x03, 0x01, 0x00, 0x01, 0x01]), None);
        rec.record(&event(2, l, r, Source::OpenSsl, Direction::ClientToServer, b"GET /hello HTTP/1.1\r\nHost: example.com\r\n\r\n"), None);
        rec.record(
            &event(2, l, r, Source::OpenSsl, Direction::ServerToClient, b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"),
            Some(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nworld"),
        );
        rec.close_connection(4242, 2);
        let Some(requests) = tshark_fields(rec.path(), "http.request", &["http.request.method", "http.request.uri", "frame.interface_name"]) else {
            return;
        };
        assert_eq!(requests, vec!["GET\t/hello\tclient.exe (pid 4242)"]);
        let responses = tshark_fields(rec.path(), "http.response", &["http.response.code", "http.file_data"]).unwrap();
        assert_eq!(responses.len(), 1);
        assert!(responses[0].starts_with("200\t"), "{responses:?}");
        let edited = tshark_fields(rec.path(), "frame.comment contains \"EDITED\"", &["frame.number"]).unwrap();
        assert_eq!(edited.len(), 1);
        let bad = tshark_fields(rec.path(), "_ws.expert.severity >= warning || tls", &["frame.number", "_ws.expert.message"]).unwrap();
        assert!(bad.is_empty(), "Wireshark reported problems: {bad:?}");
    }

    #[test]
    fn wireshark_decodes_http2_with_preface() {
        let dir = temp_dir("ws-h2");
        let mut rec = Recorder::new(&dir);
        let (l, r) = ("10.0.0.2:50011", "93.184.216.34:443");
        let mut client = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
        client.extend_from_slice(&[0, 0, 0, 4, 0, 0, 0, 0, 0]); // empty SETTINGS
        // HEADERS (stream 1, END_STREAM|END_HEADERS): :method GET, :scheme https, :path /, :authority a
        client.extend_from_slice(&[0, 0, 7, 1, 5, 0, 0, 0, 1, 0x82, 0x87, 0x84, 0x41, 0x02, b'a', b'b']);
        rec.record(&event(1, l, r, Source::BoringSsl, Direction::ClientToServer, &client), None);
        let Some(frames) = tshark_fields(rec.path(), "http2.type == 1", &["http2.header.name"]) else {
            return;
        };
        assert_eq!(frames.len(), 1, "HEADERS frame decoded: {frames:?}");
        assert!(frames[0].contains(":method") && frames[0].contains(":path"), "{frames:?}");
    }

    #[test]
    fn wireshark_decodes_starttls_smtp_and_udp() {
        let dir = temp_dir("ws-smtp");
        let mut rec = Recorder::new(&dir);
        let (l, r) = ("10.0.0.2:50012", "10.0.0.9:25");
        rec.record(&event(1, l, r, Source::PlainSocket, Direction::ServerToClient, b"220 mail ESMTP\r\n"), None);
        rec.record(&event(1, l, r, Source::PlainSocket, Direction::ClientToServer, b"EHLO me\r\n"), None);
        rec.record(&event(1, l, r, Source::PlainSocket, Direction::ServerToClient, b"250 STARTTLS\r\n"), None);
        rec.record(&event(1, l, r, Source::PlainSocket, Direction::ClientToServer, b"STARTTLS\r\n"), None);
        rec.record(&event(1, l, r, Source::PlainSocket, Direction::ServerToClient, b"220 go ahead\r\n"), None);
        rec.record(&event(1, l, r, Source::PlainSocket, Direction::ClientToServer, &[0x16, 0x03, 0x01, 0, 1, 0]), None);
        rec.record(&event(1, l, r, Source::OpenSsl, Direction::ClientToServer, b"MAIL FROM:<a@b.c>\r\n"), None);
        let mut dns = event(3, "10.0.0.2:53000", "8.8.8.8:53", Source::PlainSocket, Direction::ClientToServer, &[
            0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0, 0, 1, 0, 1,
        ]);
        dns.transport = Transport::Udp;
        rec.record(&dns, None);
        // `smtp.command_line` rather than `smtp.req.command`: Wireshark
        // fills the latter with only the first 4 characters of an
        // argument-less command ("STAR" for STARTTLS).
        let Some(commands) = tshark_fields(rec.path(), "smtp.req", &["smtp.command_line"]) else {
            return;
        };
        let commands: Vec<String> = commands.iter().map(|c| c.replace("\\r\\n", "").trim().to_string()).collect();
        assert_eq!(commands, vec!["EHLO me", "STARTTLS", "MAIL FROM:<a@b.c>"]);
        let queries = tshark_fields(rec.path(), "dns.qry.name", &["dns.qry.name"]).unwrap();
        assert_eq!(queries, vec!["example.com"]);
    }

    #[test]
    fn wireshark_reads_ipv6_and_large_chunks() {
        let dir = temp_dir("ws-v6");
        let mut rec = Recorder::new(&dir);
        let body = vec![b'x'; 200_000];
        let mut response = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
        response.extend_from_slice(&body);
        let (l, r) = ("0:0:0:0:0:0:0:1:50013", "[::1]:8443");
        rec.record(&event(1, l, r, Source::Jsse, Direction::ClientToServer, b"GET /big HTTP/1.1\r\nHost: x\r\n\r\n"), None);
        rec.record(&event(1, l, r, Source::Jsse, Direction::ServerToClient, &response), None);
        let Some(lens) = tshark_fields(rec.path(), "http.response", &["http.content_length", "ipv6.dst"]) else {
            return;
        };
        assert_eq!(lens, vec!["200000\t::1"]);
    }
}
