//! The local TLS-terminating MITM proxy — the genuinely new capability
//! Echo Mirage never had. Accepts a plain TCP connection, reads the
//! ClientHello far enough to learn the SNI, issues a leaf cert for that
//! host on the fly (signed by our local root CA), completes a real TLS
//! server handshake with the client, then dials a real TLS client
//! connection to the actual upstream host and relays between the two.
//!
//! Phase status (see project plan):
//!   - SNI-based dynamic cert issuance: implemented.
//!   - Observing plaintext both directions: implemented.
//!   - Routing chunks through the rules engine for intercept/edit-before-
//!     forward: implemented (Phase 4) — see `relay_direction` below.
//!   - Certificate-pinning / handshake-failure diagnostics: minimal so far;
//!     errors are reported as `Diagnostic`-shaped strings over the same
//!     channel used for hook diagnostics, not yet classified by cause.

use crate::ca::{issue_leaf, RootCa};
use crate::intercept::{InterceptState, PendingKey};
use crate::rules::RuleSet;
use anyhow::{Context, Result};
use shared::{ConnectionId, DataEvent, Direction, InterceptDecision, RuleAction, Source};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName};
use tokio_rustls::rustls::{ClientConfig, ServerConfig};
use tokio_rustls::{LazyConfigAcceptor, TlsConnector};

pub struct ProxyConfig {
    pub listen_addr: std::net::SocketAddr,
    /// Real upstream port to connect to (TLS MITM needs a concrete target;
    /// unlike a transparent proxy we don't yet do original-destination
    /// redirection — that's the OS-level piece a future redirector module
    /// would add).
    pub upstream_port: u16,
    /// Additional CA certificates to trust when verifying the *upstream*
    /// server, alongside the normal public root store. Needed for
    /// internal/corporate CAs that aren't publicly trusted — and for
    /// local test fixtures with their own self-signed CA. Deliberately
    /// additive, not a replacement: we don't want to weaken verification
    /// of real public targets just because this field exists. Found
    /// necessary by actually running this against `echo-server`'s
    /// self-signed test CA, not anticipated up front.
    pub extra_trusted_roots: Vec<CertificateDer<'static>>,
    /// Override for where to actually dial upstream, instead of resolving
    /// the client's SNI as a real DNS hostname. The SNI is still what gets
    /// used for leaf-cert issuance and upstream TLS server-name
    /// verification — only the *transport* address changes. Default
    /// (`None`) is the correct real-world behavior (SNI usually *is* the
    /// real hostname you want to reach); this exists for testing against
    /// a local fixture under a synthetic SNI that doesn't resolve via real
    /// DNS, found necessary while testing against `echo-server`.
    pub upstream_connect_override: Option<std::net::IpAddr>,
}

pub async fn run(
    config: ProxyConfig,
    root_ca: Arc<RootCa>,
    rules: Arc<RwLock<RuleSet>>,
    intercept_state: Arc<InterceptState>,
    event_tx: mpsc::Sender<DataEvent>,
    diagnostic_tx: mpsc::Sender<String>,
) -> Result<()> {
    let listener = TcpListener::bind(config.listen_addr).await?;
    let extra_trusted_roots = Arc::new(config.extra_trusted_roots);
    let next_connection_seq = Arc::new(AtomicU64::new(1));
    loop {
        let (stream, peer_addr) = listener.accept().await?;
        let root_ca = root_ca.clone();
        let rules = rules.clone();
        let intercept_state = intercept_state.clone();
        let event_tx = event_tx.clone();
        let diagnostic_tx = diagnostic_tx.clone();
        let upstream_port = config.upstream_port;
        let extra_trusted_roots = extra_trusted_roots.clone();
        let upstream_connect_override = config.upstream_connect_override;
        let connection_seq = next_connection_seq.fetch_add(1, Ordering::Relaxed);

        tokio::spawn(async move {
            if let Err(e) = handle_connection(
                stream,
                peer_addr,
                connection_seq,
                root_ca,
                upstream_port,
                upstream_connect_override,
                &extra_trusted_roots,
                rules,
                intercept_state,
                event_tx,
            )
            .await
            {
                let _ = diagnostic_tx
                    .send(format!("MITM connection from {peer_addr} failed: {e:#}"))
                    .await;
            }
        });
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_connection(
    stream: tokio::net::TcpStream,
    peer_addr: std::net::SocketAddr,
    connection_seq: u64,
    root_ca: Arc<RootCa>,
    upstream_port: u16,
    upstream_connect_override: Option<std::net::IpAddr>,
    extra_trusted_roots: &[CertificateDer<'static>],
    rules: Arc<RwLock<RuleSet>>,
    intercept_state: Arc<InterceptState>,
    event_tx: mpsc::Sender<DataEvent>,
) -> Result<()> {
    // Peek the ClientHello (without a ServerConfig yet) to learn the SNI,
    // then build a ServerConfig with a freshly minted cert for that name.
    let acceptor = LazyConfigAcceptor::new(tokio_rustls::rustls::server::Acceptor::default(), stream);
    let start = acceptor.await.context("TLS handshake did not start (not a TLS client?)")?;

    let sni = start
        .client_hello()
        .server_name()
        .map(|s| s.to_string())
        .context("client did not send SNI — can't choose a leaf cert without it yet")?;

    let (leaf_cert, leaf_key) = issue_leaf(&root_ca, &sni)?;
    let leaf_der: CertificateDer<'static> = leaf_cert.der().clone();
    let chain = vec![leaf_der, root_ca.cert_der.clone()];
    let key_der = tokio_rustls::rustls::pki_types::PrivateKeyDer::try_from(
        leaf_key.serialize_der(),
    )
    .map_err(|e| anyhow::anyhow!("bad leaf private key encoding: {e}"))?;

    let server_config = Arc::new(
        ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(chain, key_der)?,
    );

    let client_tls = start.into_stream(server_config).await?;

    // Dial the real upstream with a normal (verifying) TLS client — we are
    // not weakening trust on the far side, only intercepting on the near
    // side, consistent with the "least invasive, preserve behavior" goal.
    let mut root_store = tokio_rustls::rustls::RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    for extra in extra_trusted_roots {
        root_store.add(extra.clone())?;
    }
    let client_config = Arc::new(
        ClientConfig::builder()
            .with_root_certificates(root_store)
            .with_no_client_auth(),
    );
    let connector = TlsConnector::from(client_config);
    let server_name = ServerName::try_from(sni.clone())
        .map_err(|_| anyhow::anyhow!("invalid SNI as a DNS name: {sni}"))?;
    let upstream_tcp = match upstream_connect_override {
        Some(ip) => tokio::net::TcpStream::connect((ip, upstream_port)).await?,
        None => tokio::net::TcpStream::connect((sni.as_str(), upstream_port)).await?,
    };
    let upstream_tls = connector.connect(server_name, upstream_tcp).await?;

    let connection = ConnectionId {
        process_id: 0, // unknown: the MITM path doesn't run inside the target process
        process_name: String::new(),
        local_addr: peer_addr.to_string(),
        remote_addr: format!("{sni}:{upstream_port}"),
        remote_host: Some(sni),
        seq: connection_seq,
    };

    relay(client_tls, upstream_tls, connection, rules, intercept_state, event_tx).await
}

async fn relay(
    client: tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
    upstream: tokio_rustls::client::TlsStream<tokio::net::TcpStream>,
    connection: ConnectionId,
    rules: Arc<RwLock<RuleSet>>,
    intercept_state: Arc<InterceptState>,
    event_tx: mpsc::Sender<DataEvent>,
) -> Result<()> {
    let (client_read, client_write) = tokio::io::split(client);
    let (upstream_read, upstream_write) = tokio::io::split(upstream);

    let client_to_server = relay_direction(
        client_read,
        upstream_write,
        connection.clone(),
        Direction::ClientToServer,
        rules.clone(),
        intercept_state.clone(),
        event_tx.clone(),
    );
    let server_to_client = relay_direction(
        upstream_read,
        client_write,
        connection,
        Direction::ServerToClient,
        rules,
        intercept_state,
        event_tx,
    );

    tokio::join!(client_to_server, server_to_client);
    Ok(())
}

/// One direction of one connection: read a chunk, consult the rules
/// engine, then either forward it straight away, hold it for the
/// Intercept tab to edit/forward/drop, or drop it silently. Each
/// direction runs as its own `async` block (joined in `relay` above) so
/// one side holding on a human decision doesn't block the other.
async fn relay_direction<R, W>(
    mut reader: R,
    mut writer: W,
    connection: ConnectionId,
    direction: Direction,
    rules: Arc<RwLock<RuleSet>>,
    intercept_state: Arc<InterceptState>,
    event_tx: mpsc::Sender<DataEvent>,
) where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    let mut buf = [0u8; 16 * 1024];
    let mut chunk_seq = 0u64;
    loop {
        let n = match reader.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };

        let event = DataEvent {
            connection: connection.clone(),
            source: Source::MitmProxy,
            direction,
            bytes: buf[..n].to_vec(),
            chunk_seq,
            quic_impl: None,
            transport: Default::default(),
        };
        let key = PendingKey {
            nonce: crate::intercept::next_nonce(),
            process_id: connection.process_id,
            connection_seq: connection.seq,
            client_to_server: matches!(direction, Direction::ClientToServer),
            chunk_seq,
        };
        chunk_seq += 1;

        let action = { rules.read().unwrap().decide(&event) };

        let bytes_to_write = match &action {
            RuleAction::Forward => {
                let _ = event_tx.send(event).await;
                Some(buf[..n].to_vec())
            }
            RuleAction::Drop => {
                // Silent per the rule's own semantics — the Connections
                // tab intentionally doesn't show dropped chunks, since it
                // reflects what actually crossed the wire.
                None
            }
            RuleAction::Intercept => {
                let (tx, rx) = oneshot::channel();
                intercept_state.register(key, event, tx);
                match rx.await {
                    Ok(InterceptDecision::Forward { bytes }) => Some(bytes),
                    Ok(InterceptDecision::Drop) => None,
                    // Sender dropped without resolving — e.g. the engine
                    // is shutting down. Fail safe by not forwarding
                    // unreviewed bytes.
                    Err(_) => None,
                }
            }
        };

        if let Some(bytes) = bytes_to_write {
            // If a human edited these bytes, what actually went out
            // differs from what was first observed — log what was
            // *actually sent*, not the pre-edit chunk, so the Connections
            // tab matches real wire behavior.
            if !matches!(action, RuleAction::Forward) {
                let _ = event_tx
                    .send(DataEvent {
                        connection: connection.clone(),
                        source: Source::MitmProxy,
                        direction,
                        bytes: bytes.clone(),
                        chunk_seq: key.chunk_seq,
                        quic_impl: None,
                        transport: Default::default(),
                    })
                    .await;
            }
            if writer.write_all(&bytes).await.is_err() {
                break;
            }
        } else {
            intercept_state.discard(&key);
        }
    }
}
