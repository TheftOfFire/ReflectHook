//! Local root CA + dynamic per-host leaf certificate issuance.
//!
//! This is the Burp-style piece Echo Mirage never had. The root CA is
//! generated once, stored locally, and never leaves this machine. Leaf
//! certs are generated on demand per SNI/host and are *not* persisted by
//! default (cheap to regenerate; avoids a growing pile of cert files).
//!
//! Trusting the root CA on this machine is a separate, explicit, manual
//! step (see setup instructions) — this module never installs anything
//! into a trust store itself.

use anyhow::{Context, Result};
use rcgen::{CertificateParams, DistinguishedName, DnType, Issuer, KeyPair};
use rustls_pki_types::CertificateDer;
use std::path::{Path, PathBuf};

pub struct RootCa {
    pub key_pair: KeyPair,
    pub cert_der: CertificateDer<'static>,
}

/// Where the CA key/cert live. Private key permissions matter here — this
/// is the one secret in the whole system whose compromise would let
/// someone mint certs trusted by this machine.
pub fn default_ca_dir() -> Result<PathBuf> {
    let dir = dirs_local_app_data()?.join("ReflectHook").join("ca");
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn dirs_local_app_data() -> Result<PathBuf> {
    std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .context("LOCALAPPDATA not set")
}

/// Load the existing root CA from disk, or generate and persist a new one.
/// Called once at engine startup.
pub fn load_or_create(dir: &Path) -> Result<RootCa> {
    let key_path = dir.join("root-ca-key.pem");
    let cert_path = dir.join("root-ca-cert.pem");

    if key_path.exists() && cert_path.exists() {
        let key_pem = std::fs::read_to_string(&key_path)?;
        let cert_pem = std::fs::read_to_string(&cert_path)?;
        let key_pair = KeyPair::from_pem(&key_pem)?;
        let cert_der = pem_to_der(&cert_pem)?;
        return Ok(RootCa { key_pair, cert_der });
    }

    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "ReflectHook Local Interception CA");
    dn.push(DnType::OrganizationName, "ReflectHook (local, not for distribution)");
    params.distinguished_name = dn;
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign, rcgen::KeyUsagePurpose::CrlSign];

    let key_pair = KeyPair::generate()?;
    let cert = params.self_signed(&key_pair)?;

    std::fs::write(&key_path, key_pair.serialize_pem())?;
    std::fs::write(&cert_path, cert.pem())?;

    Ok(RootCa { key_pair, cert_der: cert.der().clone() })
}

fn pem_to_der(pem: &str) -> Result<CertificateDer<'static>> {
    let mut reader = std::io::Cursor::new(pem.as_bytes());
    let der = rustls_pemfile::certs(&mut reader)
        .next()
        .context("CA cert PEM file contained no certificate")??;
    Ok(CertificateDer::from(der.to_vec()))
}

/// Issue a leaf certificate for `host`, signed by the root CA, valid for
/// that single name (plus the name as a SAN). Not cached to disk — callers
/// should cache in memory per-SNI for the lifetime of the proxy.
pub fn issue_leaf(root: &RootCa, host: &str) -> Result<(rcgen::Certificate, KeyPair)> {
    let mut params = CertificateParams::new(vec![host.to_string()])?;
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, host);
    params.distinguished_name = dn;

    let leaf_key = KeyPair::generate()?;
    // `&KeyPair` implements `SigningKey` via rcgen's blanket `impl<S: SigningKey> SigningKey for &S`,
    // so we can reuse the root's key by reference here without needing to clone it.
    let issuer = Issuer::from_ca_cert_der(&root.cert_der, &root.key_pair)?;
    let cert = params.signed_by(&leaf_key, &issuer)?;
    Ok((cert, leaf_key))
}
