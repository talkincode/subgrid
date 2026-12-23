//! Strict TLS 1.3 console listener configuration via `rustls`.

use rustls::ServerConfig;
use rustls::pki_types::CertificateDer;
use std::fs::File;
use std::io::BufReader;
use std::path::Path;
use std::sync::Arc;
use tokio_rustls::TlsAcceptor;

/// Build a strict TLS 1.3-only `TlsAcceptor` from PEM certificate chain and private key files.
pub fn load_tls13_acceptor(
    cert_path: impl AsRef<Path>,
    key_path: impl AsRef<Path>,
) -> Result<TlsAcceptor, String> {
    let cert_file = File::open(cert_path.as_ref()).map_err(|e| {
        format!(
            "failed to open TLS certificate {}: {e}",
            cert_path.as_ref().display()
        )
    })?;
    let mut cert_reader = BufReader::new(cert_file);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("failed to parse TLS certificate PEM: {e}"))?;
    if certs.is_empty() {
        return Err("TLS certificate file contains no certificates".to_owned());
    }

    let key_file = File::open(key_path.as_ref()).map_err(|e| {
        format!(
            "failed to open TLS private key {}: {e}",
            key_path.as_ref().display()
        )
    })?;
    let mut key_reader = BufReader::new(key_file);
    let key = rustls_pemfile::private_key(&mut key_reader)
        .map_err(|e| format!("failed to parse TLS private key PEM: {e}"))?
        .ok_or_else(|| "TLS private key file contains no supported private key".to_owned())?;

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server_cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("failed to configure TLS 1.3 protocol version: {e}"))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| format!("invalid TLS certificate/key pair: {e}"))?;

    Ok(TlsAcceptor::from(Arc::new(server_cfg)))
}
