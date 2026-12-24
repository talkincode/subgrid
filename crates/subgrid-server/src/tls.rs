//! Strict TLS 1.3 console listener and TLS 1.3 mTLS remote Hub cluster
//! listener configuration via `rustls`.

use crate::security::PeerClientIp;
use axum::Router;
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use hyper_util::server::conn::auto::Builder as HyperBuilder;
use hyper_util::service::TowerToHyperService;
use rustls::pki_types::CertificateDer;
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::BufReader;
use std::path::Path;
use std::sync::Arc;
use subgrid_core::crypto::encode_hex;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;

/// Verified peer client certificate metadata injected into Axum request
/// extensions by the TLS 1.3 mTLS listener.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerClientCert {
    pub fingerprint_sha256: String,
}

/// Compute lowercase hex SHA-256 fingerprint of a DER-encoded X.509 certificate.
pub fn cert_der_sha256_hex(der: &[u8]) -> String {
    encode_hex(&Sha256::digest(der))
}

/// Compute lowercase hex SHA-256 fingerprint of the leaf certificate in a PEM file.
pub fn load_leaf_cert_sha256_hex(path: impl AsRef<Path>) -> Result<String, String> {
    let certs = load_certs(path.as_ref())?;
    Ok(cert_der_sha256_hex(certs[0].as_ref()))
}

fn load_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>, String> {
    let cert_file = File::open(path)
        .map_err(|e| format!("failed to open TLS certificate {}: {e}", path.display()))?;
    let mut cert_reader = BufReader::new(cert_file);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("failed to parse TLS certificate PEM: {e}"))?;
    if certs.is_empty() {
        return Err("TLS certificate file contains no certificates".to_owned());
    }
    Ok(certs)
}

fn load_private_key(path: &Path) -> Result<rustls::pki_types::PrivateKeyDer<'static>, String> {
    let key_file = File::open(path)
        .map_err(|e| format!("failed to open TLS private key {}: {e}", path.display()))?;
    let mut key_reader = BufReader::new(key_file);
    rustls_pemfile::private_key(&mut key_reader)
        .map_err(|e| format!("failed to parse TLS private key PEM: {e}"))?
        .ok_or_else(|| "TLS private key file contains no supported private key".to_owned())
}

/// Build a strict TLS 1.3-only `TlsAcceptor` from PEM certificate chain and private key files.
pub fn load_tls13_acceptor(
    cert_path: impl AsRef<Path>,
    key_path: impl AsRef<Path>,
) -> Result<TlsAcceptor, String> {
    let certs = load_certs(cert_path.as_ref())?;
    let key = load_private_key(key_path.as_ref())?;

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

/// Build a strict TLS 1.3-only **mTLS** `TlsAcceptor` requiring client
/// certificates signed by the provided Cluster CA PEM bundle.
pub fn load_tls13_mtls_acceptor(
    cert_path: impl AsRef<Path>,
    key_path: impl AsRef<Path>,
    client_ca_path: impl AsRef<Path>,
) -> Result<TlsAcceptor, String> {
    let certs = load_certs(cert_path.as_ref())?;
    let key = load_private_key(key_path.as_ref())?;
    let ca_certs = load_certs(client_ca_path.as_ref())?;

    let mut roots = RootCertStore::empty();
    for ca in ca_certs {
        roots
            .add(ca)
            .map_err(|e| format!("invalid cluster CA certificate: {e}"))?;
    }

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .build()
        .map_err(|e| format!("failed to build mTLS client verifier: {e}"))?;

    let server_cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("failed to configure TLS 1.3 protocol version: {e}"))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs, key)
        .map_err(|e| format!("invalid cluster TLS certificate/key pair: {e}"))?;

    Ok(TlsAcceptor::from(Arc::new(server_cfg)))
}

/// Serve an Axum `Router` over a strict TLS 1.3 mTLS listener, injecting the
/// verified peer client certificate SHA-256 fingerprint into request extensions.
pub async fn serve_tls13_mtls(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    app: Router,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> Result<(), String> {
    loop {
        if *shutdown.borrow() {
            return Ok(());
        }
        let accepted = tokio::select! {
            _ = shutdown.changed() => {
                return Ok(());
            }
            accepted = listener.accept() => accepted,
        };
        let (stream, peer) = accepted.map_err(|e| format!("mTLS accept error: {e}"))?;
        let acceptor = acceptor.clone();
        let app = app.clone();
        let peer_ip = PeerClientIp(peer.ip());
        tokio::spawn(async move {
            let Ok(tls_stream) = acceptor.accept(stream).await else {
                return;
            };
            let peer_fp = tls_stream
                .get_ref()
                .1
                .peer_certificates()
                .and_then(|certs| certs.first())
                .map(|leaf| cert_der_sha256_hex(leaf.as_ref()));
            let Some(fingerprint_sha256) = peer_fp else {
                return;
            };
            let peer_cert = PeerClientCert { fingerprint_sha256 };
            let io = TokioIo::new(tls_stream);
            let svc = tower::service_fn(move |mut req: hyper::Request<Incoming>| {
                let app = app.clone();
                let peer_cert = peer_cert.clone();
                async move {
                    req.extensions_mut().insert(peer_cert);
                    req.extensions_mut().insert(peer_ip);
                    app.oneshot(req).await
                }
            });
            let service = TowerToHyperService::new(svc);
            let _ = HyperBuilder::new(hyper_util::rt::TokioExecutor::new())
                .http1_only()
                .serve_connection(io, service)
                .await;
        });
    }
}
