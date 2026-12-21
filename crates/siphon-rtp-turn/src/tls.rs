//! TLS material for the `turns:` (TURN-over-TLS) listener.
//!
//! Pure-Rust rustls on the ring backend (the project's sanctioned TLS stack). The PEM files are read
//! once at startup — blocking `std::fs` is fine here because it runs before the async runtime serves
//! traffic, never on the reactor.

use std::path::Path;
use std::sync::Arc;

use rustls_pki_types::pem::{self, PemObject};
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tokio_rustls::TlsAcceptor;

use crate::TurnError;

/// Install the ring crypto provider as the process default. Idempotent in effect: a second call
/// (after another component installed one) is ignored. Call once before building an acceptor.
pub fn install_crypto_provider() {
    // rustls 0.23.48 deprecates the ring provider because it has no post-quantum key exchange
    // (X25519MLKEM768). Every rustls provider that has one is built on aws-lc-rs, which bundles
    // C/asm and is barred by the zero-C rule (the workspace `rustls` entry builds ring only), so ring
    // stays and key exchange remains the classical X25519 / P-256 / P-384 groups (RFC 8446 §4.2.7).
    // This is the only call into the deprecated constructor: the `turns:` listener, the `wss://`
    // bridge dial and the tests all install their provider through this function.
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    let _ = provider.install_default();
}

/// The process-default crypto provider (ring), installing it first if nothing has yet. Every rustls
/// config in the workspace is built from this via `builder_with_provider`, because rustls 0.23.49
/// deprecates the `builder()` shortcuts; the provider and the protocol versions are unchanged.
///
/// # Errors
///
/// [`TurnError::Tls`] if no default provider is installed after the install attempt.
pub fn installed_crypto_provider() -> Result<Arc<rustls::crypto::CryptoProvider>, TurnError> {
    install_crypto_provider();
    rustls::crypto::CryptoProvider::get_default()
        .cloned()
        .ok_or_else(|| TurnError::Tls("no default rustls crypto provider installed".to_string()))
}

/// Build a [`TlsAcceptor`] from a PEM certificate-chain file and a PEM private-key file. The crypto
/// provider must already be installed ([`install_crypto_provider`]).
pub fn acceptor_from_pem(cert_path: &Path, key_path: &Path) -> Result<TlsAcceptor, TurnError> {
    let certs = load_certs(cert_path)?;
    if certs.is_empty() {
        return Err(TurnError::Tls(format!(
            "no certificates in {}",
            cert_path.display()
        )));
    }
    let key = load_key(key_path)?;
    let config = rustls::ServerConfig::builder_with_provider(installed_crypto_provider()?)
        .with_safe_default_protocol_versions()
        .map_err(|error| TurnError::Tls(error.to_string()))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|error| TurnError::Tls(error.to_string()))?;
    Ok(TlsAcceptor::from(Arc::new(config)))
}

fn load_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>, TurnError> {
    let bytes = std::fs::read(path)
        .map_err(|error| TurnError::Tls(format!("read {}: {error}", path.display())))?;
    CertificateDer::pem_slice_iter(&bytes)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| TurnError::Tls(format!("{}: {error}", path.display())))
}

fn load_key(path: &Path) -> Result<PrivateKeyDer<'static>, TurnError> {
    let bytes = std::fs::read(path)
        .map_err(|error| TurnError::Tls(format!("read {}: {error}", path.display())))?;
    PrivateKeyDer::from_pem_slice(&bytes).map_err(|error| match error {
        pem::Error::NoItemsFound => TurnError::Tls(format!("no private key in {}", path.display())),
        other => TurnError::Tls(format!("{}: {other}", path.display())),
    })
}
