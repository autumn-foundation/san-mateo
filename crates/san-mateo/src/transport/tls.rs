//! TLS client settings for [`super::ReqwestTransport`].
//!
//! The transport uses the aws-lc-rs provider of rustls. That provider has
//! ML-KEM, the post-quantum key encapsulation of FIPS 203. [`KeyExchange`]
//! sets the key exchange groups that the client offers. See ADR 0009.

use std::fmt;
use std::str::FromStr;
use std::sync::Arc;

use rustls::crypto::aws_lc_rs::{self, cipher_suite, kx_group};
use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::{ClientConfig, RootCertStore, SupportedCipherSuite, SupportedProtocolVersion};

use super::TransportError;

/// Only TLS 1.3. ML-KEM groups exist only in TLS 1.3.
static TLS13_ONLY: &[&SupportedProtocolVersion] = &[&rustls::version::TLS13];

/// The key exchange groups that [`super::ReqwestTransport`] offers in a TLS
/// handshake.
///
/// A key exchange that only uses X25519 or ECDH is open to "harvest now,
/// decrypt later": a person who records the traffic today can decrypt it
/// with a quantum computer in the future. ML-KEM (FIPS 203) prevents this.
///
/// The text form is kebab case, for example `post-quantum-only`.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum KeyExchange {
    /// Offers the hybrid ML-KEM groups first: `X25519MLKEM768`, then
    /// `SECP256R1MLKEM768`. Then offers the classical groups `X25519`,
    /// `secp256r1` and `secp384r1`. TLS 1.3 and TLS 1.2.
    ///
    /// A server with ML-KEM gets a post-quantum key exchange. A server
    /// without ML-KEM gets a classical key exchange. This is the default.
    #[default]
    PreferPostQuantum,
    /// Offers only ML-KEM groups: `X25519MLKEM768`, `SECP256R1MLKEM768` and
    /// `MLKEM1024`. Only TLS 1.3.
    ///
    /// A server without ML-KEM fails the handshake. San Mateo never sends a
    /// request on a classical key exchange.
    PostQuantumOnly,
    /// Offers only `MLKEM1024`, with only TLS 1.3 and
    /// `TLS13_AES_256_GCM_SHA384`. This is the key establishment and the
    /// cipher of NSA CNSA 2.0.
    ///
    /// Few public servers support pure ML-KEM-1024 at this time. The server
    /// certificate is not in scope: the upstream selects it.
    Cnsa2,
}

impl KeyExchange {
    /// All values, in order from the most compatible to the most strict.
    pub const ALL: [Self; 3] = [Self::PreferPostQuantum, Self::PostQuantumOnly, Self::Cnsa2];

    /// Returns the text form, for example `prefer-post-quantum`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PreferPostQuantum => "prefer-post-quantum",
            Self::PostQuantumOnly => "post-quantum-only",
            Self::Cnsa2 => "cnsa2",
        }
    }

    /// Returns `true` when each group that the client offers uses ML-KEM.
    #[must_use]
    pub const fn requires_post_quantum(self) -> bool {
        match self {
            Self::PreferPostQuantum => false,
            Self::PostQuantumOnly | Self::Cnsa2 => true,
        }
    }

    /// The groups that the client offers, in order of preference.
    fn groups(self) -> Vec<&'static dyn SupportedKxGroup> {
        match self {
            Self::PreferPostQuantum => vec![
                kx_group::X25519MLKEM768,
                kx_group::SECP256R1MLKEM768,
                kx_group::X25519,
                kx_group::SECP256R1,
                kx_group::SECP384R1,
            ],
            Self::PostQuantumOnly => vec![
                kx_group::X25519MLKEM768,
                kx_group::SECP256R1MLKEM768,
                kx_group::MLKEM1024,
            ],
            Self::Cnsa2 => vec![kx_group::MLKEM1024],
        }
    }

    /// The TLS versions.
    fn versions(self) -> &'static [&'static SupportedProtocolVersion] {
        match self {
            Self::PreferPostQuantum => rustls::DEFAULT_VERSIONS,
            Self::PostQuantumOnly | Self::Cnsa2 => TLS13_ONLY,
        }
    }

    /// The cipher suites, from the defaults of the provider.
    fn cipher_suites(self, defaults: Vec<SupportedCipherSuite>) -> Vec<SupportedCipherSuite> {
        match self {
            Self::PreferPostQuantum | Self::PostQuantumOnly => defaults,
            Self::Cnsa2 => vec![cipher_suite::TLS13_AES_256_GCM_SHA384],
        }
    }
}

impl fmt::Display for KeyExchange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for KeyExchange {
    type Err = crate::Error;

    /// Reads the text form. Case and the outer spaces have no effect.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let s = s.trim();
        Self::ALL
            .into_iter()
            .find(|k| k.as_str().eq_ignore_ascii_case(s))
            .ok_or_else(|| {
                crate::Error::Invalid(
                    "the TLS key exchange must be prefer-post-quantum, post-quantum-only or cnsa2"
                        .to_owned(),
                )
            })
    }
}

/// The trusted roots of the transport: the Mozilla roots of `webpki-roots`.
pub(super) fn webpki_roots() -> RootCertStore {
    RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    }
}

/// Makes the rustls client settings for `key_exchange`.
pub(super) fn client_config(
    key_exchange: KeyExchange,
    roots: RootCertStore,
) -> Result<ClientConfig, TransportError> {
    let base = aws_lc_rs::default_provider();
    let provider = CryptoProvider {
        cipher_suites: key_exchange.cipher_suites(base.cipher_suites.clone()),
        kx_groups: key_exchange.groups(),
        ..base
    };
    let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(key_exchange.versions())
        .map_err(|e| TransportError::Invalid(format!("TLS setup: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    // The transport has only HTTP/1.1. A preconfigured client config gets no
    // ALPN from reqwest.
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(config)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use rustls::{CipherSuite, NamedGroup, ServerConfig};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::transport::{
        HttpRequest, HttpTransport, ReqwestTransport, TransportConfig, TransportError,
    };

    static TLS12_ONLY: &[&SupportedProtocolVersion] = &[&rustls::version::TLS12];

    /// What the test server saw in its one handshake.
    #[derive(Debug, PartialEq, Eq)]
    struct Seen {
        group: Option<NamedGroup>,
        suite: Option<CipherSuite>,
    }

    struct TestServer {
        url: String,
        roots: RootCertStore,
        seen: tokio::task::JoinHandle<Option<Seen>>,
    }

    /// Starts a TLS server for one connection. It accepts only `groups`,
    /// `versions` and `suites` (all default suites when empty). It replies
    /// `200 ok`. The task gives `None` when the handshake fails.
    async fn tls_server(
        groups: Vec<&'static dyn SupportedKxGroup>,
        versions: &'static [&'static SupportedProtocolVersion],
        suites: Vec<SupportedCipherSuite>,
    ) -> TestServer {
        let certified = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned()]).unwrap();
        let cert: CertificateDer<'static> = certified.cert.der().clone();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            certified.signing_key.serialize_der(),
        ));
        let mut roots = RootCertStore::empty();
        roots.add(cert.clone()).unwrap();

        let base = aws_lc_rs::default_provider();
        let provider = CryptoProvider {
            kx_groups: groups,
            cipher_suites: if suites.is_empty() {
                base.cipher_suites.clone()
            } else {
                suites
            },
            ..base
        };
        let config = ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(versions)
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("https://{}/", listener.local_addr().unwrap());
        let seen = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.ok()?;
            let mut tls = acceptor.accept(tcp).await.ok()?;
            let (_, conn) = tls.get_ref();
            let seen = Seen {
                group: conn
                    .negotiated_key_exchange_group()
                    .map(SupportedKxGroup::name),
                suite: conn.negotiated_cipher_suite().map(|s| s.suite()),
            };
            let mut buf = Vec::new();
            let mut chunk = [0_u8; 1024];
            while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = tls.read(&mut chunk).await.ok()?;
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
            }
            let reply = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok";
            tls.write_all(reply).await.ok()?;
            tls.shutdown().await.ok()?;
            Some(seen)
        });
        TestServer { url, roots, seen }
    }

    fn transport(key_exchange: KeyExchange, roots: RootCertStore) -> ReqwestTransport {
        let config = TransportConfig {
            timeout: Duration::from_secs(5),
            connect_timeout: Duration::from_secs(5),
            max_body_bytes: 1024,
        };
        ReqwestTransport::build(config, key_exchange, roots).unwrap()
    }

    /// Sends one GET with `key_exchange` to `server`. Returns the reply
    /// result and what the server saw.
    async fn handshake(
        key_exchange: KeyExchange,
        server: TestServer,
    ) -> (Result<u16, TransportError>, Option<Seen>) {
        let t = transport(key_exchange, server.roots);
        let result = t
            .send(HttpRequest::new("GET", &server.url))
            .await
            .map(|r| r.status);
        let seen = tokio::time::timeout(Duration::from_secs(5), server.seen)
            .await
            .unwrap()
            .unwrap();
        (result, seen)
    }

    fn all_groups() -> Vec<&'static dyn SupportedKxGroup> {
        aws_lc_rs::ALL_KX_GROUPS
            .iter()
            .copied()
            .chain([kx_group::MLKEM768, kx_group::MLKEM1024])
            .collect()
    }

    fn names(k: KeyExchange) -> Vec<NamedGroup> {
        k.groups().iter().map(|g| g.name()).collect()
    }

    #[test]
    fn default_prefers_hybrid_ml_kem() {
        assert_eq!(KeyExchange::default(), KeyExchange::PreferPostQuantum);
        assert_eq!(
            names(KeyExchange::PreferPostQuantum),
            [
                NamedGroup::X25519MLKEM768,
                NamedGroup::secp256r1MLKEM768,
                NamedGroup::X25519,
                NamedGroup::secp256r1,
                NamedGroup::secp384r1,
            ]
        );
        assert_eq!(KeyExchange::PreferPostQuantum.versions().len(), 2);
        assert!(!KeyExchange::PreferPostQuantum.requires_post_quantum());
    }

    #[test]
    fn strict_modes_offer_only_ml_kem_on_tls13() {
        assert_eq!(
            names(KeyExchange::PostQuantumOnly),
            [
                NamedGroup::X25519MLKEM768,
                NamedGroup::secp256r1MLKEM768,
                NamedGroup::MLKEM1024,
            ]
        );
        assert_eq!(names(KeyExchange::Cnsa2), [NamedGroup::MLKEM1024]);
        for k in [KeyExchange::PostQuantumOnly, KeyExchange::Cnsa2] {
            assert!(k.requires_post_quantum());
            assert!(
                names(k).iter().all(|g| format!("{g:?}").contains("MLKEM")),
                "{k}"
            );
            assert_eq!(k.versions(), TLS13_ONLY);
        }
        let suites = KeyExchange::Cnsa2.cipher_suites(aws_lc_rs::DEFAULT_CIPHER_SUITES.to_vec());
        assert_eq!(suites.len(), 1);
        assert_eq!(suites[0].suite(), CipherSuite::TLS13_AES_256_GCM_SHA384);
    }

    #[test]
    fn text_form_round_trips() {
        for k in KeyExchange::ALL {
            assert_eq!(k.as_str().parse::<KeyExchange>().unwrap(), k);
            assert_eq!(k.to_string(), k.as_str());
            let json = serde_json::to_string(&k).unwrap();
            assert_eq!(json, format!("\"{}\"", k.as_str()));
            assert_eq!(serde_json::from_str::<KeyExchange>(&json).unwrap(), k);
        }
        assert_eq!(
            " Post-Quantum-Only ".parse::<KeyExchange>().unwrap(),
            KeyExchange::PostQuantumOnly
        );
        for bad in ["", "pq", "classical", "x25519"] {
            assert!(
                matches!(bad.parse::<KeyExchange>(), Err(crate::Error::Invalid(_))),
                "{bad}"
            );
        }
    }

    #[test]
    fn client_config_uses_the_policy() {
        for k in KeyExchange::ALL {
            let c = client_config(k, RootCertStore::empty()).unwrap();
            let offered: Vec<NamedGroup> = c
                .crypto_provider()
                .kx_groups
                .iter()
                .map(|g| g.name())
                .collect();
            assert_eq!(offered, names(k), "{k}");
            assert_eq!(c.alpn_protocols, [b"http/1.1".to_vec()]);
        }
    }

    #[tokio::test]
    async fn default_negotiates_x25519mlkem768() {
        let server = tls_server(all_groups(), rustls::ALL_VERSIONS, vec![]).await;
        let (result, seen) = handshake(KeyExchange::PreferPostQuantum, server).await;
        assert_eq!(result, Ok(200));
        assert_eq!(seen.unwrap().group, Some(NamedGroup::X25519MLKEM768));
    }

    #[tokio::test]
    async fn default_falls_back_to_classical_servers() {
        let server = tls_server(vec![kx_group::X25519], rustls::ALL_VERSIONS, vec![]).await;
        let (result, seen) = handshake(KeyExchange::PreferPostQuantum, server).await;
        assert_eq!(result, Ok(200));
        assert_eq!(seen.unwrap().group, Some(NamedGroup::X25519));

        let tls12 = tls_server(vec![kx_group::SECP256R1], TLS12_ONLY, vec![]).await;
        let (result, seen) = handshake(KeyExchange::PreferPostQuantum, tls12).await;
        assert_eq!(result, Ok(200));
        assert_eq!(seen.unwrap().group, Some(NamedGroup::secp256r1));
    }

    #[tokio::test]
    async fn post_quantum_only_refuses_classical_servers() {
        let server = tls_server(
            vec![kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1],
            rustls::ALL_VERSIONS,
            vec![],
        )
        .await;
        let (result, seen) = handshake(KeyExchange::PostQuantumOnly, server).await;
        assert!(
            matches!(result, Err(TransportError::Connect(_))),
            "{result:?}"
        );
        assert_eq!(seen, None, "no request on a classical key exchange");

        // A TLS 1.2 server has no ML-KEM groups.
        let tls12 = tls_server(all_groups(), TLS12_ONLY, vec![]).await;
        let (result, seen) = handshake(KeyExchange::PostQuantumOnly, tls12).await;
        assert!(
            matches!(result, Err(TransportError::Connect(_))),
            "{result:?}"
        );
        assert_eq!(seen, None);
    }

    #[tokio::test]
    async fn post_quantum_only_accepts_each_ml_kem_group() {
        for group in [
            kx_group::X25519MLKEM768,
            kx_group::SECP256R1MLKEM768,
            kx_group::MLKEM1024,
        ] {
            let server = tls_server(vec![group], rustls::ALL_VERSIONS, vec![]).await;
            let (result, seen) = handshake(KeyExchange::PostQuantumOnly, server).await;
            assert_eq!(result, Ok(200), "{:?}", group.name());
            assert_eq!(seen.unwrap().group, Some(group.name()));
        }
    }

    #[tokio::test]
    async fn cnsa2_negotiates_ml_kem_1024_and_aes_256() {
        let server = tls_server(all_groups(), rustls::ALL_VERSIONS, vec![]).await;
        let (result, seen) = handshake(KeyExchange::Cnsa2, server).await;
        assert_eq!(result, Ok(200));
        assert_eq!(
            seen,
            Some(Seen {
                group: Some(NamedGroup::MLKEM1024),
                suite: Some(CipherSuite::TLS13_AES_256_GCM_SHA384),
            })
        );
    }

    #[tokio::test]
    async fn cnsa2_refuses_hybrid_768_and_aes_128() {
        let server = tls_server(vec![kx_group::X25519MLKEM768], rustls::ALL_VERSIONS, vec![]).await;
        let (result, seen) = handshake(KeyExchange::Cnsa2, server).await;
        assert!(
            matches!(result, Err(TransportError::Connect(_))),
            "{result:?}"
        );
        assert_eq!(seen, None);

        let aes128 = tls_server(
            vec![kx_group::MLKEM1024],
            rustls::ALL_VERSIONS,
            vec![cipher_suite::TLS13_AES_128_GCM_SHA256],
        )
        .await;
        let (result, seen) = handshake(KeyExchange::Cnsa2, aes128).await;
        assert!(
            matches!(result, Err(TransportError::Connect(_))),
            "{result:?}"
        );
        assert_eq!(seen, None);
    }

    #[tokio::test]
    async fn public_constructors_trust_only_webpki_roots() {
        // A self-signed server certificate is not in the Mozilla roots.
        let server = tls_server(all_groups(), rustls::ALL_VERSIONS, vec![]).await;
        let t = ReqwestTransport::with_key_exchange(
            TransportConfig::default(),
            KeyExchange::PostQuantumOnly,
        )
        .unwrap();
        assert_eq!(t.key_exchange(), KeyExchange::PostQuantumOnly);
        let result = t.send(HttpRequest::new("GET", &server.url)).await;
        assert!(
            matches!(result, Err(TransportError::Connect(_))),
            "{result:?}"
        );
        assert_eq!(server.seen.await.unwrap(), None);
        assert_eq!(
            ReqwestTransport::new(TransportConfig::default())
                .unwrap()
                .key_exchange(),
            KeyExchange::PreferPostQuantum
        );
    }
}
