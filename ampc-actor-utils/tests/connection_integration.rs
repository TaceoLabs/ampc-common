use ampc_actor_utils::{
    execution::player::Identity,
    network::{
        mpc::{build_network_handle, build_network_handle_with_tls_provider, NetworkHandleArgs},
        tcp::{
            connection::{
                accept_loop,
                client::{TcpClient, TlsClient},
                server::{TcpServer, TlsServer},
                ConnectionRequest,
            },
            to_inaddr_any, ConnectionConfig, ConnectionId, Peer, TcpStreamConn, TlsClientConfig,
            TlsConfig, TlsServerConfig, TlsSource, TlsStreamConn,
        },
    },
};
use eyre::Result;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, Ia5String, IsCa, KeyPair,
    SanType,
};
use serial_test::serial;
use std::io::Write;
use std::{net::SocketAddr, sync::Arc};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::mpsc,
    time::{timeout, Duration},
};
use tokio_rustls::{
    rustls::{
        crypto::{
            aws_lc_rs::{
                self,
                kx_group::{MLKEM1024, SECP256R1, SECP384R1, X25519, X25519MLKEM768},
            },
            CryptoProvider, SupportedKxGroup,
        },
        pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer},
        server::WebPkiClientVerifier,
        version::{TLS12, TLS13},
        AlertDescription, ClientConfig, Error as RustlsError, NamedGroup, PeerIncompatible,
        ProtocolVersion, RootCertStore, ServerConfig, SupportedProtocolVersion,
    },
    TlsAcceptor, TlsConnector, TlsStream,
};
use tokio_util::sync::CancellationToken;
use tracing_test::traced_test;

#[tokio::test]
async fn mpc_peer_tls_requires_tls13_and_mlkem1024() -> Result<()> {
    let setup = cert_utils::get_client_server_setup().await?;
    let certs = &setup.certs;
    let shutdown = CancellationToken::new();
    let _shutdown_guard = shutdown.clone().drop_guard();
    let addresses = vec![setup.addr.to_string(); 3];
    let _handle = build_network_handle(
        NetworkHandleArgs {
            party_index: 0,
            addresses: addresses.clone(),
            outbound_addresses: addresses,
            connection_parallelism: 1,
            request_parallelism: 1,
            sessions_per_request: 1,
            tls: Some(TlsConfig {
                private_key: Some(certs.server_key_path.clone()),
                private_key_pem: None,
                leaf_cert: Some(certs.server_cert_path.clone()),
                root_certs: vec![certs.ca_cert_path.clone(); 3],
                source: TlsSource::File,
            }),
        },
        shutdown,
    )
    .await?;

    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from_pem_file(&certs.ca_cert_path)?)?;
    let client_cert = CertificateDer::from_pem_file(&certs.client_cert_path)?;
    for (version, group, expected_alert) in [
        (&TLS13, MLKEM1024, None),
        (&TLS12, X25519, Some(AlertDescription::ProtocolVersion)),
        (&TLS13, X25519, Some(AlertDescription::HandshakeFailure)),
        (&TLS13, SECP256R1, Some(AlertDescription::HandshakeFailure)),
        (&TLS13, SECP384R1, Some(AlertDescription::HandshakeFailure)),
        (
            &TLS13,
            X25519MLKEM768,
            Some(AlertDescription::HandshakeFailure),
        ),
    ] {
        let mut provider = aws_lc_rs::default_provider();
        provider.kx_groups = vec![group];
        let config = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[version])?
            .with_root_certificates(roots.clone())
            .with_client_auth_cert(
                vec![client_cert.clone()],
                PrivateKeyDer::from_pem_file(&certs.client_key_path)?,
            )?;
        let tcp_stream = TcpStream::connect(setup.addr).await?;
        let result = timeout(
            Duration::from_secs(5),
            TlsConnector::from(Arc::new(config)).connect("localhost".try_into()?, tcp_stream),
        )
        .await?;

        if let Some(alert) = expected_alert {
            let err = result.expect_err("the MPC listener accepted a disallowed TLS offer");
            let tls_error = err
                .get_ref()
                .and_then(|err| err.downcast_ref::<RustlsError>());
            assert_eq!(tls_error, Some(&RustlsError::AlertReceived(alert)));
        } else {
            let stream = result?;
            let (_, connection) = stream.get_ref();
            assert_eq!(
                connection.protocol_version(),
                Some(ProtocolVersion::TLSv1_3)
            );
            assert_eq!(
                connection
                    .negotiated_key_exchange_group()
                    .map(|group| group.name()),
                Some(NamedGroup::MLKEM1024)
            );
        }
    }

    Ok(())
}

#[tokio::test]
async fn tls_provider_rejects_missing_tls_config() -> Result<()> {
    let setup = cert_utils::get_client_server_setup().await?;
    let addresses = vec![setup.addr.to_string(); 3];
    let result = build_network_handle_with_tls_provider(
        mpc_args(0, addresses.clone(), addresses, None),
        CancellationToken::new(),
        hybrid_provider(),
    )
    .await;
    assert!(
        result.is_err(),
        "explicit-provider constructor ran without TLS"
    );
    Ok(())
}

#[tokio::test]
async fn tls_provider_does_not_install_a_default() -> Result<()> {
    const CHILD_ENV: &str = "AMPC_TEST_CHECK_NO_DEFAULT_PROVIDER";
    if std::env::var_os(CHILD_ENV).is_none() {
        // rustls installs its default once per process. Isolate it from other tests.
        let status = std::process::Command::new(std::env::current_exe()?)
            .args(["--exact", "tls_provider_does_not_install_a_default"])
            .env(CHILD_ENV, "1")
            .status()?;
        assert!(status.success());
        return Ok(());
    }

    assert!(CryptoProvider::get_default().is_none());
    let certs = cert_utils::generate_certificates()?;
    let addresses = vec!["127.0.0.1:0".to_string(); 3];
    let shutdown = CancellationToken::new();
    let _shutdown_guard = shutdown.clone().drop_guard();
    let _handle = build_network_handle_with_tls_provider(
        mpc_args(
            0,
            addresses.clone(),
            addresses,
            Some(mpc_peer_tls_config(TlsSource::Pem, &certs)),
        ),
        shutdown,
        hybrid_provider(),
    )
    .await?;
    assert!(CryptoProvider::get_default().is_none());
    Ok(())
}

#[test]
fn tls_provider_verifies_peer_identity_without_default_algorithms() -> Result<()> {
    // rustls installs its default once per process. Isolate it from other tests.
    let status = std::process::Command::new(std::env::current_exe()?)
        .args(["--exact", "tls_provider_hybrid_peers_connect"])
        .env("AMPC_TEST_DISABLE_DEFAULT_CERT_ALGORITHMS", "1")
        .status()?;
    assert!(status.success());
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn tls_provider_hybrid_peers_connect() -> Result<()> {
    if std::env::var_os("AMPC_TEST_DISABLE_DEFAULT_CERT_ALGORITHMS").is_some() {
        let mut default = aws_lc_rs::default_provider();
        default.signature_verification_algorithms.all = &[];
        default.install_default().unwrap();
    }
    for source in [TlsSource::File, TlsSource::Pem] {
        let certs = cert_utils::generate_certificates()?;
        let ports: Vec<u16> = (0..3)
            .map(|_| std::net::TcpListener::bind("127.0.0.1:0"))
            .collect::<std::io::Result<Vec<_>>>()?
            .iter()
            .map(|l| l.local_addr().map(|a| a.port()))
            .collect::<std::io::Result<_>>()?;
        let addresses: Vec<String> = ports.iter().map(|p| format!("127.0.0.1:{p}")).collect();
        let outbound: Vec<String> = ports.iter().map(|p| format!("localhost:{p}")).collect();
        let shutdown = CancellationToken::new();
        let _shutdown_guard = shutdown.clone().drop_guard();

        let mut handles = Vec::new();
        for party in 0..3 {
            handles.push(
                build_network_handle_with_tls_provider(
                    mpc_args(
                        party,
                        addresses.clone(),
                        outbound.clone(),
                        Some(mpc_peer_tls_config(source, &certs)),
                    ),
                    shutdown.clone(),
                    hybrid_provider(),
                )
                .await?,
            );
        }
        let sessions = timeout(
            Duration::from_secs(20),
            futures::future::try_join_all(handles.iter_mut().map(|h| h.make_network_sessions())),
        )
        .await??;
        assert_eq!(sessions.len(), 3);
    }
    Ok(())
}

#[tokio::test]
async fn tls_provider_listener_rejects_classical_and_tls12_clients() -> Result<()> {
    for source in [TlsSource::File, TlsSource::Pem] {
        let setup = cert_utils::get_client_server_setup().await?;
        let shutdown = CancellationToken::new();
        let _shutdown_guard = shutdown.clone().drop_guard();
        let addresses = vec![setup.addr.to_string(); 3];
        let _handle = build_network_handle_with_tls_provider(
            mpc_args(
                0,
                addresses.clone(),
                addresses,
                Some(mpc_peer_tls_config(source, &setup.certs)),
            ),
            shutdown,
            hybrid_provider(),
        )
        .await?;

        let ok = raw_client_handshake(setup.addr, &setup.certs, &TLS13, Some(X25519MLKEM768))
            .await?
            .expect("hybrid-only client was rejected");
        assert_eq!(ok, (ProtocolVersion::TLSv1_3, NamedGroup::X25519MLKEM768));

        for (version, group, alert) in [
            (&TLS13, Some(X25519), AlertDescription::HandshakeFailure),
            (&TLS13, Some(SECP256R1), AlertDescription::HandshakeFailure),
            (&TLS13, Some(SECP384R1), AlertDescription::HandshakeFailure),
            (&TLS12, None, AlertDescription::ProtocolVersion),
        ] {
            let err = raw_client_handshake(setup.addr, &setup.certs, version, group)
                .await?
                .expect_err("restricted MPC listener accepted a disallowed client");
            assert_eq!(err, RustlsError::AlertReceived(alert));
        }
    }
    Ok(())
}

#[tokio::test]
async fn mpc_connector_enforces_default_and_custom_tls_policies() -> Result<()> {
    for source in [TlsSource::File, TlsSource::Pem] {
        for (provider, allowed, other) in [
            (None, MLKEM1024, X25519MLKEM768),
            (Some(hybrid_provider()), X25519MLKEM768, MLKEM1024),
        ] {
            let ok = dial_fake_peer(source, provider.clone(), &TLS13, Some(allowed)).await?;
            assert_eq!(ok, Ok((ProtocolVersion::TLSv1_3, allowed.name())));

            for group in [X25519, other] {
                let err = dial_fake_peer(source, provider.clone(), &TLS13, Some(group)).await?;
                assert_eq!(
                    err,
                    Err(RustlsError::PeerIncompatible(
                        PeerIncompatible::NoKxGroupsInCommon
                    ))
                );
            }

            let err = dial_fake_peer(source, provider, &TLS12, None).await?;
            assert_eq!(
                err,
                Err(RustlsError::PeerIncompatible(
                    PeerIncompatible::Tls12NotOfferedOrEnabled
                ))
            );
        }
    }
    Ok(())
}

#[tokio::test]
async fn tls_provider_rejects_provider_without_tls13_suites() -> Result<()> {
    let setup = cert_utils::get_client_server_setup().await?;
    let mut provider = aws_lc_rs::default_provider();
    provider
        .cipher_suites
        .retain(|suite| suite.version().version == ProtocolVersion::TLSv1_2);
    assert!(!provider.cipher_suites.is_empty());
    let addresses = vec![setup.addr.to_string(); 3];
    let result = build_network_handle_with_tls_provider(
        mpc_args(
            0,
            addresses.clone(),
            addresses,
            Some(mpc_peer_tls_config(TlsSource::Pem, &setup.certs)),
        ),
        CancellationToken::new(),
        Arc::new(provider),
    )
    .await;
    assert!(
        result.is_err(),
        "accepted a provider without TLS 1.3 suites"
    );
    Ok(())
}

/// Each party has its own CA. A party presenting a valid certificate from
/// charlie's CA while claiming to be bob passes the TLS handshake (all CAs are
/// trusted) but must be rejected by peer identity validation.
// current_thread: the log capture below is a thread-local subscriber, and the
// MPC handles' spawned tasks must run on this thread to be captured.
#[tokio::test(flavor = "current_thread")]
async fn tls_provider_rejects_peer_claiming_another_identity() -> Result<()> {
    let logs = LogCapture::default();
    let _subscriber = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::WARN)
            .with_ansi(false)
            .with_writer(logs.clone())
            .finish(),
    );
    ampc_actor_utils::network::tcp::init_rustls_crypto_provider();

    for source in [TlsSource::File, TlsSource::Pem] {
        let cas = [
            cert_utils::generate_certificates()?,
            cert_utils::generate_certificates()?,
            cert_utils::generate_certificates()?,
        ];
        let roots = [&cas[0], &cas[1], &cas[2]];

        // Positive control: each party presents its own certificate.
        let honest = [&cas[0], &cas[1], &cas[2]];
        let sessions = timeout(
            Duration::from_secs(20),
            run_three_parties(source, honest, roots),
        )
        .await??;
        assert!(sessions.is_ok(), "honest parties failed: {sessions:?}");
        assert!(!logs.contains("not anchored to the expected root CA"));

        // Bob presents charlie's (valid, trusted) certificate.
        let impostor = [&cas[0], &cas[2], &cas[2]];
        let sessions = timeout(
            Duration::from_secs(20),
            run_three_parties(source, impostor, roots),
        )
        .await?;
        assert!(
            !matches!(sessions, Ok(Ok(_))),
            "parties connected despite bob presenting charlie's certificate"
        );
        assert!(
            logs.lines()
                .iter()
                .any(|line| line.contains("not anchored to the expected root CA")
                    && line.contains("bob")),
            "no identity rejection logged for bob: {:?}",
            logs.lines()
        );
        logs.clear();
    }
    Ok(())
}

/// Builds three parties with the hybrid provider, party `i` presenting
/// `leaves[i]` and trusting `roots[j]` as party `j`'s CA, and makes sessions
/// on all of them. The outer result is setup failure; the inner one is
/// session establishment.
async fn run_three_parties(
    source: TlsSource,
    leaves: [&cert_utils::CertificateBundle; 3],
    roots: [&cert_utils::CertificateBundle; 3],
) -> Result<std::result::Result<(), String>> {
    let ports: Vec<u16> = (0..3)
        .map(|_| std::net::TcpListener::bind("127.0.0.1:0"))
        .collect::<std::io::Result<Vec<_>>>()?
        .iter()
        .map(|l| l.local_addr().map(|a| a.port()))
        .collect::<std::io::Result<_>>()?;
    let addresses: Vec<String> = ports.iter().map(|p| format!("127.0.0.1:{p}")).collect();
    let outbound: Vec<String> = ports.iter().map(|p| format!("localhost:{p}")).collect();
    let shutdown = CancellationToken::new();
    let _shutdown_guard = shutdown.clone().drop_guard();
    let mut handles = Vec::new();
    for (party, leaf) in leaves.into_iter().enumerate() {
        handles.push(
            build_network_handle_with_tls_provider(
                mpc_args(
                    party,
                    addresses.clone(),
                    outbound.clone(),
                    Some(party_tls_config(source, leaf, roots)),
                ),
                shutdown.clone(),
                hybrid_provider(),
            )
            .await?,
        );
    }
    let result =
        futures::future::try_join_all(handles.iter_mut().map(|h| h.make_network_sessions())).await;
    Ok(result.map(|_| ()).map_err(|e| e.to_string()))
}

/// Shared in-memory sink for `tracing` output.
#[derive(Clone, Default)]
struct LogCapture(Arc<std::sync::Mutex<Vec<u8>>>);

impl LogCapture {
    fn lines(&self) -> Vec<String> {
        String::from_utf8_lossy(&self.0.lock().unwrap())
            .lines()
            .map(str::to_owned)
            .collect()
    }
    fn contains(&self, needle: &str) -> bool {
        self.lines().iter().any(|line| line.contains(needle))
    }
    fn clear(&self) {
        self.0.lock().unwrap().clear();
    }
}

impl std::io::Write for LogCapture {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogCapture {
    type Writer = Self;
    fn make_writer(&'a self) -> Self {
        self.clone()
    }
}

type HandshakeOutcome = std::result::Result<(ProtocolVersion, NamedGroup), RustlsError>;

/// The policy a caller such as boop-service supplies: AWS-LC restricted to
/// the hybrid X25519MLKEM768 key exchange.
fn hybrid_provider() -> Arc<CryptoProvider> {
    Arc::new(provider_with_group(Some(X25519MLKEM768)))
}

/// AWS-LC default provider, optionally restricted to a single kx group.
fn provider_with_group(group: Option<&'static dyn SupportedKxGroup>) -> CryptoProvider {
    let mut provider = aws_lc_rs::default_provider();
    if let Some(group) = group {
        provider.kx_groups = vec![group];
    }
    provider
}

fn outcome<T>(result: std::io::Result<TlsStream<T>>) -> Result<HandshakeOutcome> {
    match result {
        Ok(stream) => {
            let (_, conn) = stream.get_ref();
            Ok(Ok((
                conn.protocol_version().expect("no protocol version"),
                conn.negotiated_key_exchange_group()
                    .expect("no kx group")
                    .name(),
            )))
        }
        Err(e) => match e.get_ref().and_then(|e| e.downcast_ref::<RustlsError>()) {
            Some(tls_error) => Ok(Err(tls_error.clone())),
            None => Err(eyre::eyre!("handshake failed without a TLS error: {e}")),
        },
    }
}

/// Mutual-TLS handshake from a standalone rustls client to `addr`. Fails the
/// test on timeout or on a non-TLS I/O error.
async fn raw_client_handshake(
    addr: SocketAddr,
    certs: &cert_utils::CertificateBundle,
    version: &'static SupportedProtocolVersion,
    group: Option<&'static dyn SupportedKxGroup>,
) -> Result<HandshakeOutcome> {
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from_pem_slice(
        certs.ca_cert_pem.as_bytes(),
    )?)?;
    let config = ClientConfig::builder_with_provider(Arc::new(provider_with_group(group)))
        .with_protocol_versions(&[version])?
        .with_root_certificates(roots)
        .with_client_auth_cert(
            vec![CertificateDer::from_pem_slice(
                certs.client_cert_pem.as_bytes(),
            )?],
            PrivateKeyDer::from_pem_slice(certs.client_key_pem.as_bytes())?,
        )?;
    let tcp_stream = TcpStream::connect(addr).await?;
    let result = timeout(
        Duration::from_secs(5),
        TlsConnector::from(Arc::new(config)).connect("localhost".try_into()?, tcp_stream),
    )
    .await?;
    outcome(result.map(TlsStream::from))
}

/// Runs a standalone mutual-TLS server with the given version/group policy,
/// then returns the server-side outcome of the first MPC handshake.
/// With no client provider, the MPC party uses `build_network_handle`.
async fn dial_fake_peer(
    source: TlsSource,
    client_provider: Option<Arc<CryptoProvider>>,
    version: &'static SupportedProtocolVersion,
    group: Option<&'static dyn SupportedKxGroup>,
) -> Result<HandshakeOutcome> {
    let setup = cert_utils::get_client_server_setup().await?;
    let certs = &setup.certs;
    let provider = Arc::new(provider_with_group(group));
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from_pem_slice(
        certs.ca_cert_pem.as_bytes(),
    )?)?;
    let verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone()).build()?;
    let server_config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[version])?
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            vec![CertificateDer::from_pem_slice(
                certs.server_cert_pem.as_bytes(),
            )?],
            PrivateKeyDer::from_pem_slice(certs.server_key_pem.as_bytes())?,
        )?;
    let acceptor = TlsAcceptor::from(Arc::new(server_config));
    let fake_peer = TcpListener::bind("127.0.0.1:0").await?;
    let fake_peer_addr = format!("localhost:{}", fake_peer.local_addr()?.port());
    let (tx, mut rx) = mpsc::unbounded_channel();
    let fake_peer_task = tokio::spawn(async move {
        while let Ok((stream, _)) = fake_peer.accept().await {
            let result = acceptor.accept(stream).await;
            let _ = tx.send(outcome(result.map(TlsStream::from)));
        }
    });

    // Identities are alice/bob/charlie and the greater identity dials, so
    // party 2 (charlie) opens the outbound connections to both peers.
    let shutdown = CancellationToken::new();
    let _shutdown_guard = shutdown.clone().drop_guard();
    let args = mpc_args(
        2,
        vec![setup.addr.to_string(); 3],
        vec![fake_peer_addr; 3],
        Some(mpc_peer_tls_config(source, certs)),
    );
    let mut handle = if let Some(provider) = client_provider {
        build_network_handle_with_tls_provider(args, shutdown.clone(), provider).await?
    } else {
        build_network_handle(args, shutdown.clone()).await?
    };
    let dial_task = tokio::spawn(async move {
        let _ = handle.make_network_sessions().await;
    });

    let result = timeout(Duration::from_secs(10), rx.recv())
        .await?
        .expect("fake peer stopped before completing a handshake");
    dial_task.abort();
    fake_peer_task.abort();
    result
}

fn mpc_args(
    party_index: usize,
    addresses: Vec<String>,
    outbound_addresses: Vec<String>,
    tls: Option<TlsConfig>,
) -> NetworkHandleArgs {
    NetworkHandleArgs {
        party_index,
        addresses,
        outbound_addresses,
        connection_parallelism: 1,
        request_parallelism: 1,
        sessions_per_request: 1,
        tls,
    }
}

/// Mutual TLS config for an MPC party, using the generated server identity
/// and the CA as every peer's root.
fn mpc_peer_tls_config(source: TlsSource, certs: &cert_utils::CertificateBundle) -> TlsConfig {
    party_tls_config(source, certs, [certs; 3])
}

/// Mutual TLS config presenting `leaf`'s server identity, with `roots[j]`'s CA
/// as party `j`'s root.
fn party_tls_config(
    source: TlsSource,
    leaf: &cert_utils::CertificateBundle,
    roots: [&cert_utils::CertificateBundle; 3],
) -> TlsConfig {
    match source {
        TlsSource::File => TlsConfig {
            source,
            private_key: Some(leaf.server_key_path.clone()),
            private_key_pem: None,
            leaf_cert: Some(leaf.server_cert_path.clone()),
            root_certs: roots.iter().map(|r| r.ca_cert_path.clone()).collect(),
        },
        TlsSource::Pem => TlsConfig {
            source,
            private_key: None,
            private_key_pem: Some(leaf.server_key_pem.clone().into()),
            leaf_cert: Some(leaf.server_cert_pem.clone()),
            root_certs: roots.iter().map(|r| r.ca_cert_pem.clone()).collect(),
        },
    }
}

/// Test utilities for certificate generation
mod cert_utils {
    use ampc_actor_utils::network::tcp::{Client, Server};
    use tempfile::TempDir;

    use super::*;
    use std::fs;

    pub struct CertificateBundle {
        // don't drop this
        pub _temp_dir: TempDir,
        pub ca_cert_path: String,
        pub server_cert_path: String,
        pub server_key_path: String,
        pub client_cert_path: String,
        pub client_key_path: String,
        // PEM contents, mirroring the paths above — exercises the *Pem config
        // variants (certs sourced from a secret manager / env var, which have
        // no filesystem representation).
        pub ca_cert_pem: String,
        pub server_cert_pem: String,
        pub server_key_pem: String,
        pub client_cert_pem: String,
        pub client_key_pem: String,
    }

    impl CertificateBundle {
        pub fn root_certs(&self) -> Vec<String> {
            vec![self.ca_cert_path.clone()]
        }

        pub fn root_certs_pem(&self) -> Vec<String> {
            vec![self.ca_cert_pem.clone()]
        }
    }

    /// Common test setup for bidirectional peer tests
    pub struct BidirectionalTestSetup {
        pub certs: CertificateBundle,
        pub addr_a: SocketAddr,
        pub addr_b: SocketAddr,
        pub peer_a_id: Identity,
        pub peer_b_id: Identity,
        pub peer_a: Arc<Peer>,
        pub peer_b: Arc<Peer>,
    }

    /// Initialize common test setup for bidirectional peer tests with ServerOnly TLS
    /// peer_a_name should be alphabetically higher than peer_b_name for proper ordering
    pub async fn get_bidirectional_setup(
        peer_a_name: &str,
        peer_b_name: &str,
    ) -> Result<BidirectionalTestSetup> {
        ampc_actor_utils::network::tcp::init_rustls_crypto_provider();

        let certs = generate_certificates()?;

        // Each peer gets its own port and address
        let port_a = find_free_port().await;
        let port_b = find_free_port().await;
        let addr_a: SocketAddr = format!("127.0.0.1:{}", port_a).parse()?;
        let addr_b: SocketAddr = format!("127.0.0.1:{}", port_b).parse()?;

        let peer_a_id = Identity(peer_a_name.to_string());
        let peer_b_id = Identity(peer_b_name.to_string());

        // peer_a references peer_b's address, and vice versa
        let peer_a = Arc::new(Peer::new(
            peer_b_id.clone(),
            format!("localhost:{}", port_b),
        ));
        let peer_b = Arc::new(Peer::new(
            peer_a_id.clone(),
            format!("localhost:{}", port_a),
        ));

        Ok(BidirectionalTestSetup {
            certs,
            addr_a,
            addr_b,
            peer_a_id,
            peer_b_id,
            peer_a,
            peer_b,
        })
    }

    /// Common test setup for client/server tests
    pub struct ClientServerTestSetup {
        pub certs: CertificateBundle,
        pub addr: SocketAddr,
        pub server_id: Identity,
        pub client_id: Identity,
        pub peer: Arc<Peer>,
    }

    /// Initialize common test setup for client/server tests
    pub async fn get_client_server_setup() -> Result<ClientServerTestSetup> {
        ampc_actor_utils::network::tcp::init_rustls_crypto_provider();

        let certs = generate_certificates()?;
        let port = find_free_port().await;
        let addr: SocketAddr = format!("127.0.0.1:{}", port).parse()?;

        let server_id = Identity("server".to_string());
        let client_id = Identity("client".to_string());
        let peer = Arc::new(Peer::new(server_id.clone(), format!("localhost:{}", port)));

        Ok(ClientServerTestSetup {
            certs,
            addr,
            server_id,
            client_id,
            peer,
        })
    }

    /// Common test setup for plain TCP client/server tests (no TLS)
    pub struct PlainTcpTestSetup {
        pub addr: SocketAddr,
        pub server_id: Identity,
        pub client_id: Identity,
        pub peer: Arc<Peer>,
    }

    /// Initialize common test setup for plain TCP client/server tests (no TLS/certs)
    pub async fn get_plain_tcp_setup() -> Result<PlainTcpTestSetup> {
        let port = find_free_port().await;
        let addr: SocketAddr = format!("127.0.0.1:{}", port).parse()?;

        let server_id = Identity("server".to_string());
        let client_id = Identity("client".to_string());
        let peer = Arc::new(Peer::new(server_id.clone(), format!("localhost:{}", port)));

        Ok(PlainTcpTestSetup {
            addr,
            server_id,
            client_id,
            peer,
        })
    }

    /// Generate a complete certificate bundle: CA + server cert + client cert
    pub fn generate_certificates() -> Result<CertificateBundle> {
        let temp_dir = tempfile::tempdir()?;

        // 1. Generate CA certificate
        let mut ca_params = CertificateParams::default();
        ca_params.distinguished_name = DistinguishedName::new();
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "Test CA");
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::CrlSign,
        ];

        let ca_key_pair = KeyPair::generate()?;
        let ca_cert = ca_params.self_signed(&ca_key_pair)?;

        let ca_cert_pem = ca_cert.pem();
        let ca_cert_path = temp_dir.path().join("ca.crt");
        {
            use std::io::Write;
            let mut file = fs::File::create(&ca_cert_path)?;
            file.write_all(ca_cert_pem.as_bytes())?;
            file.sync_all()?;
        }

        // 2. Generate server certificate signed by CA
        let mut server_params = CertificateParams::default();
        server_params.distinguished_name = DistinguishedName::new();
        server_params
            .distinguished_name
            .push(DnType::CommonName, "localhost");
        server_params.subject_alt_names = vec![
            SanType::DnsName(Ia5String::try_from("localhost")?),
            SanType::IpAddress("127.0.0.1".parse().unwrap()),
        ];
        server_params.key_usages = vec![
            rcgen::KeyUsagePurpose::DigitalSignature,
            rcgen::KeyUsagePurpose::KeyEncipherment,
        ];

        let server_key_pair = KeyPair::generate()?;
        let server_cert = server_params.signed_by(&server_key_pair, &ca_cert, &ca_key_pair)?;

        let server_cert_pem = server_cert.pem();
        let server_key_pem = server_key_pair.serialize_pem();

        let server_cert_path = temp_dir.path().join("server.crt");
        let server_key_path = temp_dir.path().join("server.key");
        let mut file = fs::File::create(&server_cert_path)?;
        file.write_all(server_cert_pem.as_bytes())?;
        file.sync_all()?;
        let mut file = fs::File::create(&server_key_path)?;
        file.write_all(server_key_pem.as_bytes())?;
        file.sync_all()?;

        // 3. Generate client certificate signed by CA
        let mut client_params = CertificateParams::default();
        client_params.distinguished_name = DistinguishedName::new();
        client_params
            .distinguished_name
            .push(DnType::CommonName, "test-client");
        client_params.key_usages = vec![
            rcgen::KeyUsagePurpose::DigitalSignature,
            rcgen::KeyUsagePurpose::KeyEncipherment,
        ];

        let client_key_pair = KeyPair::generate()?;
        let client_cert = client_params.signed_by(&client_key_pair, &ca_cert, &ca_key_pair)?;

        let client_cert_pem = client_cert.pem();
        let client_key_pem = client_key_pair.serialize_pem();

        let client_cert_path = temp_dir.path().join("client.crt");
        let client_key_path = temp_dir.path().join("client.key");
        let mut file = fs::File::create(&client_cert_path)?;
        file.write_all(client_cert_pem.as_bytes())?;
        file.sync_all()?;
        let mut file = fs::File::create(&client_key_path)?;
        file.write_all(client_key_pem.as_bytes())?;
        file.sync_all()?;

        Ok(CertificateBundle {
            _temp_dir: temp_dir,
            ca_cert_path: ca_cert_path.to_str().unwrap().to_string(),
            server_cert_path: server_cert_path.to_str().unwrap().to_string(),
            server_key_path: server_key_path.to_str().unwrap().to_string(),
            client_cert_path: client_cert_path.to_str().unwrap().to_string(),
            client_key_path: client_key_path.to_str().unwrap().to_string(),
            ca_cert_pem,
            server_cert_pem,
            server_key_pem,
            client_cert_pem,
            client_key_pem,
        })
    }

    /// Find a free port for testing
    pub async fn find_free_port() -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        port
    }

    /// Helper to run a complete server + client test for TLS connections
    /// Handles accept_loop, server echo, client connection, and cleanup
    pub async fn run_tls_server_client_test(
        listener: impl Server<Output = TlsStreamConn> + 'static,
        server_id: Identity,
        client_id: Identity,
        peer: Arc<Peer>,
        client: Arc<dyn Client<Output = TlsStreamConn>>,
        tls_config: Option<ampc_actor_utils::network::tcp::RuntimeTlsConfig>,
        expect_success: bool,
    ) -> Result<()> {
        let shutdown_ct = CancellationToken::new();

        // Spawn accept loop
        let (conn_req_tx, conn_req_rx) =
            mpsc::unbounded_channel::<ConnectionRequest<TlsStreamConn>>();
        let accept_task = {
            let shutdown = shutdown_ct.clone();
            tokio::spawn(async move {
                accept_loop(listener, conn_req_rx, shutdown, tls_config).await;
            })
        };

        // Spawn server echo task
        let server_task = spawn_echo_server(
            ConnectionId::new(0),
            server_id.clone(),
            ConnectionConfig::Server {
                peer_id: client_id.clone(),
                conn_cmd_tx: conn_req_tx.clone(),
            },
            shutdown_ct.clone(),
            super::TEST_MESSAGE.len(),
        )
        .await;

        // Spawn client task
        let client_task = spawn_test_client(
            ConnectionId::new(0),
            client_id.clone(),
            ConnectionConfig::Client {
                peer: peer.clone(),
                client: client.clone(),
            },
            shutdown_ct.clone(),
            super::TEST_MESSAGE,
            200,
        )
        .await;

        // Wait for completion
        if expect_success {
            timeout(super::TEST_TIMEOUT, server_task)
                .await
                .expect("server timeout")?
                .expect("server failed");
            timeout(super::TEST_TIMEOUT, client_task)
                .await
                .expect("client timeout")?
                .expect("client failed");
        } else {
            let client_result = timeout(super::TEST_TIMEOUT, client_task).await;
            let client_succeeded = matches!(client_result, Ok(Ok(Ok(()))));
            assert!(
                !client_succeeded,
                "connection should have been rejected but succeeded"
            );
            timeout(Duration::from_secs(1), server_task).await.ok();
        }

        // Clean up
        shutdown_ct.cancel();
        timeout(Duration::from_secs(1), accept_task).await.ok();

        Ok(())
    }

    /// Spawn an echo server task that connects with the given config and echoes data back
    pub async fn spawn_echo_server<T: ampc_actor_utils::network::tcp::NetworkConnection>(
        conn_id: ConnectionId,
        identity: Identity,
        config: ConnectionConfig<T>,
        shutdown: CancellationToken,
        message_size: usize,
    ) -> tokio::task::JoinHandle<Result<()>> {
        tokio::spawn(async move {
            let connection_state = ampc_actor_utils::network::tcp::connection::ConnectionState::new(
                shutdown,
                CancellationToken::new(),
            );

            let mut conn: T = timeout(
                TEST_TIMEOUT,
                ampc_actor_utils::network::tcp::connect(
                    conn_id,
                    Arc::new(identity),
                    connection_state,
                    config,
                ),
            )
            .await??;

            let mut buf = vec![0u8; message_size];
            conn.read_exact(&mut buf).await?;
            conn.write_all(&buf).await?;

            Ok(())
        })
    }

    /// Spawn a client task that connects, sends a message, and verifies the echo
    pub async fn spawn_test_client<T: ampc_actor_utils::network::tcp::NetworkConnection>(
        conn_id: ConnectionId,
        identity: Identity,
        config: ConnectionConfig<T>,
        shutdown: CancellationToken,
        message: &'static [u8],
        delay_ms: u64,
    ) -> tokio::task::JoinHandle<Result<()>> {
        tokio::spawn(async move {
            // Give server time to start if needed
            if delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            }

            let connection_state = ampc_actor_utils::network::tcp::connection::ConnectionState::new(
                shutdown,
                CancellationToken::new(),
            );

            let mut conn: T = timeout(
                TEST_TIMEOUT,
                ampc_actor_utils::network::tcp::connect(
                    conn_id,
                    Arc::new(identity),
                    connection_state,
                    config,
                ),
            )
            .await??;

            conn.write_all(message).await?;

            let mut buf = vec![0u8; message.len()];
            conn.read_exact(&mut buf).await?;

            if buf != message {
                eyre::bail!("Echo mismatch: expected {:?}, got {:?}", message, buf);
            }

            Ok(())
        })
    }
}

const TEST_TIMEOUT: Duration = Duration::from_secs(15);
const TEST_MESSAGE: &[u8] = b"Hello, TLS!";

/// Test ServerOnly connection with ServerOnly TLS
/// This mimics the workpool Leader/Worker setup
#[serial]
#[traced_test]
#[tokio::test(flavor = "multi_thread")]
async fn test_server_only_connection_with_server_only_tls() -> Result<()> {
    let setup = cert_utils::get_client_server_setup().await?;
    let cert_utils::ClientServerTestSetup {
        certs,
        addr,
        server_id,
        client_id,
        peer,
    } = setup;

    // Create TLS server with ServerOnly auth (no client cert verification)
    let listener = TlsServer::new(
        to_inaddr_any(addr),
        TlsServerConfig::ServerOnly {
            key_file: certs.server_key_path.clone(),
            cert_file: certs.server_cert_path.clone(),
        },
    )
    .await?;

    let shutdown_ct = CancellationToken::new();

    // Spawn accept loop task
    let (conn_req_tx, conn_req_rx) = mpsc::unbounded_channel::<ConnectionRequest<TlsStreamConn>>();
    let accept_task = {
        let shutdown = shutdown_ct.clone();
        tokio::spawn(async move {
            accept_loop(listener, conn_req_rx, shutdown, None).await;
        })
    };

    // Server-side echo handler
    let server_task = cert_utils::spawn_echo_server(
        ConnectionId::new(0),
        server_id.clone(),
        ConnectionConfig::Server {
            peer_id: client_id.clone(),
            conn_cmd_tx: conn_req_tx.clone(),
        },
        shutdown_ct.clone(),
        TEST_MESSAGE.len(),
    )
    .await;

    // Client connects using TlsClient with ServerOnly auth
    let client = Arc::new(
        TlsClient::new(TlsClientConfig::ServerOnly {
            root_certs: certs.root_certs(),
        })
        .await?,
    );
    let client_task = cert_utils::spawn_test_client(
        ConnectionId::new(0),
        client_id.clone(),
        ConnectionConfig::Client {
            peer: peer.clone(),
            client: client.clone(),
        },
        shutdown_ct.clone(),
        TEST_MESSAGE,
        0,
    )
    .await;

    // Wait for both tasks to complete
    timeout(TEST_TIMEOUT, server_task)
        .await
        .expect("timeout")?
        .expect("failed");
    timeout(TEST_TIMEOUT, client_task)
        .await
        .expect("timeout")?
        .expect("failed");

    // Clean up
    shutdown_ct.cancel();
    timeout(Duration::from_secs(1), accept_task).await.ok();

    Ok(())
}

/// Test ServerOnly connection with Mutual TLS
/// Server requires client certificate, client presents it
#[serial]
#[traced_test]
#[tokio::test(flavor = "multi_thread")]
async fn test_server_only_connection_with_mutual_tls() -> Result<()> {
    let setup = cert_utils::get_client_server_setup().await?;
    let cert_utils::ClientServerTestSetup {
        certs,
        addr,
        server_id,
        client_id,
        peer,
    } = setup;

    // Create TLS server with Mutual auth (requires and verifies client cert)
    let listener = TlsServer::new(
        to_inaddr_any(addr),
        TlsServerConfig::Mutual {
            root_certs: certs.root_certs(),
            key_file: certs.server_key_path.clone(),
            cert_file: certs.server_cert_path.clone(),
        },
    )
    .await?;

    let shutdown_ct = CancellationToken::new();

    // Spawn accept loop task
    let (conn_req_tx, conn_req_rx) = mpsc::unbounded_channel::<ConnectionRequest<TlsStreamConn>>();
    let accept_task = {
        let shutdown = shutdown_ct.clone();
        tokio::spawn(async move {
            accept_loop(listener, conn_req_rx, shutdown, None).await;
        })
    };

    // Server-side echo handler
    let server_task = cert_utils::spawn_echo_server(
        ConnectionId::new(0),
        server_id.clone(),
        ConnectionConfig::Server {
            peer_id: client_id.clone(),
            conn_cmd_tx: conn_req_tx.clone(),
        },
        shutdown_ct.clone(),
        TEST_MESSAGE.len(),
    )
    .await;

    // Client connects using TlsClient with Mutual auth (presents client cert)
    let client = Arc::new(
        TlsClient::new(TlsClientConfig::Mutual {
            root_certs: certs.root_certs(),
            key_file: certs.client_key_path.clone(),
            cert_file: certs.client_cert_path.clone(),
        })
        .await?,
    );
    let client_task = cert_utils::spawn_test_client(
        ConnectionId::new(0),
        client_id.clone(),
        ConnectionConfig::Client {
            peer: peer.clone(),
            client: client.clone(),
        },
        shutdown_ct.clone(),
        TEST_MESSAGE,
        0,
    )
    .await;

    // Wait for both tasks to complete
    timeout(TEST_TIMEOUT, server_task)
        .await
        .expect("timeout")?
        .expect("failed");
    timeout(TEST_TIMEOUT, client_task)
        .await
        .expect("timeout")?
        .expect("failed");

    // Clean up
    shutdown_ct.cancel();
    timeout(Duration::from_secs(1), accept_task).await.ok();

    Ok(())
}

/// Test ServerOnly connection with Mutual TLS, using inline PEM contents
/// (MutualPem) instead of file paths — mirrors certs sourced from a secret
/// manager / env var, which have no filesystem representation.
#[serial]
#[traced_test]
#[tokio::test(flavor = "multi_thread")]
async fn test_server_only_connection_with_mutual_tls_pem() -> Result<()> {
    let setup = cert_utils::get_client_server_setup().await?;
    let cert_utils::ClientServerTestSetup {
        certs,
        addr,
        server_id,
        client_id,
        peer,
    } = setup;

    // Create TLS server with Mutual auth (requires and verifies client cert),
    // from inline PEM contents.
    let listener = TlsServer::new(
        to_inaddr_any(addr),
        TlsServerConfig::MutualPem {
            root_certs_pem: certs.root_certs_pem(),
            key_pem: certs.server_key_pem.clone().into(),
            cert_pem: certs.server_cert_pem.clone(),
        },
    )
    .await?;

    let shutdown_ct = CancellationToken::new();

    // Spawn accept loop task
    let (conn_req_tx, conn_req_rx) = mpsc::unbounded_channel::<ConnectionRequest<TlsStreamConn>>();
    let accept_task = {
        let shutdown = shutdown_ct.clone();
        tokio::spawn(async move {
            accept_loop(listener, conn_req_rx, shutdown, None).await;
        })
    };

    // Server-side echo handler
    let server_task = cert_utils::spawn_echo_server(
        ConnectionId::new(0),
        server_id.clone(),
        ConnectionConfig::Server {
            peer_id: client_id.clone(),
            conn_cmd_tx: conn_req_tx.clone(),
        },
        shutdown_ct.clone(),
        TEST_MESSAGE.len(),
    )
    .await;

    // Client connects using TlsClient with Mutual auth (presents client cert),
    // from inline PEM contents.
    let client = Arc::new(
        TlsClient::new(TlsClientConfig::MutualPem {
            root_certs_pem: certs.root_certs_pem(),
            key_pem: certs.client_key_pem.clone().into(),
            cert_pem: certs.client_cert_pem.clone(),
        })
        .await?,
    );
    let client_task = cert_utils::spawn_test_client(
        ConnectionId::new(0),
        client_id.clone(),
        ConnectionConfig::Client {
            peer: peer.clone(),
            client: client.clone(),
        },
        shutdown_ct.clone(),
        TEST_MESSAGE,
        0,
    )
    .await;

    // Wait for both tasks to complete
    timeout(TEST_TIMEOUT, server_task)
        .await
        .expect("timeout")?
        .expect("failed");
    timeout(TEST_TIMEOUT, client_task)
        .await
        .expect("timeout")?
        .expect("failed");

    // Clean up
    shutdown_ct.cancel();
    timeout(Duration::from_secs(1), accept_task).await.ok();

    Ok(())
}

/// Test Bidirectional connection with ServerOnly TLS
/// Both peers can initiate/accept, TLS is server-only (no client certs)
#[serial]
#[traced_test]
#[tokio::test(flavor = "multi_thread")]
async fn test_bidirectional_connection_with_server_only_tls() -> Result<()> {
    let setup = cert_utils::get_bidirectional_setup("peer_b", "peer_a").await?;
    let cert_utils::BidirectionalTestSetup {
        certs,
        peer_a_id,
        peer_b_id,
        peer_a,
        peer_b,
        addr_a,
        addr_b,
    } = setup;

    let shutdown_ct = CancellationToken::new();

    // Create separate TLS server listeners for each peer with ServerOnly auth
    let listener_a = TlsServer::new(
        to_inaddr_any(addr_a),
        TlsServerConfig::ServerOnly {
            key_file: certs.server_key_path.clone(),
            cert_file: certs.server_cert_path.clone(),
        },
    )
    .await?;

    let listener_b = TlsServer::new(
        to_inaddr_any(addr_b),
        TlsServerConfig::ServerOnly {
            key_file: certs.server_key_path.clone(),
            cert_file: certs.server_cert_path.clone(),
        },
    )
    .await?;

    // Create separate TLS clients for each peer
    let client_a = Arc::new(
        TlsClient::new(TlsClientConfig::ServerOnly {
            root_certs: certs.root_certs(),
        })
        .await?,
    );

    let client_b = Arc::new(
        TlsClient::new(TlsClientConfig::ServerOnly {
            root_certs: certs.root_certs(),
        })
        .await?,
    );

    // Spawn accept loop for peer_a
    let (conn_req_tx_a, conn_req_rx_a) =
        mpsc::unbounded_channel::<ConnectionRequest<TlsStreamConn>>();
    let accept_task_a = {
        let shutdown = shutdown_ct.clone();
        tokio::spawn(async move {
            accept_loop(listener_a, conn_req_rx_a, shutdown, None).await;
        })
    };

    // Spawn accept loop for peer_b
    let (conn_req_tx_b, conn_req_rx_b) =
        mpsc::unbounded_channel::<ConnectionRequest<TlsStreamConn>>();
    let accept_task_b = {
        let shutdown = shutdown_ct.clone();
        tokio::spawn(async move {
            accept_loop(listener_b, conn_req_rx_b, shutdown, None).await;
        })
    };

    // peer_b_id is "peer_a" (lower ID) - will accept connection
    let peer_b_acceptor = cert_utils::spawn_echo_server(
        ConnectionId::new(0),
        peer_b_id.clone(),
        ConnectionConfig::Bidirectional {
            peer: peer_b.clone(), // peer_b describes remote "peer_b"
            client: client_b,
            conn_cmd_tx: conn_req_tx_b.clone(),
        },
        shutdown_ct.clone(),
        TEST_MESSAGE.len(),
    )
    .await;

    // peer_a_id is "peer_b" (higher ID) - will connect
    let peer_a_connector = cert_utils::spawn_test_client(
        ConnectionId::new(0),
        peer_a_id.clone(),
        ConnectionConfig::Bidirectional {
            peer: peer_a.clone(), // peer_a describes remote "peer_a"
            client: client_a,
            conn_cmd_tx: conn_req_tx_a.clone(),
        },
        shutdown_ct.clone(),
        TEST_MESSAGE,
        200, // Give peer_b time to start accepting
    )
    .await;

    // Wait for both peer tasks to complete
    timeout(TEST_TIMEOUT, peer_b_acceptor)
        .await
        .expect("timeout")?
        .expect("failed");
    timeout(TEST_TIMEOUT, peer_a_connector)
        .await
        .expect("timeout")?
        .expect("failed");

    // Clean up
    shutdown_ct.cancel();
    timeout(Duration::from_secs(1), accept_task_a).await.ok();
    timeout(Duration::from_secs(1), accept_task_b).await.ok();

    Ok(())
}

/// Test Bidirectional connection with Mutual TLS
/// This mimics the MPC setup with full mutual authentication
#[serial]
#[traced_test]
#[tokio::test(flavor = "multi_thread")]
async fn test_bidirectional_connection_with_mutual_tls() -> Result<()> {
    let setup = cert_utils::get_bidirectional_setup("peer_a", "peer_z").await?;
    let cert_utils::BidirectionalTestSetup {
        certs,
        peer_a_id,
        peer_b_id,
        peer_a,
        peer_b,
        addr_a,
        addr_b,
    } = setup;

    let shutdown_ct = CancellationToken::new();

    // Create separate TLS server listeners for each peer with ServerOnly auth
    let listener_a = TlsServer::new(
        to_inaddr_any(addr_a),
        TlsServerConfig::Mutual {
            root_certs: certs.root_certs(),
            key_file: certs.server_key_path.clone(),
            cert_file: certs.server_cert_path.clone(),
        },
    )
    .await?;

    let listener_b = TlsServer::new(
        to_inaddr_any(addr_b),
        TlsServerConfig::Mutual {
            root_certs: certs.root_certs(),
            key_file: certs.server_key_path.clone(),
            cert_file: certs.server_cert_path.clone(),
        },
    )
    .await?;

    // Create separate TLS clients for each peer
    let client_a = Arc::new(
        TlsClient::new(TlsClientConfig::Mutual {
            root_certs: certs.root_certs(),
            key_file: certs.client_key_path.clone(),
            cert_file: certs.client_cert_path.clone(),
        })
        .await?,
    );

    let client_b = Arc::new(
        TlsClient::new(TlsClientConfig::Mutual {
            root_certs: certs.root_certs(),
            key_file: certs.client_key_path.clone(),
            cert_file: certs.client_cert_path.clone(),
        })
        .await?,
    );

    // Spawn accept loop for peer_a
    let (conn_req_tx_a, conn_req_rx_a) =
        mpsc::unbounded_channel::<ConnectionRequest<TlsStreamConn>>();
    let accept_task_a = {
        let shutdown = shutdown_ct.clone();
        tokio::spawn(async move {
            accept_loop(listener_a, conn_req_rx_a, shutdown, None).await;
        })
    };

    // Spawn accept loop for peer_b
    let (conn_req_tx_b, conn_req_rx_b) =
        mpsc::unbounded_channel::<ConnectionRequest<TlsStreamConn>>();
    let accept_task_b = {
        let shutdown = shutdown_ct.clone();
        tokio::spawn(async move {
            accept_loop(listener_b, conn_req_rx_b, shutdown, None).await;
        })
    };

    // peer_b (higher ID "peer_z") - will connect
    let peer_b_connector = cert_utils::spawn_test_client(
        ConnectionId::new(0),
        peer_b_id.clone(),
        ConnectionConfig::Bidirectional {
            peer: peer_b.clone(), // peer_b describes remote peer "peer_a"
            client: client_b,
            conn_cmd_tx: conn_req_tx_b.clone(),
        },
        shutdown_ct.clone(),
        TEST_MESSAGE,
        200, // Give peer_a time to start accepting
    )
    .await;

    // peer_a (lower ID "peer_a") - will accept connection
    let peer_a_acceptor = cert_utils::spawn_echo_server(
        ConnectionId::new(0),
        peer_a_id.clone(),
        ConnectionConfig::Bidirectional {
            peer: peer_a.clone(), // peer_a describes remote peer "peer_z"
            client: client_a,
            conn_cmd_tx: conn_req_tx_a.clone(),
        },
        shutdown_ct.clone(),
        TEST_MESSAGE.len(),
    )
    .await;

    // Wait for both peer tasks to complete
    timeout(TEST_TIMEOUT, peer_a_acceptor)
        .await
        .expect("timeout")?
        .expect("failed");
    timeout(TEST_TIMEOUT, peer_b_connector)
        .await
        .expect("timeout")?
        .expect("failed");

    // Clean up
    shutdown_ct.cancel();
    timeout(Duration::from_secs(1), accept_task_a).await.ok();
    timeout(Duration::from_secs(1), accept_task_b).await.ok();

    Ok(())
}

/// Test plain TCP with ClientOnly connection (no TLS)
#[serial]
#[traced_test]
#[tokio::test(flavor = "multi_thread")]
async fn test_client_only_connection_plain_tcp() -> Result<()> {
    let setup = cert_utils::get_plain_tcp_setup().await?;
    let cert_utils::PlainTcpTestSetup {
        addr,
        server_id,
        client_id,
        peer,
    } = setup;

    // Create plain TCP server and client
    let listener = TcpServer::new(to_inaddr_any(addr)).await?;
    let client = Arc::new(TcpClient::default());

    let shutdown_ct = CancellationToken::new();

    // Spawn accept loop
    let (conn_req_tx, conn_req_rx) = mpsc::unbounded_channel::<ConnectionRequest<TcpStreamConn>>();
    let accept_task = {
        let shutdown = shutdown_ct.clone();
        tokio::spawn(async move {
            accept_loop(listener, conn_req_rx, shutdown, None).await;
        })
    };

    // Spawn server echo task
    let server_task = cert_utils::spawn_echo_server(
        ConnectionId::new(0),
        server_id.clone(),
        ConnectionConfig::Server {
            peer_id: client_id.clone(),
            conn_cmd_tx: conn_req_tx.clone(),
        },
        shutdown_ct.clone(),
        TEST_MESSAGE.len(),
    )
    .await;

    // Client connects using TcpClient
    let client_task = cert_utils::spawn_test_client(
        ConnectionId::new(0),
        client_id.clone(),
        ConnectionConfig::Client {
            peer: peer.clone(),
            client: client.clone(),
        },
        shutdown_ct.clone(),
        TEST_MESSAGE,
        0,
    )
    .await;

    timeout(TEST_TIMEOUT, server_task)
        .await
        .expect("timeout")?
        .expect("failed");
    timeout(TEST_TIMEOUT, client_task)
        .await
        .expect("timeout")?
        .expect("failed");

    shutdown_ct.cancel();
    timeout(Duration::from_secs(1), accept_task).await.ok();
    Ok(())
}

/// Negative test: Client without cert trying to connect to Mutual TLS server should fail
#[serial]
#[traced_test]
#[tokio::test(flavor = "multi_thread")]
async fn test_mutual_tls_rejects_client_without_cert() -> Result<()> {
    let setup = cert_utils::get_client_server_setup().await?;
    let cert_utils::ClientServerTestSetup {
        certs,
        addr,
        server_id,
        client_id,
        peer,
    } = setup;

    // note that if you change this to TlsServerAuth::Server and comment out root_certs, then
    // the connection should succeed (and the test would then fail)
    //
    // Server requires Mutual TLS (client cert)
    let listener = TlsServer::new(
        to_inaddr_any(addr),
        TlsServerConfig::Mutual {
            root_certs: certs.root_certs(),
            key_file: certs.server_key_path.clone(),
            cert_file: certs.server_cert_path.clone(),
        },
    )
    .await?;

    let shutdown_ct = CancellationToken::new();

    let (conn_req_tx, conn_req_rx) = mpsc::unbounded_channel::<ConnectionRequest<TlsStreamConn>>();
    let accept_task = {
        let shutdown = shutdown_ct.clone();
        tokio::spawn(async move {
            accept_loop(listener, conn_req_rx, shutdown, None).await;
        })
    };

    let server_task = cert_utils::spawn_echo_server(
        ConnectionId::new(0),
        server_id.clone(),
        ConnectionConfig::Server {
            peer_id: client_id.clone(),
            conn_cmd_tx: conn_req_tx.clone(),
        },
        shutdown_ct.clone(),
        TEST_MESSAGE.len(),
    )
    .await;

    // Client only has ServerOnly auth (no client cert) - should fail
    let client = Arc::new(
        TlsClient::new(TlsClientConfig::ServerOnly {
            root_certs: certs.root_certs(),
        })
        .await?,
    );
    let client_task = cert_utils::spawn_test_client(
        ConnectionId::new(0),
        client_id.clone(),
        ConnectionConfig::Client {
            peer: peer.clone(),
            client: client.clone(),
        },
        shutdown_ct.clone(),
        TEST_MESSAGE,
        200,
    )
    .await;

    let client_result = timeout(TEST_TIMEOUT, client_task).await;
    assert!(client_result.is_err(), "connection should time out");

    shutdown_ct.cancel();
    timeout(Duration::from_secs(1), accept_task).await.ok();
    timeout(Duration::from_secs(1), server_task).await.ok();
    Ok(())
}

/// Test Mutual TLS connection with cert-pinning enabled and correct peers
/// Should succeed with matching peer IDs and root certs
#[serial]
#[traced_test]
#[tokio::test(flavor = "multi_thread")]
async fn test_tls_connection_config_with_correct_peers() -> Result<()> {
    let setup = cert_utils::get_client_server_setup().await?;
    let cert_utils::ClientServerTestSetup {
        certs,
        addr,
        server_id,
        client_id,
        peer,
    } = setup;

    let listener = TlsServer::new(
        to_inaddr_any(addr),
        TlsServerConfig::Mutual {
            root_certs: certs.root_certs(),
            key_file: certs.server_key_path.clone(),
            cert_file: certs.server_cert_path.clone(),
        },
    )
    .await?;

    // peer_certs must contain the root CA cert, not the leaf cert.
    // The listener verifies that the peer's cert chain is anchored to this CA.
    let mut peer_certs = std::collections::HashMap::new();
    let ca_cert_der = CertificateDer::pem_file_iter(&certs.ca_cert_path)?
        .next()
        .ok_or(eyre::eyre!("no certificate found in file"))?
        .map_err(|e| eyre::eyre!("failed to parse certificate: {}", e))?;
    peer_certs.insert(client_id.0.clone(), ca_cert_der.as_ref().to_vec());

    let tls_config = ampc_actor_utils::network::tcp::RuntimeTlsConfig {
        peer_certs,
        validate_peer_ids: true,
    };

    let client = Arc::new(
        TlsClient::new(TlsClientConfig::Mutual {
            root_certs: certs.root_certs(),
            key_file: certs.client_key_path.clone(),
            cert_file: certs.client_cert_path.clone(),
        })
        .await?,
    );

    cert_utils::run_tls_server_client_test(
        listener,
        server_id,
        client_id,
        peer,
        client,
        Some(tls_config),
        true, // expect success
    )
    .await
}

/// Test Mutual TLS connection with cert-pinning enabled but the peer is mapped
/// to a different (unrelated) root CA. The client presents a cert chain
/// anchored to the real CA, but the server expects a chain anchored to a
/// freshly-generated CA that did not sign anything — so validation must fail.
#[serial]
#[traced_test]
#[tokio::test(flavor = "multi_thread")]
async fn test_tls_connection_config_with_wrong_cert() -> Result<()> {
    let setup = cert_utils::get_client_server_setup().await?;
    let cert_utils::ClientServerTestSetup {
        certs,
        addr,
        server_id,
        client_id,
        peer,
    } = setup;

    let listener = TlsServer::new(
        to_inaddr_any(addr),
        TlsServerConfig::Mutual {
            root_certs: certs.root_certs(),
            key_file: certs.server_key_path.clone(),
            cert_file: certs.server_cert_path.clone(),
        },
    )
    .await?;

    // Generate an unrelated CA cert and map the client identity to it.
    // The client's cert chain is anchored to the real CA, so chain
    // verification against this unrelated CA must fail.
    let wrong_ca_key = KeyPair::generate()?;
    let mut wrong_ca_params = CertificateParams::default();
    wrong_ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let wrong_ca_cert = wrong_ca_params.self_signed(&wrong_ca_key)?;
    let wrong_ca_der = wrong_ca_cert.der().as_ref().to_vec();

    let mut peer_certs = std::collections::HashMap::new();
    peer_certs.insert(client_id.0.clone(), wrong_ca_der);

    let tls_config = ampc_actor_utils::network::tcp::RuntimeTlsConfig {
        peer_certs,
        validate_peer_ids: true,
    };

    let client = Arc::new(
        TlsClient::new(TlsClientConfig::Mutual {
            root_certs: certs.root_certs(),
            key_file: certs.client_key_path.clone(),
            cert_file: certs.client_cert_path.clone(),
        })
        .await?,
    );

    cert_utils::run_tls_server_client_test(
        listener,
        server_id,
        client_id,
        peer,
        client,
        Some(tls_config),
        false, // expect failure
    )
    .await
}
