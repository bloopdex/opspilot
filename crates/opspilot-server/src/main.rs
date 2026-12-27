//! `opspilot-server`: the OpsPilot control plane — the HTTP API (/api/v1), the agent protocol (/agent/v1), the
//! dashboard, and the background engine (job sweeps, checks, metric rollups).

mod alerting;
mod api;
mod backup;
mod config;
mod controls;
mod crypto;
mod engine;
mod graph;
mod notify;
mod runs;
mod store;
mod tlscert;
mod web;

use clap::{Parser, Subcommand};
use std::io::BufRead;
use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::Arc;

#[derive(Parser)]
#[command(
    name = "opspilot-server",
    version,
    about = "OpsPilot dashboard and API server"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Start the server.
    Serve(config::Settings),
    /// Local recovery: set a user's password (read from stdin), unlock and enable the account, end its sessions.
    ResetPassword {
        /// The server's data directory.
        #[arg(long, env = "OPSPILOT_DATA_DIR", default_value = "opspilot-data")]
        data_dir: std::path::PathBuf,
        /// The account.
        #[arg(long)]
        user: String,
        /// Create the user as an administrator if it does not exist.
        #[arg(long)]
        create_admin: bool,
    },
    /// Write a consistent backup (database, signing key, secrets key, manifest) into an empty directory. Safe while
    /// the server runs.
    Backup {
        #[arg(long, env = "OPSPILOT_DATA_DIR", default_value = "opspilot-data")]
        data_dir: std::path::PathBuf,
        /// The directory to write; it must not exist or be empty.
        #[arg(long)]
        out: std::path::PathBuf,
    },
    /// Check a backup and put it in place (the server must be stopped). Replaced files are kept in
    /// pre-restore-<time>.
    Restore {
        #[arg(long, env = "OPSPILOT_DATA_DIR", default_value = "opspilot-data")]
        data_dir: std::path::PathBuf,
        /// A directory written by `backup`.
        #[arg(long)]
        from: std::path::PathBuf,
        /// Restore even though the backup's audit log is broken (for example to investigate it).
        #[arg(long)]
        accept_broken_audit: bool,
    },
    /// Check the audit log's hash chain. Exit 0 if intact, 1 if broken (or the anchor no longer matches); prints
    /// `<last id>:<head>` to note elsewhere.
    VerifyAudit {
        #[arg(long, env = "OPSPILOT_DATA_DIR", default_value = "opspilot-data")]
        data_dir: std::path::PathBuf,
        /// `<id>:<hash>` noted earlier (start log, backup manifest, an earlier verify-audit): is it still there?
        #[arg(long, value_parser = |s: &str| store::parse_anchor(s).ok_or("expected <id>:<64 hex digits>"))]
        anchor: Option<(i64, String)>,
    },
    /// Exit 0 if the server at --bind answers /healthz (for container health checks; no curl needed).
    Health {
        #[arg(long, env = "OPSPILOT_BIND", default_value = "127.0.0.1:8080")]
        bind: SocketAddr,
        /// The server uses TLS: only check that it accepts connections.
        #[arg(long, env = "OPSPILOT_TLS_CERT")]
        tls_cert: Option<std::path::PathBuf>,
    },
}

fn main() -> ExitCode {
    match Cli::parse().command {
        Command::Serve(s) => serve(s),
        Command::Health { bind, tls_cert } => match health(bind, tls_cert.is_some()) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("opspilot-server: unhealthy: {e}");
                ExitCode::from(1)
            }
        },
        Command::Backup { data_dir, out } => done(backup::backup(&data_dir, &out)),
        Command::Restore {
            data_dir,
            from,
            accept_broken_audit,
        } => done(backup::restore(&data_dir, &from, accept_broken_audit)),
        Command::VerifyAudit { data_dir, anchor } => {
            let c = rusqlite::Connection::open_with_flags(
                data_dir.join("state.db"),
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
            );
            match c.and_then(|c| store::verify_audit_from(&c, anchor.as_ref())) {
                Ok(a) => {
                    println!("{} record(s); anchor {}:{}", a.records, a.last_id, a.head);
                    let mut code = ExitCode::SUCCESS;
                    if let Some((id, why)) = &a.problem {
                        eprintln!("opspilot-server: broken at record {id}: {why}");
                        code = ExitCode::from(1);
                    }
                    match a.anchor_status() {
                        Some("missing") => eprintln!(
                            "opspilot-server: the anchor's record is gone: records were removed from the end of the log"
                        ),
                        Some("differs") => eprintln!(
                            "opspilot-server: the anchor's record has another hash: the log was rewritten from there on"
                        ),
                        _ => {}
                    }
                    if a.anchor_ok == Some(false) {
                        code = ExitCode::from(1);
                    }
                    code
                }
                Err(e) => {
                    eprintln!("opspilot-server: {e}");
                    ExitCode::from(2)
                }
            }
        }
        Command::ResetPassword {
            data_dir,
            user,
            create_admin,
        } => {
            eprintln!("new password for {user} (one line on stdin):");
            let mut pw = String::new();
            if std::io::stdin().lock().read_line(&mut pw).is_err() {
                eprintln!("cannot read the password from stdin");
                return ExitCode::from(2);
            }
            let pw = pw.trim_end_matches(['\r', '\n']);
            let res = store::open(&data_dir.join("state.db"))
                .map_err(|e| e.to_string())
                .and_then(|db| api::local_reset(&db, &user, pw, create_admin));
            match res {
                Ok(what) => {
                    println!("{what}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("opspilot-server: {e}");
                    ExitCode::from(2)
                }
            }
        }
    }
}

fn done(r: Result<String, String>) -> ExitCode {
    match r {
        Ok(m) => {
            println!("{m}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("opspilot-server: {e}");
            ExitCode::from(2)
        }
    }
}

/// GET /healthz over plain HTTP on the bind address (an unspecified address is reached on loopback).
fn health(mut bind: SocketAddr, tls: bool) -> Result<(), String> {
    use std::io::{Read, Write};
    use std::time::Duration;
    if bind.ip().is_unspecified() {
        bind.set_ip(match bind {
            SocketAddr::V4(_) => std::net::Ipv4Addr::LOCALHOST.into(),
            SocketAddr::V6(_) => std::net::Ipv6Addr::LOCALHOST.into(),
        });
    }
    let mut c = std::net::TcpStream::connect_timeout(&bind, Duration::from_secs(3))
        .map_err(|e| e.to_string())?;
    if tls {
        // shortcut: with TLS only the TCP accept is checked; speak TLS here if a deeper check is needed.
        return Ok(());
    }
    c.set_read_timeout(Some(Duration::from_secs(3)))
        .map_err(|e| e.to_string())?;
    write!(
        c,
        "GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    )
    .map_err(|e| e.to_string())?;
    let mut head = [0u8; 12];
    c.read_exact(&mut head).map_err(|e| e.to_string())?;
    if &head == b"HTTP/1.1 200" {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&head).into_owned())
    }
}

fn serve(settings: config::Settings) -> ExitCode {
    let fail = |m: String| {
        eprintln!("opspilot-server: {m}");
        ExitCode::from(2)
    };
    let transport = match settings.transport() {
        Ok(t) => t,
        Err(e) => return fail(e),
    };
    if let Err(e) = std::fs::create_dir_all(&settings.data_dir) {
        return fail(format!(
            "cannot create {}: {e}",
            settings.data_dir.display()
        ));
    }
    // A warning, not a refusal: an existing directory may belong to someone else by design (then its owner set it).
    if let Err(e) = opspilot_core::restrict_dir(&settings.data_dir) {
        eprintln!(
            "opspilot-server: warning: {e}; the keys and state.db in it may be readable by other local users"
        );
    }
    let _lock = match backup::lock(&settings.data_dir) {
        Ok(l) => l,
        Err(e) => return fail(e),
    };
    let tls = match (&settings.tls_cert, &settings.tls_key) {
        (Some(c), Some(k)) => match tls_config(c, k) {
            Ok(t) => Some(t),
            Err(e) => return fail(e),
        },
        _ => None,
    };
    let db_path = settings.data_dir.join("state.db");
    let db = match store::open(&db_path) {
        Ok(d) => d,
        Err(e) => return fail(format!("cannot open {}: {e}", db_path.display())),
    };
    let signer = match crypto::load_signer(&settings.data_dir) {
        Ok(v) => v,
        Err(e) => return fail(e),
    };
    let sealer = match crypto::load_sealer(&settings.data_dir) {
        Ok(v) => v,
        Err(e) => return fail(e),
    };
    // A restore without secrets.key makes a new key, and channel URLs sealed with the old one cannot be read.
    let unreadable: i64 = db
        .prepare("SELECT url_sealed FROM channels")
        .and_then(|mut q| {
            q.query_map([], |r| r.get::<_, Vec<u8>>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()
        })
        .map(|v| v.iter().filter(|b| sealer.open(b).is_none()).count() as i64)
        .unwrap_or(0);
    if unreadable > 0 {
        eprintln!(
            "opspilot-server: warning: {unreadable} notification channel URL(s) cannot be read with secrets.key; restore the key from the backup taken with state.db, or enter the URLs again"
        );
    }
    // The head goes to the service log, a record outside the database of where the chain stood (FR-61).
    match store::verify_audit(&db) {
        Ok(a) => match a.problem {
            None => eprintln!(
                "opspilot-server: audit log: {} record(s); anchor {}:{}",
                a.records, a.last_id, a.head
            ),
            Some((id, why)) => {
                eprintln!("opspilot-server: warning: the audit log is broken at record {id}: {why}")
            }
        },
        Err(e) => eprintln!("opspilot-server: cannot check the audit log: {e}"),
    }
    // Jobs whose deadline passed while the server was down end now, before agents reconnect.
    if let Ok(n) = engine::sweep_jobs(&db, store::now())
        && n > 0
    {
        eprintln!("opspilot-server: {n} job(s) expired or were lost while the server was stopped");
    }
    let bind = settings.bind;
    let state = api::AppState::new(settings, transport, db, signer, sealer);
    let scheme = if tls.is_some() { "https" } else { "http" };
    match api::prepare_setup(&state) {
        Ok(Some(token)) => eprintln!(
            "opspilot-server: no accounts yet. Open {}/setup and enter this one-time setup token:\n\n    {token}\n",
            state
                .settings
                .public_url
                .clone()
                .unwrap_or_else(|| format!("{scheme}://{bind}"))
        ),
        Ok(None) => {}
        Err(e) => return fail(format!("cannot prepare setup: {e}")),
    }
    if transport == config::Transport::Proxy && !bind.ip().is_loopback() {
        eprintln!(
            "opspilot-server: plain HTTP on {bind} for the reverse proxy; make sure only the proxy can reach this port"
        );
    }
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => return fail(format!("cannot start the runtime: {e}")),
    };
    rt.block_on(async move {
        let listener = match tokio::net::TcpListener::bind(bind).await {
            Ok(l) => l,
            Err(e) => return fail(format!("cannot listen on {bind}: {e}")),
        };
        tokio::spawn(engine::housekeeping(state.clone()));
        tokio::spawn(engine::checker(state.clone()));
        tokio::spawn(runs::engine(state.clone()));
        tokio::spawn(notify::engine(state.clone()));
        tokio::spawn(alerting::engine(state.clone()));
        let app = api::router(state.clone());
        eprintln!(
            "opspilot-server {} listening on {scheme}://{bind} ({})",
            opspilot_core::VERSION,
            transport.as_str()
        );
        let res = match tls {
            None => axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(shutdown())
            .await
            .map_err(|e| e.to_string()),
            Some(cfg) => serve_tls(listener, app, cfg).await,
        };
        match res {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => fail(e),
        }
    })
}

async fn shutdown() {
    let _ = tokio::signal::ctrl_c().await;
    eprintln!("opspilot-server: stopping; agents keep running and reconnect when it is back");
}

fn tls_config(
    cert: &std::path::Path,
    key: &std::path::Path,
) -> Result<Arc<rustls::ServerConfig>, String> {
    let read = |p: &std::path::Path| {
        std::fs::read(p).map_err(|e| format!("cannot read {}: {e}", p.display()))
    };
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    let certs = CertificateDer::pem_slice_iter(&read(cert)?)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("{}: {e}", cert.display()))?;
    if certs.is_empty() {
        return Err(format!("{} holds no certificate", cert.display()));
    }
    let key = PrivateKeyDer::from_pem_slice(&read(key)?)
        .map_err(|e| format!("{}: no usable private key ({e})", key.display()))?;
    // shortcut: ring has no post-quantum key exchange (hence the deprecation), as in opspilot-postgres; switch to
    // aws-lc-rs when its cmake/nasm build cost is acceptable.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| format!("certificate and key do not match: {e}"))?;
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

async fn serve_tls(
    listener: tokio::net::TcpListener,
    app: axum::Router,
    cfg: Arc<rustls::ServerConfig>,
) -> Result<(), String> {
    use hyper_util::rt::TokioIo;
    use hyper_util::service::TowerToHyperService;
    use tower::ServiceExt;
    let acceptor = tokio_rustls::TlsAcceptor::from(cfg);
    let stop = shutdown();
    tokio::pin!(stop);
    loop {
        let (tcp, peer) = tokio::select! {
            r = listener.accept() => match r {
                Ok(x) => x,
                Err(e) => { eprintln!("opspilot-server: accept: {e}"); continue; }
            },
            _ = &mut stop => return Ok(()),
        };
        let (acceptor, app) = (acceptor.clone(), app.clone());
        tokio::spawn(async move {
            // A handshake that stalls is dropped after 10 s.
            let Ok(Ok(tls)) =
                tokio::time::timeout(std::time::Duration::from_secs(10), acceptor.accept(tcp))
                    .await
            else {
                return;
            };
            let svc = app.map_request(move |mut r: hyper::Request<hyper::body::Incoming>| {
                r.extensions_mut().insert(axum::extract::ConnectInfo(peer));
                r
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(tls), TowerToHyperService::new(svc))
                .await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// The health probe passes only on a 200 answer, and fails when nothing listens.
    #[test]
    fn health_needs_a_200() {
        use std::io::{Read, Write};
        for (reply, ok) in [
            ("HTTP/1.1 200 OK\r\n\r\n", true),
            ("HTTP/1.1 503 Service Unavailable\r\n\r\n", false),
        ] {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = l.local_addr().unwrap();
            let t = std::thread::spawn(move || {
                let (mut c, _) = l.accept().unwrap();
                let mut buf = [0u8; 256];
                let n = c.read(&mut buf).unwrap();
                assert!(buf[..n].starts_with(b"GET /healthz HTTP/1.1"));
                c.write_all(reply.as_bytes()).unwrap();
            });
            assert_eq!(health(addr, false).is_ok(), ok, "{reply}");
            t.join().unwrap();
        }
        let free = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        assert!(health(free, false).is_err());
    }

    /// HTTPS over a real socket: the certificate loads, a client trusting its CA gets a response, and a plain-HTTP
    /// request to the same port gets none.
    #[tokio::test]
    async fn tls_serves_https_only() {
        let dir = tempfile::tempdir().unwrap();
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca = CertifiedIssuer::self_signed(ca_params, KeyPair::generate().unwrap()).unwrap();
        let key = KeyPair::generate().unwrap();
        let cert = CertificateParams::new(vec!["localhost".to_string()])
            .unwrap()
            .signed_by(&key, &ca)
            .unwrap();
        let (cf, kf) = (dir.path().join("c.pem"), dir.path().join("k.pem"));
        std::fs::write(&cf, cert.pem()).unwrap();
        std::fs::write(&kf, key.serialize_pem()).unwrap();
        assert!(tls_config(&cf, &cf).is_err(), "a certificate is not a key");
        let cfg = tls_config(&cf, &kf).unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = axum::Router::new().route("/healthz", axum::routing::get(|| async { "ok" }));
        let server = tokio::spawn(serve_tls(listener, app, cfg));

        let mut roots = rustls::RootCertStore::empty();
        roots.add(ca.der().clone()).unwrap();
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let client = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let mut tls = tokio_rustls::TlsConnector::from(Arc::new(client))
            .connect(name, tcp)
            .await
            .unwrap();
        tls.write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut out = String::new();
        tls.read_to_string(&mut out).await.ok();
        assert!(
            out.starts_with("HTTP/1.1 200") && out.ends_with("ok"),
            "{out}"
        );

        let mut plain = tokio::net::TcpStream::connect(addr).await.unwrap();
        plain
            .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut buf = Vec::new();
        let _ = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            plain.read_to_end(&mut buf),
        )
        .await;
        assert!(
            !String::from_utf8_lossy(&buf).contains("200"),
            "plain HTTP is not served on the TLS port"
        );
        server.abort();
    }
}
