//! 接続ごとに固定したサーバーの証明書（ADR-0009 の 2026-12-28 の追記）。固定と違う相手には、
//! 利用者名とパスワードを送らない。

use std::{
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use banto_opcua_client::{
    ClientConfig, Error as ClientError, OpcUaClient,
    model::{MessageSecurityMode, SecurityPolicy},
};
use banto_opcua_server::{
    AuthenticateFuture, OpcUaServer, RunningServer, ServerConfig, ServerHandlers,
    UserAuthenticator,
    model::{AcceptedUser, UserNameLogin},
};

/// 呼ばれた回数を数え、すべて通す。
#[derive(Default)]
struct CountingUsers(AtomicUsize);

impl CountingUsers {
    fn calls(&self) -> usize {
        self.0.load(Ordering::SeqCst)
    }
}

impl UserAuthenticator for CountingUsers {
    fn authenticate(&self, _: UserNameLogin) -> AuthenticateFuture {
        self.0.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Ok(AcceptedUser::new()) })
    }
}

/// クライアントの証明書はすべて信頼し、利用者名を必ず求めるサーバー。鍵は起動ごとに違う。
async fn start(config: ServerConfig) -> (RunningServer, Arc<CountingUsers>) {
    let users = Arc::new(CountingUsers::default());
    let server = OpcUaServer::start_with_handlers(
        config
            .with_anonymous(false)
            .with_trust_all_client_certificates(true),
        ServerHandlers::default().with_user_authenticator(users.clone()),
    )
    .await
    .expect("サーバーを起動する");
    (server, users)
}

/// `pinned` に固定した設定。
fn pinned_to(
    pinned: &RunningServer,
    endpoint: &str,
    pki: &Path,
    mode: MessageSecurityMode,
) -> ClientConfig {
    ClientConfig::new(endpoint)
        .with_security(SecurityPolicy::Basic256Sha256, mode)
        .with_pki_dir(pki)
        .with_application("banto-test-client", "urn:banto:test:client")
        .with_user_name("operator", "secret")
        .with_expected_server_certificate(pinned.certificate().sha256.expect("SHA-256"))
}

/// 信頼の一覧に両方があっても、固定した相手にだけつなぐ。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn another_trusted_server_never_sees_the_user() {
    let root = tempfile::tempdir().expect("試験用ディレクトリ");
    let (a, a_users) = start(ServerConfig::default().with_port(0)).await;
    let (b, b_users) = start(ServerConfig::default().with_port(0)).await;
    trust(root.path(), [&a, &b]);

    for (index, mode) in MessageSecurityMode::SECURE.into_iter().enumerate() {
        let client = OpcUaClient::connect_with(pinned_to(&a, a.endpoint(), root.path(), mode))
            .await
            .expect("固定した相手にはつながる");
        client.disconnect().await.expect("切断する");
        assert_eq!(a_users.calls(), index + 1);

        let err = OpcUaClient::connect_with(pinned_to(&a, b.endpoint(), root.path(), mode))
            .await
            .expect_err("固定と違う");
        assert!(
            matches!(&err, ClientError::ServerCertificateMismatch { certificate, .. }
                if **certificate == *b.certificate()),
            "{err}"
        );
    }

    let mut trust_all = pinned_to(
        &a,
        b.endpoint(),
        root.path(),
        MessageSecurityMode::SignAndEncrypt,
    )
    .with_trust_all_server_certificates(true);
    trust_all.pki_dir = None;
    let err = OpcUaClient::connect_with(trust_all)
        .await
        .expect_err("全部を信頼する設定でも断る");
    assert!(
        matches!(err, ClientError::ServerCertificateMismatch { .. }),
        "{err}"
    );
    assert_eq!(b_users.calls(), 0);
    assert!(b.security_events().is_empty(), "セッションも開かない");
    a.shutdown().await.expect("停止する");
    b.shutdown().await.expect("停止する");
}

fn trust<'a>(pki: &Path, servers: impl IntoIterator<Item = &'a RunningServer>) {
    let list = banto_opcua_client::TrustList::new(pki);
    for server in servers {
        list.add_trusted(server.certificate_der())
            .expect("信頼する");
    }
}

/// GetEndpoints の後や、切断の後に、相手が入れ替わる場合。クライアントはセッションの接続にも
/// サーバーが広告したポートを使うので、同じポートの別のループバック IP で中継する。
/// macOS は `127.0.0.2` が既定で使えない。
#[cfg(not(target_os = "macos"))]
mod swapped {
    use std::{
        net::{Ipv4Addr, SocketAddr},
        time::Duration,
    };

    use banto_opcua_client::ReconnectPolicy;
    use tokio::{
        io::copy_bidirectional,
        net::{TcpListener, TcpStream},
        sync::watch,
        task::JoinSet,
    };

    use super::*;

    /// 中継先。
    #[derive(Clone, Copy)]
    struct Route {
        /// 切り替えた後の 1 本目だけの中継先。
        first: Option<SocketAddr>,
        rest: SocketAddr,
    }

    impl Route {
        fn all(rest: SocketAddr) -> Self {
            Self { first: None, rest }
        }
    }

    /// 中継先を切り替えられる中継。受けた接続の数を知らせる。
    struct Relay {
        endpoint: String,
        accepted: watch::Receiver<usize>,
        route: watch::Sender<Option<Route>>,
        task: tokio::task::JoinHandle<()>,
    }

    impl Drop for Relay {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    impl Relay {
        fn start(listener: TcpListener) -> Self {
            let endpoint = format!("opc.tcp://{}/", listener.local_addr().expect("アドレス"));
            let (accepted_tx, accepted) = watch::channel(0);
            let (route, mut routes) = watch::channel(None::<Route>);
            let task = tokio::spawn(async move {
                let mut connections = JoinSet::new();
                let mut first = None;
                loop {
                    tokio::select! {
                        // 切り替えの後に受けた接続は、必ず新しい中継先へ送る。
                        biased;
                        changed = routes.changed() => {
                            if changed.is_err() {
                                return;
                            }
                            first = routes.borrow_and_update().and_then(|route| route.first);
                            connections.shutdown().await;
                        }
                        incoming = listener.accept() => {
                            let (mut client, _) = incoming.expect("受ける");
                            let rest = routes.borrow().expect("中継先がある").rest;
                            let target = first.take().unwrap_or(rest);
                            connections.spawn(async move {
                                if let Ok(mut server) = TcpStream::connect(target).await {
                                    let _ = copy_bidirectional(&mut client, &mut server).await;
                                }
                            });
                            accepted_tx.send_modify(|count| *count += 1);
                        }
                    }
                }
            });
            Self {
                endpoint,
                accepted,
                route,
                task,
            }
        }

        /// 今の接続をすべて切り、以降の中継先を替える。
        fn switch(&self, route: Route) {
            self.route.send_replace(Some(route));
        }

        fn connections(&self) -> usize {
            *self.accepted.borrow()
        }

        async fn wait_for_connections(&self, count: usize) {
            let mut accepted = self.accepted.clone();
            tokio::time::timeout(
                Duration::from_secs(30),
                accepted.wait_for(|number| *number >= count),
            )
            .await
            .expect("接続が来る")
            .expect("中継が動いている");
        }
    }

    type Counted = (RunningServer, Arc<CountingUsers>);

    /// 同じポートの中継（127.0.0.1）と A（127.0.0.2）と B（127.0.0.3）。クライアントは
    /// A も B も信頼している。
    async fn relay_and_servers(pki: &Path) -> (Relay, Counted, Counted) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("中継が待ち受ける");
        let port = listener.local_addr().expect("アドレス").port();
        let config = |last| {
            ServerConfig::default()
                .with_bind(Ipv4Addr::new(127, 0, 0, last).into())
                .with_port(port)
        };
        let a = start(config(2)).await;
        let b = start(config(3)).await;
        trust(pki, [&a.0, &b.0]);
        (Relay::start(listener), a, b)
    }

    /// GetEndpoints には A が答え、続く接続は B に届く。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn server_swapped_after_get_endpoints_never_sees_the_user() {
        let root = tempfile::tempdir().expect("試験用ディレクトリ");
        let (relay, (a, a_users), (b, b_users)) = relay_and_servers(root.path()).await;
        let (a_addr, b_addr) = (a.local_addr(), b.local_addr());
        for mode in MessageSecurityMode::SECURE {
            let before = relay.connections();
            relay.switch(Route {
                first: Some(a_addr),
                rest: b_addr,
            });
            let err = OpcUaClient::connect_with(pinned_to(&a, &relay.endpoint, root.path(), mode))
                .await
                .expect_err("実際の相手が違う");
            assert!(
                !matches!(err, ClientError::ServerCertificateMismatch { .. }),
                "GetEndpoints では A が見えている: {err}"
            );
            assert!(relay.connections() >= before + 2, "B まで接続が届いた");
        }
        assert_eq!((a_users.calls(), b_users.calls()), (0, 0));
        assert!(b.security_events().is_empty());

        // 中継と B が働いていることの対照。B に固定すれば、同じ経路で B につながる。
        relay.switch(Route::all(b_addr));
        let config = pinned_to(
            &b,
            &relay.endpoint,
            root.path(),
            MessageSecurityMode::SignAndEncrypt,
        );
        let client = OpcUaClient::connect_with(config)
            .await
            .expect("B につながる");
        client.disconnect().await.expect("切断する");
        assert_eq!(b_users.calls(), 1);
        a.shutdown().await.expect("停止する");
        b.shutdown().await.expect("停止する");
    }

    /// つながった後に、同じ URL の相手が別の証明書のサーバーに替わる。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn automatic_reconnect_does_not_follow_a_new_certificate() {
        let root = tempfile::tempdir().expect("試験用ディレクトリ");
        let (relay, (a, a_users), (b, b_users)) = relay_and_servers(root.path()).await;
        let (a_addr, b_addr) = (a.local_addr(), b.local_addr());
        // Sign の接続は自動再接続にできない（ADR-0009 の「自動再接続の制限」）。
        let mode = MessageSecurityMode::SignAndEncrypt;
        relay.switch(Route::all(a_addr));
        let config = pinned_to(&a, &relay.endpoint, root.path(), mode).with_reconnect(
            ReconnectPolicy::Automatic {
                initial_delay: Duration::from_millis(50),
                max_delay: Duration::from_millis(100),
                max_retries: None,
            },
        );
        let client = OpcUaClient::connect_with(config)
            .await
            .expect("A につながる");
        assert_eq!(a_users.calls(), 1);
        let before = relay.connections();

        relay.switch(Route::all(b_addr));
        // 張り直しを何度も試させる。1 回は次の試みが来た時点で終わっている。
        relay.wait_for_connections(before + 4).await;
        assert_eq!(b_users.calls(), 0);
        assert!(b.security_events().is_empty());
        assert!(matches!(
            client.read_server_state().await,
            Err(ClientError::Disconnected)
        ));

        // 対照: A に戻れば、同じ張り直しで通る。
        relay.switch(Route::all(a_addr));
        tokio::time::timeout(Duration::from_secs(30), async {
            while client.read_server_state().await.is_err() {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("A には戻る");
        assert_eq!(a_users.calls(), 2);
        client.disconnect().await.expect("切断する");
        assert_eq!(b_users.calls(), 0);
        a.shutdown().await.expect("停止する");
        b.shutdown().await.expect("停止する");
    }
}
