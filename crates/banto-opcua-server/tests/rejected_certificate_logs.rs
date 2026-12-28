//! 認証前の相手が何度つないでも、サーバー側の警告が接続の数だけ増えないことを確かめる
//! （ADR-0009 の「拒否の一覧の上限」）。
//!
//! ログの受け手は process 全体に効くので、このファイルには試験を 1 つだけ置く。
//! クライアントも同じ process で動くので、サーバーは専用の名前のスレッドを持つ
//! ランタイムで動かし、そのスレッドで出た行だけをサーバー側として数える。

use std::{
    collections::BTreeMap,
    fmt,
    path::Path,
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use banto_opcua_client::{
    ApplicationIdentity, ClientConfig, Error as ClientError, OpcUaClient, TrustList, TrustState,
    model::{MessageSecurityMode, SecurityPolicy},
    regenerate_own_certificate,
};
use banto_opcua_server::{OpcUaServer, ServerConfig};
use tracing::{Event, Level, Metadata, Subscriber, field, span};

const SERVER_THREAD: &str = "opcua-under-test";
const ATTEMPTS: usize = 10;
const PENDED: &str = "知らない相手の証明書を確認待ちに置きました";

#[derive(Debug, Clone)]
struct Line {
    server_side: bool,
    level: Level,
    target: String,
    message: String,
}

static LINES: Mutex<Vec<Line>> = Mutex::new(Vec::new());

/// 警告以上の行と、pki の info の行を集める。
struct Collect(AtomicU64);

struct Message(String);

impl field::Visit for Message {
    fn record_debug(&mut self, field: &field::Field, value: &dyn fmt::Debug) {
        if field.name() == "message" {
            self.0 = format!("{value:?}");
        }
    }
}

impl Subscriber for Collect {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        *metadata.level() <= Level::INFO
    }
    fn new_span(&self, _: &span::Attributes<'_>) -> span::Id {
        span::Id::from_u64(self.0.fetch_add(1, Ordering::Relaxed) + 1)
    }
    fn record(&self, _: &span::Id, _: &span::Record<'_>) {}
    fn record_follows_from(&self, _: &span::Id, _: &span::Id) {}
    fn event(&self, event: &Event<'_>) {
        let metadata = event.metadata();
        if *metadata.level() > Level::WARN && !metadata.target().starts_with("banto_opcua_pki") {
            return;
        }
        let mut message = Message(String::new());
        event.record(&mut message);
        LINES.lock().expect("行").push(Line {
            server_side: std::thread::current().name() == Some(SERVER_THREAD),
            level: *metadata.level(),
            target: metadata.target().to_owned(),
            message: message.0,
        });
    }
    fn enter(&self, _: &span::Id) {}
    fn exit(&self, _: &span::Id) {}
}

fn secure(endpoint: &str, pki: &Path) -> ClientConfig {
    ClientConfig::new(endpoint)
        .with_security(
            SecurityPolicy::Basic256Sha256,
            MessageSecurityMode::SignAndEncrypt,
        )
        .with_pki_dir(pki)
        .with_application("banto-test-client", "urn:banto:test:client")
}

/// 集めた行を取り出して表示し、サーバー側の警告以上の数を返す。
async fn server_warnings(phase: &str) -> (usize, Vec<Line>) {
    // 切断の後にサーバーが出す行を待つ。
    tokio::time::sleep(Duration::from_millis(500)).await;
    let lines = std::mem::take(&mut *LINES.lock().expect("行"));
    let mut counts = BTreeMap::new();
    for line in &lines {
        *counts
            .entry((
                line.server_side,
                line.level.to_string(),
                &line.target,
                &line.message,
            ))
            .or_insert(0) += 1;
    }
    println!("== {phase}");
    for ((server_side, level, target, message), count) in counts {
        let side = if server_side { "server" } else { "client" };
        println!("{count:>3} x {side} {level} {target}: {message}");
    }
    // ライブラリのどのクレートの行も数える（`opcua_types` の変換の行なども含む）。
    let warnings = lines
        .iter()
        .filter(|line| line.server_side && line.level <= Level::WARN)
        .count();
    (warnings, lines)
}

async fn refused(config: ClientConfig) {
    let err = OpcUaClient::connect_with(config).await.expect_err("断る");
    assert!(
        matches!(err, ClientError::ClientCertificateRejected(_)),
        "{err}"
    );
}

#[test]
fn refused_certificates_do_not_grow_the_server_log() {
    tracing::subscriber::set_global_default(Collect(AtomicU64::new(0))).expect("受け手を入れる");
    let server_runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_name(SERVER_THREAD)
        .enable_all()
        .build()
        .expect("サーバーのランタイム");
    let client_runtime = tokio::runtime::Runtime::new().expect("クライアントのランタイム");

    let root = tempfile::tempdir().expect("試験用ディレクトリ");
    let config = ServerConfig::default()
        .with_port(0)
        .with_pki_dir(root.path().join("server"));
    let server = client_runtime
        .block_on(server_runtime.spawn(OpcUaServer::start(config)))
        .expect("タスク")
        .expect("サーバーを起動する");

    client_runtime.block_on(async {
        // 鍵を先に作っておき、接続だけを短い間に重ねる。最後の 1 つは拒否済みにする。
        let clients: Vec<_> = (0..=ATTEMPTS)
            .map(|index| {
                let pki = root.path().join(format!("client-{index}"));
                let config = secure(server.endpoint(), &pki);
                let certificate = regenerate_own_certificate(
                    &pki,
                    &ApplicationIdentity::new(&config.application_name, &config.application_uri),
                )
                .expect("クライアントの証明書を作る");
                TrustList::new(&pki)
                    .add_trusted(server.certificate_der())
                    .expect("サーバーの証明書を信頼する");
                (config, certificate, pki)
            })
            .collect();
        let (unknown, rejected) = clients.split_at(ATTEMPTS);
        let (rejected_config, rejected_certificate, rejected_pki) = &rejected[0];
        let list = server.trust_list();
        list.add_trusted(&std::fs::read(rejected_pki.join("own/cert.der")).expect("DER"))
            .expect("一覧に入れる");
        list.reject(&rejected_certificate.thumbprint)
            .expect("拒否する");
        server_warnings("準備").await;

        for (config, _, _) in unknown {
            refused(config.clone()).await;
        }
        let pending = list
            .certificates()
            .expect("一覧を読む")
            .into_iter()
            .filter(|listed| listed.state == TrustState::Rejected)
            .count()
            - 1;
        assert!(
            (1..ATTEMPTS).contains(&pending),
            "枠が埋まっている間の接続を含む: {pending}"
        );
        let (warnings, lines) = server_warnings("知らない証明書").await;
        let pended = lines.iter().filter(|line| line.message == PENDED).count();
        assert_eq!(pended, pending, "保留に置いた数だけ知らせる");
        // banto-opcua の間引いた警告だけ（理由は「続けて来た」と「使用中」の 2 つ）。
        assert!(warnings <= 2, "サーバー側の警告 {warnings} 行");

        for _ in 0..ATTEMPTS {
            refused(rejected_config.clone()).await;
        }
        let (warnings, _) = server_warnings("拒否済みの証明書").await;
        assert_eq!(warnings, 0, "サーバー側の警告 {warnings} 行");
    });

    client_runtime
        .block_on(server_runtime.spawn(server.shutdown()))
        .expect("タスク")
        .expect("停止する");
}
