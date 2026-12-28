//! 有効期間の外の自分の証明書でも起動・接続でき、作り直しは管理者の操作だけで起きる
//! （ADR-0009 の 2026-12-28 の追記）。

use std::{
    path::Path,
    time::{Duration, SystemTime},
};

use banto_opcua_client::{
    CertificateProblem, ClientConfig, Error as ClientError, OpcUaClient, TrustList,
    model::{MessageSecurityMode, SecurityPolicy},
};
use banto_opcua_server::{
    ApplicationIdentity, OpcUaServer, RunningServer, ServerConfig, regenerate_own_certificate,
};
use opcua::{
    crypto::{CertificateStore, X509Data},
    types::{ApplicationDescription, LocalizedText},
};

const CERT: &str = "own/cert.der";
const KEY: &str = "private/private.pem";

/// 有効日数 0 の証明書を置く。1 秒の刻みを過ぎると期限切れになる。
async fn place_expired_pair(pki: &Path, identity: &ApplicationIdentity) {
    let description = ApplicationDescription {
        application_uri: identity.application_uri.as_str().into(),
        application_name: LocalizedText::new("", &identity.application_name),
        ..Default::default()
    };
    let mut data = X509Data::from((description, Some(identity.hosts.clone())));
    data.certificate_duration_days = 0;
    CertificateStore::create_certificate_and_key(&data, false, &pki.join(CERT), &pki.join(KEY))
        .expect("証明書を作る");
    tokio::time::sleep(Duration::from_secs(2)).await;
}

fn files(pki: &Path) -> (Vec<u8>, Vec<u8>) {
    (
        std::fs::read(pki.join(CERT)).expect("証明書"),
        std::fs::read(pki.join(KEY)).expect("秘密鍵"),
    )
}

fn secure(server: &RunningServer, pki: &Path) -> ClientConfig {
    TrustList::new(pki)
        .add_trusted(server.certificate_der())
        .expect("サーバーの証明書を信頼する");
    ClientConfig::new(server.endpoint())
        .with_security(
            SecurityPolicy::Basic256Sha256,
            MessageSecurityMode::SignAndEncrypt,
        )
        .with_pki_dir(pki)
        .with_application("banto-test-client", "urn:banto:test:client")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_expired_server_certificate_is_kept_and_served() {
    let root = tempfile::tempdir().expect("試験用ディレクトリ");
    let pki = root.path().join("server");
    let config = ServerConfig::default()
        .with_port(0)
        .with_none_endpoint(true)
        .with_pki_dir(&pki);
    place_expired_pair(&pki, &config.application_identity()).await;
    let before = files(&pki);

    let server = OpcUaServer::start(config)
        .await
        .expect("期限切れでも起動する");
    assert_eq!(files(&pki), before, "作り直さない");
    assert_eq!(server.certificate_der(), before.0);
    assert!(!server.certificate().is_valid_at(SystemTime::now()));

    let client = OpcUaClient::connect(server.endpoint())
        .await
        .expect("証明書を確かめない相手はつながる");
    assert_eq!(client.read_server_state().await.expect("状態を読む"), 0);
    client.disconnect().await.expect("切断する");

    let err = OpcUaClient::connect_with(secure(&server, &root.path().join("client")))
        .await
        .expect_err("期限を確かめる相手は断る");
    assert!(
        matches!(
            err,
            ClientError::ServerCertificateInvalid {
                problem: CertificateProblem::TimeInvalid,
                ..
            }
        ),
        "{err}"
    );
    server.shutdown().await.expect("停止する");
}

/// 期限切れのクライアントの証明書も作り直さずに出し、断るのは相手のサーバー。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_expired_client_certificate_is_kept_and_rejected_by_the_server() {
    let root = tempfile::tempdir().expect("試験用ディレクトリ");
    let server = OpcUaServer::start(
        ServerConfig::default()
            .with_port(0)
            .with_pki_dir(root.path().join("server")),
    )
    .await
    .expect("サーバーを起動する");
    let pki = root.path().join("client");
    let identity = ApplicationIdentity::new("banto-test-client", "urn:banto:test:client");
    place_expired_pair(&pki, &identity).await;
    let before = files(&pki);
    server
        .trust_list()
        .add_trusted(&before.0)
        .expect("クライアントの証明書を信頼する");
    let config = secure(&server, &pki);

    let err = OpcUaClient::connect_with(config.clone())
        .await
        .expect_err("サーバーが期限切れを断る");
    assert!(
        matches!(err, ClientError::ClientCertificateRejected(_)),
        "{err}"
    );
    assert_eq!(files(&pki), before, "作り直さない");

    // 管理者が作り直して、相手に信頼してもらえば通る。
    regenerate_own_certificate(&pki, &identity).expect("作り直す");
    server
        .trust_list()
        .add_trusted(&files(&pki).0)
        .expect("新しい証明書を信頼する");
    let client = OpcUaClient::connect_with(config)
        .await
        .expect("新しい証明書で接続できる");
    client.disconnect().await.expect("切断する");
    server.shutdown().await.expect("停止する");
}

/// 動いているサーバーの証明書を作り直すと、つながっている接続は続くが、起動し直すまで
/// 新しい暗号化の接続は失敗する。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn regeneration_under_a_running_server_needs_a_restart() {
    let root = tempfile::tempdir().expect("試験用ディレクトリ");
    let pki = root.path().join("server");
    let client_pki = root.path().join("client");
    let config = ServerConfig::default().with_port(0).with_pki_dir(&pki);
    let server = OpcUaServer::start(config.clone())
        .await
        .expect("サーバーを起動する");
    let client_config = secure(&server, &client_pki);
    OpcUaClient::connect_with(client_config.clone())
        .await
        .expect_err("初回はサーバーに保留される");
    server
        .trust_list()
        .add_trusted(&files(&client_pki).0)
        .expect("クライアントの証明書を信頼する");
    let client = OpcUaClient::connect_with(client_config.clone())
        .await
        .expect("接続できる");

    let renewed =
        regenerate_own_certificate(&pki, &config.application_identity()).expect("作り直す");
    assert_ne!(renewed, *server.certificate());
    assert_eq!(client.read_server_state().await.expect("続いている"), 0);
    client.disconnect().await.expect("切断する");
    OpcUaClient::connect_with(client_config)
        .await
        .expect_err("起動し直すまで、新しい接続は失敗する");
    server.shutdown().await.expect("停止する");

    let server = OpcUaServer::start(config).await.expect("起動し直す");
    assert_eq!(*server.certificate(), renewed, "作り直した組をそのまま使う");
    let client = OpcUaClient::connect_with(secure(&server, &client_pki))
        .await
        .expect("新しい証明書を信頼すれば接続できる");
    client.disconnect().await.expect("切断する");
    server.shutdown().await.expect("停止する");
}
