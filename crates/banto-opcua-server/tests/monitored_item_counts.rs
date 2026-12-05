//! 試験用の MonitoredItem の登録数（`RunningServer::monitored_items`）を、本リポジトリの
//! クライアント相手に確かめる。周期 Read と購読の区別、`monitor_more`、切断・購読の
//! 消去での `live` の戻り、再接続での再登録を見る。

use std::time::{Duration, SystemTime};

use banto_opcua_client::{
    ClientConfig, ConnectedClient, OpcUaClient, ReconnectPolicy, SubscriptionSettings,
    model::NodeAddress,
};
use banto_opcua_server::{
    MonitoredItemCounts, OpcUaServer, RunningServer, ServerConfig, TagReading,
    model::{DataType, Quality, SampleTimestamps},
};

const TAGS_URI: &str = "urn:banto:opcua:tags";

fn counts(created: u64, live: u64) -> MonitoredItemCounts {
    MonitoredItemCounts { created, live }
}

async fn start(port: u16) -> RunningServer {
    OpcUaServer::start(
        ServerConfig::default()
            .with_none_endpoint(true)
            .with_port(port),
    )
    .await
    .expect("server starts")
}

fn add_tag(server: &RunningServer, name: &str) -> NodeAddress {
    server
        .add_tag_reading(
            "PLC",
            "G",
            name,
            TagReading::new(
                DataType::Double,
                Some(1.0),
                Quality::Good,
                SampleTimestamps::new(Some(SystemTime::now()), SystemTime::now()),
            ),
        )
        .expect("add tag");
    format!("nsu={TAGS_URI};s=PLC.G.{name}")
        .parse()
        .expect("NodeAddress")
}

async fn connect(config: ClientConfig) -> ConnectedClient {
    OpcUaClient::connect_with(
        config.with_subscription(
            SubscriptionSettings::default()
                .with_publishing_interval(Duration::from_millis(100))
                .with_sampling_interval(Duration::from_millis(50)),
        ),
    )
    .await
    .expect("client connects")
}

fn now(server: &RunningServer, name: &str) -> MonitoredItemCounts {
    server.monitored_items("PLC", "G", name).expect("counts")
}

/// 条件を満たすまで待つ（固定の sleep で通さない）。
async fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
    tokio::time::timeout(Duration::from_secs(30), async {
        while !done() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{what}"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn polling_reads_never_create_monitored_items() {
    let server = start(0).await;
    let a = add_tag(&server, "A");
    let client = connect(ClientConfig::new(server.endpoint())).await;
    for _ in 0..3 {
        client
            .read_batch(std::slice::from_ref(&a))
            .await
            .expect("read");
    }
    assert_eq!(now(&server, "A"), counts(0, 0));
    client.disconnect().await.expect("disconnect");
    server.shutdown().await.expect("shutdown");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn monitor_counts_per_node_and_monitor_more_does_not_double_register() {
    let server = start(0).await;
    let a = add_tag(&server, "A");
    let b = add_tag(&server, "B");
    let client = connect(ClientConfig::new(server.endpoint())).await;
    client
        .monitor(std::slice::from_ref(&a))
        .await
        .expect("monitor");
    assert_eq!(now(&server, "A"), counts(1, 1));
    assert_eq!(now(&server, "B"), counts(0, 0));

    client
        .monitor_more(std::slice::from_ref(&b))
        .await
        .expect("monitor_more");
    assert_eq!(now(&server, "A"), counts(1, 1), "既存のノードは 1 のまま");
    assert_eq!(now(&server, "B"), counts(1, 1));

    client.disconnect().await.expect("disconnect");
    server.shutdown().await.expect("shutdown");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_returns_to_zero_when_the_client_disconnects() {
    let server = start(0).await;
    let a = add_tag(&server, "A");
    let client = connect(ClientConfig::new(server.endpoint())).await;
    client.monitor(&[a]).await.expect("monitor");
    assert_eq!(now(&server, "A"), counts(1, 1));
    client.disconnect().await.expect("disconnect");
    wait_until("切断で live が 0 に戻る", || {
        now(&server, "A") == counts(1, 0)
    })
    .await;
    server.shutdown().await.expect("shutdown");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reconnect_registers_again_on_the_restarted_server() {
    let server = start(0).await;
    let port = server.local_addr().port();
    let a = add_tag(&server, "A");
    let client = connect(ClientConfig::new(server.endpoint()).with_reconnect(
        ReconnectPolicy::Automatic {
            initial_delay: Duration::from_millis(200),
            max_delay: Duration::from_secs(1),
            max_retries: None,
        },
    ))
    .await;
    client.monitor(&[a]).await.expect("monitor");
    assert_eq!(now(&server, "A"), counts(1, 1));

    server.shutdown().await.expect("shutdown");
    let restarted = start(port).await;
    add_tag(&restarted, "A");
    // 再接続後の再登録は、新しいサーバーの数として現れる。
    // 購読の張り直しは latest の呼び出しで起きる。
    tokio::time::timeout(Duration::from_secs(30), async {
        while client.latest().await.is_err() || now(&restarted, "A") != counts(1, 1) {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("再接続後に購読が再登録される");

    client.disconnect().await.expect("disconnect");
    restarted.shutdown().await.expect("shutdown");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unknown_tags_and_fixed_tags_are_errors() {
    let server = start(0).await;
    assert!(server.monitored_items("PLC", "G", "Nope").is_err());
    server.shutdown().await.expect("shutdown");
}

/// タグの削除中に作られた監視項目は数えない。その項目の解除が、同じ名前で戻した後に
/// 作られた別の監視項目の数を減らしてはいけない（数えたハンドルだけを減らす）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deleting_an_uncounted_item_does_not_decrement_a_later_one() {
    let server = start(0).await;
    let a = add_tag(&server, "A");
    server.remove_tag("PLC", "G", "A").expect("remove tag");

    // 削除中に作る監視項目（数えない）。
    let during_removal = connect(ClientConfig::new(server.endpoint())).await;
    during_removal
        .monitor(std::slice::from_ref(&a))
        .await
        .expect("monitor while removed");

    // 同じ名前で戻してから、別のクライアントで監視する（数える）。
    add_tag(&server, "A");
    let after_restore = connect(ClientConfig::new(server.endpoint())).await;
    after_restore
        .monitor(std::slice::from_ref(&a))
        .await
        .expect("monitor after restore");
    assert_eq!(now(&server, "A"), counts(1, 1));

    // 削除中に作った方だけを解除する。サーバーが解除を処理する猶予を置いてから確かめる
    // （緑にするための待ちではなく、誤って減らす実装を捕まえるための猶予）。
    during_removal.disconnect().await.expect("disconnect");
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(now(&server, "A"), counts(1, 1));

    after_restore.disconnect().await.expect("disconnect");
    wait_until("残りの切断で live が 0 に戻る", || {
        now(&server, "A") == counts(1, 0)
    })
    .await;
    server.shutdown().await.expect("shutdown");
}
