//! クライアントの購読モード（ADR-0006）を、本リポジトリのサーバー相手に確かめる。

use std::{
    future::Future,
    num::NonZeroUsize,
    task::Poll,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use banto_opcua_client::{
    ClientConfig, ConnectedClient, Error as ClientError, NodeReading, OpcUaClient, ReconnectPolicy,
    SubscriptionSettings,
    model::{NodeAddress, ScalarValue, StatusCode},
};
use banto_opcua_server::{
    OpcUaServer, RunningServer, ServerConfig, TagReading,
    model::{DataType, Quality, SampleTimestamps},
};

const TAGS_URI: &str = "urn:banto:opcua:tags";

fn address(text: &str) -> NodeAddress {
    text.parse().expect("NodeAddress を解析できる")
}

fn fast_subscription() -> SubscriptionSettings {
    SubscriptionSettings::default()
        .with_publishing_interval(Duration::from_millis(100))
        .with_sampling_interval(Duration::from_millis(50))
}

async fn start(config: ServerConfig) -> RunningServer {
    OpcUaServer::start(config).await.expect("server starts")
}

async fn connect(config: ClientConfig) -> ConnectedClient {
    OpcUaClient::connect_with(config.with_subscription(fast_subscription()))
        .await
        .expect("client connects")
}

fn reading(value: f64, sampled_at: SystemTime) -> TagReading {
    TagReading::new(
        DataType::Double,
        Some(value),
        Quality::Good,
        SampleTimestamps::new(Some(sampled_at), SystemTime::now()),
    )
}

/// `latest` が条件を満たすまで待つ。
async fn wait_for(
    client: &ConnectedClient,
    mut done: impl FnMut(&[NodeReading]) -> bool,
) -> Vec<NodeReading> {
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            if let Ok(readings) = client.latest().await
                && done(&readings)
            {
                break readings;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("条件を満たす最新値が届く")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn latest_follows_notifications_in_registration_order() {
    let server = start(
        ServerConfig::default()
            .with_none_endpoint(true)
            .with_port(0),
    )
    .await;
    let first = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    server
        .add_tag_reading("PLC2", "Cell1", "Count", reading(3.0, first))
        .expect("add tag");
    let client = connect(ClientConfig::new(server.endpoint())).await;
    assert_eq!(client.latest().await.expect("未登録"), vec![]);
    let namespace = server.namespace_index();

    let statuses = client
        .monitor(&[
            address(&format!("nsu={TAGS_URI};s=PLC2.Cell1.Count")),
            address(&format!("ns={namespace};s=PLC1.Line1.Running")),
            // async-opcua のサーバーは、無いノードの MonitoredItem も作り、最初の通知で
            // BadNodeIdUnknown を送る。本リポジトリのタグも同じ（削除と復帰の購読）。
            address("i=999999"),
            address("nsu=urn:missing;i=1"),
            address(&format!("ns={namespace};s=PLC1.Line1.Missing")),
        ])
        .await
        .expect("monitor");
    assert_eq!(
        statuses,
        vec![
            StatusCode::GOOD,
            StatusCode::GOOD,
            StatusCode::GOOD,
            StatusCode::BAD_NODE_ID_UNKNOWN,
            StatusCode::GOOD,
        ],
        "解決できない nsu= だけは作らずに BadNodeIdUnknown"
    );

    let readings = wait_for(&client, |readings| {
        readings[0].value == Some(ScalarValue::Double(3.0))
            && readings[1].value == Some(ScalarValue::Boolean(false))
            && readings[2].status == StatusCode::BAD_NODE_ID_UNKNOWN
            && readings[4].status == StatusCode::BAD_NODE_ID_UNKNOWN
    })
    .await;
    assert_eq!(readings[0].status, StatusCode::GOOD);
    assert_eq!(readings[0].source_timestamp, Some(first));
    for reading in &readings[2..] {
        assert_eq!(reading.value, None);
        assert_eq!(reading.status, StatusCode::BAD_NODE_ID_UNKNOWN);
    }

    let second = first + Duration::from_secs(1);
    server
        .update_tag_reading("PLC2", "Cell1", "Count", reading(4.0, second))
        .expect("update tag");
    let readings = wait_for(&client, |readings| {
        readings[0].value == Some(ScalarValue::Double(4.0))
    })
    .await;
    assert_eq!(readings[0].source_timestamp, Some(second));
    assert_eq!(readings[3].status, StatusCode::BAD_NODE_ID_UNKNOWN);

    client.disconnect().await.expect("client disconnects");
    server.shutdown().await.expect("server shuts down");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn items_beyond_the_subscription_limit_are_reported_per_node() {
    let server = start(
        ServerConfig::default()
            .with_none_endpoint(true)
            .with_port(0),
    )
    .await;
    let client = connect(ClientConfig::new(server.endpoint())).await;
    // async-opcua のサーバーは 1 つの購読に 1000 ノード、1 回の要求に 1000 ノードまで。
    let nodes = vec![address("i=2259"); 1001];

    let statuses = client.monitor(&nodes).await.expect("monitor");

    assert_eq!(statuses.len(), 1001);
    assert!(
        statuses[..1000]
            .iter()
            .all(|status| *status == StatusCode::GOOD)
    );
    assert_eq!(statuses[1000], StatusCode::BAD_TOO_MANY_MONITORED_ITEMS);
    let readings = wait_for(&client, |readings| {
        readings[999].value == Some(ScalarValue::Int32(0))
    })
    .await;
    assert_eq!(
        readings[1000].status,
        StatusCode::BAD_TOO_MANY_MONITORED_ITEMS
    );
    assert_eq!(readings[1000].value, None);

    client.disconnect().await.expect("client disconnects");
    server.shutdown().await.expect("server shuts down");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn latest_fails_after_the_connection_is_lost() {
    let server = start(
        ServerConfig::default()
            .with_none_endpoint(true)
            .with_port(0),
    )
    .await;
    let client = connect(ClientConfig::new(server.endpoint())).await;
    client.monitor(&[address("i=2259")]).await.expect("monitor");
    wait_for(&client, |readings| readings[0].status == StatusCode::GOOD).await;

    server.shutdown().await.expect("server shuts down");
    tokio::time::timeout(Duration::from_secs(30), async {
        while client.latest().await.is_ok() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("切断の後は接続ごとの失敗になる");
    assert!(matches!(
        client.latest().await,
        Err(ClientError::Disconnected)
    ));

    client.disconnect().await.expect("disconnect after loss");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn automatic_reconnect_recreates_the_subscription_with_the_new_namespace_array() {
    let server = start(
        ServerConfig::default()
            .with_none_endpoint(true)
            .with_port(0),
    )
    .await;
    let port = server.local_addr().port();
    let client = connect(ClientConfig::new(server.endpoint()).with_reconnect(
        ReconnectPolicy::Automatic {
            initial_delay: Duration::from_millis(200),
            max_delay: Duration::from_secs(1),
            max_retries: None,
        },
    ))
    .await;
    let statuses = client
        .monitor(&[address("nsu=urn:banto:opcua:renamed;s=PLC1.Line1.Speed")])
        .await
        .expect("monitor");
    assert_eq!(
        statuses,
        vec![StatusCode::BAD_NODE_ID_UNKNOWN],
        "最初のサーバーには renamed の名前空間が無い"
    );

    server.shutdown().await.expect("server shuts down");
    let restarted = start(
        ServerConfig::default()
            .with_none_endpoint(true)
            .with_port(port)
            .with_namespace_uri("urn:banto:opcua:renamed"),
    )
    .await;

    let readings = wait_for(&client, |readings| readings[0].status == StatusCode::GOOD).await;
    assert_eq!(readings[0].value, Some(ScalarValue::Double(0.0)));

    // 再起動したサーバーは購読の ID を 1 から振り直すので、作り直した購読は古い購読と
    // 同じ ID になる。作り直した購読が生きていて、その後の変化も届くことを確かめる。
    restarted.set_fixed_speed(42.5).expect("update speed");
    wait_for(&client, |readings| {
        readings[0].value == Some(ScalarValue::Double(42.5))
    })
    .await;

    client.disconnect().await.expect("client disconnects");
    restarted.shutdown().await.expect("server shuts down");
}

/// `PLC2.Cell1.<name>` のタグを Double の値で足し、その NodeAddress を返す。
fn add_tag(server: &RunningServer, name: &str, value: f64) -> NodeAddress {
    server
        .add_tag_reading("PLC2", "Cell1", name, reading(value, SystemTime::now()))
        .expect("add tag");
    address(&format!("nsu={TAGS_URI};s=PLC2.Cell1.{name}"))
}

fn update_tag(server: &RunningServer, name: &str, value: f64) {
    server
        .update_tag_reading("PLC2", "Cell1", name, reading(value, SystemTime::now()))
        .expect("update tag");
}

fn double(value: f64) -> Option<ScalarValue> {
    Some(ScalarValue::Double(value))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn monitor_more_keeps_existing_values_while_adding_nodes() {
    let server = start(
        ServerConfig::default()
            .with_none_endpoint(true)
            .with_port(0),
    )
    .await;
    let a = add_tag(&server, "A", 1.0);
    let b = add_tag(&server, "B", 2.0);
    let c = add_tag(&server, "C", 3.0);
    let client = connect(ClientConfig::new(server.endpoint())).await;
    client
        .monitor(std::slice::from_ref(&a))
        .await
        .expect("monitor");
    wait_for(&client, |readings| readings[0].value == double(1.0)).await;

    let statuses = client.monitor_more(&[b, c]).await.expect("monitor_more");
    assert_eq!(statuses, vec![StatusCode::GOOD, StatusCode::GOOD]);
    let readings = client.latest().await.expect("latest");
    assert_eq!(readings.len(), 3);
    assert_eq!(
        (readings[0].value.clone(), readings[0].status),
        (double(1.0), StatusCode::GOOD),
        "前からのノードは、足した直後も値を保つ"
    );

    wait_for(&client, |readings| {
        readings[1].value == double(2.0) && readings[2].value == double(3.0)
    })
    .await;
    update_tag(&server, "A", 10.0);
    update_tag(&server, "C", 30.0);
    let readings = wait_for(&client, |readings| {
        readings[0].value == double(10.0) && readings[2].value == double(30.0)
    })
    .await;
    assert_eq!(readings[1].value, double(2.0));
    assert!(
        readings
            .iter()
            .all(|reading| reading.status == StatusCode::GOOD)
    );

    client.disconnect().await.expect("client disconnects");
    server.shutdown().await.expect("server shuts down");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn monitor_more_keeps_one_subscription_on_a_server_that_allows_only_one() {
    let server = start(
        ServerConfig::default()
            .with_none_endpoint(true)
            .with_port(0)
            .with_max_subscriptions_per_session(NonZeroUsize::MIN),
    )
    .await;
    let a = add_tag(&server, "A", 1.0);
    let b = add_tag(&server, "B", 2.0);
    let c = add_tag(&server, "C", 3.0);
    let client = connect(ClientConfig::new(server.endpoint())).await;

    client
        .monitor(std::slice::from_ref(&a))
        .await
        .expect("monitor");
    wait_for(&client, |readings| readings[0].value == double(1.0)).await;
    let statuses = client
        .monitor_more(std::slice::from_ref(&b))
        .await
        .expect("1 つ目の monitor_more は同じ購読に足す");
    assert_eq!(statuses, vec![StatusCode::GOOD]);
    let statuses = client
        .monitor_more(std::slice::from_ref(&c))
        .await
        .expect("2 つ目の monitor_more も同じ購読に足す");
    assert_eq!(statuses, vec![StatusCode::GOOD]);
    update_tag(&server, "B", 20.0);
    let readings = wait_for(&client, |readings| {
        readings[0].value == double(1.0)
            && readings[1].value == double(20.0)
            && readings[2].value == double(3.0)
    })
    .await;
    assert!(
        readings
            .iter()
            .all(|reading| reading.status == StatusCode::GOOD)
    );

    // 上限が効いていることの確かめ: 和集合で monitor を呼ぶと、古い購読を残したまま
    // 新しい購読を作るので断られる。
    let err = client
        .monitor(&[a, b, c])
        .await
        .expect_err("購読 1 つの上限で、作り直しは断られる");
    assert!(
        err.to_string().contains("BadTooManySubscriptions"),
        "上限 1 で断られる: {err}"
    );

    client.disconnect().await.expect("client disconnects");
    server.shutdown().await.expect("server shuts down");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn monitor_more_reports_unknown_nodes_per_node() {
    let server = start(
        ServerConfig::default()
            .with_none_endpoint(true)
            .with_port(0),
    )
    .await;
    let a = add_tag(&server, "A", 1.0);
    let b = add_tag(&server, "B", 2.0);
    let client = connect(ClientConfig::new(server.endpoint())).await;
    client.monitor(&[a]).await.expect("monitor");
    wait_for(&client, |readings| readings[0].value == double(1.0)).await;

    let statuses = client
        .monitor_more(&[address("i=999999"), address("nsu=urn:missing;i=1"), b])
        .await
        .expect("monitor_more");
    assert_eq!(
        statuses,
        vec![
            StatusCode::GOOD,
            StatusCode::BAD_NODE_ID_UNKNOWN,
            StatusCode::GOOD
        ],
        "解決できない nsu= だけは作らずに BadNodeIdUnknown"
    );
    let readings = wait_for(&client, |readings| {
        readings[1].status == StatusCode::BAD_NODE_ID_UNKNOWN && readings[3].value == double(2.0)
    })
    .await;
    assert_eq!(
        (readings[0].value.clone(), readings[0].status),
        (double(1.0), StatusCode::GOOD)
    );
    assert_eq!(readings[2].status, StatusCode::BAD_NODE_ID_UNKNOWN);
    assert_eq!(readings[2].value, None);
    assert_eq!(readings[3].status, StatusCode::GOOD);

    client.disconnect().await.expect("client disconnects");
    server.shutdown().await.expect("server shuts down");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn monitor_more_fails_after_the_connection_is_lost() {
    let server = start(
        ServerConfig::default()
            .with_none_endpoint(true)
            .with_port(0),
    )
    .await;
    let a = add_tag(&server, "A", 1.0);
    let client = connect(ClientConfig::new(server.endpoint())).await;
    client.monitor(&[a]).await.expect("monitor");
    wait_for(&client, |readings| readings[0].status == StatusCode::GOOD).await;

    server.shutdown().await.expect("server shuts down");
    tokio::time::timeout(Duration::from_secs(30), async {
        while client.latest().await.is_ok() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("切断の後は接続ごとの失敗になる");
    assert!(matches!(
        client.monitor_more(&[address("i=2259")]).await,
        Err(ClientError::Disconnected)
    ));

    client.disconnect().await.expect("disconnect after loss");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn monitor_more_after_reconnect_recreates_one_subscription_for_all_nodes() {
    let server = start(
        ServerConfig::default()
            .with_none_endpoint(true)
            .with_port(0),
    )
    .await;
    let port = server.local_addr().port();
    let a = add_tag(&server, "A", 1.0);
    let client = connect(ClientConfig::new(server.endpoint()).with_reconnect(
        ReconnectPolicy::Automatic {
            initial_delay: Duration::from_millis(200),
            max_delay: Duration::from_secs(1),
            max_retries: None,
        },
    ))
    .await;
    client.monitor(&[a]).await.expect("monitor");
    wait_for(&client, |readings| readings[0].value == double(1.0)).await;

    server.shutdown().await.expect("server shuts down");
    let restarted = start(
        ServerConfig::default()
            .with_none_endpoint(true)
            .with_port(port)
            .with_max_subscriptions_per_session(NonZeroUsize::MIN),
    )
    .await;
    add_tag(&restarted, "A", 5.0);
    let b = add_tag(&restarted, "B", 6.0);
    // latest を呼ばずに張り直しを待つ（latest は購読を作り直してしまう）。
    tokio::time::timeout(Duration::from_secs(30), async {
        while client.read_server_state().await.is_err() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("張り直す");

    let statuses = client.monitor_more(&[b]).await.expect("monitor_more");
    assert_eq!(statuses, vec![StatusCode::GOOD]);
    let readings = wait_for(&client, |readings| {
        readings[0].value == double(5.0) && readings[1].value == double(6.0)
    })
    .await;
    assert_eq!(readings.len(), 2);
    update_tag(&restarted, "B", 7.0);
    wait_for(&client, |readings| readings[1].value == double(7.0)).await;

    client.disconnect().await.expect("client disconnects");
    restarted.shutdown().await.expect("server shuts down");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cancelled_monitor_more_rolls_back_and_its_leftover_item_does_not_feed_later_rows() {
    let server = start(
        ServerConfig::default()
            .with_none_endpoint(true)
            .with_port(0),
    )
    .await;
    let a = add_tag(&server, "A", 1.0);
    let b = add_tag(&server, "B", 2.0);
    let c = add_tag(&server, "C", 3.0);
    let client = connect(ClientConfig::new(server.endpoint())).await;
    client
        .monitor(std::slice::from_ref(&a))
        .await
        .expect("monitor");
    wait_for(&client, |readings| readings[0].value == double(1.0)).await;

    // 1 回だけ poll して落とす: 表に行を足し、CreateMonitoredItems を送ったところで
    // 呼び出しを取り消す。サーバーには B の MonitoredItem が残りうる。
    let mut call = Box::pin(client.monitor_more(std::slice::from_ref(&b)));
    let polled = std::future::poll_fn(|cx| Poll::Ready(call.as_mut().poll(cx))).await;
    assert!(polled.is_pending(), "応答の前に取り消す");
    drop(call);
    let readings = client.latest().await.expect("latest");
    assert_eq!(readings.len(), 1, "取り消した呼び出しの行は残らない");
    assert_eq!(readings[0].value, double(1.0));

    // 同じ位置に C を足す。残った B の通知が C の行に入らないこと。
    let statuses = client
        .monitor_more(std::slice::from_ref(&c))
        .await
        .expect("monitor_more");
    assert_eq!(statuses, vec![StatusCode::GOOD]);
    wait_for(&client, |readings| readings[1].value == double(3.0)).await;
    for value in [20.0, 21.0, 22.0] {
        update_tag(&server, "B", value);
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    update_tag(&server, "A", 10.0);
    let readings = wait_for(&client, |readings| readings[0].value == double(10.0)).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let readings_later = client.latest().await.expect("latest");
    assert_eq!(readings.len(), 2);
    assert_eq!(
        readings_later[1].value,
        double(3.0),
        "C の行に B の値が混ざらない"
    );
    assert_eq!(readings_later[0].value, double(10.0));

    // 取り消した後の C も、前からの A も、それぞれの値で更新される。
    update_tag(&server, "C", 30.0);
    let readings = wait_for(&client, |readings| readings[1].value == double(30.0)).await;
    assert_eq!(readings[0].value, double(10.0));

    client.disconnect().await.expect("client disconnects");
    server.shutdown().await.expect("server shuts down");
}

/// `call` を 1 回だけ poll する（まだ終わっていないこと）。
fn poll_once<F: Future + Unpin>(call: &mut F) -> impl Future<Output = Poll<F::Output>> + '_ {
    std::future::poll_fn(move |cx| Poll::Ready(std::pin::Pin::new(&mut *call).poll(cx)))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_subscription_left_by_a_cancelled_call_is_deleted_before_the_next_one() {
    let server = start(
        ServerConfig::default()
            .with_none_endpoint(true)
            .with_port(0)
            .with_max_subscriptions_per_session(NonZeroUsize::MIN),
    )
    .await;
    let a = add_tag(&server, "A", 1.0);
    let client = connect(ClientConfig::new(server.endpoint())).await;

    // 1 回目の poll で CreateSubscription を送る。応答が届くのを待ってから 2 回目の poll で
    // 購読の ID を受け取り、CreateMonitoredItems を送ったところで取り消す。
    let mut call = Box::pin(client.monitor_more(std::slice::from_ref(&a)));
    assert!(poll_once(&mut call).await.is_pending(), "1 回目は応答の前");
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(
        poll_once(&mut call).await.is_pending(),
        "2 回目は CreateMonitoredItems の応答の前"
    );
    drop(call);

    // 取り消した呼び出しの購読はサーバーに残っている。次の呼び出しがそれを消してから
    // 作るので、購読 1 つの上限に当たらない。
    let statuses = client
        .monitor_more(std::slice::from_ref(&a))
        .await
        .expect("取り消しで残った購読を消してから作る");
    assert_eq!(statuses, vec![StatusCode::GOOD]);
    let readings = wait_for(&client, |readings| readings[0].value == double(1.0)).await;
    assert_eq!(readings.len(), 1);
    update_tag(&server, "A", 10.0);
    wait_for(&client, |readings| readings[0].value == double(10.0)).await;

    client.disconnect().await.expect("client disconnects");
    server.shutdown().await.expect("server shuts down");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_call_cancelled_before_the_subscription_id_arrives_makes_subscribing_fail() {
    let server = start(
        ServerConfig::default()
            .with_none_endpoint(true)
            .with_port(0),
    )
    .await;
    let a = add_tag(&server, "A", 1.0);
    let client = connect(ClientConfig::new(server.endpoint())).await;

    // CreateSubscription を送った直後に取り消す。サーバーに購読ができたか分からない。
    let mut call = Box::pin(client.monitor_more(std::slice::from_ref(&a)));
    assert!(
        poll_once(&mut call).await.is_pending(),
        "応答の前に取り消す"
    );
    drop(call);

    for err in [
        client
            .monitor_more(std::slice::from_ref(&a))
            .await
            .expect_err("monitor_more は断る"),
        client
            .monitor(std::slice::from_ref(&a))
            .await
            .expect_err("monitor も断る"),
        client.latest().await.expect_err("latest も断る"),
    ] {
        assert!(
            matches!(&err, ClientError::Subscribe(message) if message.contains("接続し直して")),
            "張り直しを促す: {err}"
        );
    }
    // 購読の外の操作は続けて使える。
    let readings = client
        .read_batch(std::slice::from_ref(&a))
        .await
        .expect("read_batch は使える");
    assert_eq!(readings[0].value, double(1.0));

    client.disconnect().await.expect("client disconnects");
    server.shutdown().await.expect("server shuts down");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_call_waiting_for_the_lock_rechecks_after_another_call_is_cancelled() {
    let server = start(
        ServerConfig::default()
            .with_none_endpoint(true)
            .with_port(0)
            .with_max_subscriptions_per_session(NonZeroUsize::MIN),
    )
    .await;
    let a = add_tag(&server, "A", 1.0);
    let client = connect(ClientConfig::new(server.endpoint())).await;

    // 先の呼び出しは CreateSubscription を送って応答待ち（購読用のロックを持ったまま）。
    let mut first = Box::pin(client.monitor_more(std::slice::from_ref(&a)));
    assert!(poll_once(&mut first).await.is_pending(), "先は応答の前");

    // 後の呼び出しは、まだ印が無いうちに入口を通ってロック待ちになる。
    let mut second = Box::pin(client.monitor_more(std::slice::from_ref(&a)));
    for _ in 0..5 {
        assert!(poll_once(&mut second).await.is_pending(), "後はロック待ち");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // 先を取り消すと `unknown` が立つ。後はロックを得た後で確かめ直して、何も送らずに断る。
    drop(first);
    let err = second.await.expect_err("後は断る");
    assert!(
        matches!(&err, ClientError::Subscribe(message) if message.contains("接続し直して")),
        "張り直しを促す: {err}"
    );

    client.disconnect().await.expect("client disconnects");
    server.shutdown().await.expect("server shuts down");
}
