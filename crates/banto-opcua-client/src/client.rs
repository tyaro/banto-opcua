//! `ClientBuilder` でセッションを張り、まとめて読み書きする（ADR-0005）。
//! 購読モードでは、購読で受けた最新値を持つ（ADR-0006）。通信の保護、利用者、
//! サーバーの証明書の信頼は ADR-0009。

use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};

use banto_opcua_core::{NodeAddress, NodeId, ScalarValue, SecurityPolicy, StatusCode};
use banto_opcua_pki::{
    ApplicationIdentity, CERTIFICATE_PATH, PRIVATE_KEY_PATH, prepare_own_certificate,
};
use futures_util::StreamExt;
use opcua::{
    client::{
        Client, ClientBuilder, Session, SessionEventLoop, SessionPollResult, SubscriptionActivity,
        SubscriptionCallbacks, services, transport::TcpConnector,
    },
    types::{
        AttributeId, BrowsePath, DataValue, ExtensionObject, MonitoredItemCreateRequest,
        MonitoringMode, MonitoringParameters, NodeId as UaNodeId, QualifiedName, ReadValueId,
        ReferenceTypeId, RelativePath, RelativePathElement, StatusCode as UaStatusCode,
        TimestampsToReturn, VariableId, Variant, WriteRequest, WriteValue,
    },
};
use tokio::{sync::watch, task::JoinHandle};

use crate::{
    ClientConfig, Error, NodeReading, ReconnectPolicy, SubscriptionSettings, WriteFailure,
    WriteOutcome,
    chunk::{ChunkFailure, send_in_chunks},
    convert::{core_status_code, ua_node_id, variant_from_scalar},
    metadata::{self, NodeMetadata, Property},
    security::{
        ClientPki, EndpointInfo, check_server_certificate, classify_failure, endpoint_info,
        identity_token, select_endpoint,
    },
    subscribe::{ClientHandles, PublishSignals, Slot, Table},
    write::{ChunkWriteFailure, classify_response, error_of, outcomes_of},
};

/// クライアントを接続する入口。状態は持たない。
#[derive(Debug, Default)]
pub struct OpcUaClient;

impl OpcUaClient {
    /// `opc.tcp://` URL へ SecurityPolicy `None`、Anonymous で、既定の設定で接続する。
    pub async fn connect(endpoint: &str) -> Result<ConnectedClient, Error> {
        Self::connect_with(ClientConfig::new(endpoint)).await
    }

    /// セッションの確立を待つ時間だけを指定して接続する。
    pub async fn connect_with_session_timeout(
        endpoint: &str,
        session_timeout: Duration,
    ) -> Result<ConnectedClient, Error> {
        Self::connect_with(ClientConfig::new(endpoint).with_connect_timeout(session_timeout)).await
    }

    /// サーバーが広告するエンドポイントの一覧を読む（GetEndpoints、ADR-0009）。
    ///
    /// 接続の画面で、選べる SecurityPolicy・MessageSecurityMode・利用者のトークンと、
    /// サーバーの証明書の拇印を見せるのに使う。使うのは `config` の URL と
    /// [`ClientConfig::request_timeout`] だけ。セッションは作らず、鍵も作らない。
    pub async fn endpoints(config: &ClientConfig) -> Result<Vec<EndpointInfo>, Error> {
        config.validate().map_err(Error::Build)?;
        let pki = ClientPki::prepare(None)?;
        let client = base_builder(config, pki.path())
            .client()
            .map_err(|reasons| Error::Build(reasons.join("; ")))?;
        let endpoints = client
            .get_server_endpoints_from_url(config.endpoint_url.as_str())
            .await
            .map_err(|err| Error::Connect(format!("エンドポイントを読めませんでした: {err}")))?;
        Ok(endpoints.iter().map(endpoint_info).collect())
    }

    /// 設定に従って接続し、NamespaceArray と OperationLimits を読む。
    ///
    /// まず GetEndpoints で、設定の SecurityPolicy・MessageSecurityMode・利用者の
    /// トークンを受け付けるエンドポイントを探し（無ければ [`Error::EndpointNotFound`]）、
    /// そこへ接続する。SecurityPolicy が `None` でなければ、`pki_dir` の鍵と証明書を
    /// 用意し（初回は作る）、サーバーの証明書を信頼の一覧で確かめる。断られたときは
    /// [`Error::ServerCertificateUntrusted`]・[`Error::ServerCertificateInvalid`]・
    /// [`Error::ClientCertificateRejected`]・[`Error::UserRejected`] に分ける（ADR-0009）。
    ///
    /// セッションの確立を待つ間に時間切れ、呼び出し元のキャンセル、または
    /// async-opcua が接続を諦めたときは、イベントループを中止して `Err` を返す。
    /// 接続後の NamespaceArray と OperationLimits の Read は、サービス自体が
    /// 失敗したときだけ `Err` にする（ノード単位の失敗は既定値を使う）。
    pub async fn connect_with(config: ClientConfig) -> Result<ConnectedClient, Error> {
        config.validate().map_err(Error::Build)?;
        let pki = ClientPki::prepare(config.pki_dir.as_deref())?;
        let secure = config.security_policy != SecurityPolicy::None;
        if secure {
            let identity =
                ApplicationIdentity::new(&config.application_name, &config.application_uri);
            prepare_own_certificate(pki.path(), &identity).map_err(Error::Pki)?;
        }
        let builder = base_builder(&config, pki.path())
            .trust_server_certs(config.trust_all_server_certificates)
            .keep_alive_interval(config.keep_alive_interval)
            .max_failed_keep_alive_count(config.max_failed_keep_alive_count.get())
            // 張り直した後の購読は部品が作り直す（ADR-0006）。async-opcua の作り直しは
            // 古い名前空間の番号をそのまま使い、作った購読もこちらでは追えない。
            .recreate_subscriptions(false);
        let builder = if secure {
            builder
                .certificate_path(CERTIFICATE_PATH)
                .private_key_path(PRIVATE_KEY_PATH)
        } else {
            builder
        };
        let builder = match config.reconnect {
            ReconnectPolicy::Disabled => builder.session_retry_limit(0),
            ReconnectPolicy::Automatic {
                initial_delay,
                max_delay,
                max_retries,
            } => builder
                .session_retry_limit(
                    max_retries.map_or(-1, |retries| i32::try_from(retries).unwrap_or(i32::MAX)),
                )
                .session_retry_initial(initial_delay)
                .session_retry_max(max_delay),
        };
        let mut client = builder
            .client()
            .map_err(|reasons| Error::Build(reasons.join("; ")))?;

        let endpoints = client
            .get_server_endpoints_from_url(config.endpoint_url.as_str())
            .await
            .map_err(|err| Error::Connect(err.to_string()))?;
        let endpoint = select_endpoint(&endpoints, &config)?;
        check_server_certificate(&endpoint, &config, pki.path())?;
        let (session, event_loop) = client
            .connect_to_endpoint_directly(endpoint.clone(), identity_token(&config.identity))
            .map_err(|err| Error::Connect(err.to_string()))?;
        if config.reconnect == ReconnectPolicy::Disabled {
            // session_retry_limit(0) だけでは、切断後に 1 回張り直しを試す。
            // イベントループを動かす前に止めれば、初回の接続とも競合しない。
            session.disable_reconnects();
        }

        let (link_tx, mut link) = watch::channel(Link::Connecting);
        // 時間切れや未接続で抜けると、このガードの Drop がタスクを abort する。
        // 成功したときだけ disarm して ConnectedClient へ所有権を渡す。
        let signals = Arc::new(PublishSignals::default());
        let task = AbortOnDrop::new(tokio::spawn(drive(event_loop, link_tx, signals.clone())));
        let established = tokio::time::timeout(
            config.connect_timeout,
            link.wait_for(|state| !matches!(state, Link::Connecting)),
        )
        .await
        .map_err(|_| Error::Connect("接続待ちが時間切れになりました".to_owned()))?
        .map(|state| *state);
        let generation = match established {
            Ok(Link::Connected(generation)) => generation,
            Ok(Link::Closed(Some(status))) => {
                return Err(classify_failure(status, &config));
            }
            _ => return Err(Error::Connect("セッションが確立しませんでした".to_owned())),
        };

        let info = match ServerInfo::read(&session, generation, &config).await {
            Ok(info) => info,
            Err(reason) => {
                // セッションを閉じてから返す。abort だけだとサーバーに
                // セッションの時間切れまで残る。
                let _ = tokio::time::timeout(config.request_timeout, session.disconnect()).await;
                return Err(Error::Connect(reason));
            }
        };
        Ok(ConnectedClient {
            session,
            link,
            info: tokio::sync::Mutex::new(Arc::new(info)),
            config,
            table: Arc::default(),
            signals,
            monitored: tokio::sync::Mutex::new(None),
            registrations: AtomicU64::new(0),
            leftovers: std::sync::Mutex::default(),
            handles: ClientHandles::default(),
            task: Some(task.disarm()),
            _client: client,
            _pki: pki,
        })
    }
}

/// 接続と GetEndpoints に共通の設定。自分の鍵は作らせない（暗号化するときだけ
/// [`prepare_own_certificate`] が用意する）。サーバーの証明書の検査は止めない。
fn base_builder(config: &ClientConfig, pki_dir: &std::path::Path) -> ClientBuilder {
    ClientBuilder::new()
        .application_name(config.application_name.as_str())
        .application_uri(config.application_uri.as_str())
        .product_uri("urn:banto:opcua")
        .create_sample_keypair(false)
        .pki_dir(pki_dir)
        .verify_server_certs(true)
        .request_timeout(config.request_timeout)
}

/// イベントループから見た接続の状態。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Link {
    /// 最初の接続を待っている。
    Connecting,
    /// 接続している。数は接続し直すたびに増える（最初の接続が 1）。
    Connected(u64),
    /// 切れて、自動再接続で張り直している。
    Reconnecting,
    /// イベントループが終わった。以降は接続しない。諦めた理由があれば持つ。
    Closed(Option<UaStatusCode>),
}

/// イベントループを回し、接続と切断を `link` へ、Publish の失敗を `signals` へ知らせる。
async fn drive(
    event_loop: SessionEventLoop<TcpConnector>,
    link: watch::Sender<Link>,
    signals: Arc<PublishSignals>,
) {
    let events = event_loop.enter();
    let mut events = std::pin::pin!(events);
    let mut generation = 0;
    loop {
        match events.next().await {
            Some(Ok(SessionPollResult::Reconnected(_))) => {
                generation += 1;
                link.send_replace(Link::Connected(generation));
            }
            Some(Ok(SessionPollResult::ConnectionLost(_))) => {
                link.send_replace(Link::Reconnecting);
            }
            Some(Ok(SessionPollResult::Subscription(SubscriptionActivity::PublishFailed(
                status,
            )))) => signals.on_publish_failed(status),
            Some(Ok(_)) => {}
            Some(Err(status)) => {
                link.send_replace(Link::Closed(Some(status)));
                return;
            }
            None => {
                link.send_replace(Link::Closed(None));
                return;
            }
        }
    }
}

/// 接続ごとに読む、サーバーの名前空間と上限。
#[derive(Debug)]
struct ServerInfo {
    /// どの接続で読んだか（[`Link::Connected`] の数）。
    generation: u64,
    namespace_array: Vec<String>,
    /// 1 回の Read に入れるノード数。`BadTooManyOperations` で小さくする。
    max_nodes_per_read: AtomicUsize,
    /// 1 回の Write に入れるノード数。`BadTooManyOperations` で小さくする。
    max_nodes_per_write: AtomicUsize,
    /// 1 回の CreateMonitoredItems に入れるノード数。`BadTooManyOperations` で小さくする。
    max_monitored_items_per_call: AtomicUsize,
    /// `namespace_array` を読んだセッションの認証トークン。Write はこのトークンで送り、
    /// 別のセッション（名前空間の番号が違うかもしれない）では適用させない。
    auth_token: UaNodeId,
}

impl ServerInfo {
    async fn read(
        session: &Session,
        generation: u64,
        config: &ClientConfig,
    ) -> Result<Self, String> {
        let nodes = [
            VariableId::Server_NamespaceArray,
            VariableId::Server_ServerCapabilities_OperationLimits_MaxNodesPerRead,
            VariableId::Server_ServerCapabilities_OperationLimits_MaxNodesPerWrite,
            VariableId::Server_ServerCapabilities_OperationLimits_MaxMonitoredItemsPerCall,
        ]
        .map(|id| ReadValueId::from(UaNodeId::from(id)));
        // Read の前後で認証トークンが同じなら、NamespaceArray はそのセッションで読んだもの。
        let auth_token = current_auth_token(session);
        // 上限を知る前の Read なので、MaxNodesPerRead が 1 のサーバーにも分けて送る。
        let mut chunk_size = nodes.len();
        let values = send_in_chunks(
            &nodes,
            &mut chunk_size,
            is_too_many_operations,
            |chunk| async move { session.read(&chunk, TimestampsToReturn::Neither, 0.0).await },
        )
        .await
        .map_err(|err| {
            format!(
                "サーバーの情報を読めませんでした: {}",
                describe_failure(err.failure)
            )
        })?;
        let [
            namespace_array,
            max_nodes_per_read,
            max_nodes_per_write,
            max_monitored_items_per_call,
        ] = <[DataValue; 4]>::try_from(values)
            .map_err(|_| "サーバーの情報の応答の数が要求と合いません".to_owned())?;
        if current_auth_token(session) != auth_token {
            return Err("サーバーの情報を読んでいる間にセッションが変わりました".to_owned());
        }
        Ok(Self {
            generation,
            namespace_array: namespace_array_from(namespace_array),
            max_nodes_per_read: AtomicUsize::new(
                limit_from(max_nodes_per_read).unwrap_or(config.default_max_nodes_per_read.get()),
            ),
            max_nodes_per_write: AtomicUsize::new(
                limit_from(max_nodes_per_write).unwrap_or(config.default_max_nodes_per_write.get()),
            ),
            max_monitored_items_per_call: AtomicUsize::new(
                limit_from(max_monitored_items_per_call).unwrap_or(
                    config
                        .subscription
                        .default_max_monitored_items_per_call
                        .get(),
                ),
            ),
            auth_token,
        })
    }
}

/// いまのセッションの認証トークン。要求のヘッダーと同じ所から取る。
fn current_auth_token(session: &Session) -> UaNodeId {
    services::Write::new(session)
        .header()
        .authentication_token
        .clone()
}

/// 表のロックが壊れている（コールバックが panic した）。
fn poisoned<T>(_: std::sync::PoisonError<T>) -> Error {
    Error::Subscribe("購読の最新値の表を読めません".to_owned())
}

/// サービス全体の拒否のうち、塊を小さくすれば通るもの。
fn is_too_many_operations(error: &opcua::types::Error) -> bool {
    error.status() == UaStatusCode::BadTooManyOperations
}

fn describe_failure(failure: ChunkFailure<opcua::types::Error>) -> String {
    match failure {
        ChunkFailure::Request { error, .. } => {
            format!("{}: {error}", core_status_code(error.status()))
        }
        ChunkFailure::CountMismatch { expected, actual } => {
            format!("応答の結果の数が要求と合いません（要求 {expected} 件、結果 {actual} 件）")
        }
    }
}

/// [`ConnectedClient::read_batch`] の塊が失敗した理由。
#[derive(Debug)]
enum ReadFailure {
    /// Read サービスが失敗した。
    Service(opcua::types::Error),
    /// 塊を送る前か応答を受け取った後に、接続が張り直されていた。
    Reconnected,
}

/// 値が String の配列でなければ空にする。`nsu=` のノードはノード単位の `BadNodeIdUnknown` になる。
fn namespace_array_from(value: DataValue) -> Vec<String> {
    if value.status.is_some_and(|status| status.is_bad()) {
        return Vec::new();
    }
    match value.value {
        Some(Variant::Array(array)) => array
            .values
            .into_iter()
            .map(|entry| match entry {
                Variant::String(uri) => uri.value().clone().unwrap_or_default(),
                _ => String::new(),
            })
            .collect(),
        _ => Vec::new(),
    }
}

/// 0（制限なし）、値が無い、Bad のときは `None`（設定の既定値を使う）。
fn limit_from(value: DataValue) -> Option<usize> {
    if value.status.is_some_and(|status| status.is_bad()) {
        return None;
    }
    match value.value {
        Some(Variant::UInt32(limit)) if limit > 0 => usize::try_from(limit).ok(),
        _ => None,
    }
}

/// `spawn` したタスクを、成功パスで所有権を渡すまで abort する。
#[must_use = "成功時に disarm しないとタスクが abort される"]
struct AbortOnDrop<T> {
    handle: Option<JoinHandle<T>>,
}

impl<T> AbortOnDrop<T> {
    /// 直後の失敗パスでもタスクが残らないよう、spawn の戻り値を包む。
    fn new(handle: JoinHandle<T>) -> Self {
        Self {
            handle: Some(handle),
        }
    }

    /// 接続成功時にタスクの所有権を取り出す。以降の Drop では abort しない。
    fn disarm(mut self) -> JoinHandle<T> {
        self.handle.take().expect("接続タスクは成功パスでのみ外す")
    }
}

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            handle.abort();
        }
    }
}

/// 購読モードで登録したノードと、それを監視している購読。
#[derive(Debug)]
struct Monitored {
    addresses: Vec<NodeAddress>,
    subscription_id: u32,
    /// `subscription_id` の購読を作った接続の世代（`generation` と違い、作り直しの印で 0 に
    /// しない）。消す前に取り消されたとき、どの接続の購読かを片付けの一覧に残すのに使う。
    subscription_generation: u64,
    /// 購読を作った接続の世代。張り直した後は作り直す。
    generation: u64,
}

/// 呼び出しの取り消し（future の drop）で、外の状態に残せなかった購読（ADR-0006）。
#[derive(Debug, Default)]
struct Leftovers {
    /// サーバーに残っているかもしれない購読の ID と、それを作った接続の世代。次に購読を
    /// 作る前に、今の接続のものを消す（張り直した後の ID はサーバーに無いので捨てる）。
    subscriptions: Vec<(u32, u64)>,
    /// CreateSubscription を送った後、応答の前に取り消された（または時間切れになった）。
    /// サーバーに購読ができたか分からないので、この接続ではもう購読を作らない。
    unknown: bool,
}

/// 作った（または作っている、消している）購読の ID を、外の状態に残すまで持つ。
///
/// [`Self::keep`] せずに drop されたら（呼び出しの取り消し）、ID が分かっていれば
/// [`Leftovers::subscriptions`] に積み、分からなければ（CreateSubscription の応答の前）
/// [`Leftovers::unknown`] を立てる。
struct PendingSubscription<'a> {
    leftovers: &'a std::sync::Mutex<Leftovers>,
    generation: u64,
    id: Option<u32>,
}

impl PendingSubscription<'_> {
    /// 外の状態に残した（または片付けた）。ID を返す（分からなければ 0）。
    fn keep(self) -> u32 {
        let id = self.id.unwrap_or(0);
        std::mem::forget(self);
        id
    }
}

impl Drop for PendingSubscription<'_> {
    fn drop(&mut self) {
        let mut leftovers = self
            .leftovers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match self.id {
            Some(id) => leftovers.subscriptions.push((id, self.generation)),
            None => leftovers.unknown = true,
        }
    }
}

/// 接続済みのセッション。
///
/// [`ReconnectPolicy::Disabled`]（既定）では、接続が切れると以降の呼び出しは
/// すべて [`Error::Disconnected`] を返す。張り直すのは呼び出し側で、新しく
/// 接続する。[`ReconnectPolicy::Automatic`] では、張り直している間の呼び出しが
/// [`Error::Disconnected`] を返し、張り直した後は NamespaceArray と OperationLimits を
/// 読み直してから要求を送る。
#[must_use = "切断するまで ConnectedClient を保持する"]
pub struct ConnectedClient {
    session: Arc<Session>,
    link: watch::Receiver<Link>,
    info: tokio::sync::Mutex<Arc<ServerInfo>>,
    config: ClientConfig,
    /// 購読モードの最新値の表。通知のコールバックも書き込む。
    table: Arc<std::sync::Mutex<Table>>,
    signals: Arc<PublishSignals>,
    /// 購読モードで登録したノードと、その購読。
    monitored: tokio::sync::Mutex<Option<Monitored>>,
    /// 購読を作るたびに増える登録の番号。
    registrations: AtomicU64,
    /// 取り消しで残った購読と、作成の成否が分からない印。
    leftovers: std::sync::Mutex<Leftovers>,
    /// MonitoredItem の `client_handle`。接続の中で使い回さない。
    handles: ClientHandles,
    task: Option<JoinHandle<()>>,
    _client: Client,
    _pki: ClientPki,
}

impl ConnectedClient {
    /// まだ `generation` の接続のままか。
    fn on_connection(&self, generation: u64) -> bool {
        *self.link.borrow() == Link::Connected(generation)
    }

    /// 接続していれば、その接続で読んだサーバーの情報を返す。張り直した後なら読み直す。
    async fn server_info(&self) -> Result<Arc<ServerInfo>, Error> {
        let Link::Connected(generation) = *self.link.borrow() else {
            return Err(Error::Disconnected);
        };
        let mut info = self.info.lock().await;
        if info.generation != generation {
            *info = Arc::new(
                ServerInfo::read(&self.session, generation, &self.config)
                    .await
                    .map_err(Error::Read)?,
            );
        }
        Ok(Arc::clone(&info))
    }

    /// `items` を `limit` 件ずつ `service` で送り、結果を要求の順に返す（Read と同じ規則）。
    ///
    /// `BadTooManyOperations` では塊を半分にして送り直し、小さくした大きさを `limit` に
    /// 残す。塊を送る前か応答の後に接続が張り直されていたら [`Error::Disconnected`]、
    /// ほかの失敗は [`Error::Read`]。
    async fn call_chunked<T, R, F, Fut>(
        &self,
        generation: u64,
        items: &[T],
        limit: &AtomicUsize,
        service: F,
    ) -> Result<Vec<R>, Error>
    where
        T: Clone,
        F: Fn(Vec<T>) -> Fut,
        Fut: std::future::Future<Output = Result<Vec<R>, opcua::types::Error>>,
    {
        let mut chunk_size = limit.load(Ordering::Relaxed);
        let result = send_in_chunks(
            items,
            &mut chunk_size,
            |failure| matches!(failure, ReadFailure::Service(error) if is_too_many_operations(error)),
            |chunk| {
                let sent = service(chunk);
                async move {
                    if !self.on_connection(generation) {
                        return Err(ReadFailure::Reconnected);
                    }
                    let values = sent.await.map_err(ReadFailure::Service)?;
                    if !self.on_connection(generation) {
                        return Err(ReadFailure::Reconnected);
                    }
                    Ok(values)
                }
            },
        )
        .await;
        limit.store(chunk_size, Ordering::Relaxed);
        result.map_err(|err| match err.failure {
            ChunkFailure::Request {
                error: ReadFailure::Reconnected,
                ..
            } => Error::Disconnected,
            ChunkFailure::Request {
                error: ReadFailure::Service(error),
                chunk_len,
            } => Error::Read(describe_failure(ChunkFailure::Request { error, chunk_len })),
            ChunkFailure::CountMismatch { expected, actual } => {
                Error::Read(describe_failure(ChunkFailure::CountMismatch {
                    expected,
                    actual,
                }))
            }
        })
    }

    /// ノードの並びの Value 属性をまとめて読み、ノードごとの結果を要求の順に返す。
    ///
    /// - `TimestampsToReturn` は `Source`、`maxAge` は 0（機器から読み直す）。
    /// - サーバーの `MaxNodesPerRead` を超える要求は分けて送る。`BadTooManyOperations`
    ///   が返ったら塊を半分にして送り直し、1 ノードでも拒否されたら `Err`。
    /// - 空の並びは送らずに空の結果を返す。
    /// - `nsu=` の URI が NamespaceArray に無いノードは、送らずに `BadNodeIdUnknown`。
    /// - 切断、時間切れ、サービス全体のエラー、応答の数の不一致は `Err`（接続ごとの
    ///   失敗）。ノード単位の失敗は結果の [`NodeReading::status`] にする。
    /// - 自動再接続のとき、塊を送る前か応答を受け取った後に接続が張り直されていたら、
    ///   [`Error::Disconnected`] にする。張り直した先では名前空間の番号が変わりうるので、
    ///   古い番号で解決した要求の結果は返さない。次の呼び出しで解決し直す。
    pub async fn read_batch(&self, nodes: &[NodeAddress]) -> Result<Vec<NodeReading>, Error> {
        if nodes.is_empty() {
            return Ok(Vec::new());
        }
        let info = self.server_info().await?;
        let mut readings: Vec<Option<NodeReading>> = vec![None; nodes.len()];
        let mut positions = Vec::with_capacity(nodes.len());
        let mut requests = Vec::with_capacity(nodes.len());
        for (position, address) in nodes.iter().enumerate() {
            match address.resolve(&info.namespace_array) {
                Some(node_id) => {
                    positions.push(position);
                    requests.push(ReadValueId {
                        node_id: ua_node_id(&node_id),
                        attribute_id: AttributeId::Value as u32,
                        ..Default::default()
                    });
                }
                None => {
                    readings[position] =
                        Some(NodeReading::without_value(StatusCode::BAD_NODE_ID_UNKNOWN));
                }
            }
        }

        let generation = info.generation;
        let values = self
            .call_chunked(
                generation,
                &requests,
                &info.max_nodes_per_read,
                |chunk| async move {
                    self.session
                        .read(&chunk, TimestampsToReturn::Source, 0.0)
                        .await
                },
            )
            .await?;
        // 要求を 1 つも送らなかった（全ノードの URI が解決できなかった）ときも、
        // 解決に使った NamespaceArray がまだその接続のものかを確かめる。
        if !self.on_connection(generation) {
            return Err(Error::Disconnected);
        }
        for (position, value) in positions.into_iter().zip(values) {
            readings[position] = Some(NodeReading::from_data_value(value));
        }
        Ok(readings.into_iter().flatten().collect())
    }

    /// ノードの並びの説明・単位・レンジ・二値の文言（ADR-0008）を読み、ノードごとの結果を
    /// 要求の順に返す。他社のサーバーの単位を取り込むときに使う。
    ///
    /// - 説明は Description 属性、単位・レンジ・文言は名前空間 0 の BrowseName
    ///   （`EngineeringUnits`・`EURange`・`TrueState`・`FalseState`）のプロパティ
    ///   （HasProperty とその下位の参照）から読む。型定義は問わない。
    /// - Description は任意の属性なので、`BadAttributeIdInvalid` は説明が無いだけとして
    ///   Good にし、プロパティは読む。ノードが無い（`BadNodeIdUnknown`・
    ///   `BadNodeIdInvalid`）ときだけ、その StatusCode と空の属性にしてプロパティを辿らない。
    ///   ほかの理由で Description を読めなかったとき（アクセス拒否など）は、その
    ///   StatusCode を返しつつプロパティは読む。
    /// - 無いプロパティ、読めなかったプロパティ、型の違う値は、その属性を `None` にする。
    /// - Read と TranslateBrowsePathsToNodeIds を、[`Self::read_batch`] と同じ規則で
    ///   分けて送る。切断・時間切れ・サービス全体のエラーは `Err`。
    pub async fn read_metadata(&self, nodes: &[NodeAddress]) -> Result<Vec<NodeMetadata>, Error> {
        if nodes.is_empty() {
            return Ok(Vec::new());
        }
        let info = self.server_info().await?;
        let generation = info.generation;
        let mut results = vec![NodeMetadata::without_metadata(StatusCode::GOOD); nodes.len()];
        let mut resolved = Vec::with_capacity(nodes.len());
        for (position, address) in nodes.iter().enumerate() {
            match address.resolve(&info.namespace_array) {
                Some(node_id) => resolved.push((position, ua_node_id(&node_id))),
                None => {
                    results[position] =
                        NodeMetadata::without_metadata(StatusCode::BAD_NODE_ID_UNKNOWN);
                }
            }
        }

        let requests: Vec<_> = resolved
            .iter()
            .map(|(_, node_id)| ReadValueId {
                node_id: node_id.clone(),
                attribute_id: AttributeId::Description as u32,
                ..Default::default()
            })
            .collect();
        let descriptions = self
            .call_chunked(
                generation,
                &requests,
                &info.max_nodes_per_read,
                |chunk| async move {
                    self.session
                        .read(&chunk, TimestampsToReturn::Neither, 0.0)
                        .await
                },
            )
            .await?;
        let mut paths = Vec::new();
        let mut owners = Vec::new();
        for ((position, node_id), value) in resolved.iter().zip(descriptions) {
            let status = value.status.map_or(StatusCode::GOOD, core_status_code);
            let (status, read_properties) = metadata::description_outcome(status);
            results[*position].status = status;
            if !read_properties {
                continue;
            }
            if status.is_good() {
                results[*position].metadata.description = metadata::description(&value);
            }
            for property in Property::ALL {
                owners.push((*position, property));
                paths.push(BrowsePath {
                    starting_node: node_id.clone(),
                    relative_path: RelativePath {
                        elements: Some(vec![RelativePathElement {
                            reference_type_id: ReferenceTypeId::HasProperty.into(),
                            is_inverse: false,
                            include_subtypes: true,
                            target_name: QualifiedName::new(0, property.browse_name()),
                        }]),
                    },
                });
            }
        }

        // TranslateBrowsePaths の上限は読んでいないので、Read の上限から始めて
        // BadTooManyOperations で小さくする。Read の上限は小さくしない。
        let translate_limit = AtomicUsize::new(info.max_nodes_per_read.load(Ordering::Relaxed));
        let translated = self
            .call_chunked(generation, &paths, &translate_limit, |chunk| async move {
                self.session
                    .translate_browse_paths_to_node_ids(&chunk)
                    .await
            })
            .await?;
        let mut found = Vec::new();
        let mut reads = Vec::new();
        for (owner, result) in owners.into_iter().zip(translated) {
            if !result.status_code.is_good() {
                continue;
            }
            let target = result.targets.iter().flatten().find(|target| {
                target.remaining_path_index == u32::MAX
                    && target.target_id.server_index == 0
                    && target.target_id.namespace_uri.is_null()
            });
            if let Some(target) = target {
                found.push(owner);
                reads.push(ReadValueId {
                    node_id: target.target_id.node_id.clone(),
                    attribute_id: AttributeId::Value as u32,
                    ..Default::default()
                });
            }
        }
        let values = self
            .call_chunked(
                generation,
                &reads,
                &info.max_nodes_per_read,
                |chunk| async move {
                    self.session
                        .read(&chunk, TimestampsToReturn::Neither, 0.0)
                        .await
                },
            )
            .await?;
        if !self.on_connection(generation) {
            return Err(Error::Disconnected);
        }
        let mut by_node: Vec<Vec<(Property, DataValue)>> = vec![Vec::new(); nodes.len()];
        for ((position, property), value) in found.into_iter().zip(values) {
            by_node[position].push((property, value));
        }
        for (result, values) in results.iter_mut().zip(by_node) {
            metadata::apply(&mut result.metadata, values);
        }
        Ok(results)
    }

    /// ノードと値の並びを Value 属性へまとめて書き、ノードごとの StatusCode を要求の順に返す。
    ///
    /// - DataValue には値だけを入れる（StatusCode も時刻も付けない）。IndexRange は付けない。
    ///   型は変換しない。ノードの型と違えばサーバーが `BadTypeMismatch` を返す。
    /// - サーバーの `MaxNodesPerWrite` を超える要求は分けて送る。`BadTooManyOperations` が
    ///   返ったら、拒否された塊とそれ以降を半分にして送り直す（拒否された塊は適用されて
    ///   いない）。1 ノードの塊でも拒否されたら失敗にする。
    /// - 空の並びは送らずに空の結果を返す。
    /// - `nsu=` の URI が NamespaceArray に無いノードは、送らずに `BadNodeIdUnknown`。
    ///
    /// 接続ごとの失敗（切断、時間切れ、要求ごとの拒否、応答の不一致）では
    /// [`WriteFailure`] を返す。先に送った塊は機器に届いているので、ノードごとの結末
    /// （[`WriteOutcome`]）を要求の順に持たせる。自動再接続のとき、塊を送る前に
    /// 張り直していたらその塊から先は送らず、応答の後に張り直していたら（古い名前空間
    /// 番号で送った可能性がある）その塊を結果不明にする。
    pub async fn write_batch(
        &self,
        writes: &[(NodeAddress, ScalarValue)],
    ) -> Result<Vec<StatusCode>, WriteFailure> {
        if writes.is_empty() {
            return Ok(Vec::new());
        }
        let info = self
            .server_info()
            .await
            .map_err(|error| WriteFailure::nothing_sent(error, writes.len()))?;
        let mut statuses: Vec<Option<StatusCode>> = vec![None; writes.len()];
        let mut positions = Vec::with_capacity(writes.len());
        let mut requests = Vec::with_capacity(writes.len());
        for (position, (address, value)) in writes.iter().enumerate() {
            match address.resolve(&info.namespace_array) {
                Some(node_id) => {
                    positions.push(position);
                    requests.push(WriteValue {
                        node_id: ua_node_id(&node_id),
                        attribute_id: AttributeId::Value as u32,
                        index_range: Default::default(),
                        value: DataValue {
                            value: Some(variant_from_scalar(value)),
                            ..Default::default()
                        },
                    });
                }
                None => statuses[position] = Some(StatusCode::BAD_NODE_ID_UNKNOWN),
            }
        }

        let generation = info.generation;
        let auth_token = &info.auth_token;
        let mut chunk_size = info.max_nodes_per_write.load(Ordering::Relaxed);
        let result = send_in_chunks(
            &requests,
            &mut chunk_size,
            ChunkWriteFailure::is_too_many_operations,
            |chunk| async move {
                if !self.on_connection(generation) {
                    return Err(ChunkWriteFailure::NotSent);
                }
                let chunk_len = chunk.len();
                // NamespaceArray を読んだセッションのトークンで送る。張り直しと重なって
                // 新しい接続へ届いても、そのセッションのトークンではないので適用されない
                // （BadSessionIdInvalid）。
                let mut request_header = services::Write::new(&self.session).header().clone();
                request_header.authentication_token = auth_token.clone();
                let request = WriteRequest {
                    request_header,
                    nodes_to_write: Some(chunk),
                };
                let response = self
                    .session
                    .channel()
                    .send(request, self.config.request_timeout)
                    .await;
                let results = classify_response(response, chunk_len)?;
                if !self.on_connection(generation) {
                    return Err(ChunkWriteFailure::Unknown(
                        StatusCode::BAD_CONNECTION_CLOSED,
                    ));
                }
                Ok(results)
            },
        )
        .await;
        info.max_nodes_per_write
            .store(chunk_size, Ordering::Relaxed);

        // 送ったノードの結末を、要求の順の位置へ戻す。送らずに決めたノードは
        // Completed（BadNodeIdUnknown）。
        let place = |sent: Vec<WriteOutcome>| -> Vec<WriteOutcome> {
            let mut outcomes: Vec<_> = statuses
                .iter()
                .map(|status| status.map_or(WriteOutcome::NotSent, WriteOutcome::Completed))
                .collect();
            for (position, outcome) in positions.iter().zip(sent) {
                outcomes[*position] = outcome;
            }
            outcomes
        };
        match result {
            Ok(results) => {
                // 要求を 1 つも送らなかったときも、解決に使った NamespaceArray が
                // まだその接続のものかを確かめる。
                if !self.on_connection(generation) {
                    let sent = results
                        .into_iter()
                        .map(|status| WriteOutcome::Completed(core_status_code(status)))
                        .collect();
                    let mut outcomes = place(sent);
                    for (outcome, status) in outcomes.iter_mut().zip(&statuses) {
                        if status.is_some() {
                            *outcome = WriteOutcome::NotSent;
                        }
                    }
                    return Err(WriteFailure {
                        error: Error::Disconnected,
                        outcomes,
                    });
                }
                for (position, status) in positions.into_iter().zip(results) {
                    statuses[position] = Some(core_status_code(status));
                }
                Ok(statuses.into_iter().flatten().collect())
            }
            Err(error) => {
                let (sent, failure) = outcomes_of(error, requests.len());
                Err(WriteFailure {
                    error: error_of(failure),
                    outcomes: place(sent),
                })
            }
        }
    }

    /// 購読モード（ADR-0006）: ノードの並びを登録し、購読を作り直して監視する。
    ///
    /// ノードごとの MonitoredItem の作成の StatusCode を登録した順に返す。前の登録は
    /// 新しい購読ができてから消す。新しい購読を作れなかったときは前の登録を残し、
    /// 次の [`Self::latest`] で前の並びから作り直す。
    /// - `nsu=` の URI が NamespaceArray に無いノードは、作らずに `BadNodeIdUnknown`。
    /// - 購読に入れられる数を超えたノードは `BadTooManyMonitoredItems`。
    /// - 作成に失敗したノードは、登録し直すまで [`Self::latest`] でもその StatusCode を返す。
    ///
    /// 接続ごとの失敗（切断、購読やサービス全体のエラー）は `Err`。
    ///
    /// 「次で作り直す」は、取り消した呼び出しの購読がサーバーに残らないときだけ成り立つ。
    /// 購読を作る途中で呼び出しを取り消した（future を drop した）とき:
    /// - CreateSubscription の応答で購読の ID を得た後なら、その ID を控えておき、次に購読を
    ///   作る前（この接続の `monitor`・[`Self::monitor_more`]・[`Self::latest`] のいずれか）に
    ///   消す。1 セッションに購読 1 つしか許さないサーバーでも、次の作成が上限に当たらない。
    /// - 要求を送った後、応答の前なら（または応答が `BadTimeout`）、サーバーに購読ができたか
    ///   分からない。以後この接続の `monitor`・[`Self::monitor_more`]・[`Self::latest`] は
    ///   何も送らず [`Error::Subscribe`] を返すので、接続し直す（購読を失ったときと同じ）。
    ///   [`Self::read_batch`]・[`Self::write_batch`] などは引き続き使える。
    ///
    /// 登録を丸ごと入れ替える口で、前の値は引き継がない（作り直した購読の最初の通知まで、
    /// どのノードも `BadWaitingForInitialData`）。また新しい購読を先に作るので、作っている
    /// 間は購読が 2 つになる。今の並びにノードを足していくだけなら
    /// [`Self::monitor_more`] を使う（今の値を保ち、購読を 1 つに保つ）。
    pub async fn monitor(&self, nodes: &[NodeAddress]) -> Result<Vec<StatusCode>, Error> {
        self.ensure_subscribable()?;
        let info = self.server_info().await?;
        let mut monitored = self.monitored.lock().await;
        // ロックを待つ間に別の呼び出しの取り消しで印が立ちうるので、ロックの中でも確かめる。
        self.ensure_subscribable()?;
        self.monitor_locked(&info, &mut monitored, nodes).await
    }

    /// 購読モード（ADR-0006）: 今の購読を保ったまま、登録の末尾にノードを足して監視する。
    ///
    /// 足したノードごとの MonitoredItem の作成の StatusCode を `nodes` の順に返す
    /// （`nsu=` を解決できないノードは `BadNodeIdUnknown`、購読に入れられる数を超えた分は
    /// `BadTooManyMonitoredItems`。[`Self::monitor`] と同じ）。その後の [`Self::latest`] は、
    /// 前からのノードと足したノードを登録の順で返す。
    ///
    /// - 今の接続で購読が生きていれば、**同じ購読**に MonitoredItem を足す。前からの
    ///   MonitoredItem・行・値には触らないので、値は途切れず、購読は 1 つのまま
    ///   （1 セッションに購読 1 つしか許さないサーバーでも使える）。足した行は最初の通知まで
    ///   `BadWaitingForInitialData`。
    /// - まだ登録が無ければ [`Self::monitor`] と同じ（購読を作る）。
    /// - 登録はあるが今の購読が無い（張り直した後、前の作成の失敗、購読を失った）ときは、
    ///   足した並び全体で [`Self::latest`] と同じように購読を作り直す。張り直した後の古い
    ///   値を使い回さないよう、このときは値を引き継がない。
    ///
    /// 重複は除かない。既に登録したノードを渡すと、新しい行として足す（呼び出し側で除く）。
    ///
    /// `Err`（切断、購読や `CreateMonitoredItems` のサービス全体のエラー）のときは、足した
    /// 行と登録を元に戻す。前からの購読・登録・値はそのまま残るので、同じノードで呼び直して
    /// よい。作成の途中で張り直したら [`Error::Disconnected`]。
    ///
    /// 戻すのはクライアントの表と登録だけではない。分けて送った作成の前の塊が通って後の塊が
    /// 失敗したときは、応答で作成を確かめた MonitoredItem を `DeleteMonitoredItems` で消す
    /// （ベストエフォート、失敗は無視）。タイムアウトや呼び出しの取り消し（future の drop）
    /// でサーバー側の成否が分からない MonitoredItem は残ることがあるが、`client_handle` は
    /// 接続の中で使い回さないので、その通知はどの行にも入らない（値を取り違えない）。残った
    /// MonitoredItem は購読を作り直すか消すまでサーバーに残る。呼び出しを取り消したときも、
    /// 足した行と登録は同じように戻る。
    ///
    /// 購読を作る経路（まだ登録が無い、今の購読が無い）で取り消したときの購読の片付けと、
    /// 作成の成否が分からないときの [`Error::Subscribe`] は [`Self::monitor`] と同じ。
    pub async fn monitor_more(&self, nodes: &[NodeAddress]) -> Result<Vec<StatusCode>, Error> {
        self.ensure_subscribable()?;
        let info = self.server_info().await?;
        let mut monitored = self.monitored.lock().await;
        // ロックを待つ間に別の呼び出しの取り消しで印が立ちうるので、ロックの中でも確かめる。
        self.ensure_subscribable()?;
        let Some(current) = monitored.as_mut() else {
            return self.monitor_locked(&info, &mut monitored, nodes).await;
        };
        let first = current.addresses.len();
        let lost = self.signals.lost() || self.table.lock().map_err(poisoned)?.lost;
        let live = current.generation == info.generation && current.subscription_id != 0 && !lost;
        if !live {
            return self.resubscribe_with(&info, current, nodes).await;
        }

        let subscription_id = current.subscription_id;
        let registration = self.table.lock().map_err(poisoned)?.registration;
        let prepared = prepare_items(&info, &self.config.subscription, nodes, &self.handles, None);
        // 通知は作成の応答より先に届くことがあるので、作る前に行を足す（subscribe と同じ順）。
        // 成功を確かめるまでは、失敗でも取り消し（drop）でも足した行を戻す。登録
        // （`addresses`）は成功してから足す。
        if !self
            .table
            .lock()
            .map_err(poisoned)?
            .extend(registration, prepared.slots)
        {
            return Err(Error::Subscribe(
                "購読の表が替わっていました。もう一度呼んでください".to_owned(),
            ));
        }
        let rows = AddedRows {
            table: &self.table,
            registration,
            first,
        };
        let created = match self
            .create_items(&info, subscription_id, &prepared.requests)
            .await
        {
            Ok(created) => created,
            Err(failure) => {
                drop(rows);
                if !failure.created.is_empty() && self.on_connection(info.generation) {
                    let _ = self
                        .session
                        .delete_monitored_items(subscription_id, &failure.created)
                        .await;
                }
                if !self.on_connection(info.generation) {
                    return Err(Error::Disconnected);
                }
                return Err(failure.error);
            }
        };
        // 作っている間に張り直していたら、古い名前空間の番号で作ったかもしれない。
        // 足した分は取り消し、次の latest で前の並びから作り直す。
        if !self.on_connection(info.generation) {
            drop(rows);
            return Err(Error::Disconnected);
        }
        rows.keep();
        current.addresses.extend_from_slice(nodes);
        let mut statuses = prepared.statuses;
        let mut table = self.table.lock().map_err(poisoned)?;
        for (position, status) in prepared.positions.into_iter().zip(created) {
            table.set_created(registration, first + position, status);
            statuses[position] = status;
        }
        Ok(statuses)
    }

    /// [`Self::monitor_more`] の、今の購読が無いときの経路: 登録の末尾に足した並び全体で
    /// 購読を作り直す（値は引き継がない）。`Err` なら登録を元に戻す。
    ///
    /// 作っている間は世代を合わなくしておき、失敗や取り消し（drop）のときは次の
    /// [`Self::latest`] が元の並びから作り直す（表はもう新しい登録に替わっているため）。
    async fn resubscribe_with(
        &self,
        info: &ServerInfo,
        current: &mut Monitored,
        nodes: &[NodeAddress],
    ) -> Result<Vec<StatusCode>, Error> {
        let first = current.addresses.len();
        if current.generation != info.generation {
            // 張り直した先では、新しい購読が古い購読と同じ ID になりうる（latest と同じ）。
            self.forget_subscription(current).await;
        }
        let mut addresses = current.addresses.clone();
        addresses.extend_from_slice(nodes);
        current.generation = 0;
        let (created, statuses) = self.subscribe(info, &addresses, None).await?;
        // 新しい購読の ID を先に残してから、前の購読を消す（消している間に取り消されても
        // 新しい ID を失わない。前の ID は片付けの一覧に移る）。
        let previous = std::mem::replace(&mut current.subscription_id, created.keep());
        let previous_generation =
            std::mem::replace(&mut current.subscription_generation, info.generation);
        self.delete_subscription_tracked(previous, previous_generation)
            .await;
        if !self.on_connection(info.generation) {
            // 表は足した並びのままだが、世代が合わないので次の latest で
            // 元の並びから作り直す。
            return Err(Error::Disconnected);
        }
        current.addresses = addresses;
        current.generation = info.generation;
        Ok(statuses[first..].to_vec())
    }

    /// [`Self::monitor`] の本体（`monitored` のロックを持って呼ぶ）。
    async fn monitor_locked(
        &self,
        info: &ServerInfo,
        monitored: &mut Option<Monitored>,
        nodes: &[NodeAddress],
    ) -> Result<Vec<StatusCode>, Error> {
        if let Some(previous) = monitored.as_mut() {
            if previous.generation != info.generation {
                // 張り直した後は、新しい購読が古い購読と同じ ID になりうる（latest と同じ）。
                self.forget_subscription(previous).await;
            }
            // 前の登録は失敗しても残す。表は作る前に新しい登録に替わるので、失敗や取り消し
            // （drop）のときは次の latest で前の並びから作り直すよう、世代を合わなくしておく。
            previous.generation = 0;
        }
        let (created, statuses) = self.subscribe(info, nodes, None).await?;
        // 新しい購読を先に残してから、前の購読を消す（resubscribe_with と同じ）。
        let previous = monitored.replace(Monitored {
            addresses: nodes.to_vec(),
            subscription_id: created.keep(),
            subscription_generation: info.generation,
            generation: info.generation,
        });
        if let Some(mut previous) = previous {
            self.forget_subscription(&mut previous).await;
        }
        // 作っている間に張り直していたら、古い名前空間の番号で作ったかもしれない。
        // 作成の結果は当てにならないので失敗にし、次の latest で作り直す。
        if !self.on_connection(info.generation) {
            return Err(Error::Disconnected);
        }
        Ok(statuses)
    }

    /// 購読モード（ADR-0006）: 登録した順に、ノードごとの最新の値・StatusCode・
    /// SourceTimestamp を返す。
    ///
    /// - まだ最初の通知が届いていないノードは、値なし・`BadWaitingForInitialData`。
    /// - 登録していなければ空の並び。
    /// - Publish が失敗していた（通知を落としたかもしれない）ときは、同じ接続のまま
    ///   購読を作り直してから返す。作り直している間に返すのはそれまでの値で、新しい購読の
    ///   最初の通知で最新になる。
    /// - 購読を失った（サーバーが捨てた、`BadNoSubscription`）ときは、自動再接続が無ければ
    ///   `Err`（呼び出し側が張り直す）。自動再接続なら作り直す。
    /// - 自動再接続で張り直した後は、NamespaceArray を読み直して購読を作り直す。
    ///
    /// `Err` は `read_batch` と同じく接続ごとの失敗。作り直しを取り消したときの購読の片付けと、
    /// 作成の成否が分からない接続での [`Error::Subscribe`] は [`Self::monitor`] と同じ。
    pub async fn latest(&self) -> Result<Vec<NodeReading>, Error> {
        let Link::Connected(generation) = *self.link.borrow() else {
            return Err(Error::Disconnected);
        };
        let mut monitored = self.monitored.lock().await;
        // チェックはロックの中（待つ間に別の呼び出しの取り消しで印が立ちうる）。
        self.ensure_subscribable()?;
        let Some(current) = monitored.as_mut() else {
            return Ok(Vec::new());
        };
        let lost = self.signals.lost() || self.table.lock().map_err(poisoned)?.lost;
        let reconnected = current.generation != generation;
        if lost && !reconnected && self.config.reconnect == ReconnectPolicy::Disabled {
            return Err(Error::Subscribe(
                "サーバーの購読が失われました。接続し直してください".to_owned(),
            ));
        }
        if reconnected || lost || self.signals.failed() {
            let info = self.server_info().await?;
            // 同じ接続で通知を落としただけなら、それまでの値を引き継ぐ。
            let carried = (!reconnected && !lost)
                .then(|| self.table.lock().map(|table| table.readings()))
                .transpose()
                .map_err(poisoned)?;
            if reconnected {
                // 張り直した先のサーバーは、購読の ID を 1 から振り直すことがある。新しい
                // 購読が古い購読と同じ ID になりうるので、古い購読のクライアントの状態を
                // 先に消す（サーバーには無いので Bad が返る）。
                self.forget_subscription(current).await;
            }
            // 表は作る前に新しい登録に替わる。失敗や取り消し（drop）のときは次の呼び出しで
            // 必ず作り直すよう、作り終えるまで世代を合わなくしておく。
            current.generation = 0;
            match self.subscribe(&info, &current.addresses, carried).await {
                Ok((created, _)) => {
                    // 同じ接続の中では ID は重ならないので、新しい購読ができてから消す
                    // （あいだに購読が無くなって BadNoSubscription にならないように）。
                    // 新しい ID を先に残す（消している間に取り消されても失わない）。
                    let previous = std::mem::replace(&mut current.subscription_id, created.keep());
                    let previous_generation =
                        std::mem::replace(&mut current.subscription_generation, info.generation);
                    self.delete_subscription_tracked(previous, previous_generation)
                        .await;
                    current.generation = info.generation;
                }
                // 表はもう新しい登録に替わっていて、古い購読の通知を受けない。世代は 0 の
                // ままなので、次の呼び出しで必ず作り直す。
                Err(error) => return Err(error),
            }
            if !self.on_connection(info.generation) {
                return Err(Error::Disconnected);
            }
        }
        Ok(self.table.lock().map_err(poisoned)?.readings())
    }

    /// 登録の購読を消し、ID を忘れる。もう消してあれば何もしない。
    async fn forget_subscription(&self, monitored: &mut Monitored) {
        let id = std::mem::take(&mut monitored.subscription_id);
        self.delete_subscription_tracked(id, monitored.subscription_generation)
            .await;
    }

    /// `generation` の接続で作った購読 `id` を消す（ベストエフォート、失敗は無視）。`id` が
    /// 0 なら何もしない。消している間に取り消されたら、ID を片付けの一覧に残す。
    async fn delete_subscription_tracked(&self, id: u32, generation: u64) {
        if id == 0 {
            return;
        }
        let deleting = PendingSubscription {
            leftovers: &self.leftovers,
            generation,
            id: Some(id),
        };
        let _ = self.session.delete_subscription(id).await;
        deleting.keep();
    }

    /// **購読用のロック（`monitored`）を取った直後に呼ぶ**（ロックの前のチェックだけでは、
    /// 待っている間に別の呼び出しの取り消しで印が立つと素通りする）。
    /// 購読の呼び出しを受けられるか。CreateSubscription の成否が分からないまま取り消された
    /// 接続では、サーバーに数えられない購読が残っているかもしれないので、何も送らずに断る。
    fn ensure_subscribable(&self) -> Result<(), Error> {
        if self.leftovers.lock().map_err(poisoned)?.unknown {
            return Err(Error::Subscribe(
                "購読を作れたか分からないまま呼び出しが取り消されました。接続し直してください"
                    .to_owned(),
            ));
        }
        Ok(())
    }

    /// 取り消しで残った購読のうち、`generation` の接続のものを消す（ベストエフォート）。
    /// 張り直した前の接続の ID はサーバーに無いので捨てる。購読 1 つしか許さないサーバーでも
    /// 次の購読を作れるよう、購読を作る前に呼ぶ。
    ///
    /// 今の接続の購読を 1 つでも消したら `true`。
    async fn clean_up_leftovers(&self, generation: u64) -> Result<bool, Error> {
        let mut deleted = false;
        loop {
            // 1 つずつ取り出す。消している間に取り消されても、残りは一覧に残る。
            let next = self.leftovers.lock().map_err(poisoned)?.subscriptions.pop();
            let Some((id, created_on)) = next else {
                return Ok(deleted);
            };
            if created_on == generation && self.on_connection(generation) {
                self.delete_subscription_tracked(id, created_on).await;
                deleted = true;
            }
        }
    }

    /// 新しい登録の番号で表を入れ替え、購読と MonitoredItem を作る。購読の ID と、
    /// ノードごとの作成の StatusCode を返す。
    ///
    /// `carried` は、作成に成功する行が引き継ぐそれまでの値（登録した順）。
    ///
    /// 作る前に、取り消しで残った今の接続の購読を消す（[`Self::clean_up_leftovers`]）。
    /// 返す購読の ID は [`PendingSubscription`] に入れたままで、呼び出し側が外の状態に
    /// 残してから [`PendingSubscription::keep`] する。それまでに取り消されたら、ID は
    /// 片付けの一覧に移る。CreateSubscription の応答の前に取り消されたか時間切れになったら、
    /// 作成の成否が分からないので、この接続の購読の呼び出しを断る印を立てる。
    async fn subscribe(
        &self,
        info: &ServerInfo,
        addresses: &[NodeAddress],
        carried: Option<Vec<NodeReading>>,
    ) -> Result<(PendingSubscription<'_>, Vec<StatusCode>), Error> {
        let cleaned = self.clean_up_leftovers(info.generation).await?;
        let registration = self.registrations.fetch_add(1, Ordering::SeqCst) + 1;
        let settings = &self.config.subscription;
        let prepared = prepare_items(info, settings, addresses, &self.handles, carried);
        // 通知は作成の応答より先に届くことがあるので、作る前に表を入れ替える。
        self.signals.clear();
        self.table
            .lock()
            .map_err(poisoned)?
            .replace(registration, prepared.slots);

        let on_status = Arc::clone(&self.table);
        let on_value = Arc::clone(&self.table);
        let callbacks = SubscriptionCallbacks::new(
            move |notification| {
                if notification.status.is_bad()
                    && let Ok(mut table) = on_status.lock()
                {
                    table.mark_lost(registration);
                }
            },
            move |value, item| {
                if let Ok(mut table) = on_value.lock() {
                    table.apply(registration, item.client_handle(), value);
                }
            },
            |_, _| {},
        );
        // 要求を送った後は、応答で ID を得るまで成否が分からない。ここで取り消されたら
        // （drop）、この接続の購読の呼び出しを断る印が立つ。
        let mut pending = PendingSubscription {
            leftovers: &self.leftovers,
            generation: info.generation,
            id: None,
        };
        let subscription_id = match self
            .session
            .create_subscription(
                settings.publishing_interval,
                settings.lifetime_count,
                settings.max_keep_alive_count,
                0,
                0,
                true,
                callbacks,
            )
            .await
        {
            Ok(id) => id,
            Err(err) => {
                if err.status() == UaStatusCode::BadTimeout {
                    // 時間切れでも、サーバーが購読を作ったかは分からない（drop と同じ扱い）。
                    drop(pending);
                } else {
                    // サーバーが断った。購読はできていない。
                    pending.keep();
                }
                return Err(Error::Subscribe(format!("購読を作れませんでした: {err}")));
            }
        };
        // ID が分かった。ここから外の状態に残すまでに取り消されたら、片付けの一覧に移る。
        pending.id = Some(subscription_id);

        let created = match self
            .create_items(info, subscription_id, &prepared.requests)
            .await
        {
            Ok(created) => created,
            Err(failure) => {
                // 作れた MonitoredItem も購読ごと消える。消している間に取り消されたら、
                // `pending` が ID を片付けの一覧に移す。
                let _ = self.session.delete_subscription(subscription_id).await;
                pending.keep();
                return Err(failure.error);
            }
        };
        if cleaned {
            // 残った購読を消したとき、サーバーは待っていた Publish を `BadNoSubscription` で
            // 返す（購読が 1 つも無くなるため）。その応答は表を入れ替えた後に届くことがあるが、
            // 新しい購読に MonitoredItem を作れた今は古い知らせなので消す。
            self.signals.clear_lost();
        }
        let mut statuses = prepared.statuses;
        {
            let mut table = self.table.lock().map_err(poisoned)?;
            for (position, status) in prepared.positions.into_iter().zip(created) {
                table.set_created(registration, position, status);
                statuses[position] = status;
            }
        }
        Ok((pending, statuses))
    }

    /// 購読に MonitoredItem を作り、要求ごとの作成の StatusCode を要求の順に返す。
    ///
    /// 購読に入れられる数を超えた塊からあとは `BadTooManyMonitoredItems`（作れた分は
    /// 監視する）。それ以外のサービス全体の失敗は `Err`（購読も、前の塊で作れた
    /// MonitoredItem も消さない。消すかは呼び出し側が [`CreateFailure::created`] で決める）。
    async fn create_items(
        &self,
        info: &ServerInfo,
        subscription_id: u32,
        requests: &[MonitoredItemCreateRequest],
    ) -> Result<Vec<StatusCode>, CreateFailure> {
        let mut chunk_size = info.max_monitored_items_per_call.load(Ordering::Relaxed);
        let result = send_in_chunks(
            requests,
            &mut chunk_size,
            is_too_many_operations,
            |chunk| async move {
                self.session
                    .create_monitored_items(subscription_id, TimestampsToReturn::Source, chunk)
                    .await
            },
        )
        .await;
        info.max_monitored_items_per_call
            .store(chunk_size, Ordering::Relaxed);
        match result {
            Ok(items) => Ok(items
                .iter()
                .map(|item| core_status_code(item.result.status_code))
                .collect()),
            // 購読に入れられる数を超えた塊からあとは作られていない。作れた分は監視する。
            Err(err)
                if matches!(
                    &err.failure,
                    ChunkFailure::Request { error, .. }
                        if error.status() == UaStatusCode::BadTooManyMonitoredItems
                ) =>
            {
                let mut created: Vec<_> = err
                    .done
                    .iter()
                    .map(|item| core_status_code(item.result.status_code))
                    .collect();
                created.resize(requests.len(), StatusCode::BAD_TOO_MANY_MONITORED_ITEMS);
                Ok(created)
            }
            Err(err) => Err(CreateFailure {
                created: err
                    .done
                    .iter()
                    .filter(|item| item.result.status_code.is_good())
                    .map(|item| item.result.monitored_item_id)
                    .collect(),
                error: Error::Subscribe(format!(
                    "MonitoredItem を作れませんでした: {}",
                    describe_failure(err.failure)
                )),
            }),
        }
    }

    /// `ServerStatus/State` を読む。OPC UA では Running が 0。
    ///
    /// 接続が切れている（張り直している）ときは [`Error::Disconnected`]。
    pub async fn read_server_state(&self) -> Result<i32, Error> {
        let value = self
            .read_value(VariableId::Server_ServerStatus_State.into())
            .await?;
        match value {
            Variant::Int32(state) => Ok(state),
            other => Err(Error::Read(format!(
                "State の型が Int32 ではありません: {other:?}"
            ))),
        }
    }

    /// 指定した NodeId の UInt32 値を読む。外部サーバーのタグ Read に使う。
    /// 値が無い、StatusCode が Bad、または型が UInt32 以外の場合はエラーにする。
    /// 接続が切れている（張り直している）ときは [`Error::Disconnected`]。
    pub async fn read_u32(&self, node_id: &NodeId) -> Result<u32, Error> {
        let value = self.read_value(ua_node_id(node_id)).await?;
        match value {
            Variant::UInt32(number) => Ok(number),
            other => Err(Error::Read(format!(
                "{node_id} の型が UInt32 ではありません: {other:?}"
            ))),
        }
    }

    /// 1 ノードを読む。接続が切れている（張り直している）ときは [`Error::Disconnected`]。
    async fn read_value(&self, node_id: UaNodeId) -> Result<Variant, Error> {
        let connected = || matches!(*self.link.borrow(), Link::Connected(_));
        if !connected() {
            return Err(Error::Disconnected);
        }
        let values = self
            .session
            .read(
                &[ReadValueId {
                    node_id,
                    attribute_id: AttributeId::Value as u32,
                    ..Default::default()
                }],
                TimestampsToReturn::Both,
                0.0,
            )
            .await
            .map_err(|err| {
                if connected() {
                    Error::Read(err.to_string())
                } else {
                    Error::Disconnected
                }
            })?;
        let value = values
            .into_iter()
            .next()
            .ok_or_else(|| Error::Read("応答が空でした".to_owned()))?;
        if let Some(status) = value.status
            && status.is_bad()
        {
            return Err(Error::Read(format!("StatusCode が Bad でした: {status}")));
        }
        value
            .value
            .ok_or_else(|| Error::Read("値がありません".to_owned()))
    }

    /// セッションを閉じてイベントループの終了を待つ。
    ///
    /// 接続がすでに切れていれば、閉じる要求は送らずにイベントループを止める。
    /// 閉じる要求が `request_timeout` の 2 倍で終わらなければ（自動再接続で
    /// 切断と張り直しが重なったときなど）、イベントループを止めて `Err` を返す。
    pub async fn disconnect(mut self) -> Result<(), Error> {
        let connected = matches!(*self.link.borrow(), Link::Connected(_));
        let result = if connected {
            let limit = self.config.request_timeout.saturating_mul(2);
            match tokio::time::timeout(limit, self.session.disconnect()).await {
                Ok(result) => result.map_err(|err| Error::Connect(err.to_string())),
                Err(_) => Err(Error::Connect("切断が時間切れになりました".to_owned())),
            }
        } else {
            Ok(())
        };
        if let Some(task) = self.task.take() {
            if !connected || result.is_err() {
                task.abort();
            }
            let _ = task.await;
        }
        result
    }
}

impl std::fmt::Debug for ConnectedClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectedClient").finish_non_exhaustive()
    }
}

impl Drop for ConnectedClient {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

/// [`ConnectedClient::create_items`] の、サービス全体の失敗。
struct CreateFailure {
    error: Error,
    /// 失敗より前の塊で、応答で作成を確かめた MonitoredItem の ID。
    created: Vec<u32>,
}

/// [`ConnectedClient::monitor_more`] で表の末尾に足した行。成功を確かめて
/// [`Self::keep`] するまでは、失敗でも呼び出しの取り消し（future の drop）でも、
/// drop で足した行を戻す（`monitored` の tokio の Mutex を持ったまま drop されるので、
/// ここでは同期の表のロックだけを取る）。
struct AddedRows<'a> {
    table: &'a std::sync::Mutex<Table>,
    registration: u64,
    /// 足す前の行の数。
    first: usize,
}

impl AddedRows<'_> {
    fn keep(self) {
        std::mem::forget(self);
    }
}

impl Drop for AddedRows<'_> {
    fn drop(&mut self) {
        self.table
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .truncate(self.registration, self.first);
    }
}

/// MonitoredItem を作る前の、行・要求・作成の StatusCode の下書き。
struct PreparedItems {
    /// `addresses` の順の作成の StatusCode。作る行は Good のまま、作成の結果で置き換える。
    statuses: Vec<StatusCode>,
    /// `addresses` の順の表の行。
    slots: Vec<Slot>,
    /// 要求ごとの、`addresses` の中の位置。
    positions: Vec<usize>,
    requests: Vec<MonitoredItemCreateRequest>,
}

/// `addresses` の行と、MonitoredItem の作成の要求を組む。`client_handle` は `handles` から
/// 振る（登録の位置とは結び付けない。取り消した行の番号を後の行が使い回さないように）。
/// `nsu=` を解決できないノードは作らずに `BadNodeIdUnknown` の行にする。`carried` は
/// `addresses` の順のそれまでの値。
fn prepare_items(
    info: &ServerInfo,
    settings: &SubscriptionSettings,
    addresses: &[NodeAddress],
    handles: &ClientHandles,
    carried: Option<Vec<NodeReading>>,
) -> PreparedItems {
    let mut prepared = PreparedItems {
        statuses: vec![StatusCode::GOOD; addresses.len()],
        slots: Vec::with_capacity(addresses.len()),
        positions: Vec::with_capacity(addresses.len()),
        requests: Vec::with_capacity(addresses.len()),
    };
    for (position, address) in addresses.iter().enumerate() {
        let Some(node_id) = address.resolve(&info.namespace_array) else {
            prepared.statuses[position] = StatusCode::BAD_NODE_ID_UNKNOWN;
            prepared
                .slots
                .push(Slot::failed(StatusCode::BAD_NODE_ID_UNKNOWN));
            continue;
        };
        let carried = carried
            .as_ref()
            .and_then(|readings| readings.get(position).cloned());
        let handle = handles.next();
        prepared.slots.push(Slot::monitoring(carried, handle));
        prepared.positions.push(position);
        prepared.requests.push(MonitoredItemCreateRequest {
            item_to_monitor: ReadValueId {
                node_id: ua_node_id(&node_id),
                attribute_id: AttributeId::Value as u32,
                ..Default::default()
            },
            monitoring_mode: MonitoringMode::Reporting,
            requested_parameters: MonitoringParameters {
                client_handle: handle,
                sampling_interval: settings.sampling_interval.as_secs_f64() * 1000.0,
                filter: ExtensionObject::null(),
                queue_size: 1,
                discard_oldest: true,
            },
        });
    }
    prepared
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };

    use opcua::types::{Array, UAString, VariantScalarTypeId};

    use super::*;

    /// タスクが drop されたことを記録する。
    struct FlagOnDrop(Arc<AtomicBool>);

    impl Drop for FlagOnDrop {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    fn pending_task(dropped: &Arc<AtomicBool>) -> JoinHandle<()> {
        let flag = FlagOnDrop(Arc::clone(dropped));
        tokio::spawn(async move {
            let _flag = flag;
            std::future::pending::<()>().await;
        })
    }

    #[tokio::test]
    async fn abort_on_drop_stops_the_spawned_task() {
        let dropped = Arc::new(AtomicBool::new(false));
        let guard = AbortOnDrop::new(pending_task(&dropped));
        drop(guard);
        wait_for_task_drop(&dropped).await;
    }

    #[tokio::test]
    async fn disarm_transfers_the_task_without_aborting_it() {
        let dropped = Arc::new(AtomicBool::new(false));
        let handle = AbortOnDrop::new(pending_task(&dropped)).disarm();
        tokio::task::yield_now().await;
        assert!(!dropped.load(Ordering::SeqCst));
        assert!(!handle.is_finished());
        handle.abort();
        assert!(handle.await.expect_err("abort されたタスク").is_cancelled());
        wait_for_task_drop(&dropped).await;
    }

    async fn wait_for_task_drop(dropped: &Arc<AtomicBool>) {
        tokio::time::timeout(Duration::from_secs(1), async {
            while !dropped.load(Ordering::SeqCst) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("spawn したタスクが中止されず残っている");
    }

    fn data_value(value: Variant, status: Option<UaStatusCode>) -> DataValue {
        DataValue {
            value: Some(value),
            status,
            ..Default::default()
        }
    }

    #[test]
    fn advertised_limit_is_used_unless_zero_missing_or_bad() {
        assert_eq!(limit_from(data_value(Variant::UInt32(7), None)), Some(7));
        assert_eq!(limit_from(data_value(Variant::UInt32(0), None)), None);
        assert_eq!(
            limit_from(data_value(
                Variant::UInt32(7),
                Some(UaStatusCode::BadNodeIdUnknown)
            )),
            None
        );
        assert_eq!(limit_from(DataValue::default()), None);
        assert_eq!(limit_from(data_value(Variant::Int32(7), None)), None);
    }

    #[test]
    fn namespace_array_is_empty_unless_a_string_array() {
        let array = Variant::Array(Box::new(
            Array::new(
                VariantScalarTypeId::String,
                vec![
                    Variant::String(UAString::from("http://opcfoundation.org/UA/")),
                    Variant::String(UAString::from("urn:a")),
                ],
            )
            .unwrap(),
        ));
        assert_eq!(
            namespace_array_from(data_value(array.clone(), None)),
            vec!["http://opcfoundation.org/UA/", "urn:a"]
        );
        assert!(
            namespace_array_from(data_value(array, Some(UaStatusCode::BadNodeIdUnknown)))
                .is_empty()
        );
        assert!(namespace_array_from(data_value(Variant::Int32(1), None)).is_empty());
    }

    fn server_info() -> ServerInfo {
        ServerInfo {
            generation: 1,
            namespace_array: vec!["http://opcfoundation.org/UA/".to_owned()],
            max_nodes_per_read: AtomicUsize::new(10),
            max_nodes_per_write: AtomicUsize::new(10),
            max_monitored_items_per_call: AtomicUsize::new(10),
            auth_token: UaNodeId::null(),
        }
    }

    fn handles_of(prepared: &PreparedItems) -> Vec<u32> {
        prepared
            .requests
            .iter()
            .map(|request| request.requested_parameters.client_handle)
            .collect()
    }

    #[test]
    fn client_handles_are_not_reused_for_rows_added_at_the_same_position() {
        // monitor_more が足した行を取り消し、同じ位置に足し直す場面。前の作成の
        // MonitoredItem がサーバーに残っても、新しい行は別の番号で作る。
        let info = server_info();
        let settings = SubscriptionSettings::default();
        let handles = ClientHandles::default();
        let nodes: Vec<NodeAddress> = ["ns=0;i=2255", "nsu=urn:missing;s=a", "ns=0;i=2256"]
            .iter()
            .map(|text| text.parse().unwrap())
            .collect();
        let first = prepare_items(&info, &settings, &nodes, &handles, None);
        let again = prepare_items(&info, &settings, &nodes, &handles, None);
        let (first, again) = (handles_of(&first), handles_of(&again));
        assert_eq!(first.len(), 2, "解決できないノードは作らない");
        assert!(first.iter().chain(&again).all(|&handle| handle != 0));
        assert!(
            first.iter().all(|handle| !again.contains(handle)),
            "同じ位置でも番号を使い回さない: {first:?} / {again:?}"
        );
        let slots = prepare_items(&info, &settings, &nodes, &handles, None).slots;
        assert_eq!(slots[1].handle, 0);
        assert_ne!(slots[0].handle, slots[2].handle);
    }
}
