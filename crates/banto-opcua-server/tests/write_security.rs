//! Write の要求に付く、接続の暗号化の種類と相手の証明書（ADR-0004 の 2027-01-01 の追記）。

use std::{path::Path, sync::Arc, time::Duration};

use banto_opcua_client::{ApplicationIdentity, regenerate_own_certificate};
use banto_opcua_server::{
    OpcUaServer, RunningServer, ServerConfig, TrustState, WriteFuture, WriteHandler,
    model::{
        CertificateInfo, ConnectionSecurity, MappedValue,
        MessageSecurityMode::{self, Sign, SignAndEncrypt},
        SecurityPolicy, WriteRequest, WriteSecurity,
    },
};
use opcua::{
    client::{Client, ClientBuilder, IdentityToken, Session},
    core::ResponseMessage,
    crypto::{PrivateKey, SecurityPolicy as UaPolicy, create_signature_data, random},
    types::{
        ActivateSessionRequest, AnonymousIdentityToken, AttributeId, ByteString,
        CreateSessionRequest, CreateSessionResponse, DataValue, ExtensionObject,
        MessageSecurityMode as UaMode, NodeId, RequestHeader, StatusCode, UserTokenPolicy, Variant,
        WriteRequest as UaWriteRequest, WriteValue,
    },
};
use tokio::sync::mpsc;

const TIMEOUT: Duration = Duration::from_secs(10);
const CLIENT_NAME: &str = "banto-opcua-write-security-test";
const CLIENT_URI: &str = "urn:banto:opcua:write-security-test";

struct Recorder(mpsc::UnboundedSender<WriteSecurity>);

impl WriteHandler for Recorder {
    fn write(&self, request: WriteRequest) -> WriteFuture {
        self.0.send(request.security).expect("記録する");
        Box::pin(async { Ok(()) })
    }
}

/// 1 枚の証明書を持つクライアントと、それを信頼するサーバー。
struct Harness {
    server: RunningServer,
    client: Client,
    /// サーバーの信頼の一覧に出る、クライアントの証明書の要約。
    listed: CertificateInfo,
    writes: mpsc::UnboundedReceiver<WriteSecurity>,
    node: NodeId,
    dir: tempfile::TempDir,
}

/// `pki` に新しい証明書を作り、サーバーに信頼させたクライアントと、信頼の一覧に出る要約。
fn trusted_client(server: &RunningServer, pki: &Path) -> (Client, CertificateInfo) {
    let known = server.trust_list().certificates().expect("一覧を読む");
    regenerate_own_certificate(pki, &ApplicationIdentity::new(CLIENT_NAME, CLIENT_URI))
        .expect("クライアントの証明書を作る");
    server
        .trust_list()
        .add_trusted(&std::fs::read(pki.join("own/cert.der")).expect("DER"))
        .expect("クライアントを信頼する");
    let mut added = server.trust_list().certificates().expect("一覧を読む");
    added.retain(|entry| known.iter().all(|k| k.info.sha256 != entry.info.sha256));
    assert_eq!(added.len(), 1);
    assert_eq!(added[0].state, TrustState::Trusted);
    let client = ClientBuilder::new()
        .application_name(CLIENT_NAME)
        .application_uri(CLIENT_URI)
        .certificate_path("own/cert.der")
        .private_key_path("private/private.pem")
        .pki_dir(pki)
        .trust_server_certs(true)
        .verify_server_certs(false)
        .client()
        .expect("クライアントを作る");
    (client, added.remove(0).info)
}

impl Harness {
    async fn start() -> Self {
        let dir = tempfile::tempdir().expect("一時ディレクトリ");
        let (sender, writes) = mpsc::unbounded_channel();
        let server = OpcUaServer::start_with_write_handler(
            ServerConfig::default()
                .with_port(0)
                .with_none_endpoint(true)
                .with_pki_dir(dir.path().join("server")),
            Arc::new(Recorder(sender)),
        )
        .await
        .expect("サーバーを起動する");
        server
            .add_tag("PLC2", "Cell1", "Setpoint", MappedValue::Double(0.0))
            .expect("タグを登録する");
        server
            .set_tag_writable("PLC2", "Cell1", "Setpoint", true)
            .expect("書き込み可にする");
        let node = NodeId::new(server.namespace_index(), "PLC2.Cell1.Setpoint");

        let (client, listed) = trusted_client(&server, &dir.path().join("client"));
        Self {
            server,
            client,
            listed,
            writes,
            node,
            dir,
        }
    }

    /// 同じサーバーに信頼された、別の証明書のクライアントに替える。今の接続は残る。
    fn switch_certificate(&mut self) {
        let before = self.listed.clone();
        (self.client, self.listed) = trusted_client(&self.server, &self.dir.path().join("another"));
        assert_ne!(self.listed.sha256, before.sha256);
    }

    async fn connect(&mut self, policy: UaPolicy, mode: UaMode) -> Arc<Session> {
        let (session, event_loop) = self
            .client
            .connect_to_matching_endpoint(
                (
                    self.server.endpoint(),
                    policy.to_str(),
                    mode,
                    UserTokenPolicy::anonymous(),
                ),
                IdentityToken::Anonymous,
            )
            .await
            .expect("接続する");
        event_loop.spawn();
        assert!(
            tokio::time::timeout(TIMEOUT, session.wait_for_connection())
                .await
                .expect("接続待ちが時間切れ")
        );
        session
    }

    fn write_value(&self) -> WriteValue {
        WriteValue {
            node_id: self.node.clone(),
            attribute_id: AttributeId::Value as u32,
            index_range: Default::default(),
            value: DataValue {
                value: Some(Variant::Double(1.0)),
                ..Default::default()
            },
        }
    }

    fn recorded(&mut self) -> WriteSecurity {
        let security = self.writes.try_recv().expect("ハンドラーに届いている");
        assert!(self.writes.try_recv().is_err(), "1 件だけ");
        security
    }

    fn protected(&self, policy: SecurityPolicy, mode: MessageSecurityMode) -> ConnectionSecurity {
        ConnectionSecurity::new(policy, mode, Some(self.listed.clone()))
    }
}

/// 接続から切り離して持つセッション。どの接続の上でも、有効にし直す要求と書く要求を送れる。
struct LooseSession {
    created: CreateSessionResponse,
    nonce: ByteString,
    /// 作ったときの証明書の鍵。
    key: PrivateKey,
}

impl LooseSession {
    /// いまのクライアントの証明書を付けて、`connection` の上でセッションを作る要求を送る。
    async fn request(
        harness: &Harness,
        connection: &Session,
    ) -> Result<ResponseMessage, opcua::types::Error> {
        let certificate = harness
            .client
            .certificate_store()
            .read()
            .read_own_cert()
            .expect("自分の証明書");
        let request = CreateSessionRequest {
            request_header: header(connection, &NodeId::null()),
            endpoint_url: harness.server.endpoint().into(),
            client_nonce: random::byte_string(32),
            client_certificate: certificate.as_byte_string(),
            requested_session_timeout: 30_000.0,
            ..Default::default()
        };
        connection.channel().send(request, TIMEOUT).await
    }

    async fn create(harness: &Harness, connection: &Session) -> Self {
        let response = Self::request(harness, connection).await;
        let Ok(ResponseMessage::CreateSession(created)) = response else {
            panic!("CreateSession に失敗: {response:?}");
        };
        let key = harness
            .client
            .certificate_store()
            .read()
            .read_own_pkey()
            .expect("自分の鍵");
        Self {
            nonce: created.server_nonce.clone(),
            created: *created,
            key,
        }
    }

    /// `connection` の上でセッションを有効にする要求を送る。
    async fn request_activation(
        &self,
        connection: &Session,
        policy: UaPolicy,
    ) -> Result<ResponseMessage, opcua::types::Error> {
        let request = ActivateSessionRequest {
            request_header: header(connection, &self.created.authentication_token),
            client_signature: create_signature_data(
                &self.key,
                policy,
                &self.created.server_certificate,
                &self.nonce,
            )
            .expect("署名する"),
            user_identity_token: ExtensionObject::from_message(AnonymousIdentityToken {
                policy_id: "anonymous".into(),
            }),
            ..Default::default()
        };
        connection.channel().send(request, TIMEOUT).await
    }

    async fn activate(&mut self, connection: &Session, policy: UaPolicy) {
        let response = self.request_activation(connection, policy).await;
        let Ok(ResponseMessage::ActivateSession(activated)) = response else {
            panic!("ActivateSession に失敗: {response:?}");
        };
        self.nonce = activated.server_nonce.clone();
    }

    /// `connection` の上で、このセッションの書く要求を送る。
    async fn request_write(
        &self,
        harness: &Harness,
        connection: &Session,
    ) -> Result<ResponseMessage, opcua::types::Error> {
        let request = UaWriteRequest {
            request_header: header(connection, &self.created.authentication_token),
            nodes_to_write: Some(vec![harness.write_value()]),
        };
        connection.channel().send(request, TIMEOUT).await
    }

    async fn write(&self, harness: &Harness, connection: &Session) {
        let response = self.request_write(harness, connection).await;
        let Ok(ResponseMessage::Write(written)) = response else {
            panic!("Write に失敗: {response:?}");
        };
        assert_eq!(written.results, Some(vec![StatusCode::Good]));
    }
}

/// サービスの要求が断られたことを確かめ、その理由を返す。
fn refusal(response: Result<ResponseMessage, opcua::types::Error>) -> StatusCode {
    let Ok(ResponseMessage::ServiceFault(fault)) = response else {
        panic!("断られていない: {response:?}");
    };
    fault.response_header.service_result
}

fn header(connection: &Session, token: &NodeId) -> RequestHeader {
    RequestHeader {
        authentication_token: token.clone(),
        timestamp: opcua::types::DateTime::now(),
        request_handle: connection.channel().request_handle(),
        timeout_hint: 10_000,
        ..Default::default()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn writes_carry_the_security_of_the_connection() {
    let mut harness = Harness::start().await;
    for (ua_policy, policy) in [
        (UaPolicy::Basic256Sha256, SecurityPolicy::Basic256Sha256),
        (
            UaPolicy::Aes128Sha256RsaOaep,
            SecurityPolicy::Aes128Sha256RsaOaep,
        ),
        (
            UaPolicy::Aes256Sha256RsaPss,
            SecurityPolicy::Aes256Sha256RsaPss,
        ),
    ] {
        for (ua_mode, mode) in [
            (UaMode::Sign, Sign),
            (UaMode::SignAndEncrypt, SignAndEncrypt),
        ] {
            let session = harness.connect(ua_policy, ua_mode).await;
            let results = session.write(&[harness.write_value()]).await;
            assert_eq!(results.expect("Write する"), [StatusCode::Good]);
            let security = harness.recorded();
            // 拇印と SHA-256 を含め、信頼の一覧の要約と同じ。
            let expected = harness.protected(policy, mode);
            assert_eq!(security.request, expected);
            assert_eq!(security.session, expected);
            assert!(harness.listed.sha256.is_some());
            assert_eq!(
                security.encrypted_client_certificate(),
                (mode == SignAndEncrypt).then_some(&harness.listed),
                "{policy} / {mode}"
            );
            session.disconnect().await.expect("切断する");
        }
    }

    let session = harness.connect(UaPolicy::None, UaMode::None).await;
    let results = session.write(&[harness.write_value()]).await;
    assert_eq!(results.expect("Write する"), [StatusCode::Good]);
    let security = harness.recorded();
    assert_eq!(security.request, ConnectionSecurity::UNPROTECTED);
    assert_eq!(security.session, ConnectionSecurity::UNPROTECTED);
    assert_eq!(security.encrypted_client_certificate(), None);
    session.disconnect().await.expect("切断する");
    harness.server.shutdown().await.expect("停止する");
}

/// セッションを同じ証明書の別の接続へ移すと、2 組は別々の値になり、証明書は返さない。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_moved_session_keeps_both_connections_apart() {
    let mut harness = Harness::start().await;
    let signed = (
        harness
            .connect(UaPolicy::Basic256Sha256, UaMode::Sign)
            .await,
        UaPolicy::Basic256Sha256,
        harness.protected(SecurityPolicy::Basic256Sha256, Sign),
    );
    let encrypted = (
        harness
            .connect(UaPolicy::Aes256Sha256RsaPss, UaMode::SignAndEncrypt)
            .await,
        UaPolicy::Aes256Sha256RsaPss,
        harness.protected(SecurityPolicy::Aes256Sha256RsaPss, SignAndEncrypt),
    );
    for (from, to) in [(&signed, &encrypted), (&encrypted, &signed)] {
        let mut session = LooseSession::create(&harness, &from.0).await;
        session.activate(&from.0, from.1).await;
        session.write(&harness, &from.0).await;
        let before = harness.recorded();
        assert_eq!((&before.request, &before.session), (&from.2, &from.2));

        session.activate(&to.0, to.1).await;
        session.write(&harness, &to.0).await;
        let after = harness.recorded();
        assert_eq!((&after.request, &after.session), (&to.2, &from.2));
        assert_eq!(after.encrypted_client_certificate(), None);
    }
    for (connection, ..) in [signed, encrypted] {
        connection.disconnect().await.expect("切断する");
    }
    harness.server.shutdown().await.expect("停止する");
}

/// 接続の証明書と違う証明書を付けた、セッションを作る要求は断られ、書き込みは届かない。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_needs_the_certificate_of_its_connection() {
    let mut harness = Harness::start().await;
    let connection = harness
        .connect(UaPolicy::Basic256Sha256, UaMode::SignAndEncrypt)
        .await;
    harness.switch_certificate();

    let response = LooseSession::request(&harness, &connection).await;
    assert_eq!(refusal(response), StatusCode::BadSecurityChecksFailed);
    assert!(harness.writes.try_recv().is_err(), "ハンドラーに届かない");

    connection.disconnect().await.expect("切断する");
    harness.server.shutdown().await.expect("停止する");
}

/// 別の証明書の接続と平文の接続へは、セッションを移せず、書き込みも届かない。元の接続では
/// 今までどおり書ける。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_cannot_move_to_a_connection_without_its_certificate() {
    const POLICY: UaPolicy = UaPolicy::Basic256Sha256;
    let mut harness = Harness::start().await;
    let first = harness.connect(POLICY, UaMode::SignAndEncrypt).await;
    let security = harness.protected(SecurityPolicy::Basic256Sha256, SignAndEncrypt);
    let mut session = LooseSession::create(&harness, &first).await;
    session.activate(&first, POLICY).await;

    harness.switch_certificate();
    let another = harness.connect(POLICY, UaMode::SignAndEncrypt).await;
    let plain = harness.connect(UaPolicy::None, UaMode::None).await;
    for (connection, policy) in [(&another, POLICY), (&plain, UaPolicy::None)] {
        let response = session.request_activation(connection, policy).await;
        assert_eq!(
            refusal(response),
            StatusCode::BadSecurityChecksFailed,
            "{policy:?}"
        );
        refusal(session.request_write(&harness, connection).await);
        assert!(harness.writes.try_recv().is_err(), "ハンドラーに届かない");

        session.write(&harness, &first).await;
        let recorded = harness.recorded();
        assert_eq!(
            (&recorded.request, &recorded.session),
            (&security, &security)
        );
    }

    for connection in [first, another, plain] {
        connection.disconnect().await.expect("切断する");
    }
    harness.server.shutdown().await.expect("停止する");
}
