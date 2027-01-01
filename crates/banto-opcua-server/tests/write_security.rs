//! Write の要求に付く、接続の暗号化の種類と相手の証明書（ADR-0004 の 2027-01-01 の追記）。

use std::{sync::Arc, time::Duration};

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
    crypto::{SecurityPolicy as UaPolicy, create_signature_data, random},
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
    _dir: tempfile::TempDir,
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

        let pki = dir.path().join("client");
        regenerate_own_certificate(&pki, &ApplicationIdentity::new(CLIENT_NAME, CLIENT_URI))
            .expect("クライアントの証明書を作る");
        server
            .trust_list()
            .add_trusted(&std::fs::read(pki.join("own/cert.der")).expect("DER"))
            .expect("クライアントを信頼する");
        let listed = server.trust_list().certificates().expect("一覧を読む");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].state, TrustState::Trusted);
        let client = ClientBuilder::new()
            .application_name(CLIENT_NAME)
            .application_uri(CLIENT_URI)
            .certificate_path("own/cert.der")
            .private_key_path("private/private.pem")
            .pki_dir(&pki)
            .trust_server_certs(true)
            .verify_server_certs(false)
            .client()
            .expect("クライアントを作る");
        Self {
            server,
            client,
            listed: listed[0].info.clone(),
            writes,
            node,
            _dir: dir,
        }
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

/// 接続から切り離して持つセッション。どの接続の上でも有効にし直し、書ける。
struct LooseSession {
    created: CreateSessionResponse,
    nonce: ByteString,
}

impl LooseSession {
    async fn create(harness: &Harness, connection: &Session) -> Self {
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
        let response = connection.channel().send(request, TIMEOUT).await;
        let Ok(ResponseMessage::CreateSession(created)) = response else {
            panic!("CreateSession に失敗: {response:?}");
        };
        Self {
            nonce: created.server_nonce.clone(),
            created: *created,
        }
    }

    async fn activate(&mut self, harness: &Harness, connection: &Session, policy: UaPolicy) {
        let key = harness
            .client
            .certificate_store()
            .read()
            .read_own_pkey()
            .expect("自分の鍵");
        let request = ActivateSessionRequest {
            request_header: header(connection, &self.created.authentication_token),
            client_signature: create_signature_data(
                &key,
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
        let response = connection.channel().send(request, TIMEOUT).await;
        let Ok(ResponseMessage::ActivateSession(activated)) = response else {
            panic!("ActivateSession に失敗: {response:?}");
        };
        self.nonce = activated.server_nonce.clone();
    }

    async fn write(&self, harness: &Harness, connection: &Session) {
        let request = UaWriteRequest {
            request_header: header(connection, &self.created.authentication_token),
            nodes_to_write: Some(vec![harness.write_value()]),
        };
        let response = connection.channel().send(request, TIMEOUT).await;
        let Ok(ResponseMessage::Write(written)) = response else {
            panic!("Write に失敗: {response:?}");
        };
        assert_eq!(written.results, Some(vec![StatusCode::Good]));
    }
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

/// セッションを別の接続へ移すと、2 組は別々の値になり、証明書は返さない。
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
        session.activate(&harness, &from.0, from.1).await;
        session.write(&harness, &from.0).await;
        let before = harness.recorded();
        assert_eq!((&before.request, &before.session), (&from.2, &from.2));

        session.activate(&harness, &to.0, to.1).await;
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
