//! 利用者の照合で断ったとき、相手が送った利用者名とパスワードがログに残らないことを
//! 確かめる（ADR-0009）。
//!
//! ログの受け手は process 全体に効くので、このファイルには試験を 1 つだけ置く。
//! クライアントも同じ process で動くので、クライアント側の行も一緒に調べる。

use std::{
    fmt::{self, Write as _},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use banto_opcua_client::{
    ClientConfig, Error as ClientError, OpcUaClient,
    model::{MessageSecurityMode, SecurityPolicy},
};
use banto_opcua_server::{
    AuthenticateFuture, OpcUaServer, ServerConfig, ServerHandlers, UserAuthenticator,
    model::{UserNameLogin, UserRejection},
};
use tracing::{Event, Level, Metadata, Subscriber, field, span};

/// 名前の欄に誤って秘密を入れた場合にあたる。ほかの行に偶然現れない文字にする。
const USER_NAME: &str = "apikey-in-name-field-7f3a91";
const PASSWORD: &str = "password-that-must-not-appear-c28e";
const REFUSED: &str = "OPC UA の利用者の照合で断りました";

#[derive(Debug, Clone)]
struct Line {
    level: Level,
    target: String,
    /// イベントまたは span の、message を含むすべての欄。
    fields: String,
}

static LINES: Mutex<Vec<Line>> = Mutex::new(Vec::new());

/// info 以上の行と span を、target を問わず集める。
struct Collect(AtomicU64);

#[derive(Default)]
struct Fields(String);

impl field::Visit for Fields {
    fn record_debug(&mut self, field: &field::Field, value: &dyn fmt::Debug) {
        write!(self.0, "{}={value:?};", field.name()).expect("書く");
    }
}

fn keep(metadata: &Metadata<'_>, fields: Fields) {
    LINES.lock().expect("行").push(Line {
        level: *metadata.level(),
        target: metadata.target().to_owned(),
        fields: fields.0,
    });
}

impl Subscriber for Collect {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        *metadata.level() <= Level::INFO
    }
    fn new_span(&self, attributes: &span::Attributes<'_>) -> span::Id {
        let mut fields = Fields::default();
        attributes.record(&mut fields);
        keep(attributes.metadata(), fields);
        span::Id::from_u64(self.0.fetch_add(1, Ordering::Relaxed) + 1)
    }
    // span を作った後に足した欄。
    fn record(&self, _: &span::Id, values: &span::Record<'_>) {
        let mut fields = Fields::default();
        values.record(&mut fields);
        LINES.lock().expect("行").push(Line {
            level: Level::INFO,
            target: "span の後からの欄".to_owned(),
            fields: fields.0,
        });
    }
    fn record_follows_from(&self, _: &span::Id, _: &span::Id) {}
    fn event(&self, event: &Event<'_>) {
        let mut fields = Fields::default();
        event.record(&mut fields);
        keep(event.metadata(), fields);
    }
    fn enter(&self, _: &span::Id) {}
    fn exit(&self, _: &span::Id) {}
}

struct RejectAll;

impl UserAuthenticator for RejectAll {
    fn authenticate(&self, _: UserNameLogin) -> AuthenticateFuture {
        Box::pin(async { Err(UserRejection::UnknownUser) })
    }
}

/// 利用する側の理由の文に、受け取った名前とパスワードが混ざる場合。
struct FailWithSecrets;

impl UserAuthenticator for FailWithSecrets {
    fn authenticate(&self, login: UserNameLogin) -> AuthenticateFuture {
        Box::pin(async move {
            Err(UserRejection::Internal(format!(
                "照合できません: {} {}",
                login.user_name,
                login.password.expose()
            )))
        })
    }
}

#[tokio::test]
async fn refused_logins_do_not_log_the_user_name_or_password() {
    tracing::subscriber::set_global_default(Collect(AtomicU64::new(0))).expect("受け手を入れる");
    refuse_once(Arc::new(RejectAll), &UserRejection::UnknownUser.to_string()).await;
    refuse_once(
        Arc::new(FailWithSecrets),
        "照合の処理が失敗しました。理由は記録（SecurityEvent）にあります",
    )
    .await;
}

/// サーバーを起動して 1 回断らせ、その間のログを調べる。
async fn refuse_once(authenticator: Arc<dyn UserAuthenticator>, reason: &str) {
    LINES.lock().expect("行").clear();
    let server = OpcUaServer::start_with_handlers(
        ServerConfig::default()
            .with_port(0)
            .with_trust_all_client_certificates(true),
        ServerHandlers::default().with_user_authenticator(authenticator),
    )
    .await
    .expect("サーバーを起動する");
    let config = ClientConfig::new(server.endpoint())
        .with_security(
            SecurityPolicy::Basic256Sha256,
            MessageSecurityMode::SignAndEncrypt,
        )
        .with_application("banto-test-client", "urn:banto:test:client")
        .with_trust_all_server_certificates(true)
        .with_user_name(USER_NAME, PASSWORD);

    let err = OpcUaClient::connect_with(config)
        .await
        .expect_err("照合を通らない");
    assert!(matches!(err, ClientError::UserRejected(_)), "{err}");
    // 切断の後にサーバーが出す行を待つ。
    tokio::time::sleep(Duration::from_millis(500)).await;
    server.shutdown().await.expect("停止する");

    let lines = LINES.lock().expect("行").clone();
    let leaked: Vec<_> = lines
        .iter()
        .filter(|line| line.fields.contains(USER_NAME) || line.fields.contains(PASSWORD))
        .collect();
    assert!(leaked.is_empty(), "名前かパスワードが出た: {leaked:#?}");

    let refused: Vec<_> = lines
        .iter()
        .filter(|line| line.fields.contains(REFUSED))
        .collect();
    assert_eq!(refused.len(), 1, "{refused:#?}");
    let line = refused[0];
    assert_eq!(line.level, Level::WARN);
    assert!(line.target.starts_with("banto_opcua_server"), "{line:?}");
    for expected in [
        reason.to_owned(),
        SecurityPolicy::Basic256Sha256.to_string(),
        MessageSecurityMode::SignAndEncrypt.to_string(),
    ] {
        assert!(line.fields.contains(&expected), "{expected}: {line:?}");
    }
}
