//! 利用者の認証と、受け付けた・断った接続の記録（ADR-0009）。
//!
//! async-opcua の `AuthManager` を実装し、Anonymous の可否と、利用者名の照合を
//! 利用者が渡す [`UserAuthenticator`] へ委ねる。banto-opcua は資格情報を持たない。

use std::{
    collections::VecDeque,
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime},
};

use async_trait::async_trait;
use banto_opcua_core::{
    AcceptedUser, ConnectionSecurity, MessageSecurityMode, Password, SecurityPolicy, UserNameLogin,
    UserRejection, WritePrincipal, WriteSecurity,
};
use opcua::{
    crypto::{SecurityPolicy as UaSecurityPolicy, X509},
    server::{
        ServerEndpoint,
        authenticator::{
            AuthManager, Password as UaPassword, UserToken, user_pass_security_policy_id,
        },
        node_manager::RequestContext,
    },
    types::{
        Error as UaError, MessageSecurityMode as UaMessageSecurityMode, StatusCode, UAString,
        UserTokenPolicy, UserTokenType,
    },
};

/// [`UserAuthenticator::authenticate`] が返す future。
pub type AuthenticateFuture =
    Pin<Box<dyn Future<Output = Result<AcceptedUser, UserRejection>> + Send + 'static>>;

/// 利用者名とパスワードを照合する、利用者の処理（ADR-0009）。
///
/// 渡すと、SecurityPolicy が `None` でないエンドポイントで UserName のトークンを
/// 受け付ける。`None` のエンドポイントでは平文のパスワードになるので受け付けない。
/// 照合は ActivateSession の中で呼ばれ、10 秒で終わらなければ
/// [`UserRejection::TimedOut`] として断る。クライアントへは理由を区別せずに
/// `BadUserAccessDenied` を返す。
pub trait UserAuthenticator: Send + Sync + 'static {
    /// 1 回のログインを照合する。通すなら `Ok(AcceptedUser::new())`。
    /// [`AcceptedUser::with_id`] で付けた識別子は、この利用者の書き込みの主体に載る。
    fn authenticate(&self, login: UserNameLogin) -> AuthenticateFuture;
}

/// 照合を待つ上限。ActivateSession の応答を返せないまま待ち続けない。
const AUTHENTICATE_TIMEOUT: Duration = Duration::from_secs(10);

/// async-opcua が Anonymous のトークンに求める policy_id。async-opcua の値と同じにする。
const ANONYMOUS_POLICY_ID: &str = "anonymous";

/// 識別子の無い利用者のトークンの接頭辞。後ろは利用者名だけ。
///
/// async-opcua は利用者を文字列 1 本で運ぶ。利用者名と識別子がどんな文字列でも、
/// 互いに、また async-opcua の Anonymous の印（`ANONYMOUS`）と取り違えないよう、
/// 識別子の有無を接頭辞で、識別子と名前の境目を長さで表す。
const USER_TOKEN_PREFIX: &str = "user:";

/// 識別子のある利用者のトークンの接頭辞。後ろは
/// `<識別子のバイト数>:<識別子><利用者名>`。
const USER_WITH_ID_TOKEN_PREFIX: &str = "user-id:";

/// 照合を通した利用者のトークンを作る。[`principal_of`] で戻せる。
fn user_token(name: &str, id: Option<&str>) -> UserToken {
    UserToken(match id {
        None => format!("{USER_TOKEN_PREFIX}{name}"),
        Some(id) => format!("{USER_WITH_ID_TOKEN_PREFIX}{}:{id}{name}", id.len()),
    })
}

/// トークンから書き込みの主体を取り出す。Anonymous でも [`user_token`] の形でもなければ
/// `None`（断ること）。
pub(crate) fn principal_of(token: &UserToken) -> Option<WritePrincipal> {
    if token.is_anonymous() {
        return Some(WritePrincipal::Anonymous);
    }
    if let Some(name) = token.0.strip_prefix(USER_TOKEN_PREFIX) {
        return Some(WritePrincipal::User {
            name: name.to_owned(),
            id: None,
        });
    }
    let (length, rest) = token
        .0
        .strip_prefix(USER_WITH_ID_TOKEN_PREFIX)?
        .split_once(':')?;
    let (id, name) = rest.split_at_checked(length.parse().ok()?)?;
    Some(WritePrincipal::User {
        name: name.to_owned(),
        id: Some(id.to_owned()),
    })
}

/// 要求が届いた接続と、セッションを作ったときの接続の、暗号化の種類と証明書。
///
/// 証明書の要約を作るので、Write の要求ごとに 1 回だけ呼ぶ。
pub(crate) fn write_security(context: &RequestContext) -> WriteSecurity {
    let request = context
        .channel_security()
        .map_or(ConnectionSecurity::UNPROTECTED, |channel| {
            connection_security(
                channel.security_policy.to_uri(),
                channel.security_mode,
                channel.client_certificate(),
            )
        });
    let session = context.session.read();
    WriteSecurity::new(
        request,
        connection_security(
            session.security_policy_uri(),
            session.message_security_mode(),
            session.client_certificate(),
        ),
    )
}

/// 扱わない SecurityPolicy と読めない証明書は、平文の接続と同じにする。
fn connection_security(
    policy_uri: &str,
    mode: UaMessageSecurityMode,
    certificate: Option<&X509>,
) -> ConnectionSecurity {
    let policy = SecurityPolicy::from_uri(policy_uri).unwrap_or(SecurityPolicy::None);
    if policy == SecurityPolicy::None {
        return ConnectionSecurity::UNPROTECTED;
    }
    // 信頼の一覧と同じ関数で要約し、拇印と SHA-256 を必ず一致させる。
    let certificate = certificate
        .and_then(|certificate| certificate.to_der().ok())
        .and_then(|der| banto_opcua_pki::certificate_info(&der).ok());
    ConnectionSecurity::new(policy, core_mode(mode), certificate)
}

/// 受け付けた・断ったセッションの記録の 1 件。
///
/// `kind` は確かめていない利用者名や、利用する側の理由の文を含む。`Debug` や直列化で、
/// 出来事を丸ごとログや画面へ出さないこと。
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SecurityEvent {
    /// 記録した時刻。
    pub at: SystemTime,
    /// セッションを開いたエンドポイントの SecurityPolicy。
    pub security_policy: SecurityPolicy,
    /// セッションを開いたエンドポイントの MessageSecurityMode。
    pub security_mode: MessageSecurityMode,
    /// 何が起きたか。
    pub kind: SecurityEventKind,
}

/// [`SecurityEvent`] の中身。
///
/// 確かめていない利用者名や、利用する側の理由の文を含む。`Debug` や直列化で、
/// 出来事を丸ごとログや画面へ出さないこと。
///
/// クライアントの証明書による拒否は、async-opcua が CreateSession の中で行い、ここには
/// 現れない。信頼していない証明書は [`banto_opcua_pki::TrustList`] の拒否の一覧に、
/// 期限切れは [`banto_opcua_core::CertificateInfo::not_after`] に現れる（ADR-0009）。
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SecurityEventKind {
    /// Anonymous のセッションを受け付けた。
    AnonymousAccepted,
    /// Anonymous を許していないので断った。
    AnonymousRejected,
    /// 利用者の照合を通した。
    UserAccepted {
        /// 利用者名。
        user_name: String,
    },
    /// 利用者の照合で断った。
    UserRejected {
        /// 相手が送ったままの、確かめていない名前。誤って入れた秘密が入りうるので、
        /// そのまま画面やログに出さない。
        user_name: String,
        /// 断った理由。
        reason: UserRejection,
    },
    /// UserName を受け付けないエンドポイント（照合の関数が無い、または SecurityPolicy
    /// `None`）へ UserName が来たので断った。
    UserNameNotAccepted {
        /// 相手が送ったままの、確かめていない名前。誤って入れた秘密が入りうるので、
        /// そのまま画面やログに出さない。
        user_name: String,
    },
}

/// 直近の [`SecurityEvent`] を古い順に持つ。上限を超えたら古いものから捨てる。
#[derive(Debug)]
pub(crate) struct SecurityLog {
    events: Mutex<VecDeque<SecurityEvent>>,
    capacity: usize,
}

impl SecurityLog {
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            events: Mutex::new(VecDeque::with_capacity(capacity)),
            capacity,
        }
    }

    pub(crate) fn snapshot(&self) -> Vec<SecurityEvent> {
        self.events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .cloned()
            .collect()
    }

    fn push(&self, endpoint: &ServerEndpoint, kind: SecurityEventKind) {
        let event = SecurityEvent {
            at: SystemTime::now(),
            security_policy: core_policy(endpoint.security_policy()),
            security_mode: core_mode(endpoint.message_security_mode()),
            kind,
        };
        let mut events = self
            .events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if events.len() == self.capacity {
            events.pop_front();
        }
        events.push_back(event);
    }
}

/// async-opcua の `AuthManager`。Anonymous の可否と UserName の照合を受け持つ。
pub(crate) struct Gatekeeper {
    pub(crate) allow_anonymous: bool,
    pub(crate) users: Option<Arc<dyn UserAuthenticator>>,
    pub(crate) log: Arc<SecurityLog>,
}

impl Gatekeeper {
    fn accepts_user_name(&self, endpoint: &ServerEndpoint) -> bool {
        self.users.is_some() && endpoint.security_policy() != UaSecurityPolicy::None
    }
}

#[async_trait]
impl AuthManager for Gatekeeper {
    async fn authenticate_anonymous_token(&self, endpoint: &ServerEndpoint) -> Result<(), UaError> {
        if self.allow_anonymous {
            self.log
                .push(endpoint, SecurityEventKind::AnonymousAccepted);
            Ok(())
        } else {
            self.log
                .push(endpoint, SecurityEventKind::AnonymousRejected);
            Err(UaError::new(
                StatusCode::BadIdentityTokenRejected,
                "Anonymous を許していません",
            ))
        }
    }

    async fn authenticate_username_identity_token(
        &self,
        endpoint: &ServerEndpoint,
        username: &str,
        password: &UaPassword,
    ) -> Result<UserToken, UaError> {
        let user_name = username.to_owned();
        let Some(users) = self
            .users
            .as_ref()
            .filter(|_| self.accepts_user_name(endpoint))
        else {
            self.log.push(
                endpoint,
                SecurityEventKind::UserNameNotAccepted { user_name },
            );
            return Err(UaError::new(
                StatusCode::BadIdentityTokenRejected,
                "このエンドポイントは UserName を受け付けません",
            ));
        };
        let login = UserNameLogin::new(
            user_name.clone(),
            Password::new(password.get()),
            core_policy(endpoint.security_policy()),
            core_mode(endpoint.message_security_mode()),
        );
        let result = tokio::time::timeout(AUTHENTICATE_TIMEOUT, users.authenticate(login))
            .await
            .unwrap_or(Err(UserRejection::TimedOut));
        match result {
            Ok(accepted) => {
                let token = user_token(&user_name, accepted.id.as_deref());
                self.log
                    .push(endpoint, SecurityEventKind::UserAccepted { user_name });
                Ok(token)
            }
            Err(reason) => {
                // 利用者名は書かない。照合に通っていない名前は確かめていない文字で、
                // 欄を間違えて入れたパスワードや API キーがログに残りうる。
                tracing::warn!(
                    security_policy = %core_policy(endpoint.security_policy()),
                    security_mode = %core_mode(endpoint.message_security_mode()),
                    reason = log_reason(&reason),
                    "OPC UA の利用者の照合で断りました"
                );
                self.log.push(
                    endpoint,
                    SecurityEventKind::UserRejected { user_name, reason },
                );
                Err(UaError::new(
                    StatusCode::BadUserAccessDenied,
                    "利用者名かパスワードが違います",
                ))
            }
        }
    }

    fn user_token_policies(&self, endpoint: &ServerEndpoint) -> Vec<UserTokenPolicy> {
        let mut policies = Vec::with_capacity(2);
        if self.allow_anonymous {
            policies.push(UserTokenPolicy {
                policy_id: UAString::from(ANONYMOUS_POLICY_ID),
                token_type: UserTokenType::Anonymous,
                issued_token_type: UAString::null(),
                issuer_endpoint_url: UAString::null(),
                security_policy_uri: UAString::null(),
            });
        }
        if self.accepts_user_name(endpoint) {
            // パスワードはエンドポイントの SecurityPolicy で暗号化させる（URI は null）。
            policies.push(UserTokenPolicy {
                policy_id: user_pass_security_policy_id(endpoint),
                token_type: UserTokenType::UserName,
                issued_token_type: UAString::null(),
                issuer_endpoint_url: UAString::null(),
                security_policy_uri: UAString::null(),
            });
        }
        policies
    }
}

/// 照合で断った理由の、ログに書く文。固定の文だけを返す。
/// [`UserRejection::Internal`] の中身は利用する側の自由な文で、利用者名やキーが
/// 混ざりうるので書かない。
fn log_reason(reason: &UserRejection) -> &'static str {
    match reason {
        UserRejection::UnknownUser => "利用者名が登録されていません",
        UserRejection::WrongPassword => "パスワードが違います",
        UserRejection::NotPermitted => "この利用者には接続を許していません",
        UserRejection::TimedOut => "利用者の照合が時間切れになりました",
        UserRejection::Internal(_) => {
            "照合の処理が失敗しました。理由は記録（SecurityEvent）にあります"
        }
        // non_exhaustive: 増えた理由は、中身を確かめるまで書かない。
        _ => "理由は記録（SecurityEvent）にあります",
    }
}

/// async-opcua の SecurityPolicy を core へ写す。サーバーが開くのは core にあるものだけ。
pub(crate) fn core_policy(policy: UaSecurityPolicy) -> SecurityPolicy {
    SecurityPolicy::from_uri(policy.to_uri()).unwrap_or(SecurityPolicy::None)
}

pub(crate) fn ua_policy(policy: SecurityPolicy) -> UaSecurityPolicy {
    UaSecurityPolicy::from_uri(policy.uri())
}

fn core_mode(mode: UaMessageSecurityMode) -> MessageSecurityMode {
    match mode {
        UaMessageSecurityMode::Sign => MessageSecurityMode::Sign,
        UaMessageSecurityMode::SignAndEncrypt => MessageSecurityMode::SignAndEncrypt,
        _ => MessageSecurityMode::None,
    }
}

pub(crate) fn ua_mode(mode: MessageSecurityMode) -> UaMessageSecurityMode {
    match mode {
        MessageSecurityMode::None => UaMessageSecurityMode::None,
        MessageSecurityMode::Sign => UaMessageSecurityMode::Sign,
        MessageSecurityMode::SignAndEncrypt => UaMessageSecurityMode::SignAndEncrypt,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_tokens_carry_any_name_and_id_without_mix_ups() {
        let long = "長い名前:".repeat(10_000);
        let texts = [
            "",
            "ANONYMOUS",
            "operator",
            ":",
            "2",
            "2:",
            "1:2",
            "12",
            "user:operator",
            "user-id:2:12operator",
            "2:12operator",
            "-id:2:12operator",
            "利用者\0\n",
            &long,
        ];
        let mut seen = std::collections::HashSet::new();
        for name in texts {
            for id in [None].into_iter().chain(texts.map(Some)) {
                let token = user_token(name, id);
                assert!(!token.is_anonymous());
                assert_eq!(
                    principal_of(&token),
                    Some(WritePrincipal::User {
                        name: name.to_owned(),
                        id: id.map(str::to_owned),
                    })
                );
                assert!(seen.insert(token.0), "別の利用者は別のトークンになる");
            }
        }
        assert_eq!(seen.len(), texts.len() * (texts.len() + 1));
    }

    #[test]
    fn only_known_tokens_have_a_principal() {
        let principal = |token: &str| principal_of(&UserToken(token.to_owned()));
        assert_eq!(
            principal(opcua::server::ANONYMOUS_USER_TOKEN_ID),
            Some(WritePrincipal::Anonymous)
        );
        for token in [
            "",
            "operator",
            "user",
            "user-id:",
            "user-id:2",
            "user-id::x",
            "user-id:x:12",
            "user-id:-1:12",
            "user-id:3:12",
            // 文字の途中で切れる長さ。
            "user-id:1:番",
        ] {
            assert_eq!(principal(token), None, "{token}");
        }
    }

    #[test]
    fn unknown_policies_and_missing_certificates_are_unprotected() {
        let pki = tempfile::tempdir().expect("一時ディレクトリ");
        banto_opcua_pki::regenerate_own_certificate(
            pki.path(),
            &banto_opcua_pki::ApplicationIdentity::new("test", "urn:banto:test"),
        )
        .expect("証明書を作る");
        let der = std::fs::read(pki.path().join(banto_opcua_pki::CERTIFICATE_PATH)).expect("DER");
        let certificate = X509::from_der(&der).expect("証明書");
        let secure = SecurityPolicy::Basic256Sha256.uri();
        let mode = UaMessageSecurityMode::SignAndEncrypt;

        let protected = connection_security(secure, mode, Some(&certificate));
        assert_eq!(protected.security_policy(), SecurityPolicy::Basic256Sha256);
        assert_eq!(
            protected.security_mode(),
            MessageSecurityMode::SignAndEncrypt
        );
        assert!(protected.client_certificate().is_some());
        for (uri, mode, certificate) in [
            (SecurityPolicy::None.uri(), mode, Some(&certificate)),
            (
                UaSecurityPolicy::Basic256.to_uri(),
                mode,
                Some(&certificate),
            ),
            ("", mode, Some(&certificate)),
            (secure, UaMessageSecurityMode::None, Some(&certificate)),
            (secure, UaMessageSecurityMode::Invalid, Some(&certificate)),
            (secure, mode, None),
        ] {
            assert_eq!(
                connection_security(uri, mode, certificate),
                ConnectionSecurity::UNPROTECTED,
                "{uri} {mode:?}"
            );
        }
    }

    #[test]
    fn policies_round_trip_through_async_opcua() {
        for policy in [SecurityPolicy::None]
            .into_iter()
            .chain(SecurityPolicy::SECURE)
        {
            assert_eq!(core_policy(ua_policy(policy)), policy);
        }
        for mode in [MessageSecurityMode::None]
            .into_iter()
            .chain(MessageSecurityMode::SECURE)
        {
            assert_eq!(core_mode(ua_mode(mode)), mode);
        }
    }

    #[test]
    fn log_keeps_the_newest_events() {
        let log = SecurityLog::new(2);
        let endpoint = ServerEndpoint::new_basic256sha256_sign_encrypt("/", &[]);
        for user_name in ["a", "b", "c"] {
            log.push(
                &endpoint,
                SecurityEventKind::UserAccepted {
                    user_name: user_name.to_owned(),
                },
            );
        }
        let names: Vec<_> = log
            .snapshot()
            .into_iter()
            .map(|event| match event.kind {
                SecurityEventKind::UserAccepted { user_name } => user_name,
                other => panic!("{other:?}"),
            })
            .collect();
        assert_eq!(names, ["b", "c"]);
        assert_eq!(
            log.snapshot()[0].security_policy,
            SecurityPolicy::Basic256Sha256
        );
    }
}
