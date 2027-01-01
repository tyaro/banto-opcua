//! OPC UA の Write を利用者の書き込みハンドラーへ渡す語彙（ADR-0004）。
//!
//! サーバーは検査を通った Write だけを [`WriteRequest`] にしてハンドラーへ渡し、
//! ハンドラーは成功か [`WriteRejection`] を返す。拒否の理由から StatusCode への
//! 写像は [`status_code_for_write_rejection`]。

use crate::{CertificateInfo, ConnectionSecurity, MappedValue, MessageSecurityMode, StatusCode};

/// 書いた主体。証明書の利用者トークンは受け付けないので、主体にも無い（ADR-0009）。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum WritePrincipal {
    /// Anonymous のユーザートークン。匿名を許すかどうかはハンドラーが決める。
    Anonymous,
    /// 利用者の照合を通った UserName のトークン。
    User {
        /// 照合に渡した利用者名。
        name: String,
        /// 照合の関数が付けた識別子（[`AcceptedUser::id`](crate::AcceptedUser::id)）。
        /// クライアントが送った値ではない。付けていなければ `None`。
        id: Option<String>,
    },
}

/// 書き込みの相手について、サーバーが**確かめた値**。自己申告の [`WriteClient`] とは違い、
/// 書いてよい相手かの判断に使える。
///
/// セッションは、作った後で、同じ証明書の別の接続へ移せる。SecurityPolicy と
/// MessageSecurityMode は変わりうるので、要求が届いた接続と、セッションを作ったときの
/// 接続を別々に持つ。判断には両方が要るので、[`Self::encrypted_client_certificate`] を使う。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct WriteSecurity {
    /// この Write の要求が届いた接続。
    pub request: ConnectionSecurity,
    /// セッションを作ったときの接続。暗号化や署名をする接続で作ったセッションは、作る要求の
    /// 証明書がその接続の証明書と同じことと、移す先の接続の証明書も同じことを、基盤の
    /// async-opcua の fork が確かめる。
    pub session: ConnectionSecurity,
}

impl WriteSecurity {
    pub const fn new(request: ConnectionSecurity, session: ConnectionSecurity) -> Self {
        Self { request, session }
    }

    /// 要求が届いた接続とセッションを作った接続が、どちらも SignAndEncrypt で、
    /// 同じ証明書（SHA-256 が同じ）のときだけ、その証明書を返す。それ以外は `None`。
    ///
    /// その証明書にいま書き込みを許しているかは、利用する側が確かめる。
    pub fn encrypted_client_certificate(&self) -> Option<&CertificateInfo> {
        let encrypted = |connection: &ConnectionSecurity| {
            connection.security_mode() == MessageSecurityMode::SignAndEncrypt
        };
        let certificate = self.request.client_certificate()?;
        let session = self.session.client_certificate()?;
        (encrypted(&self.request)
            && encrypted(&self.session)
            && certificate.sha256.is_some()
            && certificate.sha256 == session.sha256)
            .then_some(certificate)
    }
}

/// 接続元の情報。async-opcua のセッションから取れるものに限る。
///
/// 接続元の IP アドレスはセッションに伝わっていないので含まない。値は
/// クライアントの**自己申告**で、主体の確認には使えない。サーバーが確かめた値は
/// [`WriteSecurity`]。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct WriteClient {
    /// セッションを作ったエンドポイント URL。
    pub endpoint_url: String,
    /// サーバーが割り当てたセッション ID（NodeId の文字列表現）。
    pub session_id: String,
    /// クライアントが付けたセッション名。
    pub session_name: String,
    /// クライアントの ApplicationUri。
    pub application_uri: String,
    /// クライアントの ApplicationName。
    pub application_name: String,
}

impl WriteClient {
    pub fn new(
        endpoint_url: impl Into<String>,
        session_id: impl Into<String>,
        session_name: impl Into<String>,
        application_uri: impl Into<String>,
        application_name: impl Into<String>,
    ) -> Self {
        Self {
            endpoint_url: endpoint_url.into(),
            session_id: session_id.into(),
            session_name: session_name.into(),
            application_uri: application_uri.into(),
            application_name: application_name.into(),
        }
    }
}

/// サーバーの検査を通った 1 ノードぶんの書き込み。
///
/// 値の型はノードの DataType と一致し、Float / Double は有限値、String は
/// [`crate::MAX_STRING_BYTES`] 以下に限る（ADR-0007）。書き込みの
/// SourceTimestamp と ServerTimestamp は捨ててあり、ここには含まない。
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct WriteRequest {
    /// 対象タグの接続名。
    pub connection: String,
    /// 対象タグのグループ名。
    pub group: String,
    /// 対象タグのタグ名。
    pub tag: String,
    /// 書く値。
    pub value: MappedValue,
    /// 書いた主体。
    pub principal: WritePrincipal,
    /// 接続元の情報（クライアントの自己申告）。
    pub client: WriteClient,
    /// 接続の暗号化の種類と相手の証明書（サーバーが確かめた値）。
    pub security: WriteSecurity,
}

impl WriteRequest {
    pub fn new(
        connection: impl Into<String>,
        group: impl Into<String>,
        tag: impl Into<String>,
        value: MappedValue,
        principal: WritePrincipal,
        client: WriteClient,
        security: WriteSecurity,
    ) -> Self {
        Self {
            connection: connection.into(),
            group: group.into(),
            tag: tag.into(),
            value,
            principal,
            client,
            security,
        }
    }
}

/// ハンドラーが書き込みの成功を返せない理由。[`Self::OutcomeUnknown`] のほかは、
/// 機器へ書いていないか、失敗が確かなもの。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum WriteRejection {
    /// タグが無い。
    TagNotFound,
    /// 書けないタグ。
    NotWritable,
    /// 主体に権限が無い。
    AccessDenied,
    /// 値の型がタグに合わない。
    TypeMismatch,
    /// 値が範囲外（整数のタグへの小数を含む）。
    OutOfRange,
    /// 書き込みを受け付けていない（全体の停止、収集の停止、無効なタグ）。
    OutOfService,
    /// 回数制限を超えた。
    RateLimited,
    /// 機器との通信に失敗した。
    CommunicationError,
    /// 機器へ送った後、結果が分からない。クライアントへは `BadTimeout` を返す。
    ///
    /// **機器へ届いているかもしれない。クライアントは自動で送り直さないこと。**
    /// 送っていないことが確かなら、ほかの理由を返す。
    OutcomeUnknown,
    /// 内部エラー（監査の失敗を含む）。
    Internal,
}

/// 拒否の理由を Write の結果の StatusCode へ写す（ADR-0004 の表）。
///
/// 回数制限に `BadTooManyOperations` は使わない。Part 4 ではサービス全体の
/// 結果で、クライアントが要求を分けて再送してしまう。
pub const fn status_code_for_write_rejection(rejection: WriteRejection) -> StatusCode {
    match rejection {
        WriteRejection::TagNotFound => StatusCode::BAD_NODE_ID_UNKNOWN,
        WriteRejection::NotWritable => StatusCode::BAD_NOT_WRITABLE,
        WriteRejection::AccessDenied => StatusCode::BAD_USER_ACCESS_DENIED,
        WriteRejection::TypeMismatch => StatusCode::BAD_TYPE_MISMATCH,
        WriteRejection::OutOfRange => StatusCode::BAD_OUT_OF_RANGE,
        WriteRejection::OutOfService => StatusCode::BAD_OUT_OF_SERVICE,
        WriteRejection::RateLimited => StatusCode::BAD_REQUEST_NOT_ALLOWED,
        WriteRejection::CommunicationError => StatusCode::BAD_COMMUNICATION_ERROR,
        WriteRejection::OutcomeUnknown => StatusCode::BAD_TIMEOUT,
        WriteRejection::Internal => StatusCode::BAD_INTERNAL_ERROR,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CertificateSha256, SecurityPolicy};

    /// 2 つの接続の組を総当たりし、両方が SignAndEncrypt で証明書が同じときだけ返す。
    #[test]
    fn only_the_same_certificate_on_two_encrypted_connections_counts() {
        let certificate = |byte| {
            // 拇印と名前は同じにして、SHA-256 だけで見分けることを確かめる。
            CertificateInfo::new("AB", "CN=x", None, None)
                .with_sha256(CertificateSha256::new([byte; 32]))
        };
        let mut connections = vec![ConnectionSecurity::UNPROTECTED];
        for policy in SecurityPolicy::SECURE {
            for mode in MessageSecurityMode::SECURE {
                for byte in [1, 2] {
                    connections.push(ConnectionSecurity::new(
                        policy,
                        mode,
                        Some(certificate(byte)),
                    ));
                }
            }
        }
        let mut accepted = 0;
        for request in &connections {
            for session in &connections {
                let security = WriteSecurity::new(request.clone(), session.clone());
                let same = [1, 2].map(certificate).into_iter().find(|certificate| {
                    [request, session].iter().all(|connection| {
                        connection.security_mode() == MessageSecurityMode::SignAndEncrypt
                            && connection.client_certificate() == Some(certificate)
                    })
                });
                assert_eq!(
                    security.encrypted_client_certificate(),
                    same.as_ref(),
                    "{security:?}"
                );
                accepted += usize::from(same.is_some());
            }
        }
        // 3 つの SecurityPolicy の組 9 通り × 証明書 2 枚。
        assert_eq!(accepted, 18);
    }

    #[test]
    fn every_rejection_is_bad_and_distinct() {
        let all = [
            WriteRejection::TagNotFound,
            WriteRejection::NotWritable,
            WriteRejection::AccessDenied,
            WriteRejection::TypeMismatch,
            WriteRejection::OutOfRange,
            WriteRejection::OutOfService,
            WriteRejection::RateLimited,
            WriteRejection::CommunicationError,
            WriteRejection::OutcomeUnknown,
            WriteRejection::Internal,
        ];
        let codes: std::collections::HashSet<_> = all
            .iter()
            .map(|&rejection| status_code_for_write_rejection(rejection))
            .collect();
        assert_eq!(codes.len(), all.len());
        assert!(codes.iter().all(|code| code.is_bad()));
    }
}
