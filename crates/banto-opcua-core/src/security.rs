//! 通信の保護と利用者の認証の語彙（ADR-0009）。
//!
//! サーバーとクライアントの設定、エンドポイントの一覧、証明書の信頼の一覧、
//! 利用者名の照合で使う。プロトコル実装の型は持たない。

use std::{fmt, str::FromStr, time::SystemTime};

/// SecurityPolicy。署名と暗号化の算法の組。
///
/// 開けるのは Part 7 で廃止扱いでないものだけ。Basic128Rsa15 と Basic256 は扱わない。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum SecurityPolicy {
    /// 署名も暗号化もしない。
    None,
    /// `Basic256Sha256`。
    Basic256Sha256,
    /// `Aes128_Sha256_RsaOaep`。
    Aes128Sha256RsaOaep,
    /// `Aes256_Sha256_RsaPss`。
    Aes256Sha256RsaPss,
}

impl SecurityPolicy {
    /// サーバーが既定で開く、署名と暗号化をする SecurityPolicy。
    pub const SECURE: [Self; 3] = [
        Self::Basic256Sha256,
        Self::Aes128Sha256RsaOaep,
        Self::Aes256Sha256RsaPss,
    ];

    /// SecurityPolicy の URI（`http://opcfoundation.org/UA/SecurityPolicy#...`）。
    pub const fn uri(self) -> &'static str {
        match self {
            Self::None => "http://opcfoundation.org/UA/SecurityPolicy#None",
            Self::Basic256Sha256 => "http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256",
            Self::Aes128Sha256RsaOaep => {
                "http://opcfoundation.org/UA/SecurityPolicy#Aes128_Sha256_RsaOaep"
            }
            Self::Aes256Sha256RsaPss => {
                "http://opcfoundation.org/UA/SecurityPolicy#Aes256_Sha256_RsaPss"
            }
        }
    }

    /// URI から引く。扱わない SecurityPolicy（廃止扱いのものを含む）は `None` を返す。
    pub fn from_uri(uri: &str) -> Option<Self> {
        [
            Self::None,
            Self::Basic256Sha256,
            Self::Aes128Sha256RsaOaep,
            Self::Aes256Sha256RsaPss,
        ]
        .into_iter()
        .find(|policy| policy.uri() == uri)
    }
}

impl fmt::Display for SecurityPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let uri = self.uri();
        f.write_str(uri.rsplit_once('#').map_or(uri, |(_, name)| name))
    }
}

/// MessageSecurityMode。Part 4 の 3 つで閉じている。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum MessageSecurityMode {
    /// 保護しない。SecurityPolicy `None` とだけ組む。
    None,
    /// 署名する。
    Sign,
    /// 署名して暗号化する。
    SignAndEncrypt,
}

impl MessageSecurityMode {
    /// サーバーが既定で開く MessageSecurityMode。
    pub const SECURE: [Self; 2] = [Self::Sign, Self::SignAndEncrypt];
}

impl fmt::Display for MessageSecurityMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::None => "None",
            Self::Sign => "Sign",
            Self::SignAndEncrypt => "SignAndEncrypt",
        })
    }
}

/// 利用者のトークンの種類（UserTokenType）。Part 4 の 4 つで閉じている。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum UserTokenType {
    /// Anonymous。
    Anonymous,
    /// 利用者名とパスワード。
    UserName,
    /// X.509 証明書。本ライブラリは受け付けないが、相手の一覧には現れる。
    Certificate,
    /// 外部で発行されたトークン。本ライブラリは受け付けないが、相手の一覧には現れる。
    IssuedToken,
}

/// 秘密の文字列。`Debug` に中身を出さない。
#[derive(Clone, PartialEq, Eq)]
pub struct Password(String);

impl Password {
    pub fn new(password: impl Into<String>) -> Self {
        Self(password.into())
    }

    /// 中身。ログに出さないこと。
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Password {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Password(****)")
    }
}

impl From<&str> for Password {
    fn from(value: &str) -> Self {
        Self::new(value)
    }
}

impl From<String> for Password {
    fn from(value: String) -> Self {
        Self::new(value)
    }
}

/// サーバーが利用者の照合（[`UserNameLogin`] を受ける関数）へ渡す、1 回のログイン。
///
/// 利用者名は空でない。パスワードは暗号化されたチャネルで受けたものに限る
/// （SecurityPolicy `None` のエンドポイントでは UserName を受け付けない）。
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct UserNameLogin {
    /// 利用者名。
    pub user_name: String,
    /// パスワード。
    pub password: Password,
    /// セッションを開いたエンドポイントの SecurityPolicy。
    pub security_policy: SecurityPolicy,
    /// セッションを開いたエンドポイントの MessageSecurityMode。
    pub security_mode: MessageSecurityMode,
}

impl UserNameLogin {
    pub fn new(
        user_name: impl Into<String>,
        password: Password,
        security_policy: SecurityPolicy,
        security_mode: MessageSecurityMode,
    ) -> Self {
        Self {
            user_name: user_name.into(),
            password,
            security_policy,
            security_mode,
        }
    }
}

/// 利用者の照合が通した利用者。照合の関数が返す。
///
/// 付けた識別子は、その利用者の書き込みの主体
/// （[`WritePrincipal::User`](crate::WritePrincipal::User)）にそのまま載る。
/// 識別子が要らなければ [`AcceptedUser::new`] だけでよい。
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub struct AcceptedUser {
    /// 利用する側で利用者を指す識別子（API キーの番号など）。どんな文字列でもよい。
    pub id: Option<String>,
}

impl AcceptedUser {
    /// 識別子を付けずに通す。
    pub const fn new() -> Self {
        Self { id: None }
    }

    /// 識別子を付ける。
    pub fn with_id(mut self, id: impl Into<String>) -> Self {
        self.id = Some(id.into());
        self
    }
}

/// 利用者の照合が断った理由。クライアントへは区別せずに
/// `BadUserAccessDenied` を返し、理由はサーバーの記録（セキュリティの出来事）にだけ残す。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum UserRejection {
    /// 利用者名が登録されていない。
    UnknownUser,
    /// パスワードが違う。
    WrongPassword,
    /// 利用者は居るが、この接続を許していない（無効化、権限なしなど）。
    NotPermitted,
    /// 照合が時間内に終わらなかった。サーバーが付ける。
    TimedOut,
    /// 照合そのものが失敗した（設定の読み込みの失敗など）。
    Internal(String),
}

impl fmt::Display for UserRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownUser => f.write_str("利用者名が登録されていません"),
            Self::WrongPassword => f.write_str("パスワードが違います"),
            Self::NotPermitted => f.write_str("この利用者には接続を許していません"),
            Self::TimedOut => f.write_str("利用者の照合が時間切れになりました"),
            Self::Internal(reason) => write!(f, "利用者の照合に失敗しました: {reason}"),
        }
    }
}

/// 証明書の DER 全体の SHA-256。接続の相手を 1 枚に固定するのに使う（ADR-0009）。
///
/// 証明書の列（チェーン）では先頭の 1 枚のもの。文字列にすると大文字の 16 進 64 桁に
/// なり、[`FromStr`] で戻せる。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CertificateSha256([u8; 32]);

impl CertificateSha256 {
    pub const fn new(digest: [u8; 32]) -> Self {
        Self(digest)
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Display for CertificateSha256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|byte| write!(f, "{byte:02X}"))
    }
}

/// [`CertificateSha256`] の解析の失敗。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CertificateSha256Error {
    /// 16 進の数字と区切り（`:`、空白）のほかの文字がある。
    InvalidCharacter,
    /// 区切りを除いて 64 桁でない。
    InvalidLength,
}

impl fmt::Display for CertificateSha256Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidCharacter => "証明書の SHA-256 は 16 進の数字で指定してください",
            Self::InvalidLength => "証明書の SHA-256 は 16 進 64 桁で指定してください",
        })
    }
}

impl std::error::Error for CertificateSha256Error {}

impl FromStr for CertificateSha256 {
    type Err = CertificateSha256Error;

    /// 16 進 64 桁を解析する。大文字・小文字は問わず、`:` と空白は区切りとして無視する
    /// （機器の画面や道具の表示をそのまま貼れるように）。
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let digits = text
            .chars()
            .filter(|c| *c != ':' && !c.is_whitespace())
            .map(|c| c.to_digit(16).and_then(|digit| u8::try_from(digit).ok()))
            .collect::<Option<Vec<u8>>>()
            .ok_or(CertificateSha256Error::InvalidCharacter)?;
        let mut digest = [0; 32];
        if digits.len() != 2 * digest.len() {
            return Err(CertificateSha256Error::InvalidLength);
        }
        for (byte, pair) in digest.iter_mut().zip(digits.as_chunks::<2>().0) {
            *byte = (pair[0] << 4) | pair[1];
        }
        Ok(Self(digest))
    }
}

/// 証明書の、利用する側が画面に出すための要約。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct CertificateInfo {
    /// DER の SHA-1 を大文字の 16 進で並べた拇印。信頼の一覧で証明書を指すのに使う。
    pub thumbprint: String,
    /// DER の SHA-256。画面で見比べ、接続の相手を固定する値として保存するのに使う。
    /// banto-opcua が証明書から作った要約には必ずある。
    pub sha256: Option<CertificateSha256>,
    /// Subject の識別名。
    pub subject: String,
    /// 有効期間の始まり。読めなければ `None`。
    pub not_before: Option<SystemTime>,
    /// 有効期間の終わり。読めなければ `None`。
    pub not_after: Option<SystemTime>,
}

impl CertificateInfo {
    pub fn new(
        thumbprint: impl Into<String>,
        subject: impl Into<String>,
        not_before: Option<SystemTime>,
        not_after: Option<SystemTime>,
    ) -> Self {
        Self {
            thumbprint: thumbprint.into(),
            sha256: None,
            subject: subject.into(),
            not_before,
            not_after,
        }
    }

    /// DER の SHA-256 を載せる。
    pub fn with_sha256(mut self, sha256: CertificateSha256) -> Self {
        self.sha256 = Some(sha256);
        self
    }

    /// `now` が有効期間に入っているか。期間を読めない証明書は有効としない。
    pub fn is_valid_at(&self, now: SystemTime) -> bool {
        matches!(
            (self.not_before, self.not_after),
            (Some(start), Some(end)) if start <= now && now <= end
        )
    }
}

/// 1 本の接続（SecureChannel）の暗号化の種類と、相手が秘密鍵を持つと示した証明書。
///
/// 「守られている」と見える値は、3 つがそろった組だけにする。SecurityPolicy か
/// MessageSecurityMode が `None`、証明書が無い、または証明書に SHA-256 が無いときは、
/// どれも平文の接続（[`ConnectionSecurity::UNPROTECTED`]）と同じ値になる。
///
/// 証明書があっても、いま信頼の一覧にあるとは限らない。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ConnectionSecurity(Option<Protected>);

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Protected {
    policy: SecurityPolicy,
    mode: MessageSecurityMode,
    certificate: CertificateInfo,
}

impl ConnectionSecurity {
    /// 平文の接続。種類が分からない接続もこれにする。
    pub const UNPROTECTED: Self = Self(None);

    /// 組を作る。欠けたものがあれば [`Self::UNPROTECTED`] になる。
    pub fn new(
        policy: SecurityPolicy,
        mode: MessageSecurityMode,
        client_certificate: Option<CertificateInfo>,
    ) -> Self {
        Self(
            client_certificate
                .filter(|certificate| {
                    policy != SecurityPolicy::None
                        && mode != MessageSecurityMode::None
                        && certificate.sha256.is_some()
                })
                .map(|certificate| Protected {
                    policy,
                    mode,
                    certificate,
                }),
        )
    }

    /// SecurityPolicy。
    pub fn security_policy(&self) -> SecurityPolicy {
        self.0
            .as_ref()
            .map_or(SecurityPolicy::None, |protected| protected.policy)
    }

    /// MessageSecurityMode。
    pub fn security_mode(&self) -> MessageSecurityMode {
        self.0
            .as_ref()
            .map_or(MessageSecurityMode::None, |protected| protected.mode)
    }

    /// クライアントの証明書。平文なら `None`。あれば `sha256` を必ず含む。
    pub fn client_certificate(&self) -> Option<&CertificateInfo> {
        self.0.as_ref().map(|protected| &protected.certificate)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn policy_uris_round_trip_and_reject_deprecated_policies() {
        for policy in [SecurityPolicy::None]
            .into_iter()
            .chain(SecurityPolicy::SECURE)
        {
            assert_eq!(SecurityPolicy::from_uri(policy.uri()), Some(policy));
        }
        assert_eq!(
            SecurityPolicy::from_uri("http://opcfoundation.org/UA/SecurityPolicy#Basic128Rsa15"),
            None
        );
        assert_eq!(
            SecurityPolicy::Aes128Sha256RsaOaep.to_string(),
            "Aes128_Sha256_RsaOaep"
        );
    }

    #[test]
    fn password_is_not_printed() {
        let login = UserNameLogin::new(
            "operator",
            Password::new("secret"),
            SecurityPolicy::Basic256Sha256,
            MessageSecurityMode::SignAndEncrypt,
        );
        assert!(!format!("{login:?}").contains("secret"));
        assert_eq!(login.password.expose(), "secret");
    }

    #[test]
    fn certificate_sha256_accepts_common_notations_only() {
        let digest = CertificateSha256::new(std::array::from_fn(|i| (i * 8 + 3) as u8));
        let plain = digest.to_string();
        assert_eq!(plain.len(), 64);
        assert!(plain.starts_with("030B13"));
        let pairs: Vec<_> = (0..32).map(|i| &plain[2 * i..2 * i + 2]).collect();
        for text in [
            plain.clone(),
            plain.to_ascii_lowercase(),
            pairs.join(":"),
            format!(" {}\n", pairs.join(" ")),
        ] {
            assert_eq!(text.parse(), Ok(digest), "{text}");
        }
        for (text, error) in [
            (String::new(), CertificateSha256Error::InvalidLength),
            (plain[1..].to_owned(), CertificateSha256Error::InvalidLength),
            (
                plain[..40].to_owned(),
                CertificateSha256Error::InvalidLength,
            ),
            (format!("{plain}00"), CertificateSha256Error::InvalidLength),
            (
                format!("{}G", &plain[1..]),
                CertificateSha256Error::InvalidCharacter,
            ),
            (pairs.join("-"), CertificateSha256Error::InvalidCharacter),
        ] {
            assert_eq!(text.parse::<CertificateSha256>(), Err(error), "{text}");
        }
    }

    #[test]
    fn incomplete_connection_security_is_unprotected() {
        let bare = CertificateInfo::new("AB", "CN=x", None, None);
        let full = bare.clone().with_sha256(CertificateSha256::new([1; 32]));
        for policy in [SecurityPolicy::None]
            .into_iter()
            .chain(SecurityPolicy::SECURE)
        {
            for mode in [MessageSecurityMode::None]
                .into_iter()
                .chain(MessageSecurityMode::SECURE)
            {
                for certificate in [None, Some(bare.clone()), Some(full.clone())] {
                    let complete = policy != SecurityPolicy::None
                        && mode != MessageSecurityMode::None
                        && certificate.as_ref() == Some(&full);
                    let security = ConnectionSecurity::new(policy, mode, certificate);
                    if complete {
                        assert_eq!(security.security_policy(), policy);
                        assert_eq!(security.security_mode(), mode);
                        assert_eq!(security.client_certificate(), Some(&full));
                    } else {
                        assert_eq!(security, ConnectionSecurity::UNPROTECTED);
                    }
                }
            }
        }
        let plain = ConnectionSecurity::UNPROTECTED;
        assert_eq!(plain.security_policy(), SecurityPolicy::None);
        assert_eq!(plain.security_mode(), MessageSecurityMode::None);
        assert_eq!(plain.client_certificate(), None);
    }

    #[test]
    fn certificate_validity_needs_both_bounds() {
        let start = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000);
        let end = start + Duration::from_secs(1_000);
        let info = CertificateInfo::new("AB", "CN=x", Some(start), Some(end));
        assert!(info.is_valid_at(start + Duration::from_secs(1)));
        assert!(!info.is_valid_at(end + Duration::from_secs(1)));
        assert!(!info.is_valid_at(start - Duration::from_secs(1)));
        let unknown = CertificateInfo::new("AB", "CN=x", None, Some(end));
        assert!(!unknown.is_valid_at(start));
    }
}
