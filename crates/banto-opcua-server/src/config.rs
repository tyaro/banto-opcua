//! サーバーの待受設定、通信の保護と利用者の認証（ADR-0009）、書き込みの上限。

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    num::NonZeroUsize,
    path::PathBuf,
};

use banto_opcua_core::{MessageSecurityMode, SecurityPolicy};
use banto_opcua_pki::ApplicationIdentity;

/// OPC UA サーバーの待受設定。
///
/// 外部クレートでは [`Default`] と `with_*` メソッドで生成する。
/// 新しい設定項目が増えても構造体リテラルを更新せずに済む。
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ServerConfig {
    /// 待受アドレス。既定は `127.0.0.1`。
    ///
    /// `0.0.0.0` や `::` で待受するときは [`Self::advertised_host`] が必須。
    pub bind: IpAddr,
    /// 待受ポート。`0` は OS が選ぶ空きポート（テスト用）。既定は 4840。
    pub port: u16,
    /// エンドポイントのパス。先頭の `/` が無ければ URL 生成時に補う。空は `/`。
    pub endpoint_path: String,
    /// ApplicationName。
    pub application_name: String,
    /// ApplicationUri。自分の証明書の SubjectAltName の URI にも載せる。変えると
    /// 証明書を作り直す（ADR-0009）。
    pub application_uri: String,
    /// ProductUri。
    pub product_uri: String,
    /// Phase 1 の固定タグを登録する名前空間 URI。空文字と標準・アプリケーション
    /// 名前空間との重複は起動時に拒否する。async-opcua 0.19 が自動登録するのは
    /// 標準 URI と ApplicationUri の 2 つで、固定タグはそれらと別の URI を使う。
    pub namespace_uri: String,
    /// Phase 1 のサンプルタグを登録する。ハブの実タグを公開するときは無効にする。
    pub sample_tags: bool,
    /// エンドポイント URL と discovery URL に載せるホスト。
    ///
    /// 未設定なら bind した具体的なアドレスを載せる。未指定アドレス
    /// （`0.0.0.0` / `::`）で待受するときは必須。IPv6 は括弧なしでもよい。
    /// DNS 名の末尾のドットは URL に載せるときに除く。
    pub advertised_host: Option<String>,
    /// サーバーの自己署名の鍵と証明書、クライアントの証明書の信頼の一覧を置くディレクトリ
    /// （ADR-0003、ADR-0009）。中の配置は [`banto_opcua_pki`] を見る。
    ///
    /// 未設定なら起動ごとに一時ディレクトリへ作り、停止で消す。そのときは信頼の一覧も
    /// 起動ごとに空から始まるので、試験のほかは設定する。設定すると、鍵と証明書が
    /// 無いか、ApplicationUri・公開ホストが載っていないときだけ作り、以降の起動では
    /// 再利用する。有効期間の外でも作り直さず、警告を出して起動する（管理者の操作で
    /// [`crate::regenerate_own_certificate`]）。ディレクトリが無ければ作る。片方だけ残っていたら消して
    /// 組で作り直す。存在を確かめられない（権限エラーなど）ときは何も消さず、
    /// 起動を止める。書き込めないなどで組を作れなかったときも起動を止める。
    ///
    /// Unix では鍵の生成前に秘密鍵のディレクトリを所有者だけのものにし、
    /// 生成後に秘密鍵も所有者だけが読めるようにする。Windows の ACL は
    /// 呼び出し側のデータディレクトリに従う。同時に起動する複数のサーバーで
    /// 同じディレクトリを共有しない（初回の生成が競合する）。
    pub pki_dir: Option<PathBuf>,
    /// 1 回の Read で受け付けるノード数の上限。既定は 10000（async-opcua の既定）。
    ///
    /// 超えた要求は、サービス全体の結果 `BadTooManyOperations` で拒否する。
    /// `ServerCapabilities/OperationLimits/MaxNodesPerRead` で広告する。
    pub max_nodes_per_read: NonZeroUsize,
    /// 1 回の Write で受け付けるノード数の上限。既定は 10。
    ///
    /// 超えた要求は、サービス全体の結果 `BadTooManyOperations` で拒否する。
    /// ノードは 1 件ずつ機器の応答を待つので、大きくすると 1 要求で長く
    /// 占有できる（ADR-0004）。書き込みハンドラーが無いときも同じ上限を使う。
    pub max_nodes_per_write: NonZeroUsize,
    /// サーバー全体で同時に走る書き込みハンドラーの数の上限。既定は 8。
    ///
    /// 上限に達しているノードは、ハンドラーを呼ばずに `BadResourceUnavailable`
    /// にする。待ち行列にはしない（ADR-0004）。
    pub max_concurrent_writes: NonZeroUsize,
    /// 書き込み不可のタグへの Write も、書き込みハンドラーへ渡す。既定は渡さず、
    /// `BadNotWritable` で断る。
    ///
    /// 渡すと、AccessLevel と UserAccessLevel は表示だけになり、**書けるかどうかは
    /// ハンドラーが毎回決める**。書けないタグを断る処理がハンドラーに無いまま有効に
    /// しないこと。断ったことも記録したい利用者のためのもの（ADR-0004）。
    ///
    /// サンプルタグ、Value 以外の属性、変数でないノードは、有効にしても渡さずに断る。
    /// 型・範囲・IndexRange・StatusCode の検査と同時実行数の上限も変わらない。
    pub forward_non_writable_writes: bool,
    /// 1 セッションに作れる購読の数の上限。既定は 10（async-opcua の既定）。
    ///
    /// 超えた CreateSubscription は `BadTooManySubscriptions` で拒否する。購読を 1 つしか
    /// 許さない機器を模して、クライアントの試験に使う。
    pub max_subscriptions_per_session: NonZeroUsize,
    /// 開く SecurityPolicy（`None` 以外）。既定は [`SecurityPolicy::SECURE`] の 3 つ。
    ///
    /// [`Self::security_modes`] の各モードと組んでエンドポイントにする。`None` は
    /// ここではなく [`Self::none_endpoint`] で開く。空にすると暗号化したエンドポイントを
    /// 開かない（`none_endpoint` も無ければ起動はエラー）。
    pub security_policies: Vec<SecurityPolicy>,
    /// 開く MessageSecurityMode（`None` 以外）。既定は Sign と SignAndEncrypt。
    pub security_modes: Vec<MessageSecurityMode>,
    /// SecurityPolicy `None` / MessageSecurityMode `None` のエンドポイントも開く。既定は開かない。
    ///
    /// 平文になるので、試験と診断のためのもの。このエンドポイントでは Anonymous だけを
    /// 受け付け、UserName は受け付けない（パスワードが平文になる）。Anonymous を
    /// 許していないのに開こうとすると、起動はエラーになる。
    pub none_endpoint: bool,
    /// Anonymous のセッションを受け付ける。既定は受け付ける。
    ///
    /// 受け付けないなら、利用者の照合（[`crate::ServerHandlers::user_authenticator`]）を
    /// 渡す。どちらも無いと誰も接続できないので、起動はエラーになる。
    pub allow_anonymous: bool,
    /// 知らないクライアントの証明書も信頼の一覧へ入れて受け付ける。試験用で、既定は入れない。
    ///
    /// 有効にすると、証明書を持つ誰でも暗号化したエンドポイントへ接続できる。
    /// 起動時に警告ログを出す。本番の信頼の一覧を書き換えないよう、[`Self::pki_dir`] と
    /// 一緒には使えない（起動はエラー）。一覧は起動ごとの一時ディレクトリに置く。
    pub trust_all_client_certificates: bool,
}

const DEFAULT_MAX_NODES_PER_READ: NonZeroUsize = NonZeroUsize::new(10_000).unwrap();
const DEFAULT_MAX_NODES_PER_WRITE: NonZeroUsize = NonZeroUsize::new(10).unwrap();
const DEFAULT_MAX_CONCURRENT_WRITES: NonZeroUsize = NonZeroUsize::new(8).unwrap();
const DEFAULT_MAX_SUBSCRIPTIONS_PER_SESSION: NonZeroUsize = NonZeroUsize::new(10).unwrap();

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            bind: IpAddr::V4(Ipv4Addr::LOCALHOST),
            port: 4840,
            endpoint_path: "/".to_owned(),
            application_name: "banto-opcua".to_owned(),
            application_uri: "urn:banto:opcua:server".to_owned(),
            product_uri: "urn:banto:opcua".to_owned(),
            namespace_uri: "urn:banto:opcua:tags".to_owned(),
            sample_tags: true,
            advertised_host: None,
            pki_dir: None,
            max_nodes_per_read: DEFAULT_MAX_NODES_PER_READ,
            max_nodes_per_write: DEFAULT_MAX_NODES_PER_WRITE,
            max_concurrent_writes: DEFAULT_MAX_CONCURRENT_WRITES,
            forward_non_writable_writes: false,
            max_subscriptions_per_session: DEFAULT_MAX_SUBSCRIPTIONS_PER_SESSION,
            security_policies: SecurityPolicy::SECURE.to_vec(),
            security_modes: MessageSecurityMode::SECURE.to_vec(),
            none_endpoint: false,
            allow_anonymous: true,
            trust_all_client_certificates: false,
        }
    }
}

impl ServerConfig {
    /// 待受 IP アドレスを設定する。
    pub fn with_bind(mut self, bind: IpAddr) -> Self {
        self.bind = bind;
        self
    }

    /// 待受ポートを設定する。
    pub fn with_port(mut self, port: u16) -> Self {
        self.port = port;
        self
    }

    /// エンドポイントのパスを設定する。
    pub fn with_endpoint_path(mut self, path: impl Into<String>) -> Self {
        self.endpoint_path = path.into();
        self
    }

    /// ApplicationName を設定する。
    pub fn with_application_name(mut self, name: impl Into<String>) -> Self {
        self.application_name = name.into();
        self
    }

    /// ApplicationUri を設定する。
    pub fn with_application_uri(mut self, uri: impl Into<String>) -> Self {
        self.application_uri = uri.into();
        self
    }

    /// ProductUri を設定する。
    pub fn with_product_uri(mut self, uri: impl Into<String>) -> Self {
        self.product_uri = uri.into();
        self
    }

    /// タグの名前空間 URI を設定する。
    pub fn with_namespace_uri(mut self, uri: impl Into<String>) -> Self {
        self.namespace_uri = uri.into();
        self
    }

    /// Phase 1 のサンプルタグを登録するか選ぶ。
    pub fn with_sample_tags(mut self, enabled: bool) -> Self {
        self.sample_tags = enabled;
        self
    }

    /// エンドポイント URL と discovery URL の公開ホストを設定する。
    /// 形式は [`crate::OpcUaServer::start`] で検証する。
    pub fn with_advertised_host(mut self, host: impl Into<String>) -> Self {
        self.advertised_host = Some(host.into());
        self
    }

    /// 自己署名の鍵と証明書を再利用するディレクトリを設定する。
    pub fn with_pki_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.pki_dir = Some(dir.into());
        self
    }

    /// 1 回の Read で受け付けるノード数の上限を設定する。
    pub fn with_max_nodes_per_read(mut self, max: NonZeroUsize) -> Self {
        self.max_nodes_per_read = max;
        self
    }

    /// 1 回の Write で受け付けるノード数の上限を設定する。
    pub fn with_max_nodes_per_write(mut self, max: NonZeroUsize) -> Self {
        self.max_nodes_per_write = max;
        self
    }

    /// 1 セッションに作れる購読の数の上限を設定する。
    pub fn with_max_subscriptions_per_session(mut self, max: NonZeroUsize) -> Self {
        self.max_subscriptions_per_session = max;
        self
    }

    /// 同時に走る書き込みハンドラーの数の上限を設定する。
    pub fn with_max_concurrent_writes(mut self, max: NonZeroUsize) -> Self {
        self.max_concurrent_writes = max;
        self
    }

    /// 書き込み不可のタグへの Write もハンドラーへ渡すか選ぶ
    /// （[`Self::forward_non_writable_writes`]）。
    pub fn with_forward_non_writable_writes(mut self, enabled: bool) -> Self {
        self.forward_non_writable_writes = enabled;
        self
    }

    /// 開く SecurityPolicy を設定する。重複は 1 つにする。
    pub fn with_security_policies(
        mut self,
        policies: impl IntoIterator<Item = SecurityPolicy>,
    ) -> Self {
        self.security_policies = dedup(policies);
        self
    }

    /// 開く MessageSecurityMode を設定する。重複は 1 つにする。
    pub fn with_security_modes(
        mut self,
        modes: impl IntoIterator<Item = MessageSecurityMode>,
    ) -> Self {
        self.security_modes = dedup(modes);
        self
    }

    /// SecurityPolicy `None` のエンドポイントも開くか選ぶ。
    pub fn with_none_endpoint(mut self, enabled: bool) -> Self {
        self.none_endpoint = enabled;
        self
    }

    /// Anonymous のセッションを受け付けるか選ぶ。
    pub fn with_anonymous(mut self, allowed: bool) -> Self {
        self.allow_anonymous = allowed;
        self
    }

    /// 知らないクライアントの証明書も信頼するか選ぶ（試験用）。
    pub fn with_trust_all_client_certificates(mut self, enabled: bool) -> Self {
        self.trust_all_client_certificates = enabled;
        self
    }

    /// 開くエンドポイントの (SecurityPolicy, MessageSecurityMode) の組。`None` が先頭。
    ///
    /// 組み合わせが成り立たない（`None` を `security_policies` や `security_modes` に
    /// 入れた、エンドポイントが 1 つも無い、`None` のエンドポイントで Anonymous を
    /// 許していない）ときは理由を返す。
    pub(crate) fn endpoint_security(
        &self,
    ) -> Result<Vec<(SecurityPolicy, MessageSecurityMode)>, String> {
        if self.security_policies.contains(&SecurityPolicy::None) {
            return Err(
                "security_policies に None は入れられません。with_none_endpoint を使ってください"
                    .to_owned(),
            );
        }
        if self.security_modes.contains(&MessageSecurityMode::None) {
            return Err(
                "security_modes に None は入れられません。with_none_endpoint を使ってください"
                    .to_owned(),
            );
        }
        if self.trust_all_client_certificates && self.pki_dir.is_some() {
            return Err(
                "trust_all_client_certificates は試験用です。pki_dir の信頼の一覧を書き換えないよう、pki_dir と一緒には使えません"
                    .to_owned(),
            );
        }
        if self.none_endpoint && !self.allow_anonymous {
            return Err(
                "None のエンドポイントは Anonymous だけを受け付けます。Anonymous を許さないなら開けません"
                    .to_owned(),
            );
        }
        let mut endpoints = Vec::new();
        if self.none_endpoint {
            endpoints.push((SecurityPolicy::None, MessageSecurityMode::None));
        }
        for &policy in &self.security_policies {
            for &mode in &self.security_modes {
                endpoints.push((policy, mode));
            }
        }
        if endpoints.is_empty() {
            return Err("開くエンドポイントがありません".to_owned());
        }
        Ok(endpoints)
    }

    /// 空や空白だけの `advertised_host` は未設定として扱う。
    pub(crate) fn explicit_advertised_host(&self) -> Option<&str> {
        self.advertised_host
            .as_deref()
            .map(str::trim)
            .filter(|host| !host.is_empty())
    }

    /// エンドポイント URL に載せるホスト。IPv6 は括弧付き。
    pub(crate) fn endpoint_host(&self, bound: SocketAddr) -> String {
        let raw = self
            .explicit_advertised_host()
            .map(str::to_owned)
            .unwrap_or_else(|| bound.ip().to_string());
        format_endpoint_host(&raw)
    }

    /// 自分の証明書に載せる名乗り。ApplicationName・ApplicationUri と、公開するホスト、
    /// 待受のアドレス。管理者の操作で [`crate::regenerate_own_certificate`] に渡す。
    pub fn application_identity(&self) -> ApplicationIdentity {
        let host = self.endpoint_host(SocketAddr::new(self.bind, self.port));
        let identity = ApplicationIdentity::new(&self.application_name, &self.application_uri)
            .with_host(&host);
        if self.bind.is_unspecified() {
            identity
        } else {
            identity.with_host(&self.bind.to_string())
        }
    }

    /// 実際に bind したポートと、公開するホストから URL を作る。
    ///
    /// `advertised_host` があればそれを使う。無ければ `bound` の IP を使う。
    pub fn endpoint_url(&self, bound: SocketAddr) -> String {
        format!(
            "opc.tcp://{}:{}{}",
            self.endpoint_host(bound),
            bound.port(),
            normalize_endpoint_path(&self.endpoint_path)
        )
    }
}

fn dedup<T: PartialEq>(items: impl IntoIterator<Item = T>) -> Vec<T> {
    let mut unique = Vec::new();
    for item in items {
        if !unique.contains(&item) {
            unique.push(item);
        }
    }
    unique
}

/// `advertised_host` が単体のホスト名または IP アドレスか。
/// URL、ポート、パス、空白、IPv6 の不完全な括弧を含めない。
pub(crate) fn valid_advertised_host(host: &str) -> bool {
    if host.is_empty() || host != host.trim() {
        return false;
    }
    if let Some(bare) = host.strip_prefix('[') {
        return bare
            .strip_suffix(']')
            .is_some_and(|ip| ip.parse::<std::net::Ipv6Addr>().is_ok());
    }
    if host.parse::<IpAddr>().is_ok() {
        return true;
    }
    let dns_name = host.strip_suffix('.').unwrap_or(host);
    if dns_name.len() > 253 || !dns_name.is_ascii() {
        return false;
    }
    dns_name.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphanumeric)
            && label
                .as_bytes()
                .last()
                .is_some_and(u8::is_ascii_alphanumeric)
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    })
}

/// ホスト文字列をエンドポイント URL 用に整える。IPv6 は `[..]` で囲む。
pub(crate) fn format_endpoint_host(host: &str) -> String {
    let host = host.trim();
    let bare = host
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(host);
    if bare.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{bare}]")
    } else {
        host.strip_suffix('.').unwrap_or(host).to_owned()
    }
}

/// エンドポイントパスを `/` 始まりにそろえる。空は `/`。
pub(crate) fn normalize_endpoint_path(endpoint_path: &str) -> String {
    if endpoint_path.is_empty() || endpoint_path == "/" {
        "/".to_owned()
    } else if let Some(stripped) = endpoint_path.strip_prefix('/') {
        format!("/{stripped}")
    } else {
        format!("/{endpoint_path}")
    }
}

/// ホストが未指定アドレス（`0.0.0.0` / `::`）か。括弧付き IPv6 も見る。
pub(crate) fn host_is_unspecified(host: &str) -> bool {
    ip_from_host(host).is_some_and(|ip| ip.is_unspecified())
}

/// ホストがループバックか。`localhost` もループバックとして扱う。
pub(crate) fn host_is_loopback(host: &str) -> bool {
    if ip_from_host(host).is_some_and(|ip| ip.is_loopback()) {
        return true;
    }
    let bare = host.trim();
    let bare = bare
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(bare);
    bare.strip_suffix('.')
        .unwrap_or(bare)
        .eq_ignore_ascii_case("localhost")
}

fn ip_from_host(host: &str) -> Option<IpAddr> {
    let host = host.trim();
    let bare = host
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(host);
    bare.strip_suffix('.').unwrap_or(bare).parse().ok()
}

#[cfg(test)]
mod tests {
    use std::net::Ipv6Addr;

    use super::*;

    #[test]
    fn default_bind_is_loopback_only() {
        let config = ServerConfig::default();
        assert_eq!(config.bind, IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_eq!(config.port, 4840);
        assert_eq!(config.endpoint_path, "/");
        assert_eq!(config.advertised_host, None);
        assert_eq!(config.pki_dir, None);
    }

    #[test]
    fn default_endpoints_are_encrypted_only() {
        let endpoints = ServerConfig::default()
            .endpoint_security()
            .expect("既定は成り立つ");
        assert_eq!(endpoints.len(), 6);
        assert!(
            endpoints
                .iter()
                .all(|&(policy, mode)| policy != SecurityPolicy::None
                    && mode != MessageSecurityMode::None)
        );
        let with_none = ServerConfig::default()
            .with_none_endpoint(true)
            .with_security_policies([
                SecurityPolicy::Basic256Sha256,
                SecurityPolicy::Basic256Sha256,
            ])
            .with_security_modes([MessageSecurityMode::SignAndEncrypt])
            .endpoint_security()
            .expect("None と 1 つ");
        assert_eq!(
            with_none,
            [
                (SecurityPolicy::None, MessageSecurityMode::None),
                (
                    SecurityPolicy::Basic256Sha256,
                    MessageSecurityMode::SignAndEncrypt
                ),
            ]
        );
    }

    #[test]
    fn inconsistent_security_is_rejected() {
        for config in [
            ServerConfig::default().with_security_policies([SecurityPolicy::None]),
            ServerConfig::default().with_security_modes([MessageSecurityMode::None]),
            ServerConfig::default()
                .with_none_endpoint(true)
                .with_anonymous(false),
            ServerConfig::default().with_security_policies([]),
            ServerConfig::default()
                .with_trust_all_client_certificates(true)
                .with_pki_dir("pki"),
        ] {
            assert!(config.endpoint_security().is_err(), "{config:?}");
        }
    }

    #[test]
    fn endpoint_url_uses_the_bound_port() {
        let bound = SocketAddr::from((Ipv4Addr::LOCALHOST, 4840));
        let config = ServerConfig::default();
        assert_eq!(config.endpoint_url(bound), "opc.tcp://127.0.0.1:4840/");
        let ephemeral = SocketAddr::from((Ipv4Addr::LOCALHOST, 49152));
        assert_eq!(
            ServerConfig {
                endpoint_path: "banto".to_owned(),
                ..config
            }
            .endpoint_url(ephemeral),
            "opc.tcp://127.0.0.1:49152/banto"
        );
    }

    #[test]
    fn endpoint_path_is_normalized_in_one_place() {
        let bound = SocketAddr::from((Ipv4Addr::LOCALHOST, 4840));
        let mut config = ServerConfig::default().with_endpoint_path("banto");
        let plain = config.endpoint_url(bound);
        config.endpoint_path = "/banto".to_owned();
        assert_eq!(plain, config.endpoint_url(bound));
        config.endpoint_path = "".to_owned();
        let empty = config.endpoint_url(bound);
        config.endpoint_path = "/".to_owned();
        assert_eq!(empty, config.endpoint_url(bound));
    }

    #[test]
    fn ipv6_endpoint_url_is_bracketed() {
        let bound = SocketAddr::from((Ipv6Addr::LOCALHOST, 4840));
        assert_eq!(
            ServerConfig::default().endpoint_url(bound),
            "opc.tcp://[::1]:4840/"
        );
    }

    #[test]
    fn advertised_host_overrides_the_bound_ip_and_brackets_ipv6() {
        let bound = SocketAddr::from((Ipv4Addr::UNSPECIFIED, 4840));
        let config = ServerConfig {
            advertised_host: Some("::1".to_owned()),
            ..ServerConfig::default()
        };
        assert_eq!(config.endpoint_url(bound), "opc.tcp://[::1]:4840/");
        assert_eq!(config.endpoint_host(bound), "[::1]");

        let bracketed = ServerConfig {
            advertised_host: Some("[2001:db8::1]".to_owned()),
            endpoint_path: "banto".to_owned(),
            ..ServerConfig::default()
        };
        assert_eq!(
            bracketed.endpoint_url(bound),
            "opc.tcp://[2001:db8::1]:4840/banto"
        );
        assert_eq!(format_endpoint_host("[::1]"), "[::1]");
        assert_eq!(format_endpoint_host("localhost"), "localhost");
    }

    #[test]
    fn unspecified_and_loopback_hosts_are_classified() {
        assert!(host_is_unspecified("0.0.0.0"));
        assert!(host_is_unspecified("::"));
        assert!(host_is_unspecified("[::]"));
        assert!(!host_is_unspecified("127.0.0.1"));
        assert!(host_is_loopback("127.0.0.1"));
        assert!(host_is_loopback("[::1]"));
        assert!(host_is_loopback("localhost"));
        assert!(!host_is_loopback("192.0.2.10"));
    }

    #[test]
    fn advertised_host_accepts_hostnames_and_ip_addresses_only() {
        for host in [
            "localhost",
            "plc.example.com",
            "plc.example.com.",
            "192.0.2.10",
            "::1",
            "[::1]",
        ] {
            assert!(valid_advertised_host(host), "{host}");
        }
        for host in [
            "",
            " plc.example.com",
            "plc.example.com ",
            "a b",
            "opc.tcp://host",
            "host:4840",
            "host/path",
            "[::1",
            "[host]",
            "bad_host",
            "-host",
            "host-",
            "host..example",
            "plc.example.com..",
            "[::1].",
            "host:foo",
        ] {
            assert!(!valid_advertised_host(host), "{host}");
        }
        let config = ServerConfig::default().with_advertised_host("plc.example.com.");
        let bound = SocketAddr::from((Ipv4Addr::LOCALHOST, 4840));
        assert_eq!(
            config.endpoint_url(bound),
            "opc.tcp://plc.example.com:4840/"
        );
        assert!(host_is_unspecified("0.0.0.0."));
        assert!(host_is_loopback("localhost."));
    }
}
