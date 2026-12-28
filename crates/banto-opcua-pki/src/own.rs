//! 自分の鍵と自己署名の証明書（ADR-0003、ADR-0009）。

use std::{
    fmt, io,
    path::Path,
    sync::{Mutex, MutexGuard, PoisonError},
    time::SystemTime,
};

use banto_opcua_core::CertificateInfo;
use opcua::{
    crypto::{CertificateStore, KeySize, PrivateKey, X509, X509Data},
    types::{ApplicationDescription, LocalizedText},
};

use crate::{TrustList, info, trust};

/// `pki_dir` からの、自分の証明書の位置。
pub const CERTIFICATE_PATH: &str = "own/cert.der";
/// `pki_dir` からの、自分の秘密鍵の位置。
pub const PRIVATE_KEY_PATH: &str = "private/private.pem";

/// 自己署名の証明書の有効日数。期限が来たら管理者が作り直し、拇印が変わる
/// （相手は信頼し直す）。年に 1 回の作業にしないよう 5 年にする（ADR-0009）。
const CERTIFICATE_DURATION_DAYS: u32 = 5 * 365 + 1;

/// [`regenerate_own_certificate`] の失敗。組が元のままかどうかで分ける。
#[derive(Debug)]
#[non_exhaustive]
pub enum RegenerateError {
    /// 元の組はそのまま（元が無かったなら無いまま）。
    Unchanged(io::Error),
    /// 秘密鍵を置き換えられず、証明書を元に戻すことにも失敗した。組の状態が分からないので、
    /// 起動し直す前に確かめる。そのまま起動すると、次の [`prepare_own_certificate`] が
    /// 組違いを見つけて作り直し、拇印が変わる。
    Inconsistent {
        /// 秘密鍵を置き換えられなかった理由。
        source: io::Error,
        /// 証明書を元に戻せなかった理由。
        restore: io::Error,
    },
}

impl RegenerateError {
    fn into_io(self) -> io::Error {
        match self {
            Self::Unchanged(error) => error,
            Self::Inconsistent { ref source, .. } => {
                io::Error::new(source.kind(), self.to_string())
            }
        }
    }
}

impl fmt::Display for RegenerateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unchanged(error) => {
                write!(f, "鍵と証明書を作り直せず、元の組はそのままです: {error}")
            }
            Self::Inconsistent { source, restore } => write!(
                f,
                "鍵と証明書の置き換えに失敗し（{source}）、証明書を元に戻すこともできませんでした（{restore}）。組の状態が分からないので、起動し直す前に確かめてください"
            ),
        }
    }
}

impl std::error::Error for RegenerateError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Unchanged(error) => Some(error),
            Self::Inconsistent { source, .. } => Some(source),
        }
    }
}

/// 証明書に載せる、自分のアプリケーションの名乗り。
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ApplicationIdentity {
    /// ApplicationName。証明書の CN と O にもなる。
    pub application_name: String,
    /// ApplicationUri。証明書の SubjectAltName の URI と一致させる（Part 4）。
    pub application_uri: String,
    /// SubjectAltName に必ず載せるホスト名か IP アドレス（IPv6 は括弧なし）。
    ///
    /// `localhost`・`127.0.0.1`・`::1`・この機械のホスト名とその IP アドレスは
    /// 常に載る。相手がこれ以外の名前で接続するなら（サーバーの公開ホストなど）ここに足す。
    pub hosts: Vec<String>,
}

impl ApplicationIdentity {
    pub fn new(application_name: impl Into<String>, application_uri: impl Into<String>) -> Self {
        Self {
            application_name: application_name.into(),
            application_uri: application_uri.into(),
            hosts: Vec::new(),
        }
    }

    /// SubjectAltName に載せるホストを足す。前後の空白、IPv6 の括弧、DNS 名の末尾の
    /// ドットは除く。空なら足さない。
    pub fn with_host(mut self, host: &str) -> Self {
        let host = host.trim();
        let host = host
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
            .unwrap_or(host);
        let host = host.strip_suffix('.').unwrap_or(host);
        if !host.is_empty() && !self.hosts.iter().any(|known| known == host) {
            self.hosts.push(host.to_owned());
        }
        self
    }
}

/// `dir` に自分の鍵と自己署名の証明書を用意し、証明書の要約を返す。
///
/// - `dir` と `trusted/`・`rejected/` が無ければ作る。Unix では秘密鍵の親を
///   生成の前に 0700 にし（既存なら絞り）、生成後に秘密鍵を 0600 にする。
/// - 証明書と秘密鍵の片方だけが残っていたら消す（初回生成の途中で落ちたなど）。
/// - 両方あれば読み直す。中身を証明書・秘密鍵として解釈できない、秘密鍵が証明書の
///   公開鍵と組にならない、ApplicationUri が違う、`identity.hosts` のどれかが
///   SubjectAltName に無い、のどれかなら、警告を出して作り直す（拇印が変わるので、
///   相手は信頼し直す）。
/// - **有効期間の外（期限切れ、まだ始まっていない）では作り直さず**、警告を出して
///   そのまま使う。機械の時計が狂っているだけのことがあり、作り直すと時計が直っても
///   拇印が戻らない（ADR-0009）。相手は期限を理由に断りうるので、利用する側は返り値の
///   [`CertificateInfo::is_valid_at`] を見て知らせ、管理者の操作で
///   [`regenerate_own_certificate`] を呼ぶ。
/// - 無ければ 2048 ビットの RSA 鍵と、有効期間 5 年の証明書を作る。期間は今の時計から
///   数えるので、時計が大きく狂ったまま初回を迎えた証明書も、管理者が作り直す。
/// - 旧い名前の信頼の一覧を、拇印だけの名前へ移す（[`crate::TrustList::migrate`]）。
/// - 拒否の一覧が上限（[`crate::TrustList`]）を超えていたら、古いものから減らす。
///
/// 作り直したことは、返り値の [`CertificateInfo`] の拇印を前の拇印と比べて分かる。
///
/// 存在を確かめられない、ファイルを読めない（権限エラー、一時的な I/O の失敗など）
/// ときは、何も消さず何も作らずに `Err` を返す。中身が壊れているのと区別し、
/// 一時的な障害で拇印を変えない。
/// 同じプロセスの中では、この関数と [`regenerate_own_certificate`] を 1 つずつ行う。
/// 同じディレクトリを、同時に起動する複数のプロセスで共有しない（生成が競合する）。
pub fn prepare_own_certificate(
    dir: &Path,
    identity: &ApplicationIdentity,
) -> io::Result<CertificateInfo> {
    prepare_at(dir, identity, SystemTime::now())
}

/// 自分の鍵と証明書を、管理者の操作で作り直す。新しい証明書の要約を返す。
///
/// 拇印が変わるので、相手はすべて信頼し直す。今の組が使えるかは見ない（無ければ作る）。
/// `identity` は起動や接続のときと同じものを渡す（サーバーは `ServerConfig::application_identity`、
/// クライアントは設定の ApplicationName と ApplicationUri）。違うと、次の
/// [`prepare_own_certificate`] がもう一度作り直す。
///
/// 新しい組を別の名前で作り終えてから置き換える。作れない、置き換えられないときは
/// `Err` を返す。置き換えた証明書を元に戻せた場合を含め、元の組が残れば
/// [`RegenerateError::Unchanged`]、戻せなければ [`RegenerateError::Inconsistent`]。
/// 置き換えの途中でプロセスや電源が落ちると新旧の組違いが
/// 残りうるが、次の [`prepare_own_certificate`] が見つけて作り直すので、組違いのまま
/// 使うことはない。
///
/// **動いているサーバーは、続けて起動し直す。** async-opcua のサーバーは、広告する証明書を
/// 起動時に読んだまま使い、新しい接続の鍵はその都度このディレクトリから読む。起動し直す
/// までは、つながっている接続は続くが、暗号化・署名の新しい接続はすべて失敗する。止めてから
/// 呼ぶのが確実。クライアントは、次の接続（自動再接続を含む）から新しい組を使う。
///
/// **同じ `dir` を複数のプロセスで共有しない。** 組を 1 つずつ扱うロックは、プロセスの中
/// だけで効く。
pub fn regenerate_own_certificate(
    dir: &Path,
    identity: &ApplicationIdentity,
) -> Result<CertificateInfo, RegenerateError> {
    let _guard = lock_own_pair();
    prepare_dirs(dir).map_err(RegenerateError::Unchanged)?;
    let summary = install_new_pair(dir, identity)?;
    tracing::warn!(
        path = %dir.join(CERTIFICATE_PATH).display(),
        thumbprint = %summary.thumbprint,
        "自分の鍵と証明書を作り直しました。相手は新しい証明書を信頼し直す必要があります"
    );
    Ok(summary)
}

/// 組の確認と置き換えを、プロセスの中で 1 つずつにする。複数の接続が 1 つの `pki_dir` を
/// 使うとき、置き換えの途中の組違いをほかの接続が見て作り直さないようにする。
/// 持ったまま信頼の一覧のロック（`limit.rs`）を取る。逆の順では取らない。
fn lock_own_pair() -> MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());
    LOCK.lock().unwrap_or_else(PoisonError::into_inner)
}

fn prepare_dirs(dir: &Path) -> io::Result<()> {
    std::fs::create_dir_all(dir)?;
    protect_private_dir(&dir.join(PRIVATE_KEY_PATH))?;
    trust::ensure_dirs(dir)
}

fn prepare_at(
    dir: &Path,
    identity: &ApplicationIdentity,
    now: SystemTime,
) -> io::Result<CertificateInfo> {
    let _guard = lock_own_pair();
    prepare_dirs(dir)?;
    TrustList::new(dir).tidy()?;
    discard_unpaired_keypair(dir)?;

    let cert_path = dir.join(CERTIFICATE_PATH);
    let key_path = dir.join(PRIVATE_KEY_PATH);
    if cert_path.try_exists()? {
        // 読めないのは I/O の障害で、`?` で止める。中身の不一致だけを作り直しにする。
        let cert_bytes = std::fs::read(&cert_path)?;
        let key_bytes = std::fs::read(&key_path)?;
        match check_existing(&cert_bytes, &key_bytes, identity) {
            Ok(summary) => {
                restrict_private_key(&key_path)?;
                if !summary.is_valid_at(now) {
                    tracing::warn!(
                        path = %cert_path.display(),
                        thumbprint = %summary.thumbprint,
                        "自分の証明書が有効期間の外ですが、作り直さずに使います。相手に断られることがあります。機械の時計を確かめ、時計が正しければ証明書を作り直してください"
                    );
                }
                return Ok(summary);
            }
            Err(reason) => {
                tracing::warn!(
                    path = %cert_path.display(),
                    %reason,
                    "自分の証明書が設定と合わないため、鍵と証明書を作り直します。相手は新しい証明書を信頼し直す必要があります"
                );
            }
        }
    }
    install_new_pair(dir, identity).map_err(RegenerateError::into_io)
}

/// 新しい組を別の名前で作り、今の組と置き換える。
fn install_new_pair(
    dir: &Path,
    identity: &ApplicationIdentity,
) -> Result<CertificateInfo, RegenerateError> {
    install_new_pair_with(dir, identity, restore_certificate)
}

/// [`install_new_pair`] の本体。試験で、証明書を元に戻す処理を差し替える。
fn install_new_pair_with(
    dir: &Path,
    identity: &ApplicationIdentity,
    restore: impl FnOnce(&Path, Option<&[u8]>) -> io::Result<()>,
) -> Result<CertificateInfo, RegenerateError> {
    let cert_path = dir.join(CERTIFICATE_PATH);
    let key_path = dir.join(PRIVATE_KEY_PATH);
    let previous_cert = match std::fs::read(&cert_path) {
        Ok(bytes) => Some(bytes),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(RegenerateError::Unchanged(error)),
    };
    // 固定の名前なので、途中で落ちて残ったものは次の生成が上書きする。
    let new_cert = dir.join(format!("{CERTIFICATE_PATH}.new"));
    let new_key = dir.join(format!("{PRIVATE_KEY_PATH}.new"));
    let installed = create_pair(identity, &new_cert, &new_key)
        .map_err(RegenerateError::Unchanged)
        .and_then(|summary| {
            replace_pair(
                (&new_cert, &cert_path),
                (&new_key, &key_path),
                previous_cert.as_deref(),
                restore,
            )?;
            Ok(summary)
        });
    if installed.is_err() {
        let _ = std::fs::remove_file(&new_key);
        let _ = std::fs::remove_file(&new_cert);
    }
    installed
}

/// 組を作って書き、読み戻して使えることを確かめる。
fn create_pair(
    identity: &ApplicationIdentity,
    cert_path: &Path,
    key_path: &Path,
) -> io::Result<CertificateInfo> {
    let description = ApplicationDescription {
        application_uri: identity.application_uri.as_str().into(),
        application_name: LocalizedText::new("", &identity.application_name),
        ..Default::default()
    };
    let mut data = X509Data::from((description, Some(identity.hosts.clone())));
    data.certificate_duration_days = CERTIFICATE_DURATION_DAYS;
    let failed =
        |reason: String| io::Error::other(format!("証明書と秘密鍵を作れませんでした: {reason}"));
    CertificateStore::create_certificate_and_key(&data, true, cert_path, key_path)
        .map_err(failed)?;
    restrict_private_key(key_path)?;
    for path in [cert_path, key_path] {
        std::fs::OpenOptions::new()
            .write(true)
            .open(path)?
            .sync_all()?;
    }
    let cert = load_pair(&std::fs::read(cert_path)?, &std::fs::read(key_path)?).map_err(failed)?;
    Ok(info::summarize(&cert))
}

/// `(新しいファイル, 置き先)` の証明書と秘密鍵を、名前を変えて置き換える。
/// 秘密鍵を置き換えられなければ、`restore` で証明書を元に戻す。
fn replace_pair(
    cert: (&Path, &Path),
    key: (&Path, &Path),
    previous_cert: Option<&[u8]>,
    restore: impl FnOnce(&Path, Option<&[u8]>) -> io::Result<()>,
) -> Result<(), RegenerateError> {
    trust::retry_shared(|| std::fs::rename(cert.0, cert.1)).map_err(RegenerateError::Unchanged)?;
    let Err(error) = trust::retry_shared(|| std::fs::rename(key.0, key.1)) else {
        return Ok(());
    };
    let Err(restore_error) = restore(cert.1, previous_cert) else {
        return Err(RegenerateError::Unchanged(error));
    };
    tracing::error!(
        path = %cert.1.display(),
        error = %restore_error,
        "証明書を元に戻せませんでした。次に用意するときに作り直します"
    );
    Err(RegenerateError::Inconsistent {
        source: error,
        restore: restore_error,
    })
}

/// 置き換えた証明書を元（無かったなら無い状態）に戻す。
fn restore_certificate(path: &Path, previous: Option<&[u8]>) -> io::Result<()> {
    match previous {
        Some(bytes) => trust::write_verified(path, bytes),
        None => std::fs::remove_file(path),
    }
}

/// 読み込んだ組を使えるか。使えなければ理由を返す。有効期間は見ない。
fn check_existing(
    cert_bytes: &[u8],
    key_bytes: &[u8],
    identity: &ApplicationIdentity,
) -> Result<CertificateInfo, String> {
    let cert = load_pair(cert_bytes, key_bytes)?;
    cert.is_application_uri_valid(&identity.application_uri)
        .map_err(|_| {
            format!(
                "ApplicationUri {} が載っていません",
                identity.application_uri
            )
        })?;
    for host in &identity.hosts {
        cert.is_hostname_valid(host)
            .map_err(|_| format!("ホスト {host} が載っていません"))?;
    }
    Ok(info::summarize(&cert))
}

/// 証明書と秘密鍵を解釈し、組になっていることを確かめる。
fn load_pair(cert_bytes: &[u8], key_bytes: &[u8]) -> Result<X509, String> {
    let cert = X509::from_der(cert_bytes)
        .or_else(|_| X509::from_pem(cert_bytes))
        .map_err(|_| "証明書を解釈できません".to_owned())?;
    let key = PrivateKey::from_pem(key_bytes).map_err(|_| "秘密鍵を解釈できません".to_owned())?;
    if !key_matches(&cert, &key) {
        return Err("秘密鍵が証明書の公開鍵と組になりません".to_owned());
    }
    Ok(cert)
}

/// 秘密鍵で署名したものを、証明書の公開鍵で検証できるか。
fn key_matches(cert: &X509, key: &PrivateKey) -> bool {
    const PROBE: &[u8] = b"banto-opcua key pair check";
    let Ok(public) = cert.public_key() else {
        return false;
    };
    let mut signature = vec![0; key.size()];
    key.sign_sha256(PROBE, &mut signature).is_ok()
        && public.verify_sha256(PROBE, &signature).unwrap_or(false)
}

/// 証明書と秘密鍵の片方だけが残っていたら消す。
///
/// 生成は既存のファイルを上書きしないので、片方だけ残ると組み違いか、鍵の無いまま
/// 起動する。権限エラーなどを「無い」と取り違えて、残っている片方を消さない。
fn discard_unpaired_keypair(dir: &Path) -> io::Result<()> {
    let cert = dir.join(CERTIFICATE_PATH);
    let key = dir.join(PRIVATE_KEY_PATH);
    let lone = match (cert.try_exists()?, key.try_exists()?) {
        (true, false) => cert,
        (false, true) => key,
        _ => return Ok(()),
    };
    tracing::warn!(
        path = %lone.display(),
        "証明書と秘密鍵の片方だけが残っているため消して作り直します"
    );
    std::fs::remove_file(&lone)
}

/// 秘密鍵自体も所有者だけが読めるようにする。生成は umask の権限で書くが、
/// 親ディレクトリは [`protect_private_dir`] が生成前に 0700 にしているので、
/// ここまでの間も他のユーザーは辿れない。
#[cfg(unix)]
fn restrict_private_key(key: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;

    std::fs::set_permissions(key, std::fs::Permissions::from_mode(0o600))
}

#[cfg(not(unix))]
fn restrict_private_key(_key: &Path) -> io::Result<()> {
    Ok(())
}

/// 秘密鍵のディレクトリを、鍵を生成・読み込みする前に所有者だけのものにする。
/// 無ければ 0700 で作り、既にあれば権限を 0700 に絞る。Windows の ACL は
/// 呼び出し側のデータディレクトリに従う。
#[cfg(unix)]
fn protect_private_dir(key: &Path) -> io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

    let Some(dir) = key.parent() else {
        return Ok(());
    };
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
}

#[cfg(not(unix))]
fn protect_private_dir(key: &Path) -> io::Result<()> {
    match key.parent() {
        Some(dir) => std::fs::create_dir_all(dir),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn identity() -> ApplicationIdentity {
        ApplicationIdentity::new("banto-test", "urn:banto:test")
    }

    #[test]
    fn hosts_are_normalized_and_deduplicated() {
        let identity = identity()
            .with_host("[2001:db8::1]")
            .with_host("plc.example.com.")
            .with_host(" plc.example.com ")
            .with_host("");
        assert_eq!(identity.hosts, ["2001:db8::1", "plc.example.com"]);
    }

    /// 2 回目は同じ組を使い、名乗りやホストが変わったら作り直す。
    #[test]
    fn keypair_is_reused_until_the_identity_changes() {
        let root = tempfile::tempdir().expect("試験用ディレクトリ");
        let dir = root.path().join("pki");
        let first = prepare_own_certificate(&dir, &identity()).expect("初回に作る");
        assert!(dir.join("trusted").is_dir() && dir.join("rejected").is_dir());
        assert!(first.is_valid_at(SystemTime::now()));
        let again = prepare_own_certificate(&dir, &identity()).expect("読み直す");
        assert_eq!(again, first);

        let with_host =
            prepare_own_certificate(&dir, &identity().with_host("plc.example.com")).expect("足す");
        assert_ne!(
            with_host.thumbprint, first.thumbprint,
            "ホストが無ければ作り直す"
        );
        let renamed = prepare_own_certificate(
            &dir,
            &ApplicationIdentity::new("banto-test", "urn:banto:other").with_host("plc.example.com"),
        )
        .expect("URI を変える");
        assert_ne!(
            renamed.thumbprint, with_host.thumbprint,
            "URI が違えば作り直す"
        );
    }

    fn pair(dir: &Path) -> (Vec<u8>, Vec<u8>) {
        (
            std::fs::read(dir.join(CERTIFICATE_PATH)).expect("証明書"),
            std::fs::read(dir.join(PRIVATE_KEY_PATH)).expect("秘密鍵"),
        )
    }

    /// 時計が進みすぎても戻りすぎても、鍵も証明書も変えない。
    #[test]
    fn a_wrong_clock_keeps_the_pair() {
        let root = tempfile::tempdir().expect("試験用ディレクトリ");
        let dir = root.path();
        let first = prepare_own_certificate(dir, &identity()).expect("初回に作る");
        let files = pair(dir);
        let day = Duration::from_secs(86_400);
        for now in [
            first.not_after.expect("終わり") + day,
            first.not_before.expect("始まり") - 3_650 * day,
        ] {
            let summary = prepare_at(dir, &identity(), now).expect("そのまま使う");
            assert_eq!(summary, first);
            assert!(!summary.is_valid_at(now), "呼び出し側は期間の外だと分かる");
            assert_eq!(pair(dir), files);
        }
        // ほかの理由の作り直しは、時計が狂っていても働く。
        let later = first.not_after.expect("終わり") + day;
        let moved = prepare_at(dir, &identity().with_host("plc.example.com"), later)
            .expect("ホストが無ければ作り直す");
        assert_ne!(moved.thumbprint, first.thumbprint);
    }

    #[test]
    fn regeneration_replaces_the_pair_and_leaves_nothing_behind() {
        let root = tempfile::tempdir().expect("試験用ディレクトリ");
        let dir = root.path().join("pki");
        let first = regenerate_own_certificate(&dir, &identity()).expect("無ければ作る");
        let old = pair(&dir);
        let second = regenerate_own_certificate(&dir, &identity()).expect("作り直す");
        assert_ne!(second.thumbprint, first.thumbprint);
        let new = pair(&dir);
        assert!(new.0 != old.0 && new.1 != old.1, "鍵ごと替える");
        assert_eq!(
            prepare_own_certificate(&dir, &identity()).expect("そのまま使える"),
            second
        );
        for sub in ["own", "private"] {
            let files = std::fs::read_dir(dir.join(sub)).expect("一覧").count();
            assert_eq!(files, 1, "{sub} に作りかけを残さない");
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            let mode = |path: &str| {
                let metadata = std::fs::metadata(dir.join(path)).expect("権限を読む");
                metadata.permissions().mode() & 0o777
            };
            assert_eq!(mode(PRIVATE_KEY_PATH), 0o600);
            assert_eq!(mode("private"), 0o700);
        }
    }

    /// 新しい組を作れない・置き換えられないときは、元の組が残る。
    #[test]
    fn failed_regeneration_keeps_the_previous_pair() {
        let root = tempfile::tempdir().expect("試験用ディレクトリ");
        let dir = root.path().join("pki");
        let first = prepare_own_certificate(&dir, &identity()).expect("初回に作る");
        let files = pair(&dir);

        // 新しい秘密鍵を書く場所をふさぐ。
        let blocked = dir.join(format!("{PRIVATE_KEY_PATH}.new"));
        std::fs::create_dir(&blocked).expect("ふさぐ");
        let error = regenerate_own_certificate(&dir, &identity()).expect_err("作れない");
        assert!(matches!(error, RegenerateError::Unchanged(_)), "{error:?}");
        assert_eq!(pair(&dir), files);
        std::fs::remove_dir(&blocked).expect("戻す");

        // 証明書を置き換えた後に、秘密鍵の置き換えだけが失敗する。
        let key_path = dir.join(PRIVATE_KEY_PATH);
        let aside = root.path().join("key.pem");
        std::fs::rename(&key_path, &aside).expect("秘密鍵をよける");
        std::fs::create_dir_all(key_path.join("occupied")).expect("置き換えられない秘密鍵");
        let error = regenerate_own_certificate(&dir, &identity()).expect_err("置き換えられない");
        assert!(matches!(error, RegenerateError::Unchanged(_)), "{error:?}");
        std::fs::remove_dir_all(&key_path).expect("戻す");
        std::fs::rename(&aside, &key_path).expect("戻す");
        assert_eq!(pair(&dir), files, "証明書を元に戻す");
        assert_eq!(
            prepare_own_certificate(&dir, &identity()).expect("元の組を使う"),
            first
        );
    }

    /// 証明書を元に戻せなければ区別して返し、次の用意で使える組を作り直す。
    #[test]
    fn failed_restore_is_reported_as_inconsistent() {
        let root = tempfile::tempdir().expect("試験用ディレクトリ");
        let dir = root.path().join("pki");
        let first = prepare_own_certificate(&dir, &identity()).expect("初回に作る");
        let (old_cert, _) = pair(&dir);
        let key_path = dir.join(PRIVATE_KEY_PATH);
        let aside = root.path().join("key.pem");
        std::fs::rename(&key_path, &aside).expect("秘密鍵をよける");
        std::fs::create_dir_all(key_path.join("occupied")).expect("置き換えられない秘密鍵");

        let error =
            install_new_pair_with(&dir, &identity(), |_, _| Err(io::Error::other("戻せない")))
                .expect_err("置き換えられず、戻せない");
        assert!(
            matches!(&error, RegenerateError::Inconsistent { restore, .. }
                if restore.to_string() == "戻せない"),
            "{error:?}"
        );
        assert!(error.into_io().to_string().contains("戻せない"));

        std::fs::remove_dir_all(&key_path).expect("戻す");
        std::fs::rename(&aside, &key_path).expect("戻す");
        assert_ne!(pair(&dir).0, old_cert, "新しい証明書が残っている");
        let second = prepare_own_certificate(&dir, &identity()).expect("作り直す");
        assert_ne!(second.thumbprint, first.thumbprint);
        let (cert, key) = pair(&dir);
        assert_eq!(check_existing(&cert, &key, &identity()), Ok(second));
    }

    /// 置き換えの途中（証明書だけが新しい）で落ちたら、次の用意で組を作り直す。
    #[test]
    fn interrupted_replacement_is_not_used_as_a_pair() {
        let root = tempfile::tempdir().expect("試験用ディレクトリ");
        let dir = root.path();
        prepare_own_certificate(dir, &identity()).expect("初回に作る");
        let new_cert = dir.join(format!("{CERTIFICATE_PATH}.new"));
        let new_key = dir.join(format!("{PRIVATE_KEY_PATH}.new"));
        let half = create_pair(&identity(), &new_cert, &new_key).expect("新しい組");
        std::fs::rename(&new_cert, dir.join(CERTIFICATE_PATH)).expect("証明書だけ替える");

        let summary = prepare_own_certificate(dir, &identity()).expect("作り直す");
        assert_ne!(summary, half);
        let (cert, key) = pair(dir);
        assert_eq!(check_existing(&cert, &key, &identity()), Ok(summary));
        assert!(!new_key.exists(), "残った作りかけの秘密鍵も無くなる");
    }

    #[test]
    fn unreadable_certificate_is_regenerated() {
        let root = tempfile::tempdir().expect("試験用ディレクトリ");
        let dir = root.path();
        let first = prepare_own_certificate(dir, &identity()).expect("初回に作る");
        std::fs::write(dir.join(CERTIFICATE_PATH), b"broken").expect("壊す");
        let second = prepare_own_certificate(dir, &identity()).expect("作り直す");
        assert_ne!(second.thumbprint, first.thumbprint);
    }

    /// 別の組の秘密鍵に差し替わっていたら、使わずに作り直す。
    #[test]
    fn mismatched_private_key_is_regenerated() {
        let root = tempfile::tempdir().expect("試験用ディレクトリ");
        let dir = root.path().join("pki");
        let other = root.path().join("other");
        let first = prepare_own_certificate(&dir, &identity()).expect("初回に作る");
        prepare_own_certificate(&other, &identity()).expect("別の組を作る");
        std::fs::copy(other.join(PRIVATE_KEY_PATH), dir.join(PRIVATE_KEY_PATH))
            .expect("秘密鍵を差し替える");
        let second = prepare_own_certificate(&dir, &identity()).expect("作り直す");
        assert_ne!(second.thumbprint, first.thumbprint);
        let again = prepare_own_certificate(&dir, &identity()).expect("今度は再利用");
        assert_eq!(again, second);
    }

    /// 読めない（I/O の失敗）ときは作り直さず止め、ファイルも拇印も変えない。
    /// root でも起こせるよう、秘密鍵の場所をディレクトリにして読めなくする。
    #[test]
    fn read_failure_keeps_the_existing_pair() {
        let root = tempfile::tempdir().expect("試験用ディレクトリ");
        let dir = root.path().join("pki");
        let first = prepare_own_certificate(&dir, &identity()).expect("初回に作る");
        let cert = std::fs::read(dir.join(CERTIFICATE_PATH)).expect("証明書");
        let key_path = dir.join(PRIVATE_KEY_PATH);
        let key = std::fs::read(&key_path).expect("秘密鍵");
        let aside = root.path().join("key.pem");
        std::fs::rename(&key_path, &aside).expect("秘密鍵をよける");
        std::fs::create_dir(&key_path).expect("読めない秘密鍵");

        prepare_own_certificate(&dir, &identity()).expect_err("読めなければ止める");
        assert_eq!(
            std::fs::read(dir.join(CERTIFICATE_PATH)).expect("証明書が残る"),
            cert
        );

        std::fs::remove_dir(&key_path).expect("戻す");
        std::fs::rename(&aside, &key_path).expect("戻す");
        assert_eq!(std::fs::read(&key_path).expect("秘密鍵"), key);
        let again = prepare_own_certificate(&dir, &identity()).expect("障害が去れば再利用");
        assert_eq!(again, first);
    }

    /// 存在を確かめられないときは「無い」と扱わず、残っている鍵を消さない。
    /// root は権限を無視して読めるので、その環境では条件を作れず確かめない。
    #[cfg(unix)]
    #[test]
    fn unreadable_certificate_dir_keeps_the_keypair() {
        use std::os::unix::fs::PermissionsExt;

        let root = tempfile::tempdir().expect("試験用ディレクトリ");
        let pki = root.path().join("pki");
        let cert = pki.join(CERTIFICATE_PATH);
        let key = pki.join(PRIVATE_KEY_PATH);
        for path in [&cert, &key] {
            std::fs::create_dir_all(path.parent().expect("親")).expect("親を作る");
            std::fs::write(path, b"keep").expect("ファイルを置く");
        }
        let own = cert.parent().expect("own");
        std::fs::set_permissions(own, std::fs::Permissions::from_mode(0o000))
            .expect("own を開けなくする");
        if cert.try_exists().is_ok() {
            std::fs::set_permissions(own, std::fs::Permissions::from_mode(0o755))
                .expect("権限を戻す");
            eprintln!("root では権限エラーを作れないため確かめない");
            return;
        }

        let result = prepare_own_certificate(&pki, &identity());
        std::fs::set_permissions(own, std::fs::Permissions::from_mode(0o755)).expect("権限を戻す");
        assert!(
            matches!(&result, Err(error) if error.kind() == io::ErrorKind::PermissionDenied),
            "確かめられないときは権限エラーにする: {result:?}"
        );
        assert_eq!(std::fs::read(&key).expect("秘密鍵が残る"), b"keep");
        assert_eq!(std::fs::read(&cert).expect("証明書が残る"), b"keep");
    }

    /// 既存の緩い秘密鍵のディレクトリも絞る。
    #[cfg(unix)]
    #[test]
    fn private_dir_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;

        let root = tempfile::tempdir().expect("試験用ディレクトリ");
        let loose = root.path().join("loose");
        std::fs::create_dir_all(loose.join("private")).expect("既存の private");
        std::fs::set_permissions(
            loose.join("private"),
            std::fs::Permissions::from_mode(0o755),
        )
        .expect("緩い権限にする");
        protect_private_dir(&loose.join(PRIVATE_KEY_PATH)).expect("絞る");
        let mode = std::fs::metadata(loose.join("private"))
            .expect("権限を読む")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o700);
    }
}
