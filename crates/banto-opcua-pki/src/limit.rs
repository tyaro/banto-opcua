//! 拒否の一覧へ自動で保存する証明書の上限と、一覧の操作を 1 つずつにするロック（ADR-0009）。
//!
//! 知らない相手は認証の前に証明書を送れるので、保存する前に止める。

use std::{
    collections::HashMap,
    io,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, Instant},
};

/// 自動で保存する証明書 1 枚の大きさ（DER）の上限。
pub(crate) const MAX_CERTIFICATE_BYTES: usize = 16 * 1024;
/// `rejected/` に置く、正規の名前の証明書の数の上限。
pub(crate) const MAX_REJECTED: usize = 100;
/// 自動の新しい保存を、同じ `pki_dir` で空ける間隔。
pub(crate) const STORE_INTERVAL: Duration = Duration::from_secs(1);
/// 1 枚を保存するために消す数の上限。上限を大きく超えた一覧を、接続の処理の中で片付けない。
pub(crate) const MAX_EVICTIONS_PER_STORE: usize = 8;
/// 保存しなかった同じ理由の警告を出す間隔。
const NOTICE_INTERVAL: Duration = Duration::from_secs(60);

/// 1 つの `pki_dir` の状態。これを持つロックを取っている間だけ、一覧を読み書きする。
#[derive(Debug, Default)]
pub(crate) struct DirState {
    /// 自動の新しい保存を最後に試みた時刻。
    last_store: Option<Instant>,
}

impl DirState {
    /// 今、自動の新しい保存を試みてよいか。枠は使わない。
    pub(crate) fn may_store(&self, now: Instant) -> bool {
        self.last_store
            .is_none_or(|last| now.saturating_duration_since(last) >= STORE_INTERVAL)
    }

    /// 枠を使う。
    pub(crate) fn use_slot(&mut self, now: Instant) {
        self.last_store = Some(now);
    }
}

/// `dir` の状態。プロセスの中で同じディレクトリを指すものは、同じ状態を共有する。
/// ディレクトリが無ければ `None`。
///
/// 自分の鍵と証明書の組のロック（`own.rs`）を持ったまま取ってよい。逆の順では取らない。
/// 再入できないので、取っている間に一覧の公開の操作を呼ばない。
pub(crate) fn state_of_dir(dir: &Path) -> io::Result<Option<Arc<Mutex<DirState>>>> {
    static STATES: Mutex<Option<HashMap<PathBuf, Arc<Mutex<DirState>>>>> = Mutex::new(None);

    let dir = if dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        dir
    };
    let key = match std::fs::canonicalize(dir) {
        Ok(key) => key,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        // 実体のパスを答えられないファイルシステムがある。
        Err(_) => std::path::absolute(dir)?,
    };
    let mut states = STATES.lock().unwrap_or_else(PoisonError::into_inner);
    let states = states.get_or_insert_default();
    // 一時ディレクトリの分が溜まらないよう、誰も使わず、枠の待ちも終わったものを捨てる。
    states.retain(|_, state| {
        Arc::strong_count(state) > 1
            || state
                .try_lock()
                .is_ok_and(|state| !state.may_store(Instant::now()))
    });
    Ok(Some(states.entry(key).or_default().clone()))
}

/// 自動で保存しなかった理由。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NotStored {
    /// [`MAX_CERTIFICATE_BYTES`] を超えた。
    TooLarge,
    /// 前の保存から [`STORE_INTERVAL`] たっていない。
    TooFrequent,
    /// 一覧をほかの操作が使っていた。
    Busy,
    /// いっぱいで、消してよいものが無かった。
    Full,
    /// 読み書きに失敗した。
    Failed,
}

impl NotStored {
    const COUNT: usize = 5;

    fn text(self) -> &'static str {
        match self {
            Self::TooLarge => "証明書が大きすぎます",
            Self::TooFrequent => "知らない証明書が続けて来ています",
            Self::Busy => "一覧をほかの操作が使っていました",
            Self::Full => "拒否の一覧がいっぱいで、消してよいものがありません",
            Self::Failed => "一覧を読み書きできません",
        }
    }
}

/// 保存しなかったことの警告を、理由ごとに間引く。相手の数だけログを増やさない。
#[derive(Debug, Default)]
struct Notices([(Option<Instant>, u64); NotStored::COUNT]);

impl Notices {
    /// 出してよければ、前に出してから省いた数を返す。
    fn admit(&mut self, reason: NotStored, now: Instant) -> Option<u64> {
        let (last, omitted) = &mut self.0[reason as usize];
        if last.is_some_and(|last| now.saturating_duration_since(last) < NOTICE_INTERVAL) {
            *omitted = omitted.saturating_add(1);
            return None;
        }
        *last = Some(now);
        Some(std::mem::take(omitted))
    }
}

/// 知らない証明書を保存しなかったことを警告する（間引く）。
pub(crate) fn notice(reason: NotStored, dir: &Path, error: Option<&io::Error>) {
    static NOTICES: Mutex<Option<Notices>> = Mutex::new(None);

    let admitted = NOTICES
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get_or_insert_default()
        .admit(reason, Instant::now());
    if let Some(omitted) = admitted {
        tracing::warn!(
            path = %dir.display(),
            reason = reason.text(),
            error = error.map(tracing::field::display),
            omitted,
            "知らない相手の証明書を、拒否の一覧に保存しませんでした（相手は断っています）"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notices_are_thinned_per_reason() {
        let mut notices = Notices::default();
        let start = Instant::now();
        assert_eq!(notices.admit(NotStored::TooFrequent, start), Some(0));
        for _ in 0..1000 {
            assert_eq!(notices.admit(NotStored::TooFrequent, start), None);
        }
        assert_eq!(notices.admit(NotStored::Failed, start), Some(0), "別の理由");
        assert_eq!(
            notices.admit(NotStored::TooFrequent, start + NOTICE_INTERVAL),
            Some(1000)
        );
    }

    #[test]
    fn spellings_of_one_directory_share_the_state() {
        let root = tempfile::tempdir().expect("試験用ディレクトリ");
        let dir = root.path().join("pki");
        assert!(state_of_dir(&dir).expect("無い").is_none());
        std::fs::create_dir(&dir).expect("作る");
        let state = state_of_dir(&dir).expect("ある").expect("ある");
        let same = state_of_dir(&dir.join("..").join("pki"))
            .expect("ある")
            .expect("ある");
        assert!(Arc::ptr_eq(&state, &same));
        let other = state_of_dir(root.path()).expect("ある").expect("ある");
        assert!(!Arc::ptr_eq(&state, &other));
    }
}
