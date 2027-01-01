//! banto-hub の品質（Good / Bad / Stale）を OPC UA StatusCode へ写す。
//!
//! 数値は OPC 10000-6 の StatusCode 表、async-opcua 0.19 の定数と一致する
//! （サーバークレートの単体テストが突き合わせる）。Bad の細分化はしない
//! （2026-10-15 オーナー決定）。Good / Bad / Stale の 3 値を維持する。

/// 収集側の品質。banto-hub の現在値は Good / Bad / Stale の 3 値。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Quality {
    /// 直近の取得が成功している。
    Good,
    /// 取得に失敗している、または値が無い。原因（通信断かタグ単位か）は分けない。
    Bad,
    /// 以前の値は残っているが、更新が止まっている。
    Stale,
}

/// OPC UA StatusCode の、このライブラリが名前を持つ部分集合。
///
/// 未知のコードも数値のまま保持できる。深刻度ビット（上位 2 ビット）は
/// OPC UA の規定どおり Good = 00、Uncertain = 01、Bad = 10。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct StatusCode(u32);

impl StatusCode {
    /// `Good`（0x00000000）。
    pub const GOOD: Self = Self(0x0000_0000);
    /// `Bad`（0x80000000）。原因を特定しない失敗。
    pub const BAD: Self = Self(0x8000_0000);
    /// `UncertainLastUsableValue`（0x40900000）。更新が止まった最後の値。
    pub const UNCERTAIN_LAST_USABLE_VALUE: Self = Self(0x4090_0000);
    /// `BadNodeIdUnknown`（0x80340000）。削除されたノードの購読へ返す候補。
    pub const BAD_NODE_ID_UNKNOWN: Self = Self(0x8034_0000);
    /// `BadNotWritable`（0x803B0000）。書けないノード、または Value 以外の属性への Write。
    pub const BAD_NOT_WRITABLE: Self = Self(0x803B_0000);
    /// `BadUserAccessDenied`（0x801F0000）。主体に書き込みの権限が無い。
    pub const BAD_USER_ACCESS_DENIED: Self = Self(0x801F_0000);
    /// `BadTypeMismatch`（0x80740000）。書く値の型がノードと違う。
    pub const BAD_TYPE_MISMATCH: Self = Self(0x8074_0000);
    /// `BadOutOfRange`（0x803C0000）。書く値が範囲外。
    pub const BAD_OUT_OF_RANGE: Self = Self(0x803C_0000);
    /// `BadOutOfService`（0x808D0000）。書き込みを受け付けていない。
    pub const BAD_OUT_OF_SERVICE: Self = Self(0x808D_0000);
    /// `BadRequestNotAllowed`（0x80E40000）。書き込みの回数制限。
    pub const BAD_REQUEST_NOT_ALLOWED: Self = Self(0x80E4_0000);
    /// `BadCommunicationError`（0x80050000）。機器との通信に失敗した。
    pub const BAD_COMMUNICATION_ERROR: Self = Self(0x8005_0000);
    /// `BadInternalError`（0x80020000）。内部エラー。
    pub const BAD_INTERNAL_ERROR: Self = Self(0x8002_0000);
    /// `BadTimeout`（0x800A0000）。機器へ送った後、結果が分からない。
    pub const BAD_TIMEOUT: Self = Self(0x800A_0000);
    /// `BadUnknownResponse`（0x80090000）。応答の結果の数が合わない、または想定外の応答。
    pub const BAD_UNKNOWN_RESPONSE: Self = Self(0x8009_0000);
    /// `BadConnectionClosed`（0x80AE0000）。要求の後に接続が閉じた、または張り直された。
    pub const BAD_CONNECTION_CLOSED: Self = Self(0x80AE_0000);
    /// `BadWaitingForInitialData`（0x80320000）。購読の最初の通知がまだ届いていない。
    pub const BAD_WAITING_FOR_INITIAL_DATA: Self = Self(0x8032_0000);
    /// `BadTooManyMonitoredItems`（0x80DB0000）。購読に入れられる MonitoredItem の数を超えた。
    pub const BAD_TOO_MANY_MONITORED_ITEMS: Self = Self(0x80DB_0000);
    /// `BadNotSupported`（0x803D0000）。クライアントが扱えない値（配列や対応しない型）。
    pub const BAD_NOT_SUPPORTED: Self = Self(0x803D_0000);
    /// `BadTooManyOperations`（0x80100000）。要求のノード数がサーバーの上限を超えた。
    pub const BAD_TOO_MANY_OPERATIONS: Self = Self(0x8010_0000);
    /// `BadNodeIdInvalid`（0x80330000）。NodeId の形がそのサーバーで正しくない。
    pub const BAD_NODE_ID_INVALID: Self = Self(0x8033_0000);
    /// `BadAttributeIdInvalid`（0x80350000）。ノードがその属性を持たない（Description など任意の属性）。
    pub const BAD_ATTRIBUTE_ID_INVALID: Self = Self(0x8035_0000);

    /// 32 ビットの生値を返す。
    pub const fn code(self) -> u32 {
        self.0
    }

    /// 生値から作る。既知の定数以外も受け取れる。
    pub const fn from_code(code: u32) -> Self {
        Self(code)
    }

    /// 深刻度が Good か。
    pub const fn is_good(self) -> bool {
        self.0 & 0xC000_0000 == 0
    }

    /// 深刻度が Uncertain か。
    pub const fn is_uncertain(self) -> bool {
        self.0 & 0xC000_0000 == 0x4000_0000
    }

    /// 深刻度が Bad か。
    pub const fn is_bad(self) -> bool {
        self.0 & 0xC000_0000 == 0x8000_0000
    }
}

impl std::fmt::Display for StatusCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let name = match self.0 {
            0x0000_0000 => "Good",
            0x8000_0000 => "Bad",
            0x4090_0000 => "UncertainLastUsableValue",
            0x8034_0000 => "BadNodeIdUnknown",
            0x803B_0000 => "BadNotWritable",
            0x801F_0000 => "BadUserAccessDenied",
            0x8074_0000 => "BadTypeMismatch",
            0x803C_0000 => "BadOutOfRange",
            0x808D_0000 => "BadOutOfService",
            0x80E4_0000 => "BadRequestNotAllowed",
            0x8005_0000 => "BadCommunicationError",
            0x8002_0000 => "BadInternalError",
            0x8009_0000 => "BadUnknownResponse",
            0x80AE_0000 => "BadConnectionClosed",
            0x8032_0000 => "BadWaitingForInitialData",
            0x80DB_0000 => "BadTooManyMonitoredItems",
            0x803D_0000 => "BadNotSupported",
            0x8010_0000 => "BadTooManyOperations",
            _ => return write!(f, "StatusCode(0x{:08X})", self.0),
        };
        f.write_str(name)
    }
}

/// 品質を StatusCode へ写す。Bad の細分化はしない（2026-10-15 オーナー決定）。
pub const fn status_code_for_quality(quality: Quality) -> StatusCode {
    match quality {
        Quality::Good => StatusCode::GOOD,
        Quality::Bad => StatusCode::BAD,
        Quality::Stale => StatusCode::UNCERTAIN_LAST_USABLE_VALUE,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn good_bad_and_stale_map_to_status_codes() {
        assert_eq!(status_code_for_quality(Quality::Good), StatusCode::GOOD);
        assert_eq!(status_code_for_quality(Quality::Bad), StatusCode::BAD);
        assert_eq!(
            status_code_for_quality(Quality::Stale),
            StatusCode::UNCERTAIN_LAST_USABLE_VALUE
        );
    }

    #[test]
    fn severity_bits_match_the_opc_ua_classes() {
        assert!(StatusCode::GOOD.is_good());
        assert!(StatusCode::UNCERTAIN_LAST_USABLE_VALUE.is_uncertain());
        assert!(StatusCode::BAD.is_bad());
        assert!(StatusCode::BAD_NODE_ID_UNKNOWN.is_bad());
        assert!(!StatusCode::BAD.is_uncertain());
    }

    #[test]
    fn display_uses_the_symbolic_name_for_known_codes() {
        assert_eq!(StatusCode::GOOD.to_string(), "Good");
        assert_eq!(
            StatusCode::UNCERTAIN_LAST_USABLE_VALUE.to_string(),
            "UncertainLastUsableValue"
        );
        assert_eq!(
            StatusCode::from_code(0x1).to_string(),
            "StatusCode(0x00000001)"
        );
    }
}
