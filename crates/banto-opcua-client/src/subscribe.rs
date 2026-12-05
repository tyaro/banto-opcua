//! 購読モードの最新値の表と、購読の失敗の知らせ（ADR-0006）。
//!
//! 通知のコールバックは async-opcua のイベントループの中で、購読の状態のロックを
//! 持ったまま呼ばれる。そこでは表を短いロックで書き換えるだけにし、待つ処理や
//! `Session` の呼び出しはしない。

use std::{
    collections::HashMap,
    sync::atomic::{AtomicBool, AtomicU32, Ordering},
};

use banto_opcua_core::StatusCode;
use opcua::types::{DataValue, StatusCode as UaStatusCode};

use crate::NodeReading;

/// 登録したノード 1 つぶんの行。
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Slot {
    pub(crate) reading: NodeReading,
    /// MonitoredItem の作成に成功したか（成功を見込んで作る前から真にする）。偽の行は
    /// 通知を受けず、登録し直すまで作成の StatusCode のまま。
    pub(crate) created: bool,
    /// MonitoredItem の `client_handle`。作らなかった行は 0（async-opcua では 0 が
    /// 「クライアントが振る」の意味なので、こちらからは振らない）。
    pub(crate) handle: u32,
}

impl Slot {
    /// `handle` で MonitoredItem を作る行。`carried` があればそれまでの値を引き継ぎ、
    /// 無ければ最初の通知待ち。
    pub(crate) fn monitoring(carried: Option<NodeReading>, handle: u32) -> Self {
        Self {
            reading: carried.unwrap_or(NodeReading::without_value(
                StatusCode::BAD_WAITING_FOR_INITIAL_DATA,
            )),
            created: true,
            handle,
        }
    }

    /// MonitoredItem を作らなかった、または作成に失敗した行。
    pub(crate) fn failed(status: StatusCode) -> Self {
        Self {
            reading: NodeReading::without_value(status),
            created: false,
            handle: 0,
        }
    }
}

/// 接続の中で `client_handle` を振る。1 から単調に増やし、同じ接続では同じ番号を
/// 二度と振らない（一周する 2^32 - 1 個までは）。0 は飛ばす。
///
/// `client_handle` を登録の位置から決めると、取り消した行の位置に後から足した行が
/// 同じ番号を使う。取り消した MonitoredItem がサーバーに残っていると（作成の途中の
/// 失敗・タイムアウト・取り消し）、その通知が新しい行へ入って値を取り違える。番号を
/// 使い回さなければ、残った MonitoredItem の通知はどの行にも当たらず捨てられる。
#[derive(Debug)]
pub(crate) struct ClientHandles(AtomicU32);

impl Default for ClientHandles {
    fn default() -> Self {
        Self(AtomicU32::new(1))
    }
}

impl ClientHandles {
    pub(crate) fn next(&self) -> u32 {
        loop {
            let handle = self.0.fetch_add(1, Ordering::Relaxed);
            if handle != 0 {
                return handle;
            }
        }
    }
}

/// 登録した並びの位置で引ける最新値の表。
#[derive(Debug, Default)]
pub(crate) struct Table {
    /// いまの登録の番号。購読を作り直すたびに変わり、古い購読の通知はこれで捨てる。
    pub(crate) registration: u64,
    pub(crate) slots: Vec<Slot>,
    /// `client_handle` から行の位置を引く。作る行（`handle` が 0 でない行）だけを入れる。
    positions: HashMap<u32, usize>,
    /// いまの登録の購読をサーバーが捨てたと知らせた（StatusChangeNotification が Bad）。
    pub(crate) lost: bool,
}

impl Table {
    /// 新しい登録に入れ替える。
    pub(crate) fn replace(&mut self, registration: u64, slots: Vec<Slot>) {
        self.registration = registration;
        self.slots = Vec::new();
        self.positions.clear();
        self.push(slots);
        self.lost = false;
    }

    fn push(&mut self, slots: Vec<Slot>) {
        for slot in slots {
            if slot.handle != 0 {
                self.positions.insert(slot.handle, self.slots.len());
            }
            self.slots.push(slot);
        }
    }

    /// 通知を表へ入れる。古い登録の通知、表に無い `client_handle`（取り消した行・
    /// 知らない番号）、作成に失敗した行への通知は捨てる。
    pub(crate) fn apply(&mut self, registration: u64, client_handle: u32, value: DataValue) {
        if registration != self.registration {
            return;
        }
        let Some(&position) = self.positions.get(&client_handle) else {
            return;
        };
        if let Some(slot) = self.slots.get_mut(position)
            && slot.created
            && slot.handle == client_handle
        {
            slot.reading = NodeReading::from_data_value(value);
        }
    }

    /// 購読の失効の知らせ。古い登録の知らせは捨てる。
    pub(crate) fn mark_lost(&mut self, registration: u64) {
        if registration == self.registration {
            self.lost = true;
        }
    }

    /// 同じ登録のまま、末尾に行を足す。既存の行・値・`lost` には触らない。登録が
    /// 替わっていれば何もせず偽を返す。
    pub(crate) fn extend(&mut self, registration: u64, slots: Vec<Slot>) -> bool {
        if registration != self.registration {
            return false;
        }
        self.push(slots);
        true
    }

    /// [`Self::extend`] を取り消す: 同じ登録なら、前から `len` 行だけを残す。取り消した
    /// 行の `client_handle` は表から消すので、その番号の通知はもう入らない。
    pub(crate) fn truncate(&mut self, registration: u64, len: usize) {
        if registration != self.registration || len >= self.slots.len() {
            return;
        }
        for slot in self.slots.drain(len..) {
            self.positions.remove(&slot.handle);
        }
    }

    /// 作成の結果を行へ入れる。Bad の行は通知を受けなくなる。
    pub(crate) fn set_created(&mut self, registration: u64, position: usize, status: StatusCode) {
        if registration != self.registration || !status.is_bad() {
            return;
        }
        if let Some(slot) = self.slots.get_mut(position) {
            self.positions.remove(&slot.handle);
            *slot = Slot::failed(status);
        }
    }

    pub(crate) fn readings(&self) -> Vec<NodeReading> {
        self.slots.iter().map(|slot| slot.reading.clone()).collect()
    }
}

/// イベントループから見た Publish の失敗。どの購読の失敗かは分からないので、
/// 購読を作り直すときに消す。
#[derive(Debug, Default)]
pub(crate) struct PublishSignals {
    /// 通知を落としたかもしれない。購読を作り直して最新にする。
    failed: AtomicBool,
    /// 購読がサーバーに無い（`BadNoSubscription` / `BadSubscriptionIdInvalid`）。
    lost: AtomicBool,
}

impl PublishSignals {
    /// `PublishFailed` を分ける。`BadTooManyPublishRequests` は、サーバーが Publish の数を
    /// 抑えただけなので数えない。
    pub(crate) fn on_publish_failed(&self, status: UaStatusCode) {
        match status {
            UaStatusCode::BadNoSubscription | UaStatusCode::BadSubscriptionIdInvalid => {
                self.lost.store(true, Ordering::SeqCst);
            }
            UaStatusCode::BadTooManyPublishRequests => {}
            _ => self.failed.store(true, Ordering::SeqCst),
        }
    }

    pub(crate) fn failed(&self) -> bool {
        self.failed.load(Ordering::SeqCst)
    }

    pub(crate) fn lost(&self) -> bool {
        self.lost.load(Ordering::SeqCst)
    }

    /// 購読が無い（`lost`）の知らせだけを消す。購読を作った後、それより前に送った Publish の
    /// 遅れた `BadNoSubscription` を消すのに使う。
    pub(crate) fn clear_lost(&self) {
        self.lost.store(false, Ordering::SeqCst);
    }

    /// 購読を作り直す前に消す。
    pub(crate) fn clear(&self) {
        self.failed.store(false, Ordering::SeqCst);
        self.lost.store(false, Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use opcua::types::Variant;

    use super::*;
    use banto_opcua_core::ScalarValue;

    fn value(number: f64) -> DataValue {
        DataValue {
            value: Some(Variant::Double(number)),
            ..Default::default()
        }
    }

    fn table(registration: u64) -> Table {
        let mut table = Table::default();
        table.replace(
            registration,
            vec![
                Slot::monitoring(None, 1),
                Slot::failed(StatusCode::BAD_NODE_ID_UNKNOWN),
                Slot::monitoring(None, 3),
            ],
        );
        table
    }

    #[test]
    fn new_rows_wait_for_the_initial_notification() {
        let table = table(1);
        let readings = table.readings();
        assert_eq!(readings[0].status, StatusCode::BAD_WAITING_FOR_INITIAL_DATA);
        assert_eq!(readings[0].value, None);
        assert_eq!(readings[1].status, StatusCode::BAD_NODE_ID_UNKNOWN);
    }

    #[test]
    fn notifications_update_the_row_with_that_handle() {
        let mut table = table(1);
        table.apply(1, 3, value(2.5));
        assert_eq!(table.readings()[2].value, Some(ScalarValue::Double(2.5)));
        assert_eq!(table.readings()[2].status, StatusCode::GOOD);
    }

    #[test]
    fn stale_registration_unknown_handle_and_failed_rows_are_ignored() {
        let mut table = table(2);
        let before = table.readings();
        table.apply(1, 1, value(1.0));
        table.apply(2, 0, value(1.0));
        table.apply(2, 9, value(1.0));
        table.apply(2, 2, value(1.0));
        assert_eq!(table.readings(), before);
    }

    #[test]
    fn failed_creation_keeps_its_status_against_later_notifications() {
        let mut table = table(1);
        table.set_created(1, 2, StatusCode::BAD_TOO_MANY_MONITORED_ITEMS);
        table.set_created(1, 0, StatusCode::GOOD);
        table.apply(1, 3, value(1.0));
        assert_eq!(
            table.readings()[2].status,
            StatusCode::BAD_TOO_MANY_MONITORED_ITEMS
        );
        assert_eq!(
            table.readings()[0].status,
            StatusCode::BAD_WAITING_FOR_INITIAL_DATA
        );
    }

    #[test]
    fn carried_values_stay_until_the_new_registration_notifies() {
        let carried = NodeReading::new(Some(ScalarValue::Double(9.0)), StatusCode::GOOD, None);
        let mut table = Table::default();
        table.replace(5, vec![Slot::monitoring(Some(carried.clone()), 1)]);
        table.apply(4, 1, value(1.0));
        assert_eq!(table.readings(), vec![carried]);
        table.apply(5, 1, value(3.0));
        assert_eq!(table.readings()[0].value, Some(ScalarValue::Double(3.0)));
    }

    #[test]
    fn lost_is_only_for_the_current_registration_and_cleared_on_replace() {
        let mut table = table(3);
        table.mark_lost(2);
        assert!(!table.lost);
        table.mark_lost(3);
        assert!(table.lost);
        table.replace(4, Vec::new());
        assert!(!table.lost);
    }

    #[test]
    fn extending_keeps_existing_rows_and_new_rows_wait_for_data() {
        let mut table = table(1);
        table.apply(1, 1, value(4.0));
        table.set_created(1, 2, StatusCode::GOOD);
        let before = table.readings();
        assert!(table.extend(
            1,
            vec![Slot::monitoring(None, 4), Slot::monitoring(None, 5)]
        ));
        let readings = table.readings();
        assert_eq!(&readings[..3], &before[..]);
        assert_eq!(readings[0].value, Some(ScalarValue::Double(4.0)));
        assert_eq!(readings[3].status, StatusCode::BAD_WAITING_FOR_INITIAL_DATA);
        assert_eq!(readings[4].status, StatusCode::BAD_WAITING_FOR_INITIAL_DATA);
        // 足した行も同じ登録の、その行の番号の通知で更新され、作成の失敗も入る。
        table.apply(1, 4, value(7.0));
        table.set_created(1, 4, StatusCode::BAD_TOO_MANY_MONITORED_ITEMS);
        table.apply(1, 5, value(8.0));
        let readings = table.readings();
        assert_eq!(readings[3].value, Some(ScalarValue::Double(7.0)));
        assert_eq!(readings[4].status, StatusCode::BAD_TOO_MANY_MONITORED_ITEMS);
        assert_eq!(readings[0].value, Some(ScalarValue::Double(4.0)));
    }

    #[test]
    fn extending_a_stale_registration_does_nothing() {
        let mut table = table(2);
        table.mark_lost(2);
        assert!(!table.extend(1, vec![Slot::monitoring(None, 4)]));
        assert_eq!(table.slots.len(), 3);
        assert!(table.extend(2, vec![Slot::monitoring(None, 5)]));
        assert!(table.lost, "足しても失った印は消さない");
    }

    #[test]
    fn truncating_restores_only_the_previous_rows() {
        let mut table = table(1);
        table.apply(1, 1, value(4.0));
        let before = table.readings();
        assert!(table.extend(1, vec![Slot::monitoring(None, 4)]));
        table.truncate(0, 3);
        assert_eq!(table.slots.len(), 4, "別の登録の取り消しは効かない");
        table.truncate(1, 3);
        assert_eq!(table.readings(), before);
    }

    #[test]
    fn handles_are_looked_up_regardless_of_position() {
        let mut table = Table::default();
        table.replace(
            1,
            vec![Slot::monitoring(None, 20), Slot::monitoring(None, 10)],
        );
        table.apply(1, 10, value(1.0));
        table.apply(1, 1, value(9.0));
        table.apply(1, 2, value(9.0));
        let readings = table.readings();
        assert_eq!(readings[1].value, Some(ScalarValue::Double(1.0)));
        assert_eq!(
            readings[0].status,
            StatusCode::BAD_WAITING_FOR_INITIAL_DATA,
            "位置 + 1 の番号では入らない"
        );
    }

    #[test]
    fn a_truncated_rows_handle_never_reaches_a_row_added_later() {
        // monitor_more の取り消し: 足した行（番号 4）を取り消し、同じ位置に別のノードの行
        // （番号 5）を足す。取り消した MonitoredItem がサーバーに残って番号 4 の通知を
        // 送ってきても、どの行にも入らない。
        let mut table = table(1);
        table.apply(1, 1, value(4.0));
        assert!(table.extend(1, vec![Slot::monitoring(None, 4)]));
        table.truncate(1, 3);
        assert!(table.extend(1, vec![Slot::monitoring(None, 5)]));
        let before = table.readings();
        table.apply(1, 4, value(99.0));
        assert_eq!(table.readings(), before, "取り消した行の番号の通知は捨てる");
        table.apply(1, 5, value(7.0));
        let readings = table.readings();
        assert_eq!(readings[3].value, Some(ScalarValue::Double(7.0)));
        assert_eq!(readings[0].value, Some(ScalarValue::Double(4.0)));
    }

    #[test]
    fn a_row_that_failed_creation_drops_its_handle() {
        let mut table = table(1);
        table.set_created(1, 2, StatusCode::BAD_TOO_MANY_MONITORED_ITEMS);
        assert!(!table.positions.contains_key(&3));
        table.truncate(1, 2);
        assert!(table.extend(1, vec![Slot::monitoring(None, 6)]));
        table.apply(1, 3, value(1.0));
        assert_eq!(
            table.readings()[2].status,
            StatusCode::BAD_WAITING_FOR_INITIAL_DATA
        );
    }

    #[test]
    fn client_handles_increase_and_skip_zero() {
        let handles = ClientHandles::default();
        assert_eq!(handles.next(), 1);
        assert_eq!(handles.next(), 2);
        let wrapping = ClientHandles(AtomicU32::new(u32::MAX));
        assert_eq!(wrapping.next(), u32::MAX);
        assert_eq!(wrapping.next(), 1, "0 は振らない");
    }

    #[test]
    fn publish_failures_are_classified() {
        let signals = PublishSignals::default();
        signals.on_publish_failed(UaStatusCode::BadTooManyPublishRequests);
        assert!(!signals.failed() && !signals.lost());
        signals.on_publish_failed(UaStatusCode::BadTimeout);
        assert!(signals.failed() && !signals.lost());
        signals.on_publish_failed(UaStatusCode::BadNoSubscription);
        assert!(signals.lost());
        signals.clear();
        signals.on_publish_failed(UaStatusCode::BadSubscriptionIdInvalid);
        assert!(signals.lost() && !signals.failed());
    }
}
