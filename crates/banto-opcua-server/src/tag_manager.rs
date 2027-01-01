//! タグを置く node manager（ADR-0004）。
//!
//! 読み取りと購読は async-opcua の `InMemoryNodeManagerImpl` の既定実装に任せ、
//! 書き込みだけを自前で扱う。Write はノードの値を書き換えず、検査を通った
//! ものだけを利用者の [`WriteHandler`] へ渡す。ハンドラーが無ければすべて
//! `BadNotWritable`。

use std::{
    collections::{HashMap, HashSet},
    num::NonZeroUsize,
    sync::{Arc, Mutex},
};

use async_trait::async_trait;
use opcua::{
    server::{
        CreateMonitoredItem, MonitoredItemHandle,
        address_space::{AccessLevel, AddressSpace, NodeType, user_access_level},
        diagnostics::NamespaceMetadata,
        node_manager::{
            MonitoredItemRef, NodeManagerBuilder, RequestContext, ServerContext, WriteNode,
            memory::{InMemoryNodeManager, InMemoryNodeManagerBuilder, InMemoryNodeManagerImpl},
        },
    },
    sync::RwLock,
    types::{AttributeId, NodeId, NumericRange, StatusCode, TimestampsToReturn, Variant},
};
use tokio::sync::Semaphore;

use banto_opcua_core::{MappedValue, WriteClient, WriteRequest, status_code_for_write_rejection};

use crate::{WriteHandler, reading, security};

pub(crate) type TagNodeManager = InMemoryNodeManager<TagNodeManagerImpl>;

/// 動的タグの外部名。NodeId の文字列は名前のドットで曖昧になるので、登録時の
/// 名前をそのまま持つ。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TagName {
    pub connection: String,
    pub group: String,
    pub tag: String,
}

/// タグの Value の MonitoredItem（購読の監視項目）の登録数。試験・診断用。
///
/// 周期 Read（Read サービス）は MonitoredItem を作らないので、購読か周期 Read かを
/// 区別できる。数えるのは Value 属性の項目だけで、作成が成功し、その時点でタグが
/// 登録されていたものに限る。`remove_tag` で削除している間に作られた項目は数えず、
/// その解除も `live` を減らさない（同じ名前で戻した後に作った別の項目の数を守るため、
/// 数えた項目のハンドルだけを減らす）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MonitoredItemCounts {
    /// サーバーの NodeManager が作成を受け付けた累計（購読への登録の完了より前に数える）。
    /// 再接続での再登録も 1 件ずつ増える。
    pub created: u64,
    /// いま存在する、数えた MonitoredItem の数。作成で 1 増え、async-opcua が
    /// 数えた項目について `delete_monitored_items` を呼ぶたびに 1 減る。クライアントの `disconnect`
    /// （購読の削除とセッションを閉じる要求）では 0 に戻る（`tests/monitored_item_counts.rs`）。
    /// クライアントのタスクを捨てただけの突然の切断では、サーバーがセッションを
    /// 期限切れにするまで減らない（試験では 200 秒待っても戻らなかった）ので、
    /// その間の `live` は実際の購読者の数より多いことがある。`created` にその制限はない。
    pub live: u64,
}

/// 書き込みの経路。ハンドラーと、同時に走るハンドラーの数の上限、書けないタグも渡すか。
pub(crate) struct WritePath {
    pub handler: Arc<dyn WriteHandler>,
    pub permits: Arc<Semaphore>,
    pub forward_non_writable: bool,
}

impl WritePath {
    pub fn new(
        handler: Arc<dyn WriteHandler>,
        max_concurrent: NonZeroUsize,
        forward_non_writable: bool,
    ) -> Self {
        Self {
            handler,
            permits: Arc::new(Semaphore::new(max_concurrent.get())),
            forward_non_writable,
        }
    }
}

pub(crate) fn node_manager(
    namespace_uri: String,
    name: &'static str,
    write: Option<WritePath>,
) -> impl NodeManagerBuilder {
    InMemoryNodeManagerBuilder::new(
        move |context: ServerContext, address_space: &mut AddressSpace| {
            // SimpleNodeManager と同じく、型ツリーとアドレス空間の両方へ名前空間を登録する。
            let namespace_index = context
                .type_tree
                .write()
                .namespaces_mut()
                .add_namespace(&namespace_uri);
            address_space.add_namespace(&namespace_uri, namespace_index);
            TagNodeManagerImpl {
                namespaces: vec![NamespaceMetadata {
                    namespace_uri,
                    namespace_index,
                    ..Default::default()
                }],
                name,
                write,
                tags: RwLock::new(HashMap::new()),
                monitored: Mutex::new(MonitoredState::default()),
            }
        },
    )
}

/// 監視項目の数の台帳。数えたハンドルを覚え、削除ではそれだけを減らす。
#[derive(Default)]
struct MonitoredState {
    counts: HashMap<NodeId, MonitoredItemCounts>,
    /// 数えた項目のハンドル。削除中のタグで作った項目は入らない。
    counted: HashSet<MonitoredItemHandle>,
}

pub(crate) struct TagNodeManagerImpl {
    namespaces: Vec<NamespaceMetadata>,
    name: &'static str,
    write: Option<WritePath>,
    /// 動的タグの外部名。アドレス空間の write ロックの中で更新し、read ロックの
    /// 中で読む（ロックの順はアドレス空間が先）。
    tags: RwLock<HashMap<NodeId, TagName>>,
    /// Value の MonitoredItem の数（ノードごと）。短い区間でしか持たない同期の
    /// ロックで、await をまたがない。
    monitored: Mutex<MonitoredState>,
}

impl TagNodeManagerImpl {
    /// ハンドラーがあり、タグを書き込み可にできるか。
    pub fn accepts_writes(&self) -> bool {
        self.write.is_some()
    }

    pub fn tags(&self) -> &RwLock<HashMap<NodeId, TagName>> {
        &self.tags
    }

    /// ノードの Value の MonitoredItem の数。一度も作られていなければ 0 と 0。
    pub fn monitored_items(&self, node: &NodeId) -> MonitoredItemCounts {
        self.monitored
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .counts
            .get(node)
            .copied()
            .unwrap_or_default()
    }
}

#[async_trait]
impl InMemoryNodeManagerImpl for TagNodeManagerImpl {
    async fn init(&self, _address_space: &mut AddressSpace, _context: ServerContext) {}

    fn name(&self) -> &str {
        self.name
    }

    fn namespaces(&self) -> Vec<NamespaceMetadata> {
        self.namespaces.clone()
    }

    /// 既定の実装（現在値を読んで初期値にし、Good を返す）と同じ処理をして、
    /// 作成が通ったタグの Value の項目を数える。
    async fn create_value_monitored_items(
        &self,
        context: &RequestContext,
        address_space: &RwLock<AddressSpace>,
        items: &mut [&mut &mut CreateMonitoredItem],
    ) {
        let to_read: Vec<_> = items.iter().map(|item| item.item_to_monitor()).collect();
        let values = self
            .read_values(
                context,
                address_space,
                &to_read,
                0.0,
                TimestampsToReturn::Both,
            )
            .await;
        let mut created = Vec::new(); // (NodeId, 作成のハンドル)
        for (value, item) in values.into_iter().zip(items.iter_mut()) {
            if value.status() != StatusCode::BadAttributeIdInvalid {
                item.set_initial_value(value);
            }
            item.set_status(StatusCode::Good);
            if item.status_code().is_good()
                && item.item_to_monitor().attribute_id == AttributeId::Value
            {
                created.push((item.item_to_monitor().node_id.clone(), item.handle()));
            }
        }
        // 外部名を持つ（登録中の）タグだけを数える。
        let tags = self.tags.read();
        let mut state = self
            .monitored
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for (node, handle) in created
            .into_iter()
            .filter(|(node, _)| tags.contains_key(node))
        {
            if state.counted.insert(handle) {
                let entry = state.counts.entry(node).or_default();
                entry.created += 1;
                entry.live += 1;
            }
        }
    }

    async fn delete_monitored_items(&self, _context: &RequestContext, items: &[&MonitoredItemRef]) {
        let mut state = self
            .monitored
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for item in items {
            // 数えたハンドルだけを減らす。削除中のタグで作った項目は数えていないので、
            // 同じ NodeId の別の項目の数を減らさない。
            if item.attribute() == AttributeId::Value
                && state.counted.remove(&item.handle())
                && let Some(entry) = state.counts.get_mut(item.node_id())
            {
                entry.live = entry.live.saturating_sub(1);
            }
        }
    }

    async fn write(
        &self,
        context: &RequestContext,
        address_space: &RwLock<AddressSpace>,
        nodes_to_write: &mut [&mut WriteNode],
    ) -> Result<(), StatusCode> {
        let Some(write) = &self.write else {
            for node in nodes_to_write.iter_mut() {
                node.set_status(StatusCode::BadNotWritable);
            }
            return Ok(());
        };
        let client = write_client(context);
        let security = security::write_security(context);
        // 主体は Anonymous か、照合を通した UserName だけ（ADR-0009）。
        let principal = security::principal_of(&context.token);
        for node in nodes_to_write.iter_mut() {
            // CloseSession の後は残りを始めない。TCP だけが切れたときは、fork が
            // サービスの呼び出しごと中止する（ADR-0004）。
            if !context.session.read().is_activated() {
                node.set_status(StatusCode::BadSessionClosed);
                continue;
            }
            // 検査はロックの中で終え、ハンドラーを待つ間はロックを持たない。
            let checked = check_write(
                context,
                &address_space.read(),
                &self.tags.read(),
                node,
                write.forward_non_writable,
            )
            .and_then(|checked| {
                let principal = principal.clone().ok_or(StatusCode::BadUserAccessDenied)?;
                Ok((checked, principal))
            });
            let request = match checked {
                Ok(((name, value), principal)) => WriteRequest::new(
                    name.connection,
                    name.group,
                    name.tag,
                    value,
                    principal,
                    client.clone(),
                    security.clone(),
                ),
                Err(status) => {
                    node.set_status(status);
                    continue;
                }
            };
            // 上限では待たずに断る。待ち行列にすると応答待ちのタスクが積み上がる。
            let Ok(permit) = write.permits.clone().try_acquire_owned() else {
                node.set_status(StatusCode::BadResourceUnavailable);
                continue;
            };
            let handler = write.handler.clone();
            // 要求が捨てられても、始めた 1 件は最後まで走らせる。
            let result = tokio::spawn(async move {
                let _permit = permit;
                handler.write(request).await
            })
            .await;
            node.set_status(match result {
                Ok(Ok(())) => StatusCode::Good,
                Ok(Err(rejection)) => {
                    StatusCode::from(status_code_for_write_rejection(rejection).code())
                }
                Err(_) => StatusCode::BadInternalError,
            });
        }
        Ok(())
    }
}

fn write_client(context: &RequestContext) -> WriteClient {
    let session = context.session.read();
    let application = session.application_description();
    WriteClient::new(
        session.endpoint_url().as_ref(),
        session.session_id().to_string(),
        session.session_name(),
        application.application_uri.as_ref(),
        application.application_name.text.as_ref(),
    )
}

/// ADR-0004 の「サーバーが返すもの」の検査。`forward_non_writable` なら、動的タグの
/// AccessLevel と UserAccessLevel は見ない（書けるかはハンドラーが決める）。
fn check_write(
    context: &RequestContext,
    space: &AddressSpace,
    tags: &HashMap<NodeId, TagName>,
    node: &WriteNode,
    forward_non_writable: bool,
) -> Result<(TagName, MappedValue), StatusCode> {
    let request = node.value();
    let found = space
        .find(&request.node_id)
        .ok_or(StatusCode::BadNodeIdUnknown)?;
    let NodeType::Variable(variable) = found else {
        return Err(StatusCode::BadNotWritable);
    };
    if request.attribute_id != AttributeId::Value {
        return Err(StatusCode::BadNotWritable);
    }
    // 外部名を持つのは動的タグだけ。サンプルタグとタグのプロパティはここで断る。
    let name = tags
        .get(&request.node_id)
        .ok_or(StatusCode::BadNotWritable)?;
    if !forward_non_writable {
        if !variable.access_level().contains(AccessLevel::CURRENT_WRITE) {
            return Err(StatusCode::BadNotWritable);
        }
        if !user_access_level(context, found).contains(AccessLevel::CURRENT_WRITE) {
            return Err(StatusCode::BadUserAccessDenied);
        }
    }
    if request.index_range != NumericRange::None {
        return Err(StatusCode::BadIndexRangeNoData);
    }
    if request.value.status.is_some_and(|status| !status.is_good()) {
        return Err(StatusCode::BadWriteNotSupported);
    }
    let value = request
        .value
        .value
        .clone()
        .and_then(mapped_value)
        .filter(|value| variable.data_type() == reading::data_type_id(value.data_type()))
        .ok_or(StatusCode::BadTypeMismatch)?;
    if !value.is_publishable_as(value.data_type()) {
        return Err(StatusCode::BadOutOfRange);
    }
    Ok((name.clone(), value))
}

/// Write の Variant を core の値へ写す。公開する型に無い Variant と null の String は `None`。
fn mapped_value(variant: Variant) -> Option<MappedValue> {
    Some(match variant {
        Variant::Boolean(value) => MappedValue::Boolean(value),
        Variant::Int16(value) => MappedValue::Int16(value),
        Variant::UInt16(value) => MappedValue::UInt16(value),
        Variant::Int32(value) => MappedValue::Int32(value),
        Variant::UInt32(value) => MappedValue::UInt32(value),
        Variant::Int64(value) => MappedValue::Int64(value),
        Variant::UInt64(value) => MappedValue::UInt64(value),
        Variant::Float(value) => MappedValue::Float(value),
        Variant::Double(value) => MappedValue::Double(value),
        Variant::String(value) => MappedValue::String(value.value().clone()?),
        _ => return None,
    })
}
