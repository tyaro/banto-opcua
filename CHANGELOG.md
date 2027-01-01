# Changelog

このファイルは [Keep a Changelog](https://keepachangelog.com/) の分類に近づける。
バージョンは git タグで配る（banto ADR-0011）。crates.io は未公開。

## [Unreleased]

## [0.5.0] - 2027-01-02

書き込みハンドラーに、確かめた相手の情報を渡す（ADR-0004 の 2027-01-01 の追記、banto-industrial#653）。サーバーは、セッションと接続を、始めたときの証明書に結び付ける。互換でない変更は「変更」に 3 つある。取り込む側は `tag = "v0.5.0"` を使う。

### 追加

- core の `WriteRequest::security`（`WriteSecurity`）。要求が届いた接続（`request`）と、セッションを作ったときの接続（`session`）の、SecurityPolicy・MessageSecurityMode・クライアントの証明書を `ConnectionSecurity` で別々に持つ。扱わない SecurityPolicy や読めない証明書は、平文の接続（`ConnectionSecurity::UNPROTECTED`）と同じ値になる。証明書の拇印と SHA-256 は `TrustList` の一覧と一致する。
- `WriteSecurity::encrypted_client_certificate()`。両方の接続が SignAndEncrypt で、証明書の SHA-256 が同じときだけ、その証明書を返す。
- core の `AcceptedUser`。利用者の照合が、通した利用者に利用する側の識別子を `with_id` で付けられ、`WritePrincipal::User` の `id` に載る。
- core の `WriteRejection::OutcomeUnknown` と `StatusCode::BAD_TIMEOUT`。機器へ送った後で結果が分からないことを `BadTimeout` で返す。機器へ届いているかもしれないので、クライアントは自動で送り直さないこと。
- サーバーの `ServerConfig::forward_non_writable_writes`（`with_forward_non_writable_writes`）。書き込み不可の動的タグへの Write もハンドラーへ渡す。既定は今までどおり、渡さずに `BadNotWritable` で断る。ハンドラーが書いてよいかを毎回判定する場合だけ有効にすること。

### 変更

- **互換でない変更:** `UserAuthenticator::authenticate` の future（`AuthenticateFuture`）の成功の値を `()` から `AcceptedUser` にした。識別子を付けないなら `Ok(AcceptedUser::new())` を返す。
- **互換でない変更:** `WritePrincipal::User(String)` を `WritePrincipal::User { name, id }` にした。
- **互換でない変更:** `WriteRequest::new` の最後に引数 `security: WriteSecurity` を足した。
- async-opcua の固定を、要求が届いた接続の暗号化の種類と証明書を渡す口と、セッションを作る要求の証明書がその接続の証明書と同じことの確認を足した fork（[fork PR #5](https://github.com/tyaro/async-opcua/pull/5)）へ移し、さらに次の 3 つの変更を足した fork（`8eb1fdd`、[fork PR #6](https://github.com/tyaro/async-opcua/pull/6)）へ移した（ADR-0001、ADR-0004）。
- 暗号化や署名をする接続で作ったセッションは、作ったときと同じ証明書の接続へだけ移せる。違う証明書の接続と平文の接続では、有効にする要求を `BadSecurityChecksFailed` で断る。SecurityPolicy と MessageSecurityMode は移した先で変わりうる。接続（SecureChannel）の更新では SecurityPolicy・MessageSecurityMode・証明書を変えられず、1 本の TCP 接続で SecureChannel を開けるのは 1 回だけになる。どちらも断って接続を閉じる。
- 接続を開く・閉じる要求は 1 つの塊（chunk）だけを受け、途中や中断の塊なら接続を閉じる。開くときの SecurityPolicy と MessageSecurityMode の食い違い（片方だけが `None`）は `BadSecurityModeRejected` で断る。
- 接続を開く・更新する要求と、セッションを作る・有効にする要求を、相手の送った内容を理由に断ったとき、async-opcua の記録は error でなく debug になる。利用者の照合で断ったときの banto-opcua の警告は変わらない。
- workspace の version を 0.5.0 にした。

## [0.4.1] - 2026-12-29

サーバーが利用者の照合で断ったとき、相手が送った文字をログに残さない（ADR-0009、banto-industrial#1017）。公開の API と、記録（`SecurityEvent`）の中身は変えていない。取り込む側は `tag = "v0.4.1"` を使う。

### 変更

- サーバーが利用者の照合で断ったときの警告に、相手が送った利用者名を書かない（誤って入れたパスワードや API キーが残りうる）。代わりに SecurityPolicy と MessageSecurityMode を理由と一緒に書く。`UserRejection::Internal` の中身（利用する側の文）もログには書かない。
- workspace の version を 0.4.1 にした。

## [0.4.0] - 2026-12-28

自分の証明書を時計のせいで作り直さないようにし、クライアントに、接続ごとに相手の証明書を固定する口を足す。知らない相手の証明書の保存に上限を付ける（ADR-0009 の 2026-12-28 の追記、banto-industrial#1017）。
取り込む側は `tag = "v0.4.0"` を使う。互換でない変更は「変更」に 3 つある。

### 追加

- pki の `regenerate_own_certificate(dir, identity)`（クライアントとサーバーのクレートからも、`ApplicationIdentity` と一緒に公開する）。管理者の操作で自分の鍵と証明書を作り直す。新しい組を作り終えてから置き換える。失敗は `RegenerateError` で返し、元の組がそのまま残った `Unchanged`（置き換えた証明書を復元できた場合を含む）と、復元にも失敗して組の状態が分からず、起動し直す前に確かめが要る `Inconsistent` を区別する。同じ `pki_dir` を複数のプロセスで共有しない（組のロックはプロセスの中だけ）。動いているサーバーは続けて起動し直す（起動し直すまで、新しい暗号化の接続は失敗する）。
- サーバーの `ServerConfig::application_identity()`。`regenerate_own_certificate` に渡す、起動のときと同じ名乗り。
- クライアントの `ClientConfig::with_expected_server_certificate(CertificateSha256)`。サーバーの証明書が違えば、信頼の一覧にあっても `trust_all_server_certificates` でも、SecureChannel を開く前に `Error::ServerCertificateMismatch { certificate }` を返す。信頼の一覧には何も足さない。SecurityPolicy `None` とは一緒に使えない。Sign で自動再接続にする組は、利用者と固定の有無によらず、設定の検査で断る（接続の前にエラー。ADR-0009 の「自動再接続の制限」）。
- core の `CertificateSha256`（証明書の DER 全体の SHA-256）。16 進 64 桁の文字列から `parse` で作れ、大文字・小文字と区切り（`:`、空白）を問わない。`CertificateInfo::sha256` に載り、`OpcUaClient::endpoints` と `TrustList` の結果で見える。
- pki の `TrustList::pending_recorder()` と `PendingRecorder::record(der)`。サーバーが、接続の処理の中から知らないクライアントの証明書を上限の範囲で保存する口（利用する側が呼ぶ必要はない）。

### 変更

- 知らない相手の証明書を `rejected/` へ保存する前に上限を確かめる（ADR-0009 の「拒否の一覧の上限」）。1 枚 16 KiB（DER）、新しい保存は同じ `pki_dir` で 1 秒に 1 枚、全部で 100 枚まで。いっぱいなら古いものから入れ替え、`trusted/` にもあるものは残す。保存しなくても断ることは変わらない。一覧に出ない相手は、証明書のファイルを受け取って `TrustList::add_trusted` で取り込む。前の版で溜まった 100 枚を超える分は、サーバーの起動とクライアントの接続のときに古いものから消す。
- `TrustList::reject` は、拒否の一覧が 100 枚を超えたら、対象自身を除いて古いものを消す。明示して断った記録も後から入れ替わりうるので、残したい利用側は自分で持つ。
- `TrustList` の操作を、同じ `pki_dir` ではプロセスの中で 1 つずつ行う。
- **互換でない変更:** `TrustList::add_pending` の返り値の状態を `Option<TrustState>` にした。`None` は上限のために保存しなかったこと（信頼していないことは `Rejected` と同じ）。クライアントの接続は、そのときも `Error::ServerCertificateUntrusted` か `Error::ServerCertificateMismatch` を返す。
- async-opcua の固定を、知らないクライアントの証明書を保存する前に渡す口を足した fork（`875cdad`、[fork PR #3](https://github.com/tyaro/async-opcua/pull/3)）へ移した（ADR-0001）。
- async-opcua の固定を、さらに知らない・拒否済みの証明書を断るたびの警告を出さない fork（`87b1280`、[fork PR #4](https://github.com/tyaro/async-opcua/pull/4)）へ移した。サーバーのこの 2 つの警告は banto-opcua の間引いた警告だけになり、新しく保留に置いたときは拇印を info で 1 行出す（ADR-0001、ADR-0009）。
- `prepare_own_certificate`（サーバーの起動とクライアントの接続）は、自分の証明書が有効期間の外でも作り直さず、警告を出してそのまま使う。前は鍵ごと作り直し、時計が狂って起動するたびに拇印が変わっていた。期限が切れたら `CertificateInfo::is_valid_at` で見て、`regenerate_own_certificate` を呼ぶ。
- ApplicationUri・ホストの変更や壊れたファイルで作り直すときも、新しい組を作り終えてから置き換える。同じプロセスの中では、組の確認と作り直しを 1 つずつ行う。
- `CertificateInfo` に項目 `sha256`（`Option`）が増えたので、`==` と `Hash` の対象も増える。`CertificateInfo::new` の引数は同じで、`with_sha256` で足す。
- **互換でない変更:** クライアントの `Error::ServerCertificateUntrusted` と `Error::ServerCertificateInvalid` の `certificate` を `Box<CertificateInfo>` にした（要約が大きくなり、`Result` の失敗側が大きくなりすぎるため）。項目の読み方は同じで、値として取り出すときは `*certificate` にする。
- **互換でない変更:** クライアントは、Sign で `ReconnectPolicy::Automatic` にする設定を、利用者と固定の有無によらず、接続の前にエラーにする（ADR-0009 の「自動再接続の制限」）。SignAndEncrypt にするか、自動再接続を止める。
- workspace の version を 0.4.0 にした。

## [0.3.6] - 2026-12-06

サーバーに、試験用に購読（MonitoredItem）の登録をタグごとに観測する口を足す（banto-industrial#1415 のレビュー）。周期 Read は MonitoredItem を作らないので、クライアントが購読で値を取っているか周期 Read かをサーバー側で区別できる。
取り込む側は `tag = "v0.3.6"` を使う。

### 追加

- サーバーの `RunningServer::monitored_items(connection, group, tag) -> Result<MonitoredItemCounts, Error>` と、`MonitoredItemCounts { created, live }`（`Copy`）。動的タグの Value 属性の MonitoredItem について、NodeManager が作成を受け付けた累計（購読への登録の完了より前に数える。再接続での再登録も 1 件ずつ数える）と、いまの数を返す。タグを `remove_tag` で削除している間に作られた項目は数えず、その解除も `live` を減らさない（数えた項目のハンドルを覚え、削除ではそれだけを減らす）。タグが無ければ `Error::TagUpdate`（`remove_tag` の間も同じ。同じ名前で再登録すれば数も戻る）。固定のサンプルタグは対象外。`live` はクライアントの `disconnect` で 0 に戻るが、突然の切断ではサーバーがセッションを期限切れにするまで減らない。
- サーバーの node manager が `create_value_monitored_items`・`delete_monitored_items` をオーバーライドして数える（既定の初期値の読み出しは同じ）。

### 変更

- workspace の version を 0.3.6 にした。

## [0.3.5] - 2026-12-05

クライアントの購読モードに、今の購読と値を保ったまま登録の末尾にノードを足す口を足す（ADR-0006 の 2026-12-05 追記）。
取り込む側は `tag = "v0.3.5"` を使う。

### 追加

- クライアントの `ConnectedClient::monitor_more`。今の接続で購読が生きていれば、同じ購読に MonitoredItem を足し、前からのノードの値・StatusCode はそのまま保つ（`monitor` の呼び直しのように `BadWaitingForInitialData` に戻らない）。購読は 1 つのままなので、1 セッションに購読 1 つしか許さないサーバーでも `BadTooManySubscriptions` にならない。戻り値は足したノードごとの作成の StatusCode。`Err` のとき・呼び出しを取り消した（future を drop した）ときは足した分を元に戻し、分けて送った作成の前の塊で作れた MonitoredItem は `DeleteMonitoredItems` で消す（ベストエフォート）。今の購読が無いとき（張り直した後など）は、足した並び全体で購読を作り直す。重複は除かない。
- サーバーの `ServerConfig::with_max_subscriptions_per_session`（既定 10、async-opcua の既定）。超えた CreateSubscription は `BadTooManySubscriptions`。

### 変更

- クライアントの購読モードの MonitoredItem の `client_handle` を、登録の位置 + 1 から、接続の中で単調に増える番号に変えた。表は `client_handle` から行を引き、知らない番号の通知は捨てる。作成のタイムアウトや取り消しでサーバーに残った MonitoredItem の通知が、後から同じ位置に足した別のノードの行に入らない。
- 購読を作り直す口（`monitor`・`latest`）も、作っている途中で呼び出しを取り消したとき、次の `latest` で元の並びから作り直す。
- 購読を作る途中（CreateSubscription の応答で ID を得た後）で呼び出しを取り消したとき、サーバーに残った購読の ID を控え、次に購読を作る前に `DeleteSubscriptions` で消す（今の接続のものだけ、ベストエフォート）。1 セッションに購読 1 つしか許さないサーバーで、取り消しの後の呼び出しが `BadTooManySubscriptions` にならない。CreateSubscription の応答の前に取り消された（または `BadTimeout`）ときは購読ができたか分からないので、その接続の `monitor`・`monitor_more`・`latest` は何も送らず `Error::Subscribe`（接続し直してください）を返す。`read_batch`・`write_batch` などは使える。
- workspace の version を 0.3.5 にした。

## [0.3.4] - 2026-11-26

pki の信頼の一覧の移行が、読めない印のファイルで起動を止める不具合を直す（#64、#65）。公開 API の変更はない。
取り込む側は `tag = "v0.3.4"` を使う。

### 変更

- workspace の version を 0.3.4 にした。

### 修正

- pki の `TrustList::migrate`（`prepare_own_certificate` も起動のたびに呼ぶ）が、`trusted/`・`rejected/` の中の正規の名前でないファイルをすべて開いていた。置き場を守るほかのアプリが置いた、利用者には読めない印のファイル（banto-safe-root の `.banto-safe-root` など）があると `PermissionDenied` で失敗し、サーバーが起動しなかった。旧い async-opcua の名前の形（`<CN> [<小文字の拇印>].der`）に合わないファイルは開かずに飛ばす。一覧のほかの操作は前から正規の名前のファイルしか開かない。

## [0.3.3] - 2026-11-24

中身は 0.3.1 と同じ。タグ `v0.3.1`・`v0.3.2` と版がずれたので（下の 0.3.1 の節）、タグ名と版を
そろえ直すために 0.3.3 として配る。取り込む側は `tag = "v0.3.3"` を使う。

### 変更

- workspace の version を 0.3.3 にした。

## [0.3.1] - 2026-11-24

利用者が取り込む crate の中身は 0.3.0 と同じ。v0.3.0 のタグを付けた後にマージした CI の更新を含める。

**この版のタグは使わない。0.3.3 を使う。** タグ `v0.3.1` は、この節を足した #62 のマージより前の
コミット（#53 のマージ `94d0ebf`）に付いてしまい、中身は `version = "0.3.0"` のまま。付け直したタグ
`v0.3.2` は中身が `version = "0.3.1"` で、タグ名と版が合わない。どちらのタグも動かさずに残す。

### 変更

- CI で使う `taiki-e/install-action` を 2.89.1 から 2.90.5 に上げた（#53）。

## [0.3.0] - 2026-11-24

数値と文字列のタグを元の型のまま公開する（ADR-0007、#56）。公開 API に互換でない変更がある。
タグの説明・単位・レンジ・二値の文言を、変数ノードの Description と標準のプロパティで公開する（ADR-0008、#55）。
Phase 3 のセキュリティ（署名・暗号化、UserName、証明書の信頼の一覧）をサーバーとクライアントに入れる（ADR-0009、#54）。サーバーの既定のエンドポイントから `None` が消えた。

### 追加

- core の `DataType` と `MappedValue` に Int16・UInt16・Int32・UInt32・Int64・UInt64・Float・String。サーバーは Variant と DataType 属性をその型のまま作り、Write もその型で受ける。
- core の `publish_data_type(TagType, ValueScaling)`。スケーリングしていない数値は元の型、スケーリング後の工学値は Double、`bit` は Boolean、`string` は String。
- core の `MappedValue::from_number`（f64 から丸めずに変える）、`MappedValue::data_type`、`MappedValue::is_publishable_as`、`map_typed_value`、`MAX_STRING_BYTES`（4096）、`MappedValue` の `Display`。
- core の `From<MappedValue> for ScalarValue` と `TryFrom<ScalarValue> for MappedValue`（SByte と Byte は `NotPublishable`）。
- サーバーの `TagReading::typed`。64 ビットの整数や String を f64 を経由せずに渡す。
- core の `TagMetadata`（`EngineeringUnits`・`EuRange`・`TwoStateLabels`）、`MetadataShape`・`VariableType`・`MetadataError`、`UNECE_UNITS_NAMESPACE_URI`。`EngineeringUnits::unit_id` は UNECE の Common Code から OPC 10000-8 の UnitId を作る。
- サーバーの `RunningServer::add_tag_reading_with_metadata` と `update_tag_metadata`。説明は Description 属性に、単位・レンジ・文言は EngineeringUnits・EURange・TrueState・FalseState のプロパティにする。型定義は、EURange があれば AnalogItemType、単位だけなら BaseAnalogType、文言のある Boolean は TwoStateDiscreteType、ほかは BaseDataVariableType。
- `update_tag_metadata` は、ノードの形（型定義と持つプロパティ）が同じなら同じ NodeId のまま書き換えて購読者へ通知する。単位・レンジ・文言の値が変わったら、タグ本体の Value の監視項目ごとに SemanticsChanged を立てた通知を 1 件送る（保存した値には立てず、通常の Read には出ない）。形が変わるなら `Error::MetadataShapeChanged`（新しい変種）にし、何も変えない。意味を決めるプロパティの AccessLevel には SemanticChange を付ける。
- タグを登録し直したとき、作り直したプロパティの購読者へも通知し、同じ監視項目のまま Good に戻す。
- `remove_tag` はプロパティも消し、プロパティの購読者へも `BadNodeIdUnknown` を通知する。
- クライアントの `ConnectedClient::read_metadata` と `NodeMetadata`。ノードの並びの Description と EngineeringUnits・EURange・TrueState・FalseState のプロパティを読み、`TagMetadata` で返す（型定義は問わない）。Description を持たないノード（`BadAttributeIdInvalid`）からも単位・レンジを読む。Read と TranslateBrowsePathsToNodeIds は `read_batch` と同じ規則で分けて送る。
- core の StatusCode に `BAD_NODE_ID_INVALID` / `BAD_ATTRIBUTE_ID_INVALID`。
- core の `SecurityPolicy`（None・Basic256Sha256・Aes128_Sha256_RsaOaep・Aes256_Sha256_RsaPss）、`MessageSecurityMode`、`UserTokenType`、`Password`（`Debug` に中身を出さない）、`UserNameLogin`、`UserRejection`、`CertificateInfo`。`WritePrincipal::User`。
- 新しいクレート `banto-opcua-pki`。`prepare_own_certificate`（自分の鍵と自己署名の証明書を用意し、解釈できない・鍵と証明書が組にならない・ApplicationUri・ホスト・有効期間が合わないときは作り直す。読めない I/O の失敗では何も消さずに止める。有効期間は 5 年）と、`TrustList`（`trusted/`・`rejected/` の一覧、`trust`・`reject`・`remove`・`add_trusted`・`add_pending`・`state_of`・`migrate`）。一覧のファイル名は拇印だけから作り、両方にある証明書は拒否として扱う。旧い async-opcua が付けた `CN=<CN> [拇印].der` の名前で中身と合うものだけを `migrate` が移し（ほかの名前のファイルは信頼に数えない）、移し先は一時ファイル経由で書いて読み戻してから移し元を消す。
- サーバーの `ServerConfig::with_security_policies`・`with_security_modes`・`with_none_endpoint`・`with_anonymous`・`with_trust_all_client_certificates`。
- サーバーの `OpcUaServer::start_with_handlers` と `ServerHandlers`（書き込みハンドラーと `UserAuthenticator`）。UserName は暗号化したエンドポイントでだけ受け付け、照合を通したセッションの Write は主体が `WritePrincipal::User` になる。照合は 10 秒で打ち切る。
- サーバーの `RunningServer::trust_list`・`certificate`・`certificate_der`・`security_events`（`SecurityEvent`・`SecurityEventKind`）。
- サーバーの `Error::InvalidSecurity`。エンドポイントや認証の組み合わせが成り立たない設定を起動前に断る。
- クライアントの `ClientConfig::with_security`・`with_user_name`・`with_identity`（`ClientIdentity`）・`with_pki_dir`・`with_application`・`with_trust_all_server_certificates`。
- クライアントの `OpcUaClient::endpoints` と `EndpointInfo`（GetEndpoints の SecurityPolicy・MessageSecurityMode・利用者のトークン・サーバーの証明書）。
- クライアントの `Error::EndpointNotFound`・`ServerCertificateUntrusted`・`ServerCertificateInvalid`（`CertificateProblem`）・`ClientCertificateRejected`・`UserRejected`。サーバーの証明書はセッションを開く前に信頼の一覧と照らし、初めて会う証明書は拒否の一覧に置く（保留）。
- 相互接続の Python asyncua の経路で、暗号化したエンドポイントの一覧、違うパスワードの `BadUserAccessDenied`、Basic256Sha256 と Aes256_Sha256_RsaPss での UserName の書き込みを確かめる。

### 変更

- async-opcua の固定を、証明書の保存名を拇印だけにし、IPv6 のホスト名を括弧なし・値で照合する fork の修正（`a08a53a`）へ移した（ADR-0009）。
- `with_trust_all_client_certificates` / `with_trust_all_server_certificates` は試験用として、`pki_dir` と一緒には使えない（本番の一覧の拒否を上書きしない）。
- サーバーの既定のエンドポイントを、Basic256Sha256・Aes128_Sha256_RsaOaep・Aes256_Sha256_RsaPss の Sign と SignAndEncrypt にした。`None` / Anonymous で接続する利用者は、サーバーに `with_none_endpoint(true)` を足す。
- サーバーはクライアントの証明書を全部は信頼せず、`pki_dir` の信頼の一覧で判断する（試験は `with_trust_all_client_certificates(true)`）。`pki_dir` を設定しなければ、一覧も起動ごとに空になる。
- サーバーの鍵と証明書は async-opcua ではなく `banto-opcua-pki` が用意し、SubjectAltName に公開ホストと bind したアドレスを載せる。既存の証明書が ApplicationUri・公開ホスト・有効期間と合わなければ作り直す（拇印が変わる）。生成に失敗したときの `Error::Pki` の `io::ErrorKind` は、失敗の理由のものになる。
- クライアントはサーバーの証明書の検査を止めなくなった（`None` では従来どおり検査しない）。`None` のとき自分の鍵を作らないので、接続が速くなる。接続は GetEndpoints の後、設定に合うエンドポイントへ直接つなぐ。
- `Error::Pki` の説明を、鍵と証明書、信頼の一覧の置き場のものにした。
- async-opcua の固定を、fork の 4 コミットを上流の master（`ca18bb73`）に載せ直し、キューがあふれたり、保留した値が置き換わったりしても SemanticsChanged を次の通知へ引き継ぐ修正を重ねた `c0de87b` へ移した（ADR-0001、#59）。上流の暗号まわりの依存の更新で `rsa` は 0.10.0 になり、RUSTSEC-2023-0071 の ignore と、使われなくなった BSD-2-Clause・BSD-3-Clause の許可を `deny.toml` から外した。
- `publish_decision` と `PublishDecision` を廃止した。`publish_data_type` に置き換える。`string` のタグも String で公開する。
- `TagReading::value` を `Option<f64>` から `Option<MappedValue>` にした。`TagReading::new` は `Option<f64>` を受けたまま `from_number` で変える（`const fn` ではなくなった）。
- `MappedValue`・`MappedReading`・`TagReading` は `Copy` ではなくなった（String を持つため）。
- `DataType` と `MappedValue` を網羅的に `match` していた利用者は、新しい型の腕が要る。
- f64 から整数の型への写像は、範囲外と小数を値なし・汎用 Bad にする。Float は f32 で正確に表せる値だけを受け、0.1 のように丸まる値や 0 に落ちる値は値なし・汎用 Bad にする。Write では、非有限の Float と上限を超える String を `BadOutOfRange`、ノードと違う型を `BadTypeMismatch` にする。

## [0.2.0] - 2026-11-05

Hub のドライバ向けの OPC UA クライアントの部品（ADR-0005、#33）と、購読モード
（ADR-0006）を含む。async-opcua の固定を上流の master の上へ移した（#50、#17）。

### 追加

- クライアントの購読モード（ADR-0006）。`ConnectedClient::monitor` でノードの並びを登録し、`ConnectedClient::latest` で購読で受けた最新の値・StatusCode・SourceTimestamp を登録した順に取り出す。設定は `ClientConfig::with_subscription`（`SubscriptionSettings`）。MonitoredItem の作成は `MaxMonitoredItemsPerCall` で分け、購読に入れられる数を超えたノードは `BadTooManyMonitoredItems` にする。Publish の失敗では購読を作り直し、購読を失ったら（`BadNoSubscription` など）接続ごとの失敗にする。async-opcua の購読の作り直しは使わず、自動再接続の後は NamespaceArray を読み直して部品が作り直す。
- core の StatusCode に `BAD_WAITING_FOR_INITIAL_DATA` / `BAD_TOO_MANY_MONITORED_ITEMS`。
- opc-plc との相互接続テストを、クライアントの部品のまとめて Read（型ごと、`ns=` / `nsu=`、存在しないノード）、まとめて Write（書けるノード、`BadNotWritable`、`BadTypeMismatch`）と Write の後の Read、購読モードへ広げた（例 `interop_opc_plc`。`interop_read` を置き換え）。
- core の `NodeAddress`。クライアントが読み書きするノードの文字列表現（`ns=` / `nsu=` と `i=` / `s=`、async-opcua の表示が付ける `svr=0;`）を解析し、接続先の NamespaceArray で `NodeId` へ解決する。GUID と ByteString の識別子は「未対応の識別子の型」として、ほかの解析エラーと区別する（ADR-0005、#33）。
- core の `ScalarValue` / `ScalarType`。クライアントが読み書きする OPC UA のスカラーの組み込み型（ADR-0005、#33）。
- クライアントの `ClientConfig` と `OpcUaClient::connect_with`。接続の待ち時間・要求の時間切れ・keep-alive の間隔と失敗回数を設定し、既定では async-opcua の自動再接続を止める。`ReconnectPolicy::Automatic` で部品の側の自動再接続も選べる（張り直した後に NamespaceArray と OperationLimits を読み直す）（ADR-0005、#33）。
- クライアントの `ConnectedClient::read_batch`。ノードの並びをまとめて読み、値・StatusCode・SourceTimestamp をノードごとに返す。`MaxNodesPerRead` で分けて送り、`BadTooManyOperations` では半分にして送り直す。`nsu=` は接続ごとに読んだ NamespaceArray で解決する（ADR-0005、#33）。
- クライアントの `ConnectedClient::write_batch`。ノードと値の並びをまとめて書き、ノードごとの StatusCode を返す。`MaxNodesPerWrite` で分けて送り、`BadTooManyOperations` では半分にして送り直す。接続ごとの失敗では `WriteFailure` に、ノードごとの結末（`WriteOutcome`: 書いた結果・結果不明・拒否・送っていない）を要求の順に持たせる（ADR-0005、#33）。
- クライアントの `ClientConfig::with_default_max_nodes_per_write`（サーバーが上限を広告しないとき。既定 10）。
- サーバーの `ServerConfig::with_max_nodes_per_read`（既定 10000）。
- core の `system_time_from_opcua_ticks` と、StatusCode の `BAD_NOT_SUPPORTED` / `BAD_TOO_MANY_OPERATIONS` / `BAD_UNKNOWN_RESPONSE` / `BAD_CONNECTION_CLOSED`。
- 依存に `futures-util`（async-opcua が既に引いている版。クライアントのイベントループを回す）。

### 変更

- 既存の `OpcUaClient::connect` / `connect_with_session_timeout` も、async-opcua の自動再接続を止めるようになった（以前は 2 回まで張り直した）。
- クライアントの `Error` を `#[non_exhaustive]` にし、`Disconnected` / `Subscribe` / `Write` を足した。網羅的に `match` していた利用者は、ワイルドカードの腕が要る。
- `ConnectedClient::read_server_state` / `read_u32` は、接続が切れている（張り直している）ときに `Error::Disconnected` を返すようになった（以前は `Error::Read`）。
- async-opcua の固定を、fork の修正 3 件を上流の master（`f2265a91`）の上に載せ直し、Republish の番号の控えが同じ ID の新しい購読に残る不具合の修正を重ねた `9daa957` へ移した。上流の再接続後の Publish の再開と、失われた通知の Republish が入る。依存の `serde_yaml` は `yaml_serde` に替わった（ADR-0001、ADR-0006、#17）。

## [0.1.0] - 2026-10-17

最初のタグ。Phase 1 の固定タグ、Phase 2 の動的タグと品質・時刻の写像、
ADR-0004 の書き込みハンドラーに通す Write を含む。

### 追加

- Cargo workspace（`banto-opcua-core` / `banto-opcua-server` / `banto-opcua-client`）の足場。
- 基盤実装の ADR-0001（async-opcua 0.19、本クレートは MIT）。
- ループバックのプロセス内テストと、相互接続用の別ワークフロー（中身は TODO）。
- サーバーの `advertised_host`。未指定アドレスで未設定なら起動しない。
- `ServerConfig` の `with_*` 設定メソッドと、接続待ち時間を指定できるクライアント API。
- 接続待ちの時間切れとキャンセルで TCP 接続が閉じることを確かめる、対象 PR と nightly の回帰テスト。
- Phase 1 の固定タグ `Speed` / `Running`。Browse / Read / Subscription と試験用の値更新 API、UaExpert 用のサンプルサーバー。
- core の現在値・品質の写像。非有限値、0 / 1 以外の bit、欠損値を値なし・汎用 Bad として扱う。
- core の品質別 SourceTimestamp 写像。時刻不明は null のままにし、固定タグの反復 Read でも採取時刻を保持する。
- 指定 NodeId の UInt32 値を読むクライアント API `read_u32`。
- Python asyncua と opc-plc を使う外部相互接続テスト。固定タグの Browse・Read・購読と外部サーバーの UInt32 タグ Read を検証する。
- フィルタ未指定の購読で品質だけが変わる場合の通知テスト。修正を含む async-opcua の upstream コミットを一時的に固定する。
- `RunningServer::add_tag` / `remove_tag`。削除時に `BadNodeIdUnknown` を通知し、同じ NodeId の再登録で既存の購読を再開する。
- 動的タグの型・値・品質・時刻を受け取る `TagReading` と `add_tag_reading` / `update_tag_reading`。未取得時も DataType を保持し、Read / Subscription に既知の時刻だけを公開する。
- `ServerConfig::with_sample_tags(false)`。Phase 1 の固定サンプルを外して実タグの外部名との衝突を避ける。
- ドットを含む接続・グループ・タグ名と、ルートと同名の接続 `Banto` を Browse と外部名 NodeId で扱えるようにした。
- `ServerConfig::with_pki_dir`。自己署名の鍵と証明書を初回だけ作って再利用し、2 回目以降の起動を速くする（ADR-0003）。
- 非有限値が購読でも値なし・Bad と採取時刻で届くことを確かめるテスト。
- 利用者の書き込みハンドラーに通す Write（ADR-0004）。`OpcUaServer::start_with_write_handler`、`WriteHandler`、`RunningServer::set_tag_writable` と、core の `WriteRequest`・`WritePrincipal`・`WriteClient`・`WriteRejection`・`status_code_for_write_rejection`。ハンドラーを渡さないサーバーは読み取り専用のまま。
- `ServerConfig::with_max_nodes_per_write`（既定 10）と `with_max_concurrent_writes`（既定 8）。上限を超えた Write は `BadTooManyOperations`、同時実行数の上限のノードは `BadResourceUnavailable`。
- core の `StatusCode` に書き込み用の定数（`BAD_NOT_WRITABLE` など 8 つ）。
- Python asyncua からの Write を相互接続テストに追加した。

### 修正

- CloseSession を送らずに TCP だけが切れたとき、複数ノードの Write の残りのノードを書かないようにした。接続の終了時にサービスの呼び出しを中止する fork の修正（tyaro/async-opcua#2）を固定した。
- sampling interval が -1 の購読で、周期前の中間値を余分に通知しない fork の修正を固定した。
- 接続失敗時にクライアントのイベントループが残らないようにした。
- IPv6 のエンドポイント URL を括弧付きにした。
- OPC UA DateTime の変換を 100 ナノ秒単位で行い、2262 年以降も変換できるようにした。境界テストは `SystemTime` の範囲に依存しない。
- サーバーの Drop が待受タスクを abort し、証明書の一時ディレクトリはタスクが終わるまで残るようにした。
- `advertised_host` に URL、ポート、パスなどを含めた設定を起動前に拒否する。
- `advertised_host` に末尾ドット付きの DNS 名を指定でき、URL にはドットなしで載せる。

### 変更

- タグの node manager を async-opcua の `SimpleNodeManager` から自前の実装に置き換えた。読み取りと購読の挙動は変わらない。
- 最小 sampling interval を 0 ms とし、0 ms を要求した購読が実際に 0 ms で作成されるようにした。非ゼロで遅れた通知も採取時刻を保持する async-opcua の MPL-2.0 fork を固定した。
- ドット入りの名前で NodeId が一致しても、登録時と異なるグループからの更新・削除を拒否する。
- `ServerConfig` は外部クレートで構造体リテラルを使えなくなった。`ServerConfig::default().with_port(...)` などへ移行する。
- 自由関数 `endpoint_url` を公開 API から外した。`ServerConfig::endpoint_url` を使う。
- `RunningServer::namespace_index()` を追加。`Error::TagUpdate` の表示文言をタグ操作全般に合わせた。

[Unreleased]: https://github.com/tyaro/banto-opcua/compare/v0.5.0...HEAD
[0.5.0]: https://github.com/tyaro/banto-opcua/compare/v0.4.1...v0.5.0
[0.4.1]: https://github.com/tyaro/banto-opcua/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/tyaro/banto-opcua/compare/v0.3.6...v0.4.0
[0.3.6]: https://github.com/tyaro/banto-opcua/compare/v0.3.5...v0.3.6
[0.3.5]: https://github.com/tyaro/banto-opcua/compare/v0.3.4...v0.3.5
[0.3.4]: https://github.com/tyaro/banto-opcua/compare/v0.3.3...v0.3.4
[0.3.3]: https://github.com/tyaro/banto-opcua/compare/v0.3.2...v0.3.3
[0.3.1]: https://github.com/tyaro/banto-opcua/compare/v0.3.0...v0.3.2
[0.3.0]: https://github.com/tyaro/banto-opcua/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/tyaro/banto-opcua/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/tyaro/banto-opcua/releases/tag/v0.1.0
