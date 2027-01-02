# CLAUDE.md

このファイルを、このリポジトリの作業ルール、構成、コマンド、検証方法の正とする。グローバル設定と矛盾する場合はこのファイルを優先する。構成・コマンド・検証手順を変更した場合は、このファイルと `docs/` の該当箇所を更新する。

## 作業ルール

- git操作はグローバル設定に従う。このリポジトリは個人リポジトリとして扱い、作業用ブランチを最新の `main` に揃えて検証してから、PRなしで `main` へfast-forwardしてpushする。
- リリース公開とタグ作成は、事前に確認してから行う。
- 保管庫を操作できるのは本人の画面操作だけとし、外部のアプリ・エージェント・ブラウザ拡張から呼べる入口を追加しない（[設計方針](docs/設計.md#設計方針)）。

## 構成と責務

Windowsのデスクトップアプリで、Tauri 2 + Rust、React + Vite、SQLite（rusqlite）を使用する。v0.9.0でElectron版から切り替え、その後にElectron版（`apps/electron`）・Node.jsのサービス（`apps/api`）・Web/API版を削除した。削除したコードが必要なら、タグ `v0.9.0` を参照する。設計判断は [設計](docs/設計.md#rust版の設計判断) を正とする。

- `crates/vault-core/`: Tauriに依存しない中核。暗号形式、保存、セッション、初期設定・解除・ロック、自動ロック時間の設定（`settings.rs`、保存先は `app-settings.json`）、エントリ操作、パスワード生成、バックアップ、監査、新規作成・鍵更新・リセット・復旧、リカバリーキー（`recovery_key.rs`・`vault/recovery.rs`）、Windows Helloでの解除に使う鍵と状態（`quick_unlock.rs`・`vault/quick_unlock.rs`）を受け持つ。入力もここで検証する。画面に表示する文言は持たず、失敗時は `error.rs` のコードで返す。一覧のアイコン・お気に入り・最終利用日時は各エントリの中に暗号化して保存する。`icons.rs` は、アイコンの検査と、v1.0.1までの別ファイルの取り込みを受け持つ。
- `apps/desktop/`: Tauriのデスクトップアプリ。画面に公開するコマンドは `build.rs` の一覧と `tauri.conf.json` の `capabilities` の両方に書く（タイトルバー用のTauri本体のウィンドウ操作は `capabilities` だけに個別に書く）。CSPは `packages/shared/src/renderer-policy.ts` と `tauri.conf.json` の `csp` を同じ文字列にする。クリップボード、登録URLを既定のブラウザで開く処理（`external_url.rs`、http/httpsだけ）、コンパクト表示と最前面のウィンドウ操作、画面ロック・スリープとの連動、多重起動の防止、タスクトレイへの常駐（`tray.rs`）、サインイン時の起動（`autostart.rs`、HKCUのRunキー）、Electron版が起動しているときの起動拒否、署名付きの手動更新もここが受け持つ。setupは `windows/installer-hooks.nsh` でElectron版を削除する。
- `apps/desktop/src/desktop-api.js`: 画面の `window.passwordManager` を用意し、各メソッドをコマンドへ渡す。
- `apps/desktop/src/global_hotkey.rs` と `window_prefs.rs`: ウィンドウを呼び出すシステム全体のキーと、コンパクト表示のサイズ・位置、タスクトレイへの格納と通知の設定を扱う。設定はデータディレクトリの `window-prefs.json` に保存する。
- `apps/desktop/src/errors.rs` と `i18n.rs`: デスクトップ側のエラーコードと、トレイ・保存ダイアログなどWindowsが表示する日英の文言を持つ。
- `apps/desktop/src/password_drag.rs`: ログインのログインIDとパスワードのドラッグ（パスワードは初期状態では無効）。ドラッグに使う値は画面に渡さず、ロックの経路（`lock_and_clear` など）から `cancel` を呼んで消す。ロックの経路を増やすときは、そこからも `cancel` を呼ぶ。
- `apps/desktop/src/drop_typing.rs`: ドロップを受け付けない場所で離したログインIDとパスワードを、クリックとキー入力で入れる。値は `DraggedText::read` の中だけで送る。離した場所とフォーカスの確認を省かない。実際の入力は自動試験で確かめられないので、合成データで手で確認する。
- `apps/desktop/src/windows_hello.rs`: Windows Helloの確認と署名を受け持つ。署名と鍵は画面に渡さない。`GetAttestationAsync` など外部と通信しうるAPIは使わない。ロックの経路を増やすときは、そこからも確認の取り消しを呼ぶ。自動試験では本物の確認画面を出さず、`e2e` 機能の偽物を使う。
- `apps/desktop/src/recovery_kit.rs`: リカバリーキーを、本人が保存ダイアログで選んだ場所へテキストで保存する。キーそのものは、DB・ログ・保管庫のデータフォルダに書き込まない。
- `apps/web/src/lib/i18n/`: 画面の日英の文言とエラーの文言。画面のコードに文言を直接書かず、`ja.ts` と `en.ts` の両方に足す。エラーコードを足すときは `packages/shared/src/error-codes.json` と両方の言語の文言を揃える。
- `apps/web/src/lib/api.ts`: `window.passwordManager` を呼ぶ。保管庫の処理は持たない。
- `apps/web/src/App.tsx`: 保管庫状態、一覧・選択、自動ロックの画面反映、キーボードショートカット（`lib/shortcuts.ts`）、通常の表示とコンパクト表示（`pages/CompactView.tsx`）の切り替えを管理する。保管庫への書き込みは順番待ちで1つずつ送る。
- `packages/shared/src/types.ts`: 画面の型。コマンドの引数・戻り値を変えるときは、ここと `desktop-api.js`・中核を揃える。

保存先はElectron版と同じ `%APPDATA%\CIPHER VAULT\data` で、環境変数 `CIPHER_VAULT_DATA_DIR` で差し替える。手で動かすときは必ず試験用フォルダを指定する。

## コマンド

リポジトリルートで実行する。Node.js 22.12以上、Rust（stable）とMSVCのビルドツールが必要。

| コマンド | 用途 |
|---|---|
| `npm install` | 依存導入 |
| `npm run build:web` | 画面のビルド（`apps/web/dist-tauri`） |
| `npm run build:tauri` | 画面とアプリのreleaseビルド（配布しない） |
| `npm run package:tauri` | setup / portableを `dist-tauri/` に生成（公開しない） |
| `npm run test:rust` | 中核とデスクトップの試験（Cargo workspace） |
| `npm run test:web` | 画面のセッション処理・CSPの一致・同梱フォント・日英の文言の試験 |
| `npm run test:tauri-shell` | 画面・CSP・IPCと保管庫操作・タスクトレイの実ウィンドウ検証 |
| `npm run test:large-vault` | 100件・500件の合成データで画面の速さを測る |
| `npm run test:tauri-update` | 2版のsetupで実際に更新して、再起動とデータの維持を確認 |
| `npm run test:dependencies` | npm依存の脆弱性監査 |

起動するには、`npm run build:web` の後に、`CIPHER_VAULT_DATA_DIR` に試験用フォルダを指定して `cargo run -p cipher-vault` を実行する。手順は [開発・配布手順](docs/開発・配布手順.md#起動する) を参照する。

## 検証とデータ保護

- コード変更は対象ビルドを実行する。Rustの変更は `npm run test:rust` と `cargo clippy --workspace --all-targets -- -D warnings`、画面・共通型の変更は `npm run test:web` と `npm run test:tauri-shell` を実行する。一覧・検索・表示の処理を変えたときは `npm run test:large-vault` も実行する。
- 更新・配布の変更は `npm run test:tauri-update` と `npm run package:tauri` を実行する。
- `installer-hooks.nsh`（Electron版の削除）を変えたときは、タグ `v0.9.0` の作業ツリーに変更したフックを置いて `npm run test:tauri-migration` を実行し、移行を確かめる。
- UIを変更したときは、影響を受ける操作を確認し、ビルドが成功したことと画面を確認したことを区別して報告する。見た目が変わる変更では、合成データを使い、変更前と変更後にシンプルとルミナスの両方のデザイン、日本語と英語の両方の表示で同じ画面のスクリーンショットを撮り、変わった点を挙げて報告する（スクリーンショットはコミットしない）。実際の画面ロック・スリープ、貼り付け、Win+V、保存ダイアログ、Windows Helloの確認画面は自動試験で確かめられないので、手で確認したかどうかを区別して報告する。
- テストは一時フォルダを使う。利用中の `%APPDATA%\CIPHER VAULT`、残っている `apps/api/data`・`release/data` を初期化・上書きしない。
- DB、ジャーナル、個人情報、検証用ログをコミットしない。内部資料、未確定の計画、個人メモはリポジトリに含めない。
- パスワード・メモは一覧に含めない。
- 保管庫はv2形式だけを扱い、従来形式とv0.8.0のElectron版との互換はv1.1.0でやめた（[保管庫の形式の打ち切り](docs/設計.md#保管庫の形式の打ち切り)）。v2のentryに欄を足すときは、`user_version` と `.cvault` の `version` を上げて旧版に拒否させる。そのうえで、既存の保管庫・バックアップの読み込み、誤パスワード、固定ベクトル（`tests/fixtures/crypto-compatibility.json`）を検証し、どの版で開けなくなるかを文書化する。

## 更新・配布の維持事項

- バージョンはルート `package.json` を基準とし、`tauri.conf.json` はそこから読む。公開時はlockfile・リリースノート・タグ・成果物の版を揃える。
- 更新確認・ダウンロード・適用はユーザー操作で行う。起動時確認や通常終了時の自動適用を追加しない。適用前に保管庫をロックする。portable・開発用のビルドは配布ページへ案内する。
- 更新の署名用の秘密鍵（`~/.tauri/cipher-vault.key`）とそのパスワードを読まない・出力しない。署名付きの配布物は公開する人が手元で作る。
- 毎回のリリースに、Electron版向けのv0.8.0の `latest.yml`・setup・`.blockmap` を添付する。識別子 `io.github.termnix-it.ciphervault` と保存先を変えない。
- 原本 `build/icon.png` から `scripts/build-icons.ps1` で `build/icon.ico` と画面用画像を、`scripts/build-tray-icons.ps1` でタスクトレイ用の `build/tray-*.ico` を生成する。
- 公開手順と添付ファイルは [リリース手順](docs/リリース手順.md) を参照する。生成済みexeは再ビルドするまでソース修正を含まない。

詳細は [使い方](docs/使い方.md)、[バックアップと復元](docs/バックアップと復元.md)、[設計](docs/設計.md)、[開発・配布手順](docs/開発・配布手順.md)、[リリース手順](docs/リリース手順.md) を参照する。
