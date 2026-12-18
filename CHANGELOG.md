# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.2.0] - 2026-12-18

### Security
- **メール入力の事前クレンジング＆プロンプトインジェクション検知**: 不可視文字（Unicodeタグ文字・ゼロ幅文字・Bidi Override）、LLM特殊境界トークン、HTML非表示要素（`display:none` / `visibility:hidden` / `opacity:0` / `font-size:0` / 白文字等）を本文から分離・クレンジングし、明確なプロンプトインジェクション兆候を検知したメールは AI へ渡さず即座に `AI隔離` へ振り分け（送信者信頼プロファイル `sender_trust` も自動降格）。
- **ランダム境界タグによるプロンプト分離**: Gemini API 送信時に毎回ランダムな `<UNTRUSTED_EMAIL_DATA_...>` タグでメールデータを隔離し、タグ内命令の無視およびインジェクション試行時の `NG` 判定をシステム指示で厳格化。
- **HTML / Plaintext 乖離対策**: `text/plain` に無害文・`text/html` に詐欺文を仕込むフィルタ回避手法を検知し、HTML 本文を含めて解析・警告付与。
- **厳格な `PASS` / `NG` 2値バリデーション＋フェイルクローズ隔離**: AI の判定スキーマを `decision: "PASS" | "NG"` の2値へ刷新（`NG` 判定時は検証用の理由・根拠を保持、`PASS` 時はクリーン化）。`PASS`/`NG` 以外の応答・JSON破損・空応答・型異常・範囲外/`NaN` 確信度・バッチ応答欠落/重複はすべてキャッシュせず `QUARANTINE`（AI隔離）へ振り分け。
- **AppleScript アクション引数の厳密検証**: `apply_actions_batched` でメッセージID（数値のみ）とアクションコード（`JUNK` / `SUSPICIOUS` / `QUARANTINE` のみ）をホワイトリスト検証。

### Added
- **Mail.app「AI隔離」メールボックス自動移動＆日別・件名別レスポンス保存**: `QUARANTINE` 対象メールを Mail.app の `AI隔離` メールボックスへ移動（未作成時は自動作成、不可時は迷惑メールへフォールバック）し、AI 生レスポンス・隔離理由を `~/Documents/AI隔離判定メール/YYYY-MM-DD/<サニタイズ済みSubject>.json`（`700`/`600` 権限、`O_CREAT|O_EXCL` 原子的作成、同名連番回避、APIキー `<REDACTED>` マスク付き）へ保存。
- `config.json` に `quarantine_mailbox_name`, `quarantine_log_dir`, `prompt_injection_guard_enabled` を追加（未使用となった `suspicious_confidence_threshold` や旧 `list_accounts` 等も整理）。
- `./setup.sh stats` / `logs` の AI隔離件数・記録先パス表示、および `suggest-whitelist` での隔離・悪性送信者除外に対応。
- コードレビュー・再検証ガイド（`docs/code-review-guide.md`）、自動品質チェックスクリプト（`scripts/verify_repo.py`）、および AIエージェント自動参照ルール（`AGENTS.md`）を整備。
- クレンジング・非表示HTML・プロンプトインジェクション即隔離・送信者信頼降格・`PASS`/`NG` 以外レスポンス隔離・日別/件名別ファイル保存・パストラバーサル耐性・HTML乖離・旧キャッシュ無視のユニットテストを追加（計41件）。

## [1.1.0] - 2026-12-04

### Performance
- **Mail.app 受信ルールの完全非同期化（UIブロック解消）**: `mail_rule.applescript` が同期的に Gemini API 応答を待つ構造を廃止し、対象アカウント名のみ取得して `scan_inbox.py --on-arrival` をバックグラウンド非同期起動する単一パイプラインへ統合（IMAP/POP 共通化・二重ダンプ解消、`scan.pending` による到着取りこぼし防止付き）。
- **2段階・単一 AppleScript 高速ポーリング**: `PEEK_ACCOUNTS_SCRIPT` を新設し、1回の `osascript` 起動で全アカウントの先頭1通（並び順キャッシュ時は `message -1` 取得も省略）を確認して新着なし・空・INBOXなしアカウントを即スキップ。
- **巨大添付メールの軽量取得フォールバック**: `message size > 1MB`（`max_source_bytes`）のメールは `source of m` 全量コピーの代わりに `all headers` + `content` の軽量フォーマットで取得・解析し、数MBの Base64 転送を回避。
- **安全ガード付き「認証済み常連送信者」高速パス**: SQLite `sender_trust` テーブルを追加。過去30日に認証整合ありで連続3通以上正規（確信度 ≥ 0.95・悪性0件）かつ今回も認証整合・異常ゼロ・添付なし・既知ドメインリンクのみの場合に API 呼び出しをスキップ（未知リンク・添付・認証失敗があれば必ず AI へフォールバック）。
- **Gemini API クライアント通信最適化**: プロンプトをコンパクト JSON 化＋不要な `to` フィールド除外、`http.client.HTTPSConnection` による Keep-Alive 接続再利用、SDK有無チェックのキャッシュ、デフォルト `max_body_chars: 2000` / `batch_interval_seconds: 0.5` へ最適化。

### Added
- `./setup.sh suggest-whitelist [件数]` コマンドを追加（過去実績から認証通過・誤検知0の常連ドメインを提案）し、`./setup.sh allow` の複数ドメイン指定・形式検証・`600` 権限維持に対応。
- 高速パス・未知リンク/添付/認証失敗ガード・軽量巨大メール解析・2段階 Peek・コンパクトプロンプトのユニットテスト5件を追加（計34件）。

## [1.0.3] - 2026-12-01

### Security
- **API キー登録時のプロセス引数露出を解消**: `setup.sh set-key` で平文キーを引数へ渡さず、`security add-generic-password -w` の対話プロンプト入力へ変更。
- **ホワイトリスト認証アライメント厳格化＋偽ヘッダー対策**: `Authentication-Results` 等は最上位（自前MX付与）1件のみ採用し、`dmarc=pass` または `From` と整合する `dkim=pass` のみホワイトリスト許可。
- **キャッシュ汚染対策**: `cache_key` を `Message-ID + From + Subject + Body` の複合 SHA-256 ハッシュへ強化し、攻撃者による `Message-ID` 再利用汚染を防止。
- **正規送信者巻き込み DoS 対策**: フラッド集計バケットを認証済み（`auth:`）／未認証（`unauth:`）に分離し、偽装連投による正規送信者の誤ブロックを防止。さらに最上位 `Received` 時刻を優先採用＋未来日時クランプで `Date` 偽装によるウィンドウ回避を防止。
- **ANSI 制御文字注入・パス特殊文字インジェクション対策**: メールヘッダー・本文および `stats` / `logs` 表示から制御文字（`ESC` 等）を除去。`setup.sh` に AppleScript 文字列エスケープ、プライベート（`700`）一時ディレクトリ化、`plistlib` による安全な plist 生成を導入。
- 上記の攻撃ベクトルを検証するセキュリティ防御テスト6件を追加（計29件）。

## [1.0.2] - 2026-12-01

### Security / Privacy
- **データ・ログ保存先のアクセス権を本人限定（`700` / `600`）に固定**: `~/.config/mail-phishing-filter/` を `700`、各ログ・SQLite DB・設定・状態ファイルを `600` で作成・維持。
- **ログからの個人情報・機密情報排除**: 判定履歴・キャッシュから不要な `to`（宛先メールアドレス）を削除し、エラー文中の API キー文字列を `<REDACTED>` で自動マスク。

### Changed / Fixed
- **ログをエラー・警告のみ＆直近上限付きに最適化**:
  - `launchd` 自動実行に `--quiet` を導入し、情報レベルの出力を廃止（エラー・警告のみ日時付き記録＋直近300行で自動トリム）。
  - `history.jsonl` は既定 `log_level="warn"`（`JUNK` / `SUSPICIOUS` / `ERROR` のみ保持）かつ最大1,000件で自動トリム。
  - `applescript_error.log` も直近200行で自動トリム。
- **同一秒メールの繰り返しダンプを解消**: `scan_state.json` に最新秒の既処理メッセージID（`last_seen_ids`）を保存し、新着0件時は `.eml` ダンプもログ出力も行わないよう改善。
- **アカウント単位のエラー分離**: 1アカウントの一時エラー（スリープ復帰直後の `-1743` 等）で後続アカウントが中断しないよう分離。
- **POP 救済の非同期起動安定化**: `mail_rule.applescript` のバックグラウンドコマンドに `</dev/null` を追加し、Mail.app ルールのブロックを防止。
- **SQLite 長期運用最適化**: `verdicts(created_at)` インデックスを追加し、期限切れ掃除と `PRAGMA wal_checkpoint(TRUNCATE)` を1日1回に間引き。

## [1.0.1] - 2026-11-28

### Fixed
- **SQLite 並列ロック競合 (`database is locked`) を解消**: `PRAGMA journal_mode=WAL` / `busy_timeout=15000` を有効化し、Gemini API 通信中は DB トランザクションを一切保持しない3フェーズ構造へ変更。
- **POP アカウント受信直後の `-1719` 参照失効（`Incoming POP Messages`）を自動救済**: Mail.app ルール側で `-1719`/`-1728` を検知した際に差分スキャンを非同期実行して確実に回収するよう改善。

### Added
- **5分おきのバックグラウンド自動差分スキャン (`./setup.sh enable-auto` / `disable-auto`)**: macOS `launchd` で Mail.app 起動中のみ（`--if-mail-running`）排他ロック付き（`fcntl.flock`）で自動実行。
- **稼働実績の可視化**: 迷惑メール移動時の macOS 通知表示（`notify_on_junk`）および日別集計・振り分け一覧を表示する `./setup.sh stats` コマンドを追加。
- 並行実行（SQLite ロック非競合）および排他ロックのユニットテストを追加（計20件）。

## [1.0.0] - 2026-11-27

Mac標準「メール」アプリ（Mail.app）向け AIフィッシング自動振り分けツールの初回リリースです。
Xcode や有料の開発者署名なしで導入でき、Mail.app に登録されている全アカウント（IMAP / POP / Gmail / iCloud 等）に対応します。

### Added
- **AIフィッシング・なりすまし判定エンジン (`mail_phishing_filter/`)**
  - RFC 2822 生メールから From 表示名偽装、Return-Path/Reply-To 不一致、SPF/DKIM/DMARC 認証、HTMLリンクの表示URLと実遷移先の不一致、Punycode (`xn--`) を抽出。
  - Gemini Interactions API（`gemini-3.5-flash-lite`, `store=False`, Structured Output）による単体・バッチ一括判定（既定10通/リクエスト）と HTTP 429/503 の指数バックオフ自動リトライ。
  - `google-genai` SDK 優先・Python 標準ライブラリ（`urllib.request`）フォールバックにより追加依存なしでも動作。
- **API 消費ゼロのローカル無条件スパム検知**
  - 同一送信元アドレスからの単位時間内大量送信（既定：10分間8通以上）。
  - 異なる送信元アドレスを含む同一内容の大量送信（URL・数字を正規化、既定：60分間3通以上・送信元2件以上）。
  - 空メール・ランダム文字列・文字化け・同一文字の異常反復などの無意味メール検知（添付付き・返信/転送・画像付きHTMLの誤爆防止あり）。
- **差分スキャン CLI (`scan_inbox.py`)**
  - アカウントごとに前回スキャン日時（秒単位）を `~/.config/mail-phishing-filter/scan_state.json` に保持し、2回目以降は新着メールのみを高速処理。
  - `--dry-run` / `--apply` / `--selected` / `--account` / `--batch-size` / `--since-days` / `--reset-state` オプション対応。
  - `--apply` 時はアカウント単位で1回の AppleScript 起動により一括移動・ハイライトを実行。
- **Mail.app ルール連携 (`mail_rule.applescript`) と管理スクリプト (`setup.sh`)**
  - `./setup.sh set-key` で Gemini API キーを macOS キーチェーンへ安全に保存。
  - `./setup.sh install` で配置パスを動的展開し、`~/Library/Application Scripts/com.apple.mail/PhishingFilter.scpt` へコンパイル配置。
  - `./setup.sh allow <domain>` / `logs` / `status` コマンドを提供。
- **保守性・ドキュメント・テスト**
  - 循環依存のない単一責任モジュール構成（`config`, `storage`, `email_parser`, `local_rules`, `gemini_client`, `analyzer`, `mail_applescript`）。
  - モジュール単位の機能仕様書 `mail_phishing_filter/README.md`、ルート `README.md`、`LICENSE`（MIT License）、`.gitignore` を整備。
  - Python 3.12 および macOS 標準 `/usr/bin/python3`（3.9）双方で全18件のユニットテストを実装・検証。

### Security
- コマンドインジェクション / RCE 対策：`eval` / `exec` / `pickle` / `shell=True` 不使用、UUIDパス＋`quoted form of`＋配列引数のみ使用。
- 行インジェクション・パストラバーサル対策：AppleScript ダンプ出力から攻撃者制御可能な件名・差出人を排除し、ファイル名パターン（`^(msg|sel)_\d+_\d+\.eml$`）と一時ディレクトリ直下解決を厳密検証。
- SQL インジェクション対策：全 SQLite クエリでパラメータバインド（`?`）を使用（1バッチ1接続セッション管理）。
- SSRF・プロンプトインジェクション対策：メール内 URL への自動アクセスなし、Gemini API のツール実行無効・固定エンドポイントのみ通信。
- 認証情報・一時ファイル保護：API キーは macOS キーチェーン管理、Mail.app ルールの一時ファイルはユーザー専用プライベート一時ディレクトリ（`path to temporary items from user domain`）へ書き出し処理後即削除。
- DoS 対策：HTML・プレーンテキスト解析対象を各 200KB に上限キャップ。
- 公開前監査により個人情報・ローカル絶対パス・機密情報がリポジトリ内に含まれないことを確認済み。

### Notes
- 本リポジトリのコードおよびドキュメントは生成AIを活用して作成・編集されています。
- 個人利用の範囲を想定した公開であり、商用・業務運用等のサポートや動作保証は行いません。すべて自己責任にてご利用ください。
