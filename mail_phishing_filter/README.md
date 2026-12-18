# `mail_phishing_filter` モジュール機能仕様・アーキテクチャ

このドキュメントは、人間および AI アシスタントが本パッケージを安全に保守・拡張するためのモジュール単位の機能仕様書です。
変更・コードレビュー・Git公開前には必ず [コードレビュー・再検証ガイド](../docs/code-review-guide.md) を参照し、`python3 scripts/verify_repo.py` を実行してください。

## 依存関係（循環依存なしの一方向 DAG）

```mermaid
flowchart TD
    config["config.py (設定・定数・APIキー)"]
    storage["storage.py (SQLite・キャッシュ・履歴)"]
    parser["email_parser.py (RFC 2822・HTML・URL・ハッシュ)"]
    rules["local_rules.py (ホワイトリスト・無意味検知)"]
    gemini["gemini_client.py (プロンプト・Gemini API・リトライ)"]
    as_mod["mail_applescript.py (Mail.app 連携・差分状態)"]
    analyzer["analyzer.py (判定パイプライン統合)"]
    cli1["../phishing_analyzer.py (判定 CLI)"]
    cli2["../scan_inbox.py (受信トレイ差分スキャン CLI)"]

    config --> storage
    config --> as_mod
    config --> analyzer
    storage --> analyzer
    parser --> analyzer
    rules --> analyzer
    gemini --> analyzer
    analyzer --> cli1
    analyzer --> cli2
    as_mod --> cli2
```

---

## モジュール別仕様

### 1. `config.py` — 設定・パス・認証情報管理
- **責務**: 全モジュールで共有する定数・デフォルト設定の定義、ユーザー設定ファイル読み込み、Gemini API キーの安全な取得。
- **主な公開シンボル**:
  - `CONFIG_DIR` (`~/.config/mail-phishing-filter`), `CONFIG_PATH`, `CACHE_DB_PATH`, `HISTORY_LOG_PATH`, `STATE_PATH`, `KEYCHAIN_SERVICE`, `DEFAULT_QUARANTINE_LOG_DIR` (`~/Documents/AI隔離判定メール`)
  - `DEFAULT_CONFIG`: モデル名、判定しきい値、AI隔離先設定（`quarantine_mailbox_name`, `quarantine_log_dir`）、インジェクション対策設定（`prompt_injection_guard_enabled`）、バッチサイズ、大量送信しきい値、常連高速パス、ホワイトリスト設定の既定値
  - `load_config(config_path)` / `save_default_config_if_missing(config_path)`
  - `get_api_key() -> str | None`: **環境変数 (`GEMINI_API_KEY` / `GOOGLE_API_KEY`) → macOS キーチェーン → `api_key` ファイル** の優先順で取得
- **変更時の注意点**: 新しい設定項目を追加する場合は `DEFAULT_CONFIG` に既定値を入れ、`load_config()` のマージ機構をそのまま使うこと。

### 2. `email_parser.py` — 生メール解析・事前クレンジング・特徴抽出
- **責務**: RFC 2822 生メールバイト列（`.eml`）を解析し、不可視文字・非表示HTML・境界トークンの事前クレンジングとプロンプトインジェクション兆候検知を行った構造化特徴量辞書へ変換する。
- **主な公開シンボル**:
  - `cleanse_untrusted_text(text) -> tuple[str, dict[str, int]]`: ANSI 制御文字・Unicode タグ文字・Bidi Override・ゼロ幅文字・LLM特殊トークンを除去／無害化し検知統計を返す
  - `detect_prompt_injection(labeled_texts, cleansing_stats, hidden_html_text="") -> list[str]`: 日英の命令上書き・判定操作・偽JSON・非表示HTML内AI指示・不可視タグ文字を検知
  - `parse_raw_email(raw_bytes: bytes, cfg: dict) -> dict`:
    - `From`（表示名・実アドレス・ドメイン）、`Reply-To`、`Return-Path`、`Subject`、`Date`（最上位 `Received` 優先の `date_ts` Unix秒）、`Message-ID`
    - 認証ヘッダー（最上位1件のみ）から SPF / DKIM / DMARC 状態と署名ドメインを抽出
    - HTML パートから可視テキスト、非表示要素テキスト（`display:none` 等を本文から分離）、`<img` 有無、`<a>` の表示テキストと実 `href` の不一致・Punycode (`xn--`) を抽出。`text/plain` と `text/html` の本文乖離も検知
    - 機械的な異常メモ（`heuristic_notes`）、インジェクション兆候（`injection_signals`）、複合ハッシュ（`cache_key`）、同一内容検知ハッシュ（`content_hash`）を生成
  - `compute_content_fingerprint(subject, body_text, min_chars=30) -> str`:
    - URL・メールアドレス・数字列をプレースホルダ化して正規化 SHA-256 を生成（30文字未満の短文は誤爆防止のため空文字を返す）
- **変更時の注意点**: 正規表現はモジュール先頭で事前コンパイルしている。重い処理を追加する場合は 1通あたり 1ms 程度を目安に保つこと。

### 3. `local_rules.py` — API不要のローカル即時ルール
- **責務**: Gemini API を呼ばずにローカルで即決できるルール判定および認証整合・既知リンク検証を提供する。
- **主な公開シンボル**:
  - `prepare_whitelist(cfg)` / `matches_whitelist(...)` / `is_whitelisted(parsed, cfg) -> bool`:
    - ホワイトリスト一致判定。`whitelist_require_auth=True`（既定）時は `DMARC pass` または From 整合 `DKIM pass` かつ `fail` なしの場合のみ許可し、From 偽装による突破を防ぐ。
  - `get_aligned_auth_domain(parsed)` / `has_aligned_auth(parsed)` / `are_links_trusted_for_sender(...)`: 常連送信者高速パスおよびフラッドバケット分離用の認証・リンク整合ガード。
  - `detect_obvious_nonsense(parsed) -> str | None`:
    - 添付ファイル付き、`<img>` 付き HTML、`Re:`/`Fwd:`/`Fw:` の返信転送は誤爆防止のため即スキップ。
    - それ以外で「件名・本文とも実質空」「文字化け置換文字（`\ufffd`）が30%以上」「同一文字30回以上連続が本文50%以上」「日本語を含まない60文字以上の長大ランダム英数字塊が80%以上」を検知して理由文を返す。
- **変更時の注意点**: 人間が書いた自然な短文返信を誤爆しないよう、微妙な文章の判定はローカルではなく `gemini_client.py` のプロンプトに委ねること。

### 4. `storage.py` — SQLite 永続化・バースト集計・履歴＆AI隔離記録
- **責務**: 判定結果キャッシュ、大量送信検知用の受信イベント記録、送信者信頼プロファイル、JSONL 判定履歴ログ、および AI隔離時の日別・件名別JSONファイル保存。
- **テーブル設計（`cache.sqlite3`）**:
  - `verdicts (cache_key PK, created_at, result_json)`: 複合ハッシュベースの判定結果キャッシュ（`PASS`/`NG` 正常応答のみ保存）
  - `sender_events (from_addr, cache_key PK, event_ts)`: 同一送信元バースト検知用（`auth:` / `unauth:` 分離）
  - `content_events (content_hash, cache_key PK, from_addr, event_ts)`: 異アドレス含む同一内容バースト検知用
  - `sender_trust (from_addr, aligned_domain PK, clean_count, bad_count, known_link_domains, last_seen_ts)`: 認証済み常連送信者の信頼実績（悪性/AI隔離1件で即降格）
- **主な公開シンボル**:
  - `open_db_session(db_path)`: WAL モード（`PRAGMA journal_mode=WAL` / `busy_timeout=15000`）で1接続を使い回し、1日1回30日超の古いレコードを一括削除してコミットするコンテキストマネージャ
  - `record_sender_events` / `count_sender_burst` / `record_content_events` / `count_content_burst`
  - `get_cached_result` / `put_cached_result` / `get_sender_trust` / `update_sender_trust` / `append_history_batch`
  - `sanitize_filename_from_subject(subject)` / `save_quarantine_record(record, subject, base_dir)`: パストラバーサル防止・`O_CREAT|O_EXCL` 原子的作成・`0700`/`0600` 権限で `YYYY-MM-DD/<Subject>.json`（重複時は `_2.json` 連番）へ保存
- **変更時の注意点**: SQLite 接続は必ず `open_db_session()` 経由で短時間トランザクションに保ち、外部 API 通信などのネットワーク待ちの間はロックを保持しないこと。

### 5. `gemini_client.py` — Gemini Interactions API 通信
- **責務**: システムプロンプト・厳格 `PASS`/`NG` 2値 Structured Output JSON スキーマの定義、ランダム境界タグ付きプロンプト生成、Interactions API (`v1`, `store=False`) の呼び出し、一時エラーのリトライ制御。
- **主な公開シンボル**:
  - `SYSTEM_INSTRUCTION`, `RESPONSE_SCHEMA`, `BATCH_RESPONSE_SCHEMA`
  - `build_analysis_prompt(parsed)` / `build_batch_analysis_prompt(parsed_list)`: 毎回ランダム生成する `<UNTRUSTED_EMAIL_DATA_...>` 境界タグでメールデータを分離
  - `RetryableAPIError`: HTTP 429 / 500 / 502 / 503 / 504 やネットワーク一時障害を表す例外
  - `InvalidAIResponseError`: 空応答・非JSON・オブジェクト以外などAI応答異常を生レスポンス付きで保持する例外
  - `call_gemini_with_retry(...)`: `google-genai` SDK があれば SDK 経由、未インストール時は標準ライブラリ `http.client.HTTPSConnection`（Keep-Alive 再利用）で `POST https://generativelanguage.googleapis.com/v1/interactions` を直接呼び出し、指数バックオフ（5s → 12s → 25s → 45s、最大65s、`Retry-After` 尊重）で最大 `max_retries` 回リトライ
- **変更時の注意点**: プライバシー保護のため `store=False` を必ず維持すること。モデル名変更時は `config.py` の `DEFAULT_CONFIG["model"]` を変更する。

### 6. `analyzer.py` — 判定パイプライン統合
- **責務**: 上記5モジュールを組み合わせ、メール1通または複数通の厳格バリデーション・最終判定・AI隔離記録を行う中核オーケストレータ。
- **判定優先順位**:
  1. プロンプトインジェクション事前検知 → `QUARANTINE`（AI未送信・即AI隔離＋書類フォルダ記録＋送信者信頼度降格）
  2. ホワイトリスト（認証通過済み）→ `OK`
  3. 同一送信元の単位時間内大量送信（既定：10分8通）→ `JUNK`（API不要）
  4. 異アドレス含む同一内容の大量送信（既定：60分3通・送信元2件以上、または8通以上）→ `JUNK`（API不要）
  5. 明確な機械的無意味メール → `JUNK`（API不要）
  6. SQLite キャッシュヒット（`decision in ("PASS", "NG")` のみ有効）→ 現在のしきい値・`dry_run` を再適用
  7. 認証済み常連送信者の安全ガード付き高速パス → `OK`（異常・添付・未知リンクがあればスキップせず AI へ）
  8. 未判定メールをバッチで Gemini 判定し、`validate_ai_decision_item()` で厳格検証（`PASS`/`NG` 以外・型不正・範囲外・JSON破損・バッチ欠落/重複はすべて `QUARANTINE`＋生レスポンス記録。ネットワーク/API障害のみフェイルセーフで `ERROR` / 受信トレイ維持）
- **主な公開シンボル**:
  - `validate_ai_decision_item(item, *, expect_index=False)`
  - `analyze_emails_batch(...) -> list[dict]` / `analyze_email_bytes(...) -> dict`
  - `decide_action(llm_result, cfg, dry_run) -> "JUNK" | "SUSPICIOUS" | "QUARANTINE" | "OK"`
  - `format_applescript_line(result) -> str`（`ACTION|CONFIDENCE|VERDICT|BRAND|REASON`）

### 7. `mail_applescript.py` — Mail.app 連携・差分状態管理
- **責務**: macOS 標準「メール」アプリを操作する AppleScript 群の定義・実行と、アカウントごとの前回スキャン日時・並び順ヒント（`scan_state.json`）の管理。
- **主な公開シンボル**:
  - AppleScript 定数: `PEEK_ACCOUNTS_SCRIPT`, `DUMP_ACCOUNT_INBOX_SCRIPT`, `DUMP_SELECTED_SCRIPT`, `APPLY_ACCOUNT_ACTIONS_SCRIPT`
  - `peek_accounts(...)` / `dump_account_inbox(...)` / `dump_selected_messages(...)`
  - `apply_actions_batched(actions_by_account, search_window, order_hints, quarantine_mailbox)`: アカウントあたり1回の `osascript` 起動で一括 `JUNK` 移動 / `QUARANTINE`（`AI隔離` 移動・自動作成付き） / `SUSPICIOUS` ハイライトを実行（ID・アクションのホワイトリスト検証付き）
  - `is_mail_app_running()` / `send_macos_notification(title, message)`: Mail.app 起動確認（`pgrep -x Mail`）および引数配列経由の安全な macOS 通知表示
  - `load_scan_state` / `save_scan_state` / `update_account_order_hint` / `update_account_watermark`
- **変更時の注意点**: AppleScript を編集した場合は必ず `/usr/bin/osacompile` で Mail.app 辞書付きの構文検証を行うこと（`message id X` のような Mail.app 非対応構文を避ける）。

---

## エントリポイント（リポジトリルート）

- `../phishing_analyzer.py`: 単体・`--batch` 判定 CLI。
- `../scan_inbox.py`: Mail.app の全アカウント受信トレイを対象とした2段階差分スキャン・一括振り分け（`JUNK` / `QUARANTINE` / `SUSPICIOUS`）CLI。
- `../mail_rule.applescript`: Mail.app ルール用テンプレート（`./setup.sh install` で `__PROJECT_DIR__` を展開して `PhishingFilter.scpt` にコンパイルし、`scan_inbox.py --on-arrival` を非同期起動）。
- `../setup.sh`: キーチェーンへの API キー登録、Mail.app スクリプトのインストール、定期自動スキャン管理、ホワイトリスト追加・提案、稼働統計・ログ・状態確認 CLI。
