# コードレビュー・再検証ガイド（mail-phishing-filter）

- 最終更新日：2026-12-18
- 関連ドキュメント：[README](../README.md) / [モジュール仕様](../mail_phishing_filter/README.md) / [変更履歴](../CHANGELOG.md)

> 本ドキュメントは、本リポジトリの開発・セキュリティ見直し・チャットレビューで実際に発生した修正漏れや設計上の無駄を体系化し、**コード変更・コードチェック・Git公開前に必ず参照・実行する検証基準**を定めたガイドです。
> 新たな修正漏れや不整合が見つかった場合は、単発修正で終わらせず **必ず本ガイドと `scripts/verify_repo.py` へ再発防止策を追記** してください。

---

## 1. 変更波及マップ（修正箇所ごとの必須連動チェック）

コードや設定を1箇所変更した際、連動して確認・更新すべきファイルは次のとおりです。

| 変更した領域 | 必ず連動確認・更新すべきファイル |
| :--- | :--- |
| **設定項目（`DEFAULT_CONFIG`）の追加・変更・削除** | `mail_phishing_filter/config.py` → 参照元モジュール（未使用キーを残さない） → `README.md` → `mail_phishing_filter/README.md` → `CHANGELOG.md` |
| **判定スキーマ・アクション種別（`OK`/`JUNK`/`SUSPICIOUS`/`QUARANTINE`/`ERROR`）の変更** | `gemini_client.py` → `analyzer.py` → `mail_applescript.py` → `scan_inbox.py` → `mail_rule.applescript` → `setup.sh`（`stats` / `logs` / `suggest-whitelist`） → `README.md` → `mail_phishing_filter/README.md` → `CHANGELOG.md` → `test_phishing_analyzer.py` |
| **メール解析・クレンジング・ローカルルールの変更** | `email_parser.py` / `local_rules.py` → `analyzer.py` → `mail_phishing_filter/README.md` → `test_phishing_analyzer.py` |
| **SQLite・キャッシュ・隔離ログ・履歴保存の変更** | `storage.py` → `analyzer.py` → `setup.sh`（キャッシュ/信頼DB参照箇所） → `mail_phishing_filter/README.md` → `test_phishing_analyzer.py` |
| **ユニットテストの追加・削除** | `test_phishing_analyzer.py` → `CHANGELOG.md`（該当バージョンのテスト総数記載を実数と1件単位で一致させる） |

---

## 2. コードレビュー観点チェックリスト

コード変更後・Git公開前には、**A. 自動検証（必須）** と **B. 設計・セキュリティ・YAGNI目視レビュー** の両方を通過させます。

### A. 自動検証（`python3 scripts/verify_repo.py` で毎回チェック）

1. **テスト ＆ 構文検証**: `test_phishing_analyzer.py` 全件パス、`bash -n setup.sh` 通過、全 `.py` ファイルの AST 構文通過。
2. **未使用 `DEFAULT_CONFIG` キーゼロ**: 定義したすべての設定キーが本番コードから参照されていること（変えても効かない死んだ設定を残さない）。
3. **未使用の戻り値・関数・過剰再エクスポート検出**:
   - `parse_raw_email()` の戻り値に未参照キーがないこと。
   - 本番コードから未参照の公開関数や、`__init__.py` / `phishing_analyzer.py` への不要な再エクスポートがないこと。
4. **旧仕様・削除済み設定・削除済みシンボルの残存ゼロ**: `README.md` / `mail_phishing_filter/README.md` に旧用語（例: `legitimate`）や削除済み設定・シンボルが残っていないこと。
5. **テスト件数の実数一致**: `test_phishing_analyzer.py` の実テスト関数数と `CHANGELOG.md` 最新版記載件数が一致していること。
6. **リンク実在 ＆ Mermaid 構文安全**: 全 Markdown の相対リンク先が実在し、Mermaid コードブロック内に HTML タグ（`<br>` 等）が混入していないこと。
7. **公開禁止情報・危険記述の混入ゼロ**: 全追跡ファイルに個人絶対パス（`/Users/`）、実APIキーパターン、危険関数（`eval(` / `exec(` / `pickle.` / `shell=True`）が混入していないこと。

### B. 設計・セキュリティ・YAGNI 目視レビュー

8. **YAGNI・不要物ゼロ（今必要ない機能・値・分岐を作らない）**:
   - 実際に生成・設定されないフォルダ名や文字列を「念のため」と除外リストや分岐へ並べない（誰が値を設定しているかを必ず確認する）。
   - 同じ条件式で `and` するだけの二重フラグを作らない（1本に統合する）。
   - 到達しないデッド分岐（例：保存されないはずの値を検索する条件）や、役割が混ざる選択肢を追加しない。
9. **フェイルクローズ ＆ OWASP LLM / Agentic セキュリティ境界**:
   - **厳格出力検証**: AI 応答は `PASS` / `NG` の2値完全一致のみ許可。欠損・型不正・範囲外・`NaN`・余剰キー・非JSON・バッチ欠落/重複はすべてキャッシュせず `QUARANTINE`（フェイルクローズ）。
   - **入力防御**: 制御文字・不可視Unicodeタグ文字・ゼロ幅文字・Bidi Override・LLM境界トークン・非表示HTML要素を事前クレンジングし、HTML/Plaintext 乖離も検知する。メールデータはランダム境界タグで隔離する。
   - **獲得免疫の全経路連動**: プロンプトインジェクション検知・異常応答・`NG` 判定の **すべての経路** で `sender_trust` を降格し、`setup.sh suggest-whitelist` 等にも反映する（フェーズ1の早期 `continue` で更新を漏らさない）。
   - **ツール引数 ＆ ファイル安全性**: AppleScript・シェル・ファイルパスへ渡す引数はホワイトリスト検証／厳密サニタイズし、隔離ログは `O_CREAT|O_EXCL`＋`0700`/`0600` 権限＋`to` 除外＋APIキー `<REDACTED>` マスクを徹底する。
10. **AppleScript・並行運用・テスト隔離**:
    - Mail.app 向け AppleScript を修正する際は推測で書かず、`/System/Applications/Mail.app/Contents/Resources/Mail.sdef` や `/usr/bin/osacompile` で構文を確認する。
    - Gemini API 通信中（ネットワーク待ち）は SQLite ロックを保持しない（3フェーズ構造を維持する）。
    - ユニットテストは一時ディレクトリを使用し、実環境の `~/.config/mail-phishing-filter/` や `~/Documents/` を絶対に汚さない。

---

## 3. 自動検証コマンドの実行方法

リポジトリルートで以下を実行します（Python 3 標準ライブラリのみ）。

```bash
python3 scripts/verify_repo.py
```

- 終了コード `0`（`ALL CHECKS PASSED`）: 全自動検証項目が合格。
- 終了コード `1`（`FAIL` 出力あり）: 指摘箇所を修正し、再度 `0` になるまで実行する。
- テスト実行を省いて静的チェックだけ即時確認したい場合：`python3 scripts/verify_repo.py --skip-tests`

---

## 4. 修正漏れ発生時の再発防止ルール（5ステップ）

レビューや運用で修正漏れ・不整合・不要コードが見つかった場合は、該当箇所の修正だけで終わらせず、**必ず以下の5ステップをセットで実施**します。

1. **原因特定**: なぜ既存のチェックリスト／自動検証スクリプトをすり抜けたかを特定する。
2. **該当箇所の修正**: コード・設定・ドキュメント・テストを連動修正する。
3. **ガイド更新**: 本ドキュメントの「変更波及マップ」または「コードレビュー観点」へ新たな確認観点を追記する。
4. **自動化昇格**: 機械検知できる観点は `scripts/verify_repo.py` にチェックロジックを追加する。
5. **再発防止ログ記録 ＆ 再実行**: 下表へ事例を追記し、`python3 scripts/verify_repo.py` の全項目 PASS を確認する。

---

## 5. 再発防止ログ（Regression Log）

過去のチャットレビュー・セキュリティ監査で実際に発生し、仕組みで潰した事例の蓄積です。

| 日付 | 発生した漏れ・問題 | 原因 | ガイド・自動検証へ組み込んだ再発防止策 |
| :--- | :--- | :--- | :--- |
| 2026-12-18 | AI応答の欠損・不正値・`NaN` 確信度が `legitimate`/`OK` へ素通りするフェイルオープン状態になっていた | `.get("verdict", "legitimate")` のデフォルト安全側フォールバックと型検証不足 | `PASS`/`NG` 厳格2値バリデーション＋`QUARANTINE` フェイルクローズ化。観点9へ明記。 |
| 2026-12-18 | 不可視文字（Unicodeタグ・ゼロ幅・Bidi）・非表示HTML・HTML/Plaintext乖離がAIへ素通りしていた | 制御文字のみ除去し、不可視テキストやMIME乖離を考慮していなかった | `email_parser.py` へ事前クレンジング・非表示HTML分離・乖離検知・ランダム境界タグを導入。観点9へ明記。 |
| 2026-12-18 | セキュリティ仕様変更後に `README.md` / `mail_phishing_filter/README.md` / `CHANGELOG.md` / `setup.sh` の連動更新が漏れ、旧仕様記述（「異常応答は受信トレイ維持」「UUIDパス」「`legitimate`」）や `stats`/`logs` の隔離未表示が残存 | コード修正のみで完了とし、波及マップに沿ったドキュメント・運用スクリプト確認を省略した | 変更波及マップを固定化し、`scripts/verify_repo.py` に旧用語残存・テスト実数一致チェックを実装。 |
| 2026-12-18 | インジェクション事前検知（フェーズ1）で即隔離した際、`sender_trust` 降格を呼ばず `continue` していた／`setup.sh suggest-whitelist` が `sender_trust.bad_count > 0` を除外していなかった | 早期リターン経路での信頼更新漏れと、DB参照テーブルの片側確認 | 獲得免疫の全経路連動を観点9へ明記し、降格ユニットテストを追加。 |
| 2026-12-18 | `apply_actions_batched` で `mid` / `act` を未検証のまま AppleScript 引数へ連結していた | 上流が正しい前提で境界バリデーションを省いた | 数値ID・許可アクション集合のホワイトリスト検証を導入し、観点9へ明記。 |
| 2026-12-18 | `make new mailbox ... at acc` と推測で書き、Mail.app の実辞書と異なっていた | `Mail.sdef` を確認せずに AppleScript を書いた | `Mail.sdef` で `at end of mailboxes of acc` を確認・修正。観点10へ明記。 |
| 2026-12-18 | テスト実行時に `write_log=True` が実環境の `history.jsonl` へ書き込む経路があった | `analyze_emails_batch` が既定の `HISTORY_LOG_PATH` を固定使用していた | `history_log_path` 引数を追加してテストを一時ディレクトリへ完全隔離。観点10へ明記。 |
| 2026-12-18 | 無意味な `"Quarantine"` フォルダ併記、未使用の `suspicious_confidence_threshold`、二重フラグ `quarantine_on_injection`、未使用戻り値・死んだ分岐・旧 `list_accounts`・過剰な再エクスポートが混入・残存していた | 「念のため」の過剰実装と仕様変更後の不要コード掃除漏れ | YAGNI原則を観点8へ明記し、`scripts/verify_repo.py` に未使用設定キー・未使用戻り値キー・過剰 `__all__`・未使用関数の自動検出を実装。 |
| 2026-12-18 | テスト追加後に `CHANGELOG.md` のテスト件数記載が実数と1件ズレた | テスト追加時の手動カウント同期漏れ | `scripts/verify_repo.py` に `test_phishing_analyzer.py` と `CHANGELOG.md` の件数自動一致検証を実装。 |
| 2026-12-01 | 初期実装時に SQLite 並列ロック競合・偽認証ヘッダー注入・`Message-ID` キャッシュ汚染・`security` 引数へのAPIキー露出等の脆弱性があった（v1.0.1〜v1.0.3 で解消） | 並行実行・攻撃者制御ヘッダー・プロセス引数露出の考慮漏れ | 3フェーズDB分離・最上位認証ヘッダー・複合ハッシュ・`700`/`600` 権限・`<REDACTED>` マスクを恒久チェック観点（観点7・9・10）として固定化。 |
