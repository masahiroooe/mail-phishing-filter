#!/usr/bin/env bash
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "$0")" && pwd)"
MAIL_SCRIPTS_DIR="$HOME/Library/Application Scripts/com.apple.mail"
SCPT_TARGET="$MAIL_SCRIPTS_DIR/PhishingFilter.scpt"
CONFIG_DIR="$HOME/.config/mail-phishing-filter"
CONFIG_FILE="$CONFIG_DIR/config.json"
HISTORY_FILE="$CONFIG_DIR/history.jsonl"
KEYCHAIN_SERVICE="mail-phishing-filter-gemini-api-key"
LAUNCH_AGENT_LABEL="com.local.mail-phishing-filter"
LAUNCH_AGENT_PLIST="$HOME/Library/LaunchAgents/$LAUNCH_AGENT_LABEL.plist"

usage() {
  cat <<'EOF'
使い方:
  ./setup.sh set-key                  Gemini APIキーをmacOSキーチェーンに安全に保存
  ./setup.sh install                  Mail.app ルール用スクリプトをコンパイル＆配置
  ./setup.sh enable-auto [秒数]       バックグラウンド定期差分スキャンを有効化（デフォルト300秒＝5分）
  ./setup.sh disable-auto             バックグラウンド定期差分スキャンを無効化
  ./setup.sh allow <domain...>        信頼済みドメインをホワイトリストに追加（複数指定可）
  ./setup.sh suggest-whitelist [件数] 過去の認証済み正規メール実績からホワイトリスト候補を提案（既定5件以上）
  ./setup.sh stats [日数]             日別の判定実績・直近の迷惑メール振り分け一覧を表示（デフォルト7日）
  ./setup.sh logs [N]                 直近N件（デフォルト20件）の判定ログを表示
  ./setup.sh status                   設定・インストール・自動スキャン状態を確認
EOF
}

cmd="${1:-}"
case "$cmd" in
  set-key)
    echo "Gemini API キーを macOS キーチェーンに保存します。"
    echo "※プロセス一覧(ps)へ露出させないため、この後に表示されるキーチェーンのプロンプトへ直接入力してください。"
    /usr/bin/security add-generic-password -U -a "$USER" -s "$KEYCHAIN_SERVICE" -w
    echo "完了: Gemini APIキーを macOS キーチェーン ($KEYCHAIN_SERVICE) に保存しました。"
    ;;

  install)
    mkdir -p "$MAIL_SCRIPTS_DIR"
    tmp_dir="$(mktemp -d "${TMPDIR:-/tmp}/mail_filter_install_XXXXXX")"
    chmod 700 "$tmp_dir"
    trap 'rm -rf "$tmp_dir"' EXIT
    tmp_as="$tmp_dir/mail_rule.applescript"
    /usr/bin/python3 - "$PROJECT_DIR/mail_rule.applescript" "$tmp_as" "$PROJECT_DIR" <<'PY'
import sys
from pathlib import Path

src, dst, proj = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3]
if any(ord(ch) < 32 or ord(ch) == 127 for ch in proj):
    raise SystemExit("エラー: 配置パスに制御文字が含まれているためインストールを中止しました。")
# AppleScript 文字列リテラル用に \ と " を厳密エスケープ
escaped_proj = proj.replace("\\", "\\\\").replace('"', '\\"')
dst.write_text(src.read_text(encoding="utf-8").replace("__PROJECT_DIR__", escaped_proj), encoding="utf-8")
PY
    /usr/bin/osacompile -o "$SCPT_TARGET" "$tmp_as"
    rm -rf "$tmp_dir"
    trap - EXIT
    /usr/bin/python3 "$PROJECT_DIR/phishing_analyzer.py" --init-config >/dev/null
    echo "完了: Mail.app ルール用スクリプトを配置しました:"
    echo "  $SCPT_TARGET"
    echo ""
    echo "【次の手順（Mail.appでのルール設定）】"
    echo "1. 「メール」アプリを開き、メニューから「メール > 設定... > ルール」を開く"
    echo "2. 「ルールを追加」をクリック"
    echo "3. 説明: AIフィッシング自動振り分け"
    echo "4. 条件: 「すべてのメッセージ」を選択"
    echo "5. 以下の操作を実行: 「AppleScriptを実行」を選び、「PhishingFilter」を選択"
    echo "6. 「OK」をクリック（既存のメッセージに適用するか聞かれたら、最初は「適用しない」推奨）"
    ;;

  enable-auto)
    interval="${2:-300}"
    if ! [[ "$interval" =~ ^[0-9]+$ ]] || [[ "$interval" -lt 60 ]]; then
      echo "エラー: 間隔は60以上の整数（秒）で指定してください（例: ./setup.sh enable-auto 300）" >&2
      exit 1
    fi
    mkdir -p "$HOME/Library/LaunchAgents" "$CONFIG_DIR"
    chmod 700 "$CONFIG_DIR"
    touch "$CONFIG_DIR/auto_scan.log"
    chmod 600 "$CONFIG_DIR/auto_scan.log"
    py_bin="/usr/bin/python3"
    if [[ -x "$PROJECT_DIR/.venv/bin/python3" ]]; then
      py_bin="$PROJECT_DIR/.venv/bin/python3"
    fi
    /usr/bin/python3 - "$LAUNCH_AGENT_PLIST" "$LAUNCH_AGENT_LABEL" "$py_bin" "$PROJECT_DIR/scan_inbox.py" "$interval" "$CONFIG_DIR/auto_scan.log" <<'PY'
import os, plistlib, sys
from pathlib import Path

plist_path, label, py_bin, scan_script, interval_s, log_path = sys.argv[1:7]
payload = {
    "Label": label,
    "ProgramArguments": [
        py_bin,
        scan_script,
        "--apply",
        "--if-mail-running",
        "--quiet",
        "--limit",
        "30",
    ],
    "StartInterval": int(interval_s),
    "RunAtLoad": True,
    "StandardOutPath": log_path,
    "StandardErrorPath": log_path,
}
with Path(plist_path).open("wb") as f:
    plistlib.dump(payload, f)
os.chmod(plist_path, 0o600)
PY
    uid="$(id -u)"
    /bin/launchctl bootout "gui/$uid/$LAUNCH_AGENT_LABEL" >/dev/null 2>&1 || true
    /bin/launchctl bootstrap "gui/$uid" "$LAUNCH_AGENT_PLIST"
    echo "完了: バックグラウンド自動差分スキャンを有効化しました（${interval}秒おき・Mail.app起動中のみ実行）。"
    echo "  設定ファイル: $LAUNCH_AGENT_PLIST"
    echo "  実行ログ:     $CONFIG_DIR/auto_scan.log"
    ;;

  disable-auto)
    uid="$(id -u)"
    /bin/launchctl bootout "gui/$uid/$LAUNCH_AGENT_LABEL" >/dev/null 2>&1 || true
    rm -f "$LAUNCH_AGENT_PLIST"
    echo "完了: バックグラウンド自動差分スキャンを無効化しました。"
    ;;

  allow)
    shift
    if [[ "$#" -lt 1 ]]; then
      echo "エラー: ドメインを指定してください（例: ./setup.sh allow example.co.jp）" >&2
      exit 1
    fi
    /usr/bin/python3 "$PROJECT_DIR/phishing_analyzer.py" --init-config >/dev/null
    /usr/bin/python3 - "$CONFIG_FILE" "$@" <<'PY'
import json, os, re, sys
from pathlib import Path

_RE_DOMAIN = re.compile(r"^[a-z0-9](?:[a-z0-9\-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9\-]*[a-z0-9])?)+$")
cfg_path = Path(sys.argv[1])
cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
wl = cfg.setdefault("whitelist_domains", [])
changed = False
for raw in sys.argv[2:]:
    domain = raw.strip().lower().lstrip("@.")
    if not _RE_DOMAIN.match(domain):
        print(f"スキップ（不正なドメイン形式）: {raw}", file=sys.stderr)
        continue
    if domain not in wl:
        wl.append(domain)
        changed = True
        print(f"追加しました: {domain}")
    else:
        print(f"すでに登録済みです: {domain}")
if changed:
    cfg_path.write_text(json.dumps(cfg, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.chmod(cfg_path, 0o600)
PY
    ;;

  suggest-whitelist)
    min_count="${2:-5}"
    db_file="$CONFIG_DIR/cache.sqlite3"
    if [[ ! -f "$db_file" ]]; then
      echo "判定キャッシュDBがまだありません ($db_file)"
      exit 0
    fi
    /usr/bin/python3 - "$db_file" "$CONFIG_FILE" "$min_count" <<'PY'
import json, re, sqlite3, sys
from collections import Counter
from pathlib import Path

_RE_CTRL = re.compile(r"[\x00-\x1f\x7f]")
# フリーメール／リレードメインは攻撃者もDMARC通過で送信できるため、ドメイン単位のホワイトリスト候補から除外
_FREEMAIL_EXCLUDE = {
    "gmail.com", "googlemail.com", "icloud.com", "me.com", "mac.com",
    "privaterelay.appleid.com", "yahoo.co.jp", "yahoo.com",
    "outlook.com", "outlook.jp", "hotmail.com", "hotmail.co.jp",
    "live.com", "live.jp", "proton.me", "protonmail.com",
}
db_path = Path(sys.argv[1])
cfg_path = Path(sys.argv[2])
min_count = max(1, int(sys.argv[3]))

existing_wl = set()
if cfg_path.exists():
    try:
        existing_wl = {d.strip().lower().lstrip("@.") for d in json.loads(cfg_path.read_text(encoding="utf-8")).get("whitelist_domains", [])}
    except Exception:
        pass

conn = sqlite3.connect(str(db_path))
rows = conn.execute("SELECT result_json FROM verdicts").fetchall()
bad_trust_rows = []
try:
    bad_trust_rows = conn.execute("SELECT from_addr, aligned_domain FROM sender_trust WHERE bad_count > 0").fetchall()
except Exception:
    pass
conn.close()

ok_counts = Counter()
bad_domains = set()
for frm_t, dom_t in bad_trust_rows:
    for cand in (dom_t, frm_t.rsplit("@", 1)[1] if "@" in str(frm_t or "") else ""):
        c = _RE_CTRL.sub("", str(cand or "")).strip().lower()
        if c:
            bad_domains.add(c)
for (rj,) in rows:
    try:
        d = json.loads(rj)
    except Exception:
        continue
    frm = _RE_CTRL.sub("", str(d.get("from", ""))).strip().lower()
    if "@" not in frm:
        continue
    dom = frm.rsplit("@", 1)[1].strip()
    if not dom:
        continue
    verd = str(d.get("verdict", "")).lower()
    dec = str(d.get("decision", "")).upper()
    if verd in ("phishing", "suspicious") or dec == "NG":
        bad_domains.add(dom)
        continue
    auth = d.get("auth") or {}
    if (dec == "PASS" or verd == "legitimate") and float(d.get("confidence", 0.0)) >= 0.95:
        if auth.get("dmarc") == "pass" or auth.get("dkim") == "pass":
            ok_counts[dom] += 1

candidates = [
    (dom, cnt)
    for dom, cnt in ok_counts.most_common(30)
    if cnt >= min_count and dom not in bad_domains and dom not in existing_wl and dom not in _FREEMAIL_EXCLUDE
][:20]

print(f"=== ホワイトリスト候補（認証通過・正規 {min_count} 件以上・詐欺/要確認 0 件） ===")
if not candidates:
    print("  （該当候補なし）")
else:
    for dom, cnt in candidates:
        print(f"  {cnt:4d}件  {dom}")
    top_cmd = " ".join(dom for dom, _ in candidates[:10])
    print("\n登録したいドメインを選んで以下のように実行してください:")
    print(f"  ./setup.sh allow {top_cmd}")
PY
    ;;

  stats)
    days="${2:-7}"
    if [[ ! -f "$HISTORY_FILE" ]]; then
      echo "判定ログはまだありません ($HISTORY_FILE)"
      exit 0
    fi
    /usr/bin/python3 - "$HISTORY_FILE" "$CONFIG_DIR/applescript_error.log" "$days" <<'PY'
import datetime, json, re, sys
from collections import Counter
from pathlib import Path

_RE_CTRL = re.compile(r"[\x00-\x1f\x7f]")
def safe_s(v):
    return _RE_CTRL.sub("", str(v or ""))

hist_path = Path(sys.argv[1])
err_path = Path(sys.argv[2])
days = int(sys.argv[3])
cutoff_ts = int((datetime.datetime.now() - datetime.timedelta(days=days)).timestamp())

by_day = {}
recent_flagged = []
for line in hist_path.read_text(encoding="utf-8").splitlines():
    try:
        d = json.loads(line)
    except Exception:
        continue
    ts = int(d.get("ts", 0))
    if ts < cutoff_ts:
        continue
    day = datetime.datetime.fromtimestamp(ts).strftime("%Y-%m-%d")
    act = "ERROR" if d.get("verdict") == "error" else d.get("recommended_action", d.get("action", "OK"))
    by_day.setdefault(day, Counter())[act] += 1
    if act in ("JUNK", "QUARANTINE", "SUSPICIOUS"):
        recent_flagged.append((
            datetime.datetime.fromtimestamp(ts).strftime("%m/%d %H:%M"),
            act,
            safe_s(d.get("from", "")),
            safe_s(d.get("subject", ""))[:34],
            safe_s(d.get("reason", ""))[:50],
            safe_s(d.get("quarantine_record_path", "")),
        ))

print(f"=== 直近 {days} 日間の稼働実績 ===")
if not by_day:
    print("  （該当期間の判定履歴なし）")
else:
    for day, c in sorted(by_day.items()):
        print(f"  {day} | 迷惑メール: {c['JUNK']:3d}件 | AI隔離: {c['QUARANTINE']:3d}件 | 要確認: {c['SUSPICIOUS']:3d}件 | 安全: {c['OK']:4d}件 | エラー: {c['ERROR']:3d}件")

print("\n=== 直近の迷惑メール・AI隔離・要確認 振り分け一覧（最大15件） ===")
if not recent_flagged:
    print("  （該当なし）")
else:
    for ts_s, act, frm, subj, reason, qpath in recent_flagged[-15:]:
        print(f"  {ts_s} [{act:10s}] From: {frm} | {subj}")
        if reason:
            print(f"      理由: {reason}")
        if qpath:
            print(f"      記録先: {qpath}")

if err_path.exists():
    err_lines = [l for l in err_path.read_text(encoding="utf-8").splitlines() if l.strip()]
    print(f"\nAppleScriptエラーログ総行数: {len(err_lines)}行 ({err_path})")
PY
    ;;

  logs)
    count="${2:-20}"
    if [[ ! -f "$HISTORY_FILE" ]]; then
      echo "判定ログはまだありません ($HISTORY_FILE)"
      exit 0
    fi
    /usr/bin/python3 - "$HISTORY_FILE" "$count" <<'PY'
import datetime, json, re, sys
from pathlib import Path

_RE_CTRL = re.compile(r"[\x00-\x1f\x7f]")
def safe_s(v):
    return _RE_CTRL.sub("", str(v or ""))

lines = Path(sys.argv[1]).read_text(encoding="utf-8").splitlines()
n = int(sys.argv[2])
for line in lines[-n:]:
    try:
        d = json.loads(line)
    except Exception:
        continue
    ts = datetime.datetime.fromtimestamp(d.get("ts", 0)).strftime("%m/%d %H:%M")
    act = safe_s(d.get("recommended_action", d.get("action", "?")))
    conf = float(d.get("confidence", 0.0))
    brand = f" [{safe_s(d['impersonated_brand'])}]" if d.get("impersonated_brand") else ""
    print(f"{ts} | {act:10s} ({conf:.2f}){brand} | From: {safe_s(d.get('from',''))} | {safe_s(d.get('subject',''))[:35]}")
    print(f"       理由: {safe_s(d.get('reason',''))}")
    if d.get("quarantine_record_path"):
        print(f"       記録先: {safe_s(d.get('quarantine_record_path'))}")
PY
    ;;

  status)
    echo "プロジェクト: $PROJECT_DIR"
    if [[ -f "$SCPT_TARGET" ]]; then
      echo "Mail.appスクリプト: 配置済み ($SCPT_TARGET)"
    else
      echo "Mail.appスクリプト: 未配置（./setup.sh install を実行してください）"
    fi
    if [[ -f "$LAUNCH_AGENT_PLIST" ]]; then
      echo "定期自動スキャン(launchd): 有効 ($LAUNCH_AGENT_PLIST)"
    else
      echo "定期自動スキャン(launchd): 無効（./setup.sh enable-auto で有効化可能）"
    fi
    if /usr/bin/security find-generic-password -s "$KEYCHAIN_SERVICE" -w >/dev/null 2>&1; then
      echo "Gemini APIキー: キーチェーンに設定済み"
    else
      echo "Gemini APIキー: 未設定（./setup.sh set-key を実行してください）"
    fi
    if [[ -f "$CONFIG_FILE" ]]; then
      echo "設定ファイル: $CONFIG_FILE"
    else
      echo "設定ファイル: 未作成（初回実行時に自動生成）"
    fi
    if [[ -f "$CONFIG_DIR/scan_state.json" ]]; then
      echo "前回スキャン基準日時 ($CONFIG_DIR/scan_state.json):"
      /usr/bin/python3 - "$CONFIG_DIR/scan_state.json" <<'PY'
import json, sys
from pathlib import Path
data = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
for acc, info in data.get("accounts", {}).items():
    print(f"  - {acc}: {info.get('last_received_iso', '(なし)')} (更新: {info.get('updated_at', '')})")
PY
    else
      echo "前回スキャン基準日時: 未保存（次回 --apply 実行時に記録されます）"
    fi
    ;;

  *)
    usage
    exit 1
    ;;
esac
