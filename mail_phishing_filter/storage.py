"""SQLite キャッシュ・バースト集計・JSONL 判定履歴ログを担当するモジュール。"""

from __future__ import annotations

from contextlib import contextmanager
import datetime
import errno
import json
import os
from pathlib import Path
import re
import sqlite3
import time
from typing import Any, Iterator

from .config import CACHE_DB_PATH, DEFAULT_QUARANTINE_LOG_DIR, HISTORY_LOG_PATH

_RE_UNSAFE_FILENAME_CHARS = re.compile(r'[/\\:*?"<>|\x00-\x1f\x7f]+')
_RE_INVISIBLE_FILENAME_CHARS = re.compile(
    r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\u00ad\u034f\u061c\u180e\U000e0000-\U000e007f]+"
)
_RE_MULTI_SPACE = re.compile(r"\s+")
_RE_MULTI_UNDERSCORE = re.compile(r"_+")


def _chmod_safe(path: Path, mode: int) -> None:
    try:
        os.chmod(path, mode)
    except OSError:
        pass


def init_cache_db(db_path: Path = CACHE_DB_PATH) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    _chmod_safe(db_path.parent, 0o700)
    conn = sqlite3.connect(str(db_path), timeout=15.0)
    _chmod_safe(db_path, 0o600)
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    conn.execute("PRAGMA busy_timeout=15000;")
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS verdicts (
            cache_key TEXT PRIMARY KEY,
            created_at INTEGER NOT NULL,
            result_json TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_verdicts_created_at
        ON verdicts (created_at);
        CREATE TABLE IF NOT EXISTS sender_events (
            from_addr TEXT NOT NULL,
            cache_key TEXT NOT NULL,
            event_ts INTEGER NOT NULL,
            PRIMARY KEY (from_addr, cache_key)
        );
        CREATE INDEX IF NOT EXISTS idx_sender_events_addr_ts
        ON sender_events (from_addr, event_ts);
        CREATE TABLE IF NOT EXISTS content_events (
            content_hash TEXT NOT NULL,
            cache_key TEXT NOT NULL,
            from_addr TEXT NOT NULL,
            event_ts INTEGER NOT NULL,
            PRIMARY KEY (content_hash, cache_key)
        );
        CREATE INDEX IF NOT EXISTS idx_content_events_hash_ts
        ON content_events (content_hash, event_ts);
        CREATE TABLE IF NOT EXISTS sender_trust (
            from_addr TEXT NOT NULL,
            aligned_domain TEXT NOT NULL,
            clean_count INTEGER NOT NULL DEFAULT 0,
            bad_count INTEGER NOT NULL DEFAULT 0,
            known_link_domains TEXT NOT NULL DEFAULT '[]',
            last_seen_ts INTEGER NOT NULL,
            PRIMARY KEY (from_addr, aligned_domain)
        );
        CREATE INDEX IF NOT EXISTS idx_sender_trust_last_seen
        ON sender_trust (last_seen_ts);
        CREATE TABLE IF NOT EXISTS meta (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );
        """
    )
    return conn


def _maybe_prune_old_records(conn: sqlite3.Connection, now_ts: int) -> None:
    """期限切れレコードの削除と WAL チェックポイントを1日1回だけ実行する。"""
    row = conn.execute("SELECT value FROM meta WHERE key = 'last_prune_ts'").fetchone()
    last_prune = int(row[0]) if row and str(row[0]).isdigit() else 0
    if now_ts - last_prune < 86400:
        return
    cutoff = now_ts - 30 * 86400
    conn.execute("DELETE FROM verdicts WHERE created_at < ?", (cutoff,))
    conn.execute("DELETE FROM sender_events WHERE event_ts < ?", (cutoff,))
    conn.execute("DELETE FROM content_events WHERE event_ts < ?", (cutoff,))
    conn.execute("DELETE FROM sender_trust WHERE last_seen_ts < ?", (cutoff,))
    conn.execute(
        "INSERT OR REPLACE INTO meta (key, value) VALUES ('last_prune_ts', ?)",
        (str(now_ts),),
    )
    try:
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
    except Exception:
        pass


@contextmanager
def open_db_session(db_path: Path = CACHE_DB_PATH) -> Iterator[sqlite3.Connection | None]:
    """バッチ全体で1つの SQLite 接続を使い回し、終了時にコミットする（掃除は1日1回のみ）。"""
    conn: sqlite3.Connection | None = None
    try:
        conn = init_cache_db(db_path)
    except Exception:
        conn = None
    try:
        yield conn
        if conn is not None:
            _maybe_prune_old_records(conn, int(time.time()))
            conn.commit()
    except Exception:
        if conn is not None:
            try:
                conn.rollback()
            except Exception:
                pass
        raise
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def record_sender_events(
    conn: sqlite3.Connection | None, events: list[tuple[str, str, int]]
) -> None:
    if conn is None or not events:
        return
    try:
        conn.executemany(
            "INSERT OR IGNORE INTO sender_events (from_addr, cache_key, event_ts) VALUES (?, ?, ?)",
            [(addr, ckey, ts) for addr, ckey, ts in events if addr],
        )
    except Exception:
        pass


def record_content_events(
    conn: sqlite3.Connection | None, events: list[tuple[str, str, str, int]]
) -> None:
    if conn is None or not events:
        return
    try:
        conn.executemany(
            "INSERT OR IGNORE INTO content_events (content_hash, cache_key, from_addr, event_ts) VALUES (?, ?, ?, ?)",
            [(chash, ckey, addr, ts) for chash, ckey, addr, ts in events if chash],
        )
    except Exception:
        pass


def count_sender_burst(
    conn: sqlite3.Connection | None,
    from_addr: str,
    event_ts: int,
    window_seconds: int,
) -> int:
    """指定メールを含む長さ window_seconds の任意区間における同一送信元の最大通数を返す。"""
    if conn is None or not from_addr or window_seconds <= 0:
        return 0
    try:
        rows = conn.execute(
            """
            SELECT event_ts FROM sender_events
            WHERE from_addr = ? AND event_ts BETWEEN ? AND ?
            ORDER BY event_ts ASC
            """,
            (from_addr, event_ts - window_seconds, event_ts + window_seconds),
        ).fetchall()
    except Exception:
        return 0

    timestamps = [int(r[0]) for r in rows]
    best = 0
    left = 0
    for right, r_ts in enumerate(timestamps):
        while r_ts - timestamps[left] > window_seconds:
            left += 1
        if timestamps[left] <= event_ts <= r_ts:
            count = right - left + 1
            if count > best:
                best = count
    return best


def count_content_burst(
    conn: sqlite3.Connection | None,
    content_hash: str,
    event_ts: int,
    window_seconds: int,
) -> tuple[int, int]:
    """指定メールを含む長さ window_seconds の任意区間での同一内容の (最大通数, ユニーク送信元数) を返す。"""
    if conn is None or not content_hash or window_seconds <= 0:
        return (0, 0)
    try:
        rows = conn.execute(
            """
            SELECT event_ts, from_addr FROM content_events
            WHERE content_hash = ? AND event_ts BETWEEN ? AND ?
            ORDER BY event_ts ASC
            """,
            (content_hash, event_ts - window_seconds, event_ts + window_seconds),
        ).fetchall()
    except Exception:
        return (0, 0)

    items = [(int(r[0]), str(r[1] or "").lower()) for r in rows]
    best_count = 0
    best_unique_senders = 0
    left = 0
    for right, (r_ts, _) in enumerate(items):
        while r_ts - items[left][0] > window_seconds:
            left += 1
        if items[left][0] <= event_ts <= r_ts:
            count = right - left + 1
            unique_senders = len({addr for _, addr in items[left : right + 1] if addr})
            if (count > best_count) or (
                count == best_count and unique_senders > best_unique_senders
            ):
                best_count = count
                best_unique_senders = unique_senders
    return (best_count, best_unique_senders)


def get_cached_result(
    conn: sqlite3.Connection | None, cache_key: str
) -> dict[str, Any] | None:
    if conn is None:
        return None
    try:
        row = conn.execute(
            "SELECT result_json FROM verdicts WHERE cache_key = ?", (cache_key,)
        ).fetchone()
        if row:
            data = json.loads(row[0])
            data["cached"] = True
            return data
    except Exception:
        pass
    return None


def put_cached_result(
    conn: sqlite3.Connection | None, cache_key: str, result: dict[str, Any]
) -> None:
    if conn is None:
        return
    try:
        conn.execute(
            "INSERT OR REPLACE INTO verdicts (cache_key, created_at, result_json) VALUES (?, ?, ?)",
            (cache_key, int(time.time()), json.dumps(result, ensure_ascii=False)),
        )
    except Exception:
        pass


def get_sender_trust(
    conn: sqlite3.Connection | None, from_addr: str, aligned_domain: str
) -> dict[str, Any] | None:
    """認証済み送信者の過去30日信頼実績（clean_count / bad_count / 既出リンクドメイン）を取得する。"""
    if conn is None or not from_addr or not aligned_domain:
        return None
    try:
        row = conn.execute(
            """
            SELECT clean_count, bad_count, known_link_domains, last_seen_ts
            FROM sender_trust
            WHERE from_addr = ? AND aligned_domain = ?
            """,
            (from_addr.lower(), aligned_domain.lower()),
        ).fetchone()
        if not row:
            return None
        try:
            domains = {
                str(d).lower()
                for d in json.loads(row[2] or "[]")
                if isinstance(d, str) and d.strip()
            }
        except Exception:
            domains = set()
        return {
            "clean_count": int(row[0]),
            "bad_count": int(row[1]),
            "known_link_domains": domains,
            "last_seen_ts": int(row[3]),
        }
    except Exception:
        return None


def update_sender_trust(
    conn: sqlite3.Connection | None,
    from_addr: str,
    aligned_domain: str,
    *,
    is_clean: bool,
    link_domains: set[str] | None = None,
) -> None:
    """AI の実判定結果に基づいて送信者信頼プロファイルを更新する（悪性1件でも高速パス対象外化）。"""
    if conn is None or not from_addr or not aligned_domain:
        return
    addr_l = from_addr.lower()
    dom_l = aligned_domain.lower()
    now_ts = int(time.time())
    try:
        existing = get_sender_trust(conn, addr_l, dom_l)
        if existing is None:
            clean_c = 1 if is_clean else 0
            bad_c = 0 if is_clean else 1
            merged_links = sorted({d.lower() for d in (link_domains or set()) if d})[:60] if is_clean else []
        else:
            clean_c = existing["clean_count"] + (1 if is_clean else 0)
            bad_c = existing["bad_count"] + (0 if is_clean else 1)
            merged_set = set(existing["known_link_domains"])
            if is_clean and link_domains:
                merged_set.update(d.lower() for d in link_domains if d)
            merged_links = sorted(merged_set)[:60]
        conn.execute(
            """
            INSERT OR REPLACE INTO sender_trust
                (from_addr, aligned_domain, clean_count, bad_count, known_link_domains, last_seen_ts)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (addr_l, dom_l, clean_c, bad_c, json.dumps(merged_links, ensure_ascii=False), now_ts),
        )
    except Exception:
        pass


def trim_text_log(log_path: Path, max_lines: int = 300) -> None:
    """テキストログが上限行数を超えた場合、直近 max_lines 行だけ残してトリムする。"""
    if max_lines <= 0 or not log_path.exists():
        return
    try:
        lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines()
        if len(lines) > max_lines:
            log_path.write_text("\n".join(lines[-max_lines:]) + "\n", encoding="utf-8")
        _chmod_safe(log_path, 0o600)
    except Exception:
        pass


def append_history_batch(
    entries: list[dict[str, Any]],
    log_path: Path = HISTORY_LOG_PATH,
    *,
    max_entries: int = 1000,
) -> None:
    """判定履歴を1回のファイルオープンでまとめて追記し、上限件数を超えた古い行を自動トリムする。"""
    if not entries:
        return
    try:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        _chmod_safe(log_path.parent, 0o700)
        now_ts = int(time.time())
        with log_path.open("a", encoding="utf-8") as f:
            for entry in entries:
                f.write(json.dumps({"ts": now_ts, **entry}, ensure_ascii=False) + "\n")
        _chmod_safe(log_path, 0o600)
        if max_entries > 0:
            trim_text_log(log_path, max_lines=max_entries)
    except Exception:
        pass


def sanitize_filename_from_subject(subject: str, max_bytes: int = 160) -> str:
    """メール件名からパストラバーサルや禁止文字を除去した安全なファイル名（拡張子なし）を作る。"""
    cleaned = _RE_INVISIBLE_FILENAME_CHARS.sub("", str(subject or ""))
    cleaned = _RE_UNSAFE_FILENAME_CHARS.sub("_", cleaned)
    cleaned = _RE_MULTI_SPACE.sub(" ", cleaned)
    cleaned = _RE_MULTI_UNDERSCORE.sub("_", cleaned)
    cleaned = cleaned.strip(" ._")
    if not cleaned or cleaned in (".", ".."):
        return "件名なし"

    # UTF-8 バイト長を上限内に安全に収める（APFS 255B制限・連番サフィックス余白確保）
    out_chars: list[str] = []
    used_bytes = 0
    for ch in cleaned:
        ch_len = len(ch.encode("utf-8"))
        if used_bytes + ch_len > max_bytes:
            break
        out_chars.append(ch)
        used_bytes += ch_len
    result = "".join(out_chars).strip(" ._")
    return result or "件名なし"


def save_quarantine_record(
    record: dict[str, Any],
    subject: str,
    base_dir: Path | str | None = None,
    *,
    now: datetime.datetime | None = None,
) -> Path | None:
    """AI隔離判定の詳細・生レスポンスを日別フォルダ配下へ件名ごとのJSONファイルとして安全に保存する。"""
    try:
        root = Path(base_dir).expanduser() if base_dir else DEFAULT_QUARANTINE_LOG_DIR
        dt = now or datetime.datetime.now()
        day_dir = root / dt.strftime("%Y-%m-%d")
        root.mkdir(parents=True, exist_ok=True)
        _chmod_safe(root, 0o700)
        day_dir.mkdir(parents=True, exist_ok=True)
        _chmod_safe(day_dir, 0o700)

        resolved_day_dir = day_dir.resolve()
        stem = sanitize_filename_from_subject(subject)
        payload = json.dumps(
            {"recorded_at": dt.strftime("%Y-%m-%d %H:%M:%S"), **record},
            ensure_ascii=False,
            indent=2,
        ) + "\n"
        payload_bytes = payload.encode("utf-8")

        for seq in range(1, 1000):
            filename = f"{stem}.json" if seq == 1 else f"{stem}_{seq}.json"
            candidate = day_dir / filename
            if candidate.resolve().parent != resolved_day_dir:
                return None
            try:
                fd = os.open(
                    str(candidate),
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                    0o600,
                )
            except OSError as exc:
                if exc.errno == errno.EEXIST:
                    continue
                return None
            try:
                with os.fdopen(fd, "wb") as fh:
                    fh.write(payload_bytes)
                _chmod_safe(candidate, 0o600)
                return candidate
            except Exception:
                return None
    except Exception:
        return None
    return None
