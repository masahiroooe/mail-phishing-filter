"""Mac標準「メール」アプリ連携（AppleScript 実行・2段階高速ポーリング・状態管理）モジュール。"""

from __future__ import annotations

import datetime
import json
import os
from pathlib import Path
import re
import subprocess
from typing import Any

from .config import STATE_PATH

_RE_ISO_DATETIME = re.compile(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$")
_RE_SAFE_EML_NAME = re.compile(r"^(?:msg|sel)_\d+_\d+\.eml$")

_AS_HELPERS = r'''
on formatIsoDate(d)
	set y to (year of d) as text
	set mo to text -2 thru -1 of ("0" & ((month of d) as integer))
	set dy to text -2 thru -1 of ("0" & (day of d))
	set hh to text -2 thru -1 of ("0" & (hours of d))
	set mm to text -2 thru -1 of ("0" & (minutes of d))
	set ss to text -2 thru -1 of ("0" & (seconds of d))
	return y & "-" & mo & "-" & dy & " " & hh & ":" & mm & ":" & ss
end formatIsoDate

on writeUTF8File(posixPath, contentText)
	set fRef to open for access (POSIX file posixPath) with write permission
	try
		set eof of fRef to 0
		write contentText to fRef as «class utf8»
		close access fRef
	on error errMsg
		try
			close access fRef
		end try
		error errMsg
	end try
end writeUTF8File

on findInboxMailbox(acc)
	tell application "Mail"
		repeat with candName in {"INBOX", "Inbox", "受信"}
			try
				return mailbox (candName as text) of acc
			end try
		end repeat
	end tell
	return missing value
end findInboxMailbox
'''

# Phase A: 1回の osascript 起動で全有効アカウントの最新1通 (id, date received) のみを超軽量確認
# 並び順 (front/back) をキャッシュ済みのアカウントは message -1 への問い合わせ自体を省略する
PEEK_ACCOUNTS_SCRIPT = _AS_HELPERS + r'''
on run argv
	set frontHints to ""
	set backHints to ""
	set timeoutSec to 60
	if (count of argv) >= 1 then set frontHints to item 1 of argv
	if (count of argv) >= 2 then set backHints to item 2 of argv
	if (count of argv) >= 3 then set timeoutSec to (item 3 of argv) as integer

	set outLines to {}
	with timeout of timeoutSec seconds
		tell application "Mail"
			repeat with acc in accounts
				set isEnabled to true
				try
					set isEnabled to enabled of acc
				end try
				if isEnabled then
					set accName to name of acc
					set accAddrs to ""
					try
						set AppleScript's text item delimiters to ","
						set accAddrs to (email addresses of acc) as text
						set AppleScript's text item delimiters to ""
					end try

					set inboxMb to my findInboxMailbox(acc)
					if inboxMb is missing value then
						set end of outLines to (accName & tab & accAddrs & tab & "NO_INBOX" & tab & "front" & tab & "" & tab & "")
					else
						set token to "|" & accName & "|"
						set knownOrder to ""
						if frontHints contains token then
							set knownOrder to "front"
						else if backHints contains token then
							set knownOrder to "back"
						end if

						try
							if knownOrder is "front" then
								set mTop to message 1 of inboxMb
								set topIso to my formatIsoDate(date received of mTop)
								set topId to (id of mTop) as text
								set end of outLines to (accName & tab & accAddrs & tab & "OK" & tab & "front" & tab & topId & tab & topIso)
							else if knownOrder is "back" then
								set mTop to message -1 of inboxMb
								set topIso to my formatIsoDate(date received of mTop)
								set topId to (id of mTop) as text
								set end of outLines to (accName & tab & accAddrs & tab & "OK" & tab & "back" & tab & topId & tab & topIso)
							else
								set m1 to message 1 of inboxMb
								set d1 to my formatIsoDate(date received of m1)
								set id1 to (id of m1) as text
								set mL to message -1 of inboxMb
								set dL to my formatIsoDate(date received of mL)
								set idL to (id of mL) as text
								if dL > d1 then
									set end of outLines to (accName & tab & accAddrs & tab & "OK" & tab & "back" & tab & idL & tab & dL)
								else
									set end of outLines to (accName & tab & accAddrs & tab & "OK" & tab & "front" & tab & id1 & tab & d1)
								end if
							end if
						on error
							set end of outLines to (accName & tab & accAddrs & tab & "EMPTY" & tab & "front" & tab & "" & tab & "")
						end try
					end if
				end if
			end repeat
		end tell
	end timeout

	set AppleScript's text item delimiters to linefeed
	set res to outLines as text
	set AppleScript's text item delimiters to ""
	return res
end run
'''

# Phase B: 差分が検知されたアカウントのみ対象メールを取得する
# 巨大添付メール (maxSourceBytes 超) は all headers + content の軽量フォールバックで数MB転送を回避
DUMP_ACCOUNT_INBOX_SCRIPT = _AS_HELPERS + r'''
on run argv
	set targetAccName to item 1 of argv
	set maxMsgs to (item 2 of argv) as integer
	set cutoffIso to item 3 of argv
	set outDir to item 4 of argv
	set timeoutSec to (item 5 of argv) as integer
	set seenIdsWrapped to ""
	if (count of argv) >= 6 then set seenIdsWrapped to item 6 of argv
	set knownOrder to ""
	if (count of argv) >= 7 then set knownOrder to item 7 of argv
	set maxSourceBytes to 1048576
	if (count of argv) >= 8 then set maxSourceBytes to (item 8 of argv) as integer
	set outLines to {}

	with timeout of timeoutSec seconds
		tell application "Mail"
			set acc to account targetAccName
			set inboxMb to my findInboxMailbox(acc)
			if inboxMb is missing value then
				try
					repeat with mb in mailboxes of acc
						if name of mb is in {"INBOX", "Inbox", "受信"} then
							set inboxMb to mb
							exit repeat
						end if
					end repeat
				end try
			end if
			if inboxMb is missing value then return ""

			set newestAtFront to true
			if knownOrder is "front" then
				set newestAtFront to true
			else if knownOrder is "back" then
				set newestAtFront to false
			else
				try
					set firstDateIso to my formatIsoDate(date received of message 1 of inboxMb)
					set lastDateIso to my formatIsoDate(date received of message -1 of inboxMb)
					if lastDateIso > firstDateIso then set newestAtFront to false
				on error
					return ""
				end try
			end if

			set fetchedCount to 0
			set olderStreak to 0
			repeat with stepIdx from 1 to maxMsgs
				try
					if newestAtFront then
						set m to message stepIdx of inboxMb
					else
						set m to message (-stepIdx) of inboxMb
					end if
				on error
					exit repeat
				end try

				try
					set recvIso to my formatIsoDate(date received of m)
					set shouldTake to true
					if cutoffIso is not "" then
						if recvIso < cutoffIso then
							set shouldTake to false
							set olderStreak to olderStreak + 1
							if olderStreak >= 2 then exit repeat
						else
							set olderStreak to 0
						end if
					end if

					if shouldTake then
						set mid to (id of m) as text
						if cutoffIso is not "" and recvIso is cutoffIso and seenIdsWrapped is not "" then
							if seenIdsWrapped contains ("," & mid & ",") then
								set shouldTake to false
							end if
						end if
					end if

					if shouldTake then
						set fetchedCount to fetchedCount + 1
						set emlName to "msg_" & fetchedCount & "_" & mid & ".eml"
						set emlPath to outDir & "/" & emlName
						set useLightweight to false
						if maxSourceBytes > 0 then
							try
								if (message size of m) > maxSourceBytes then set useLightweight to true
							end try
						end if
						if useLightweight then
							set hdrs to all headers of m
							set bodyTxt to content of m
							my writeUTF8File(emlPath, "X-Mail-Filter-Lightweight: 1" & linefeed & hdrs & linefeed & linefeed & bodyTxt)
						else
							my writeUTF8File(emlPath, source of m)
						end if
						set end of outLines to (targetAccName & tab & mid & tab & recvIso & tab & emlName)
					end if
				end try
			end repeat
		end tell
	end timeout

	set AppleScript's text item delimiters to linefeed
	set res to outLines as text
	set AppleScript's text item delimiters to ""
	return res
end run
'''

DUMP_SELECTED_SCRIPT = _AS_HELPERS + r'''
on run argv
	set outDir to item 1 of argv
	set maxSourceBytes to 1048576
	if (count of argv) >= 2 then set maxSourceBytes to (item 2 of argv) as integer
	set outLines to {}
	with timeout of 120 seconds
		tell application "Mail"
			set selMsgs to selection
			set idx to 0
			repeat with m in selMsgs
				set idx to idx + 1
				try
					set mid to (id of m) as text
					set recvIso to my formatIsoDate(date received of m)
					set accName to ""
					try
						set accName to name of account of mailbox of m
					end try
					set emlName to "sel_" & idx & "_" & mid & ".eml"
					set emlPath to outDir & "/" & emlName
					set useLightweight to false
					if maxSourceBytes > 0 then
						try
							if (message size of m) > maxSourceBytes then set useLightweight to true
						end try
					end if
					if useLightweight then
						set hdrs to all headers of m
						set bodyTxt to content of m
						my writeUTF8File(emlPath, "X-Mail-Filter-Lightweight: 1" & linefeed & hdrs & linefeed & linefeed & bodyTxt)
					else
						my writeUTF8File(emlPath, source of m)
					end if
					set end of outLines to (accName & tab & mid & tab & recvIso & tab & emlName)
				end try
			end repeat
		end tell
	end timeout
	set AppleScript's text item delimiters to linefeed
	set res to outLines as text
	set AppleScript's text item delimiters to ""
	return res
end run
'''

APPLY_ACCOUNT_ACTIONS_SCRIPT = _AS_HELPERS + r'''
on splitText(txt, delim)
	set oldTIDs to AppleScript's text item delimiters
	set AppleScript's text item delimiters to delim
	set outList to text items of txt
	set AppleScript's text item delimiters to oldTIDs
	return outList
end splitText

on run argv
	set targetAccName to item 1 of argv
	set searchWindow to (item 2 of argv) as integer
	set specStr to item 3 of argv
	set knownOrder to ""
	if (count of argv) >= 4 then set knownOrder to item 4 of argv
	set quarantineName to "AI隔離"
	if (count of argv) >= 5 and (item 5 of argv) is not "" then set quarantineName to item 5 of argv
	if specStr is "" then return ""

	set pairs to my splitText(specStr, ",")
	set wantedIds to {}
	set wantedActions to {}
	repeat with pairStr in pairs
		set kv to my splitText(pairStr as text, ":")
		if (count of kv) >= 2 then
			set end of wantedIds to (item 1 of kv)
			set end of wantedActions to (item 2 of kv)
		end if
	end repeat
	if (count of wantedIds) is 0 then return ""

	set statusLines to {}

	with timeout of 180 seconds
		tell application "Mail"
			set acc to account targetAccName
			set inboxMb to my findInboxMailbox(acc)
			if inboxMb is missing value then return ""

			set targetJunk to missing value
			repeat with jName in {"Junk", "Spam", "迷惑メール", "[Gmail]/迷惑メール", "[Gmail]/Spam", "Bulk Mail", "Junk E-mail"}
				try
					set targetJunk to mailbox (jName as text) of acc
					exit repeat
				end try
			end repeat
			if targetJunk is missing value then
				try
					set targetJunk to junk mailbox
				end try
			end if

			set hasQuarantineAction to false
			repeat with actVal in wantedActions
				if (actVal as text) is "QUARANTINE" then
					set hasQuarantineAction to true
					exit repeat
				end if
			end repeat

			set targetQuarantine to missing value
			if hasQuarantineAction then
				try
					set targetQuarantine to mailbox quarantineName of acc
				end try
				if targetQuarantine is missing value then
					try
						set targetQuarantine to make new mailbox with properties {name:quarantineName} at end of mailboxes of acc
					end try
				end if
				if targetQuarantine is missing value then
					try
						set targetQuarantine to mailbox quarantineName
					end try
				end if
				if targetQuarantine is missing value then
					try
						set targetQuarantine to make new mailbox with properties {name:quarantineName}
					end try
				end if
			end if

			set newestAtFront to true
			if knownOrder is "front" then
				set newestAtFront to true
			else if knownOrder is "back" then
				set newestAtFront to false
			else
				try
					set firstDateIso to my formatIsoDate(date received of message 1 of inboxMb)
					set lastDateIso to my formatIsoDate(date received of message -1 of inboxMb)
					if lastDateIso > firstDateIso then set newestAtFront to false
				on error
					return ""
				end try
			end if

			set matchedMsgs to {}
			set matchedIds to {}
			set matchedActions to {}
			set remaining to count of wantedIds

			repeat with i from 1 to searchWindow
				if remaining <= 0 then exit repeat
				try
					if newestAtFront then
						set m to message i of inboxMb
					else
						set m to message (-i) of inboxMb
					end if
				on error
					exit repeat
				end try

				try
					set midStr to (id of m) as text
					repeat with wIdx from 1 to (count of wantedIds)
						if (item wIdx of wantedIds) is midStr then
							set end of matchedMsgs to m
							set end of matchedIds to midStr
							set end of matchedActions to (item wIdx of wantedActions)
							set item wIdx of wantedIds to ""
							set remaining to remaining - 1
							exit repeat
						end if
					end repeat
				end try
			end repeat

			repeat with mIdx from 1 to (count of matchedMsgs)
				set targetMsg to item mIdx of matchedMsgs
				set idStr to item mIdx of matchedIds
				set actionCode to item mIdx of matchedActions
				try
					if actionCode is "JUNK" then
						set junk mail status of targetMsg to true
						if targetJunk is not missing value then
							move targetMsg to targetJunk
							set end of statusLines to (idStr & tab & "MOVED_TO_JUNK")
						else
							set end of statusLines to (idStr & tab & "MARKED_JUNK_ONLY")
						end if
					else if actionCode is "QUARANTINE" then
						if targetQuarantine is not missing value then
							move targetMsg to targetQuarantine
							set end of statusLines to (idStr & tab & "MOVED_TO_QUARANTINE")
						else if targetJunk is not missing value then
							set junk mail status of targetMsg to true
							move targetMsg to targetJunk
							set end of statusLines to (idStr & tab & "QUARANTINED_TO_JUNK_FALLBACK")
						else
							set background color of targetMsg to red
							set end of statusLines to (idStr & tab & "QUARANTINE_FALLBACK_HIGHLIGHT")
						end if
					else if actionCode is "SUSPICIOUS" then
						set background color of targetMsg to orange
						set end of statusLines to (idStr & tab & "HIGHLIGHTED")
					else
						set end of statusLines to (idStr & tab & "NOOP")
					end if
				on error
					set end of statusLines to (idStr & tab & "APPLY_ERROR")
				end try
			end repeat
		end tell
	end timeout

	set AppleScript's text item delimiters to linefeed
	set res to statusLines as text
	set AppleScript's text item delimiters to ""
	return res
end run
'''


def load_scan_state(state_path: Path = STATE_PATH) -> dict[str, Any]:
    if state_path.exists():
        try:
            data = json.loads(state_path.read_text(encoding="utf-8"))
            if isinstance(data, dict) and isinstance(data.get("accounts"), dict):
                return data
        except Exception:
            pass
    return {"accounts": {}}


def save_scan_state(state: dict[str, Any], state_path: Path = STATE_PATH) -> None:
    state_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(state_path.parent, 0o700)
    except OSError:
        pass
    state_path.write_text(
        json.dumps(state, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    try:
        os.chmod(state_path, 0o600)
    except OSError:
        pass


def update_account_order_hint(
    state: dict[str, Any], account_name: str, order: str
) -> bool:
    """アカウントの並び順キャッシュ（'front' | 'back'）を保存し、次回の message -1 取得を省略する。"""
    if not account_name or order not in ("front", "back"):
        return False
    accounts = state.setdefault("accounts", {})
    entry = accounts.get(account_name)
    if not isinstance(entry, dict):
        entry = {}
        accounts[account_name] = entry
    if entry.get("order") == order:
        return False
    entry["order"] = order
    return True


def update_account_watermark(
    state: dict[str, Any],
    account_name: str,
    newest_received_iso: str,
    seen_ids_at_newest: list[str] | None = None,
    *,
    order: str | None = None,
) -> bool:
    """アカウントの最新受信日時と、その同一秒に処理済みのメッセージID一覧を更新する。"""
    if not account_name or not newest_received_iso:
        return False
    accounts = state.setdefault("accounts", {})
    prev_entry = accounts.get(account_name, {})
    prev_iso = prev_entry.get("last_received_iso", "")
    prev_ids = list(prev_entry.get("last_seen_ids", []))
    prev_order = prev_entry.get("order")
    effective_order = order if order in ("front", "back") else prev_order
    clean_ids = sorted({str(i) for i in (seen_ids_at_newest or []) if str(i).isdigit()})

    if newest_received_iso > prev_iso:
        new_entry: dict[str, Any] = {
            "last_received_iso": newest_received_iso,
            "last_seen_ids": clean_ids[-50:],
            "updated_at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        }
        if effective_order:
            new_entry["order"] = effective_order
        accounts[account_name] = new_entry
        return True

    if newest_received_iso == prev_iso and clean_ids:
        merged = sorted(set(prev_ids) | set(clean_ids))[-50:]
        if merged != prev_ids or (effective_order and effective_order != prev_order):
            new_entry = {
                "last_received_iso": prev_iso,
                "last_seen_ids": merged,
                "updated_at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            }
            if effective_order:
                new_entry["order"] = effective_order
            accounts[account_name] = new_entry
            return True

    return False


def run_osascript(script: str, args: list[str], timeout: int = 300) -> str:
    proc = subprocess.run(
        ["/usr/bin/osascript", "-e", script, *args],
        capture_output=True,
        text=True,
        timeout=timeout + 15,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or f"osascript failed (code {proc.returncode})")
    return proc.stdout.strip()


def parse_peek_lines(raw: str) -> list[dict[str, str]]:
    """PEEK_ACCOUNTS_SCRIPT の出力を安全にパースする。"""
    rows: list[dict[str, str]] = []
    for line in raw.splitlines():
        parts = line.split("\t")
        if len(parts) < 6:
            continue
        acc_name, acc_addrs, status, order, top_id, top_iso = parts[:6]
        if not acc_name:
            continue
        if order not in ("front", "back"):
            order = "front"
        if status == "OK" and (not top_id.isdigit() or not _RE_ISO_DATETIME.match(top_iso)):
            status = "UNKNOWN"
        rows.append(
            {
                "account": acc_name,
                "addresses": acc_addrs,
                "status": status,
                "order": order,
                "top_id": top_id if top_id.isdigit() else "",
                "top_iso": top_iso if _RE_ISO_DATETIME.match(top_iso) else "",
            }
        )
    return rows


def peek_accounts(
    state: dict[str, Any] | None = None, timeout: int = 60
) -> list[dict[str, str]]:
    """1回の osascript 起動で全有効アカウントの先頭1通だけを超軽量チェックする。"""
    front_names: list[str] = []
    back_names: list[str] = []
    for acc_name, entry in (state or {}).get("accounts", {}).items():
        if not isinstance(entry, dict) or "|" in acc_name:
            continue
        if entry.get("order") == "front":
            front_names.append(acc_name)
        elif entry.get("order") == "back":
            back_names.append(acc_name)
    front_hints = ("|" + "|".join(front_names) + "|") if front_names else ""
    back_hints = ("|" + "|".join(back_names) + "|") if back_names else ""
    raw = run_osascript(
        PEEK_ACCOUNTS_SCRIPT,
        [front_hints, back_hints, str(timeout)],
        timeout=timeout,
    )
    return parse_peek_lines(raw)


def parse_dump_lines(raw: str, expected_dir: str | Path) -> list[dict[str, str]]:
    """AppleScript 出力を厳密検証してパースする（行インジェクション・パストラバーサル防止）。"""
    base_dir = Path(expected_dir).resolve()
    rows: list[dict[str, str]] = []
    for line in raw.splitlines():
        parts = line.split("\t")
        if len(parts) != 4:
            continue
        acc_name, msg_id, recv_iso, eml_name = parts
        if not msg_id.isdigit():
            continue
        if not _RE_ISO_DATETIME.match(recv_iso):
            continue
        if not _RE_SAFE_EML_NAME.match(eml_name):
            continue
        resolved = (base_dir / eml_name).resolve()
        if resolved.parent != base_dir:
            continue
        rows.append(
            {
                "account": acc_name,
                "id": msg_id,
                "received_iso": recv_iso,
                "eml_path": str(resolved),
            }
        )
    return rows


def dump_account_inbox(
    account_name: str,
    limit: int,
    cutoff_iso: str,
    out_dir: str,
    timeout: int,
    seen_ids_at_cutoff: list[str] | None = None,
    *,
    known_order: str = "",
    max_source_bytes: int = 1048576,
) -> list[dict[str, str]]:
    wrapped_ids = ""
    if seen_ids_at_cutoff:
        clean = [str(i) for i in seen_ids_at_cutoff if str(i).isdigit()]
        if clean:
            wrapped_ids = "," + ",".join(clean) + ","
    order_arg = known_order if known_order in ("front", "back") else ""
    raw = run_osascript(
        DUMP_ACCOUNT_INBOX_SCRIPT,
        [
            account_name,
            str(limit),
            cutoff_iso,
            out_dir,
            str(timeout),
            wrapped_ids,
            order_arg,
            str(max(0, int(max_source_bytes))),
        ],
        timeout=timeout,
    )
    return parse_dump_lines(raw, out_dir)


def dump_selected_messages(out_dir: str, max_source_bytes: int = 1048576) -> list[dict[str, str]]:
    return parse_dump_lines(
        run_osascript(
            DUMP_SELECTED_SCRIPT,
            [out_dir, str(max(0, int(max_source_bytes)))],
            timeout=120,
        ),
        out_dir,
    )


_ALLOWED_MAIL_ACTIONS = frozenset({"JUNK", "SUSPICIOUS", "QUARANTINE"})


def apply_actions_batched(
    actions_by_account: dict[str, list[tuple[str, str]]],
    search_window: int,
    order_hints: dict[str, str] | None = None,
    quarantine_mailbox: str = "AI隔離",
) -> dict[tuple[str, str], str]:
    """アカウントごとに1回の osascript 起動で複数アクションをまとめて適用する。"""
    status_map: dict[tuple[str, str], str] = {}
    hints = order_hints or {}
    q_name = (quarantine_mailbox or "AI隔離").replace("\n", "").replace("\r", "").strip() or "AI隔離"
    for acc_name, pairs in actions_by_account.items():
        if not acc_name or not pairs:
            continue
        safe_pairs = [
            (str(mid), str(act))
            for mid, act in pairs
            if str(mid).isdigit() and str(act) in _ALLOWED_MAIL_ACTIONS
        ]
        if not safe_pairs:
            continue
        spec_str = ",".join(f"{mid}:{act}" for mid, act in safe_pairs)
        known_order = hints.get(acc_name, "")
        raw = run_osascript(
            APPLY_ACCOUNT_ACTIONS_SCRIPT,
            [acc_name, str(search_window), spec_str, known_order, q_name],
            timeout=180,
        )
        for line in raw.splitlines():
            parts = line.split("\t")
            if len(parts) >= 2:
                status_map[(acc_name, parts[0])] = parts[1]
    return status_map


def is_mail_app_running() -> bool:
    """Mail.app が現在起動しているかを軽量確認する（未起動時に勝手に立ち上げないため）。"""
    try:
        proc = subprocess.run(
            ["/usr/bin/pgrep", "-x", "Mail"],
            capture_output=True,
            timeout=5,
            check=False,
        )
        return proc.returncode == 0
    except Exception:
        return False


_NOTIFY_SCRIPT = r'''
on run argv
	display notification (item 1 of argv) with title (item 2 of argv)
end run
'''


def send_macos_notification(title: str, message: str) -> None:
    """引数配列経由で安全に macOS 通知センターへ通知を送る。"""
    try:
        subprocess.run(
            ["/usr/bin/osascript", "-e", _NOTIFY_SCRIPT, message[:160], title[:60]],
            capture_output=True,
            timeout=10,
            check=False,
        )
    except Exception:
        pass
