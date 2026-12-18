-- Mac標準「メール」アプリ（Mail.app）用 AIフィッシング自動振り分けスクリプト（非同期キック・UI非ブロック版）
-- 配置先: ~/Library/Application Scripts/com.apple.mail/PhishingFilter.scpt
--
-- メール.app の「設定 > ルール」で以下のように登録して使用します:
--   条件: 「すべてのメッセージ」
--   操作: 「AppleScriptを実行」→「PhishingFilter」
--
-- 設計方針:
--   受信ルールは Mail.app のメインスレッド上で同期実行されるため、ここで Gemini API 通信を
--   待つと Mail.app の操作が重くなります。本スクリプトは対象アカウント名だけを取得して
--   `scan_inbox.py` をバックグラウンド非同期起動し、約 0.05 秒以内に即終了します。
--   IMAP / POP（-1719 参照失効を含む）を単一パイプラインに統合し、二重解析も防止します。

-- ※ `./setup.sh install` 実行時に __PROJECT_DIR__ が現在の配置パスへ自動展開されます
property scanInboxScriptPath : "__PROJECT_DIR__/scan_inbox.py"
property pythonBinaryPath : "__PROJECT_DIR__/.venv/bin/python3"
property fallbackPythonPath : "/usr/bin/python3"

using terms from application "Mail"
	on perform mail action with messages caughtMessages for rule catchingRule
		my triggerAsyncScan(caughtMessages)
	end perform mail action with messages
end using terms from

-- スクリプトエディタやメニューから「現在選択中のメール」に対して手動テスト実行することも可能
on run
	tell application "Mail"
		set selectedMsgs to selection
		if (count of selectedMsgs) is 0 then
			display notification "メールを選択してから実行してください" with title "AIフィッシング判定"
			return
		end if
	end tell
	my runSelectedScan()
end run

on triggerAsyncScan(msgList)
	if (count of msgList) is 0 then return

	set detectedAccounts to {}
	set hadUnknownOrPop to false
	set actionableCount to 0

	tell application "Mail"
		repeat with eachMsg in msgList
			try
				set mb to mailbox of eachMsg
				set mbName to name of mb
				if mbName is not in {"Junk", "Spam", "迷惑メール", "Trash", "ゴミ箱", "AI隔離"} then
					set actionableCount to actionableCount + 1
					set accName to name of account of mb
					if accName is not "" and accName is not in detectedAccounts then
						set end of detectedAccounts to accName
					end if
				end if
			on error errMsg number errNum
				-- POP受信直後の参照失効 (-1719/-1728) 等は全体差分スキャンで確実に救済
				set hadUnknownOrPop to true
				set actionableCount to actionableCount + 1
			end try
		end repeat
	end tell

	if actionableCount is 0 then return

	set accArg to ""
	if (not hadUnknownOrPop) and ((count of detectedAccounts) is 1) then
		set onlyAcc to item 1 of detectedAccounts
		-- 改行・制御文字を含まない通常のアカウント名のみ絞り込み指定
		if onlyAcc does not contain linefeed and onlyAcc does not contain return then
			set accArg to " --account " & quoted form of onlyAcc
		end if
	end if

	-- Mail.app が受信処理（POPのINBOX移動等）を完了できるよう 2 秒だけ待ってから非同期実行
	-- シェル側で Python バイナリを解決することで余計な同期 `do shell script` を 0 回に削減
	set bgCmd to "(sleep 2; if [ -x " & quoted form of pythonBinaryPath & " ]; then PY=" & quoted form of pythonBinaryPath & "; else PY=" & quoted form of fallbackPythonPath & "; fi; \"$PY\" " & quoted form of scanInboxScriptPath & " --apply --if-mail-running --quiet --on-arrival --limit 15" & accArg & ") </dev/null >/dev/null 2>&1 &"
	try
		do shell script bgCmd
	on error errMsg number errNum
		my logError("Async trigger error (" & errNum & "): " & errMsg)
	end try
end triggerAsyncScan

on runSelectedScan()
	set bgCmd to "(if [ -x " & quoted form of pythonBinaryPath & " ]; then PY=" & quoted form of pythonBinaryPath & "; else PY=" & quoted form of fallbackPythonPath & "; fi; \"$PY\" " & quoted form of scanInboxScriptPath & " --selected --apply --quiet) </dev/null >/dev/null 2>&1 &"
	try
		do shell script bgCmd
		display notification "選択中のメールをバックグラウンドで判定しています" with title "AIフィッシング判定"
	on error errMsg number errNum
		my logError("Selected scan error (" & errNum & "): " & errMsg)
	end try
end runSelectedScan

on logError(msgText)
	try
		set logDir to (POSIX path of (path to home folder)) & ".config/mail-phishing-filter"
		set logFile to logDir & "/applescript_error.log"
		set logLine to (do shell script "/bin/date '+%Y-%m-%d %H:%M:%S'") & " [AppleScript] " & msgText
		-- 本人限定権限(700/600)でエラーのみ記録し、直近200行だけ保持して無限肥大を防止
		do shell script "/bin/mkdir -p -m 700 " & quoted form of logDir & " && echo " & quoted form of logLine & " >> " & quoted form of logFile & " && /usr/bin/tail -n 200 " & quoted form of logFile & " > " & quoted form of (logFile & ".tmp") & " && /bin/mv -f " & quoted form of (logFile & ".tmp") & " " & quoted form of logFile & " && /bin/chmod 600 " & quoted form of logFile
	end try
end logError
