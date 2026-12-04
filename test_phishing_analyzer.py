#!/usr/bin/env python3
"""phishing_analyzer.py のユニットテスト（オフライン実行可能）"""

from __future__ import annotations

import importlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import phishing_analyzer as pa
import scan_inbox as si


SAMPLE_PHISHING_EML = """\
From: =?UTF-8?B?5LiJ5LqV5L2P5Y+L44Kr44O844OJ?= <info@random-promo-8821.example>
To: user@example.jp
Reply-To: support@urgent-verify-card.example
Return-Path: <bounce@random-promo-8821.example>
Subject: =?UTF-8?B?44CQ6YeN6KaB44CR44Kr44O844OJ44Gu44GU5Yip55So44KS5LiA5pmC5YGc5q2i44GX44G+44GX44Gf?=
Date: Fri, 27 Nov 2026 09:30:00 +0900
Message-ID: <phish-test-001@random-promo-8821.example>
Authentication-Results: mx.example.jp; spf=fail smtp.mailfrom=random-promo-8821.example; dkim=none; dmarc=fail
MIME-Version: 1.0
Content-Type: text/html; charset="UTF-8"

<html><body>
<p>三井住友カードをご利用いただきありがとうございます。</p>
<p>不審な取引を検知したため、24時間以内に以下より本人確認を行ってください。</p>
<a href="https://xn--card-verify-991.example/login">https://www.smbc-card.com/mem/login</a>
</body></html>
""".encode("utf-8")

SAMPLE_LEGIT_EML = b"""\
From: GitHub <noreply@github.com>
To: user@example.com
Return-Path: <noreply@github.com>
Subject: [GitHub] A new device signed in
Date: Fri, 27 Nov 2026 09:40:00 +0900
Message-ID: <legit-test-001@github.com>
Authentication-Results: mx.example.com; spf=pass smtp.mailfrom=github.com; dkim=pass header.d=github.com; dmarc=pass
MIME-Version: 1.0
Content-Type: text/plain; charset="UTF-8"

Hi there,
You signed in from a new device. Review your security settings at https://github.com/settings/security.
"""


class TestPhishingAnalyzer(unittest.TestCase):
    def test_parse_phishing_features(self) -> None:
        cfg = dict(pa.DEFAULT_CONFIG)
        parsed = pa.parse_raw_email(SAMPLE_PHISHING_EML, cfg)

        self.assertEqual(parsed["from_name"], "三井住友カード")
        self.assertEqual(parsed["from_addr"], "info@random-promo-8821.example")
        self.assertEqual(parsed["from_domain"], "random-promo-8821.example")
        self.assertEqual(parsed["reply_to_domain"], "urgent-verify-card.example")
        self.assertEqual(parsed["auth"]["spf"], "fail")
        self.assertEqual(parsed["auth"]["dmarc"], "fail")
        self.assertEqual(len(parsed["links"]), 1)
        self.assertTrue(parsed["links"][0]["display_url_mismatch"])
        self.assertTrue(parsed["links"][0]["is_punycode"])
        self.assertTrue(
            any("SPF認証失敗" in note for note in parsed["heuristic_notes"])
        )
        self.assertTrue(
            any("表示URL" in note for note in parsed["heuristic_notes"])
        )

    def test_whitelist_requires_auth(self) -> None:
        cfg = dict(pa.DEFAULT_CONFIG)
        cfg["whitelist_domains"] = ["github.com", "random-promo-8821.example"]
        cfg["whitelist_require_auth"] = True

        legit = pa.parse_raw_email(SAMPLE_LEGIT_EML, cfg)
        self.assertTrue(pa.is_whitelisted(legit, cfg))

        # SPF/DMARC fail の場合はホワイトリストにドメインがあっても通過させない
        phish = pa.parse_raw_email(SAMPLE_PHISHING_EML, cfg)
        self.assertFalse(pa.is_whitelisted(phish, cfg))

    def test_end_to_end_with_mock_gemini_phishing(self) -> None:
        def fake_gemini(api_key: str, model: str, prompt: str, timeout: int):
            self.assertIn("三井住友カード", prompt)
            self.assertIn("random-promo-8821.example", prompt)
            return {
                "verdict": "phishing",
                "confidence": 0.98,
                "impersonated_brand": "三井住友カード",
                "signals": ["送信元ドメイン不一致", "SPF/DMARC認証失敗", "リンク先URL偽装"],
                "reason": "三井住友カードを名乗るが送信元と遷移先が無関係なドメイン",
            }

        res = pa.analyze_email_bytes(
            SAMPLE_PHISHING_EML,
            dict(pa.DEFAULT_CONFIG),
            api_key="dummy-key",
            use_cache=False,
            write_log=False,
            caller_fn=fake_gemini,
        )
        self.assertEqual(res["action"], "JUNK")
        self.assertEqual(res["recommended_action"], "JUNK")
        line = pa.format_applescript_line(res)
        self.assertTrue(line.startswith("JUNK|0.98|phishing|三井住友カード|"))

    def test_suspicious_threshold_and_dry_run(self) -> None:
        def fake_suspicious(api_key: str, model: str, prompt: str, timeout: int):
            return {
                "verdict": "suspicious",
                "confidence": 0.72,
                "impersonated_brand": "運送会社",
                "signals": ["不自然なURL"],
                "reason": "やや不自然な不在通知",
            }

        res = pa.analyze_email_bytes(
            SAMPLE_PHISHING_EML,
            dict(pa.DEFAULT_CONFIG),
            api_key="dummy-key",
            use_cache=False,
            write_log=False,
            caller_fn=fake_suspicious,
        )
        self.assertEqual(res["action"], "SUSPICIOUS")

        res_dry = pa.analyze_email_bytes(
            SAMPLE_PHISHING_EML,
            dict(pa.DEFAULT_CONFIG),
            api_key="dummy-key",
            use_cache=False,
            dry_run=True,
            write_log=False,
            caller_fn=fake_suspicious,
        )
        self.assertEqual(res_dry["action"], "OK")
        self.assertEqual(res_dry["recommended_action"], "SUSPICIOUS")

    def test_failsafe_on_api_error(self) -> None:
        def failing_gemini(api_key: str, model: str, prompt: str, timeout: int):
            raise RuntimeError("network timeout")

        res = pa.analyze_email_bytes(
            SAMPLE_PHISHING_EML,
            dict(pa.DEFAULT_CONFIG),
            api_key="dummy-key",
            use_cache=False,
            write_log=False,
            caller_fn=failing_gemini,
        )
        self.assertEqual(res["action"], "ERROR")
        self.assertEqual(res["recommended_action"], "OK")

    def test_failsafe_when_no_api_key(self) -> None:
        res = pa.analyze_email_bytes(
            SAMPLE_PHISHING_EML,
            dict(pa.DEFAULT_CONFIG),
            api_key="",
            use_cache=False,
            write_log=False,
        )
        self.assertEqual(res["action"], "ERROR")
        self.assertEqual(res["recommended_action"], "OK")

    def test_scan_state_watermark_progression(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_path = Path(td) / "scan_state.json"
            state = si.load_scan_state(state_path)
            self.assertEqual(state, {"accounts": {}})

            # 初回記録
            self.assertTrue(
                si.update_account_watermark(state, "So-net", "2026-11-27 10:20:30")
            )
            si.save_scan_state(state, state_path)

            loaded = si.load_scan_state(state_path)
            self.assertEqual(
                loaded["accounts"]["So-net"]["last_received_iso"],
                "2026-11-27 10:20:30",
            )

            # 古い日時や同一日時では上書きしない
            self.assertFalse(
                si.update_account_watermark(loaded, "So-net", "2026-11-27 10:20:29")
            )
            self.assertFalse(
                si.update_account_watermark(loaded, "So-net", "2026-11-27 10:20:30")
            )

            # 1秒でも新しければ更新する
            self.assertTrue(
                si.update_account_watermark(loaded, "So-net", "2026-11-27 10:20:31")
            )
            self.assertEqual(
                loaded["accounts"]["So-net"]["last_received_iso"],
                "2026-11-27 10:20:31",
            )

    def test_batch_analysis_single_request_and_brand_cleanup(self) -> None:
        calls = {"count": 0}

        def fake_batch_gemini(api_key: str, model: str, prompt: str, timeout: int):
            calls["count"] += 1
            return {
                "results": [
                    {
                        "index": 0,
                        "verdict": "phishing",
                        "confidence": 0.97,
                        "impersonated_brand": "三井住友カード",
                        "signals": ["送信元ドメイン不一致"],
                        "reason": "偽のカード停止通知",
                    },
                    {
                        "index": 1,
                        "verdict": "legitimate",
                        "confidence": 0.99,
                        "impersonated_brand": "GitHub",  # legitimate時は自動クリアされるべき
                        "signals": ["公式ドメインかつSPF/DKIM通過"],
                        "reason": "正規のセキュリティ通知",
                    },
                ]
            }

        results = pa.analyze_emails_batch(
            [SAMPLE_PHISHING_EML, SAMPLE_LEGIT_EML],
            dict(pa.DEFAULT_CONFIG),
            api_key="dummy-key",
            use_cache=False,
            write_log=False,
            batch_size=10,
            caller_fn=fake_batch_gemini,
            sleep_fn=lambda _: None,
        )
        self.assertEqual(calls["count"], 1)  # 2通が1リクエストにまとまった
        self.assertEqual(len(results), 2)
        self.assertEqual(results[0]["action"], "JUNK")
        self.assertEqual(results[0]["impersonated_brand"], "三井住友カード")
        self.assertEqual(results[1]["action"], "OK")
        self.assertEqual(results[1]["impersonated_brand"], "")

    def test_retry_on_429_and_503(self) -> None:
        attempts = {"n": 0}
        slept: list[float] = []

        def flaky_gemini(api_key: str, model: str, prompt: str, timeout: int):
            attempts["n"] += 1
            if attempts["n"] == 1:
                raise pa.RetryableAPIError("Gemini API HTTP 429: Rate limit exceeded", retry_after=2.0)
            if attempts["n"] == 2:
                raise pa.RetryableAPIError("Gemini API HTTP 503: high demand")
            return {
                "verdict": "phishing",
                "confidence": 0.95,
                "impersonated_brand": "三井住友カード",
                "signals": ["送信元不一致"],
                "reason": "偽装メール",
            }

        res = pa.analyze_email_bytes(
            SAMPLE_PHISHING_EML,
            dict(pa.DEFAULT_CONFIG),
            api_key="dummy-key",
            use_cache=False,
            write_log=False,
            caller_fn=flaky_gemini,
            sleep_fn=lambda sec: slept.append(sec),
        )
        self.assertEqual(attempts["n"], 3)
        self.assertEqual(len(slept), 2)
        self.assertEqual(res["action"], "JUNK")

    def test_sender_flood_unconditional_junk_without_api(self) -> None:
        api_calls = {"count": 0}

        def should_not_be_called(*args, **kwargs):
            api_calls["count"] += 1
            return {
                "verdict": "legitimate",
                "confidence": 0.99,
                "impersonated_brand": "",
                "signals": [],
                "reason": "ok",
            }

        def make_eml(idx: int, minute: int, sender: str = "burst@spammer.example") -> bytes:
            return (
                f"From: Promo <{sender}>\n"
                f"To: user@example.com\n"
                f"Subject: Offer #{idx}\n"
                f"Date: Fri, 27 Nov 2026 10:{minute:02d}:00 +0900\n"
                f"Message-ID: <burst-{idx}@spammer.example>\n"
                f"MIME-Version: 1.0\n"
                f"Content-Type: text/plain; charset=UTF-8\n\n"
                f"Special offer number {idx}\n"
            ).encode("utf-8")

        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "cache.sqlite3"
            cfg = dict(pa.DEFAULT_CONFIG)
            cfg["flood_window_seconds"] = 600  # 10分
            cfg["flood_threshold"] = 5         # テスト用に5通以上

            # 1) 10分以内に5通連投 → API呼び出しゼロで全件無条件 JUNK
            burst_emls = [make_eml(i, minute=10 + i) for i in range(5)]
            results = pa.analyze_emails_batch(
                burst_emls,
                cfg,
                api_key="dummy-key",
                use_cache=False,
                write_log=False,
                cache_db_path=db_path,
                caller_fn=should_not_be_called,
            )
            self.assertEqual(api_calls["count"], 0)
            self.assertTrue(all(r["action"] == "JUNK" for r in results))
            self.assertTrue(all(r["model"] == "rule:sender-flood" for r in results))

            # 2) 同じ送信元でも30分以上離れた単発メールは通常判定（API呼び出しあり）
            later_eml = make_eml(99, minute=55)
            later_res = pa.analyze_emails_batch(
                [later_eml],
                cfg,
                api_key="dummy-key",
                use_cache=False,
                write_log=False,
                cache_db_path=db_path,
                caller_fn=should_not_be_called,
            )
            self.assertEqual(api_calls["count"], 1)
            self.assertEqual(later_res[0]["action"], "OK")

            # 3) 同一 Message-ID の再スキャンでは件数が水増しされない
            again_res = pa.analyze_emails_batch(
                [later_eml],
                cfg,
                api_key="dummy-key",
                use_cache=False,
                write_log=False,
                cache_db_path=db_path,
                caller_fn=should_not_be_called,
            )
            self.assertEqual(again_res[0]["action"], "OK")

    def test_different_senders_same_content_flood_without_api(self) -> None:
        api_calls = {"count": 0}

        def should_not_be_called(*args, **kwargs):
            api_calls["count"] += 1
            return {
                "verdict": "legitimate",
                "confidence": 0.99,
                "impersonated_brand": "",
                "signals": [],
                "reason": "ok",
            }

        # 毎回異なる送信元・異なるURL・異なる受付番号だが、本文テンプレートは同一
        emls = []
        for i, dom in enumerate(("spam-a.example", "spam-b.example", "spam-c.example")):
            emls.append(
                (
                    f"From: お知らせ <info@rnd{i}.{dom}>\n"
                    f"To: user@example.com\n"
                    f"Subject: ご案内内容のご確認をお願いします ({i + 1})\n"
                    f"Date: Fri, 27 Nov 2026 10:{10 + i * 5:02d}:00 +0900\n"
                    f"Message-ID: <same-body-{i}@{dom}>\n"
                    f"MIME-Version: 1.0\n"
                    f"Content-Type: text/plain; charset=UTF-8\n\n"
                    f"いつもご利用いただきありがとうございます。お客様のご契約内容について重要な確認事項がございます。\n"
                    f"受付番号: 9000{i} 以下のリンクより24時間以内にご確認ください。\n"
                    f"https://login-{i}.{dom}/verify?id=88{i}\n"
                ).encode("utf-8")
            )

        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "cache.sqlite3"
            cfg = dict(pa.DEFAULT_CONFIG)
            results = pa.analyze_emails_batch(
                emls,
                cfg,
                api_key="dummy-key",
                use_cache=False,
                write_log=False,
                cache_db_path=db_path,
                caller_fn=should_not_be_called,
            )
            self.assertEqual(api_calls["count"], 0)
            self.assertTrue(all(r["action"] == "JUNK" for r in results))
            self.assertTrue(all(r["model"] == "rule:content-flood" for r in results))

    def test_obvious_nonsense_emails_junk_without_api(self) -> None:
        api_calls = {"count": 0}

        def fake_gemini(*args, **kwargs):
            api_calls["count"] += 1
            return {
                "verdict": "legitimate",
                "confidence": 0.99,
                "impersonated_brand": "",
                "signals": [],
                "reason": "ok",
            }

        random_gibberish = (
            "From: nobody@weird.example\n"
            "To: user@example.com\n"
            "Subject: xk92a\n"
            "Date: Fri, 27 Nov 2026 10:00:00 +0900\n"
            "Message-ID: <gib-1@weird.example>\n"
            "MIME-Version: 1.0\n"
            "Content-Type: text/plain; charset=UTF-8\n\n"
            "a8fK29dPqLmN7vXzQ1wErTyUiOpAsDfGhJkLzXcVbNm0123456789qWeRtYuIoPaSdFgHjKlZxCvBnM\n"
        ).encode("utf-8")

        empty_mail = (
            "From: empty@weird.example\n"
            "To: user@example.com\n"
            "Subject:   \n"
            "Date: Fri, 27 Nov 2026 10:01:00 +0900\n"
            "Message-ID: <empty-1@weird.example>\n"
            "MIME-Version: 1.0\n"
            "Content-Type: text/plain; charset=UTF-8\n\n"
            "   \n"
        ).encode("utf-8")

        # 短い正規の返信はローカルで誤爆せず Gemini に渡ること
        short_reply = (
            "From: friend@example.org\n"
            "To: user@example.com\n"
            "Subject: Re: 明日の件\n"
            "Date: Fri, 27 Nov 2026 10:02:00 +0900\n"
            "Message-ID: <reply-1@example.org>\n"
            "MIME-Version: 1.0\n"
            "Content-Type: text/plain; charset=UTF-8\n\n"
            "了解です！\n"
        ).encode("utf-8")

        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "cache.sqlite3"
            cfg = dict(pa.DEFAULT_CONFIG)
            results = pa.analyze_emails_batch(
                [random_gibberish, empty_mail, short_reply],
                cfg,
                api_key="dummy-key",
                use_cache=False,
                write_log=False,
                cache_db_path=db_path,
                caller_fn=fake_gemini,
            )
            self.assertEqual(results[0]["action"], "JUNK")
            self.assertEqual(results[0]["model"], "rule:nonsense")
            self.assertEqual(results[1]["action"], "JUNK")
            self.assertEqual(results[1]["model"], "rule:nonsense")
            # 短い正規返信だけ Gemini に渡り、OKになる
            self.assertEqual(api_calls["count"], 1)
            self.assertEqual(results[2]["action"], "OK")

    def test_cache_hit_and_dry_run_reapplication(self) -> None:
        calls = {"count": 0}

        def fake_gemini(*args, **kwargs):
            calls["count"] += 1
            return {
                "verdict": "phishing",
                "confidence": 0.96,
                "impersonated_brand": "三井住友カード",
                "signals": ["送信元ドメイン不一致"],
                "reason": "なりすましメール",
            }

        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "cache.sqlite3"
            cfg = dict(pa.DEFAULT_CONFIG)

            # 1回目: dry_run=True で API 呼び出し＋キャッシュ保存
            r1 = pa.analyze_email_bytes(
                SAMPLE_PHISHING_EML,
                cfg,
                api_key="dummy-key",
                use_cache=True,
                dry_run=True,
                write_log=False,
                cache_db_path=db_path,
                caller_fn=fake_gemini,
            )
            self.assertEqual(calls["count"], 1)
            self.assertEqual(r1["action"], "OK")
            self.assertEqual(r1["recommended_action"], "JUNK")
            self.assertFalse(r1["cached"])

            # 2回目: dry_run=False でキャッシュヒット（API呼び出し増えず action=JUNK）
            r2 = pa.analyze_email_bytes(
                SAMPLE_PHISHING_EML,
                cfg,
                api_key="dummy-key",
                use_cache=True,
                dry_run=False,
                write_log=False,
                cache_db_path=db_path,
                caller_fn=fake_gemini,
            )
            self.assertEqual(calls["count"], 1)
            self.assertEqual(r2["action"], "JUNK")
            self.assertTrue(r2["cached"])

    def test_batch_partial_missing_response_failsafe(self) -> None:
        def partial_batch_gemini(*args, **kwargs):
            # 3通送ったうち index=1 が欠落した異常応答
            return {
                "results": [
                    {
                        "index": 0,
                        "verdict": "phishing",
                        "confidence": 0.95,
                        "impersonated_brand": "三井住友カード",
                        "signals": ["ドメイン不一致"],
                        "reason": "偽装",
                    },
                    {
                        "index": 2,
                        "verdict": "legitimate",
                        "confidence": 0.98,
                        "impersonated_brand": "",
                        "signals": ["正規"],
                        "reason": "問題なし",
                    },
                ]
            }

        eml_mid = SAMPLE_LEGIT_EML.replace(b"legit-test-001", b"legit-test-002")
        with tempfile.TemporaryDirectory() as td:
            res = pa.analyze_emails_batch(
                [SAMPLE_PHISHING_EML, eml_mid, SAMPLE_LEGIT_EML],
                dict(pa.DEFAULT_CONFIG),
                api_key="dummy-key",
                use_cache=False,
                write_log=False,
                cache_db_path=Path(td) / "cache.sqlite3",
                caller_fn=partial_batch_gemini,
            )
            self.assertEqual(res[0]["action"], "JUNK")
            self.assertEqual(res[1]["action"], "ERROR")
            self.assertEqual(res[1]["recommended_action"], "OK")
            self.assertEqual(res[2]["action"], "OK")

    def test_whitelisted_sender_exempt_from_flood_rule(self) -> None:
        def make_legit(i: int) -> bytes:
            return (
                "From: GitHub <noreply@github.com>\n"
                "To: user@example.com\n"
                f"Subject: Notification #{i}\n"
                f"Date: Fri, 27 Nov 2026 10:{10 + i:02d}:00 +0900\n"
                f"Message-ID: <gh-wl-{i}@github.com>\n"
                "Authentication-Results: mx.example.com; spf=pass; dkim=pass; dmarc=pass\n"
                "MIME-Version: 1.0\n"
                "Content-Type: text/plain; charset=UTF-8\n\n"
                "This is a standard notification body for your repository activity and build status.\n"
            ).encode("utf-8")

        with tempfile.TemporaryDirectory() as td:
            cfg = dict(pa.DEFAULT_CONFIG)
            cfg["whitelist_domains"] = ["github.com"]
            cfg["flood_threshold"] = 3
            res = pa.analyze_emails_batch(
                [make_legit(i) for i in range(5)],
                cfg,
                api_key="",
                use_cache=False,
                write_log=False,
                cache_db_path=Path(td) / "cache.sqlite3",
            )
            self.assertTrue(all(r["action"] == "OK" for r in res))
            self.assertTrue(all(r["model"] == "rule:whitelist" for r in res))

    def test_all_submodules_importable_and_cli_runs_from_other_cwd(self) -> None:
        submodules = [
            "mail_phishing_filter",
            "mail_phishing_filter.config",
            "mail_phishing_filter.storage",
            "mail_phishing_filter.email_parser",
            "mail_phishing_filter.local_rules",
            "mail_phishing_filter.gemini_client",
            "mail_phishing_filter.analyzer",
            "mail_phishing_filter.mail_applescript",
        ]
        for mod in submodules:
            self.assertIsNotNone(importlib.import_module(mod))

        # Mail.app ルール実行時と同じく別ディレクトリ(/tmp)からCLIを --batch 起動できること
        project_dir = Path(__file__).resolve().parent
        with tempfile.TemporaryDirectory() as td:
            f1 = Path(td) / "empty.eml"
            f2 = Path(td) / "gibberish.eml"
            f1.write_text("From: a@b.example\nSubject:  \n\n  \n", encoding="utf-8")
            f2.write_text(
                "From: a@b.example\nSubject: x\n\n" + ("A" * 80) + "\n",
                encoding="utf-8",
            )
            env = dict(os.environ)
            env["MAIL_PHISHING_FILTER_CONFIG_DIR"] = str(Path(td) / "cfg")
            proc = subprocess.run(
                [
                    sys.executable,
                    str(project_dir / "phishing_analyzer.py"),
                    "--batch",
                    "--no-cache",
                    str(f1),
                    str(f2),
                ],
                cwd="/tmp",
                env=env,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            lines = [ln for ln in proc.stdout.splitlines() if ln.strip()]
            self.assertEqual(len(lines), 2)
            self.assertTrue(lines[0].startswith("JUNK|1.00|"))
            self.assertTrue(lines[1].startswith("JUNK|1.00|"))

    def test_dump_line_injection_and_path_traversal_blocked(self) -> None:
        from mail_phishing_filter.mail_applescript import parse_dump_lines

        with tempfile.TemporaryDirectory() as td:
            malicious_raw = "\n".join(
                [
                    # 正常行
                    "MailAcc\t12345\t2026-11-27 10:00:00\tmsg_1_12345.eml",
                    # パストラバーサル攻撃
                    "MailAcc\t12346\t2026-11-27 10:00:01\t../../etc/passwd",
                    # 絶対パス注入攻撃
                    "MailAcc\t12347\t2026-11-27 10:00:02\t/etc/passwd",
                    # 列数改ざん（余計なタブを含む偽行）
                    "MailAcc\t12348\t2026-11-27 10:00:03\tmsg_2_12348.eml\textra",
                    # 不正な日時形式
                    "MailAcc\t12349\tinvalid-date\tmsg_3_12349.eml",
                    # 数値以外のメッセージID
                    "MailAcc\tabc\t2026-11-27 10:00:04\tmsg_4_999.eml",
                ]
            )
            parsed = parse_dump_lines(malicious_raw, td)
            self.assertEqual(len(parsed), 1)
            self.assertEqual(parsed[0]["id"], "12345")
            self.assertTrue(Path(parsed[0]["eml_path"]).resolve().parent == Path(td).resolve())

    def test_huge_html_dos_protection(self) -> None:
        # 2MB 相当の巨大 HTML でも上限キャップにより高速かつ安全に解析できること
        huge_html = "<html><body>" + ("<p>フィッシング確認テスト</p>" * 80000) + "</body></html>"
        raw = (
            "From: attacker@spam.example\n"
            "To: user@example.com\n"
            "Subject: Huge HTML\n"
            "Date: Fri, 27 Nov 2026 10:00:00 +0900\n"
            "Message-ID: <huge-1@spam.example>\n"
            "MIME-Version: 1.0\n"
            "Content-Type: text/html; charset=UTF-8\n\n"
            + huge_html
        ).encode("utf-8")
        parsed = pa.parse_raw_email(raw, dict(pa.DEFAULT_CONFIG))
        self.assertLessEqual(len(parsed["body_text"]), pa.DEFAULT_CONFIG["max_body_chars"] + 40)

    def test_concurrent_batch_execution_no_sqlite_lock_error(self) -> None:
        from concurrent.futures import ThreadPoolExecutor
        import time as _time

        def slow_gemini(api_key: str, model: str, prompt: str, timeout: int):
            # ネットワーク通信遅延を模擬（この間 DB ロックを握っていないこと）
            _time.sleep(0.05)
            return {
                "verdict": "legitimate",
                "confidence": 0.99,
                "impersonated_brand": "",
                "signals": ["ok"],
                "reason": "正規",
            }

        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "cache.sqlite3"
            cfg = dict(pa.DEFAULT_CONFIG)

            def worker(idx: int):
                eml = SAMPLE_LEGIT_EML.replace(b"legit-test-001", f"concurrent-{idx}".encode())
                return pa.analyze_email_bytes(
                    eml,
                    cfg,
                    api_key="dummy-key",
                    use_cache=True,
                    write_log=False,
                    cache_db_path=db_path,
                    caller_fn=slow_gemini,
                )

            with ThreadPoolExecutor(max_workers=6) as ex:
                results = list(ex.map(worker, range(6)))

            self.assertEqual(len(results), 6)
            self.assertTrue(all(r["action"] == "OK" for r in results))

    def test_scan_lock_prevents_overlap(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            lock_path = Path(td) / "scan.lock"
            with si.acquire_scan_lock(lock_path) as first:
                self.assertTrue(first)
                with si.acquire_scan_lock(lock_path) as second:
                    self.assertFalse(second)
            # ロック解放後は再取得できること
            with si.acquire_scan_lock(lock_path) as third:
                self.assertTrue(third)

    def test_watermark_tracks_seen_ids_and_resets_on_newer_timestamp(self) -> None:
        state: dict = {"accounts": {}}
        self.assertTrue(
            si.update_account_watermark(state, "Acc", "2026-12-01 08:00:00", ["101"])
        )
        self.assertEqual(state["accounts"]["Acc"]["last_seen_ids"], ["101"])

        # 同一秒で別のメッセージIDを追加するとマージされる
        self.assertTrue(
            si.update_account_watermark(state, "Acc", "2026-12-01 08:00:00", ["102"])
        )
        self.assertEqual(state["accounts"]["Acc"]["last_seen_ids"], ["101", "102"])

        # すでに同じIDのみなら更新不要
        self.assertFalse(
            si.update_account_watermark(state, "Acc", "2026-12-01 08:00:00", ["101"])
        )

        # より新しい秒に進んだら last_seen_ids は新しい秒のIDだけに更新
        self.assertTrue(
            si.update_account_watermark(state, "Acc", "2026-12-01 08:00:05", ["200"])
        )
        self.assertEqual(state["accounts"]["Acc"]["last_seen_ids"], ["200"])

    def test_log_trim_and_warn_only_history_filtering(self) -> None:
        from mail_phishing_filter import storage as st

        with tempfile.TemporaryDirectory() as td:
            log_path = Path(td) / "history.jsonl"
            # 15件書いて上限5件でトリムされること
            entries = [{"recommended_action": "JUNK", "i": i} for i in range(15)]
            st.append_history_batch(entries, log_path=log_path, max_entries=5)
            lines = log_path.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 5)
            self.assertEqual(json.loads(lines[0])["i"], 10)
            self.assertEqual(json.loads(lines[-1])["i"], 14)

    def test_private_permissions_no_to_field_and_secret_masking(self) -> None:
        from mail_phishing_filter import storage as st
        import stat

        def secret_leaking_error(*args, **kwargs):
            raise RuntimeError("Request failed with key=AIzaSyDummySecretKeyValue1234567890")

        with tempfile.TemporaryDirectory() as td:
            cfg_dir = Path(td) / "priv_cfg"
            db_path = cfg_dir / "cache.sqlite3"
            log_path = cfg_dir / "history.jsonl"

            res = pa.analyze_email_bytes(
                SAMPLE_PHISHING_EML,
                dict(pa.DEFAULT_CONFIG),
                api_key="dummy-key",
                use_cache=True,
                write_log=False,
                cache_db_path=db_path,
                caller_fn=secret_leaking_error,
            )
            # 宛先(to)は保存レコードに含まれず、APIキー文字列はマスクされること
            self.assertNotIn("to", res)
            self.assertNotIn("AIzaSyDummySecretKeyValue", res["reason"])
            self.assertIn("<REDACTED>", res["reason"])

            st.append_history_batch([res], log_path=log_path)
            self.assertEqual(stat.S_IMODE(cfg_dir.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(db_path.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(log_path.stat().st_mode), 0o600)

    def test_whitelist_blocks_unaligned_auth_and_forged_lower_auth_header(self) -> None:
        cfg = dict(pa.DEFAULT_CONFIG)
        cfg["whitelist_domains"] = ["github.com"]
        cfg["whitelist_require_auth"] = True

        # 攻撃1: 他社ドメイン(attacker.example)で SPF/DKIM pass させ From だけ github.com を偽装
        unaligned_eml = (
            "From: GitHub <security@github.com>\n"
            "To: user@example.com\n"
            "Subject: Urgent\n"
            "Authentication-Results: mx.example.com; spf=pass smtp.mailfrom=attacker.example; "
            "dkim=pass header.d=attacker.example; dmarc=none\n"
            "MIME-Version: 1.0\nContent-Type: text/plain; charset=UTF-8\n\nFake alert\n"
        ).encode("utf-8")
        self.assertFalse(pa.is_whitelisted(pa.parse_raw_email(unaligned_eml, cfg), cfg))

        # 攻撃2: 最上位(自前MX)は fail/none なのに、攻撃者が下流へ偽の Authentication-Results: dmarc=pass を注入
        forged_lower_eml = (
            "From: GitHub <security@github.com>\n"
            "To: user@example.com\n"
            "Subject: Urgent\n"
            "Authentication-Results: mx.example.com; spf=none; dkim=none; dmarc=none\n"
            "Authentication-Results: forged.attacker.example; spf=pass; dkim=pass header.d=github.com; dmarc=pass\n"
            "MIME-Version: 1.0\nContent-Type: text/plain; charset=UTF-8\n\nFake alert\n"
        ).encode("utf-8")
        self.assertFalse(pa.is_whitelisted(pa.parse_raw_email(forged_lower_eml, cfg), cfg))

        # 正規: 最上位で From とアライメント一致した DKIM pass（DMARC未記載でも通過可）
        aligned_dkim_eml = (
            "From: GitHub <noreply@github.com>\n"
            "To: user@example.com\n"
            "Subject: Normal\n"
            "Authentication-Results: mx.example.com; spf=none; dkim=pass header.d=github.com\n"
            "MIME-Version: 1.0\nContent-Type: text/plain; charset=UTF-8\n\nHello\n"
        ).encode("utf-8")
        self.assertTrue(pa.is_whitelisted(pa.parse_raw_email(aligned_dkim_eml, cfg), cfg))

    def test_cache_poisoning_same_message_id_different_body_blocked(self) -> None:
        calls = {"count": 0}

        def fake_gemini(api_key: str, model: str, prompt: str, timeout: int, **kwargs):
            calls["count"] += 1
            is_bad = "偽ログイン" in prompt
            return {
                "verdict": "phishing" if is_bad else "legitimate",
                "confidence": 0.98,
                "impersonated_brand": "銀行" if is_bad else "",
                "signals": ["test"],
                "reason": "phish" if is_bad else "ok",
            }

        benign = (
            "From: a@example.net\nTo: user@example.com\nSubject: Regular Notice\n"
            "Message-ID: <reused-id-999@example.net>\n"
            "MIME-Version: 1.0\nContent-Type: text/plain; charset=UTF-8\n\n"
            "こんにちは、通常のご案内メールです。\n"
        ).encode("utf-8")
        poisoned = (
            "From: a@example.net\nTo: user@example.com\nSubject: Regular Notice\n"
            "Message-ID: <reused-id-999@example.net>\n"
            "MIME-Version: 1.0\nContent-Type: text/plain; charset=UTF-8\n\n"
            "偽ログイン画面へ誘導します。口座情報を入力してください。\n"
        ).encode("utf-8")

        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "cache.sqlite3"
            cfg = dict(pa.DEFAULT_CONFIG)
            r1 = pa.analyze_email_bytes(
                benign, cfg, api_key="k", use_cache=True, write_log=False, cache_db_path=db_path, caller_fn=fake_gemini
            )
            r2 = pa.analyze_email_bytes(
                poisoned, cfg, api_key="k", use_cache=True, write_log=False, cache_db_path=db_path, caller_fn=fake_gemini
            )
            self.assertEqual(calls["count"], 2)  # 同一Message-IDでも本文違いはキャッシュ汚染されない
            self.assertEqual(r1["action"], "OK")
            self.assertEqual(r2["action"], "JUNK")

    def test_spoofed_unauth_flood_does_not_block_legit_authenticated_sender(self) -> None:
        def ok_gemini(*args, **kwargs):
            return {
                "verdict": "legitimate",
                "confidence": 0.99,
                "impersonated_brand": "",
                "signals": [],
                "reason": "legit",
            }

        spoofed_emls = [
            (
                "From: Important Client <billing@client.example>\n"
                "To: user@example.com\n"
                f"Subject: Spam #{i}\n"
                f"Date: Fri, 27 Nov 2026 10:{10 + i:02d}:00 +0900\n"
                f"Message-ID: <spoof-{i}@attacker.example>\n"
                "Authentication-Results: mx.example.com; spf=fail; dkim=none; dmarc=fail\n\n"
                f"Fake message {i}\n"
            ).encode("utf-8")
            for i in range(5)
        ]
        legit_eml = (
            "From: Important Client <billing@client.example>\n"
            "To: user@example.com\n"
            "Subject: Real Invoice\n"
            "Date: Fri, 27 Nov 2026 10:12:30 +0900\n"
            "Message-ID: <real-inv-1@client.example>\n"
            "Authentication-Results: mx.example.com; spf=pass; dkim=pass header.d=client.example; dmarc=pass\n\n"
            "Attached is your monthly invoice for services rendered.\n"
        ).encode("utf-8")

        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "cache.sqlite3"
            cfg = dict(pa.DEFAULT_CONFIG)
            cfg["flood_threshold"] = 5
            res = pa.analyze_emails_batch(
                [*spoofed_emls, legit_eml],
                cfg,
                api_key="k",
                use_cache=False,
                write_log=False,
                cache_db_path=db_path,
                caller_fn=ok_gemini,
            )
            # 偽装連投5通はすべて JUNK、正規の認証済み1通は巻き込まれず OK
            self.assertTrue(all(r["action"] == "JUNK" for r in res[:5]))
            self.assertEqual(res[5]["action"], "OK")

    def test_ansi_escape_control_chars_stripped(self) -> None:
        raw = (
            "From: Bad <bad@spam.example>\n"
            "To: user@example.com\n"
            "Subject: Hello \x1b[31mRED\x1b[0m \x1b]0;PWNED\x07 World\n"
            "MIME-Version: 1.0\nContent-Type: text/plain; charset=UTF-8\n\n"
            "Body with \x1b[2J clear screen\x00null\n"
        ).encode("utf-8")
        parsed = pa.parse_raw_email(raw, dict(pa.DEFAULT_CONFIG))
        self.assertNotIn("\x1b", parsed["subject"])
        self.assertNotIn("\x07", parsed["subject"])
        self.assertNotIn("\x1b", parsed["body_text"])
        self.assertNotIn("\x00", parsed["body_text"])

    def test_received_timestamp_overrides_forged_date_and_clamps_future(self) -> None:
        import email.utils
        import time as _time

        # 攻撃者が Date を大きくずらして偽装しても、最上位 Received 時刻が使われる
        recv_date = "Fri, 27 Nov 2026 10:00:00 +0900"
        expected_ts = int(email.utils.parsedate_to_datetime(recv_date).timestamp())
        eml_with_received = (
            f"Received: from mx.attacker.example by mx.example.com; {recv_date}\n"
            "From: sp@spam.example\n"
            "Date: Thu, 01 Jan 2026 00:00:00 +0900\n"
            "Subject: Forged Date\n\nBody\n"
        ).encode("utf-8")
        p1 = pa.parse_raw_email(eml_with_received, dict(pa.DEFAULT_CONFIG))
        self.assertEqual(p1["date_ts"], expected_ts)

        # 未来の日時（2099年）に偽装された Date は現在時刻付近にクランプされる
        future_eml = (
            "From: sp@spam.example\n"
            "Date: Fri, 01 Jan 2099 00:00:00 +0000\n"
            "Subject: Future Date\n\nBody\n"
        ).encode("utf-8")
        p2 = pa.parse_raw_email(future_eml, dict(pa.DEFAULT_CONFIG))
        self.assertLessEqual(p2["date_ts"], int(_time.time()) + 305)

    def test_plistlib_handles_special_chars_in_project_path(self) -> None:
        import plistlib

        with tempfile.TemporaryDirectory() as td:
            plist_path = Path(td) / "test.plist"
            tricky_dir = '/tmp/R&D "quoted" <dir>'
            payload = {
                "Label": "com.local.test",
                "ProgramArguments": ["/usr/bin/python3", f"{tricky_dir}/scan_inbox.py"],
                "StartInterval": 300,
            }
            with plist_path.open("wb") as f:
                plistlib.dump(payload, f)
            loaded = plistlib.loads(plist_path.read_bytes())
            self.assertEqual(loaded["ProgramArguments"][1], f"{tricky_dir}/scan_inbox.py")

    def test_trusted_sender_fastpass_and_unknown_link_security_guard(self) -> None:
        calls = {"count": 0}

        def fake_gemini(api_key: str, model: str, prompt: str, timeout: int, **kwargs):
            calls["count"] += 1
            is_evil = "evil-phish.example" in prompt
            return {
                "verdict": "phishing" if is_evil else "legitimate",
                "confidence": 0.99,
                "impersonated_brand": "Trusted" if is_evil else "",
                "signals": ["evil link"] if is_evil else ["ok"],
                "reason": "evil" if is_evil else "ok",
            }

        def _make_eml(idx: int, link_url: str, extra_headers: str = "") -> bytes:
            return (
                "From: News <news@trusted.example>\n"
                "To: user@example.com\n"
                f"Subject: Weekly Issue #{idx}\n"
                f"Date: Thu, 03 Dec 2026 10:{10 + idx:02d}:00 +0900\n"
                f"Message-ID: <trusted-{idx}@trusted.example>\n"
                "Authentication-Results: mx.example.com; spf=pass; dkim=pass header.d=trusted.example; dmarc=pass\n"
                f"{extra_headers}"
                "MIME-Version: 1.0\nContent-Type: text/plain; charset=UTF-8\n\n"
                f"今週のニュース第{idx}号をお届けします。詳細はこちら: {link_url}\n"
            ).encode("utf-8")

        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "cache.sqlite3"
            cfg = dict(pa.DEFAULT_CONFIG)
            cfg["trusted_sender_min_count"] = 3
            cfg["flood_threshold"] = 20

            # 1〜3通目は Gemini で通常判定・信頼学習
            for i in range(1, 4):
                r = pa.analyze_email_bytes(
                    _make_eml(i, f"https://trusted.example/news/{i}"),
                    cfg,
                    api_key="k",
                    use_cache=True,
                    write_log=False,
                    cache_db_path=db_path,
                    caller_fn=fake_gemini,
                )
                self.assertEqual(r["action"], "OK")
            self.assertEqual(calls["count"], 3)

            # 4通目: 認証整合＆既知ドメインリンクのみ → 高速パスで API スキップ
            r4 = pa.analyze_email_bytes(
                _make_eml(4, "https://sub.trusted.example/news/4"),
                cfg,
                api_key="k",
                use_cache=True,
                write_log=False,
                cache_db_path=db_path,
                caller_fn=fake_gemini,
            )
            self.assertEqual(calls["count"], 3)
            self.assertEqual(r4["action"], "OK")
            self.assertEqual(r4["model"], "rule:trusted-sender")

            # 5通目: 未知の外部リンクを含む → 安全ガードで高速パスを拒否し Gemini へ回す
            r5 = pa.analyze_email_bytes(
                _make_eml(5, "https://evil-phish.example/login"),
                cfg,
                api_key="k",
                use_cache=True,
                write_log=False,
                cache_db_path=db_path,
                caller_fn=fake_gemini,
            )
            self.assertEqual(calls["count"], 4)
            self.assertEqual(r5["action"], "JUNK")

            # 6通目: 一度悪性判定が出た送信者は以降クリーンでも高速パス無効化（必ず Gemini へ）
            r6 = pa.analyze_email_bytes(
                _make_eml(6, "https://trusted.example/news/6"),
                cfg,
                api_key="k",
                use_cache=True,
                write_log=False,
                cache_db_path=db_path,
                caller_fn=fake_gemini,
            )
            self.assertEqual(calls["count"], 5)
            self.assertEqual(r6["action"], "OK")

    def test_trusted_sender_fastpass_blocked_on_attachment_or_unaligned_auth(self) -> None:
        calls = {"count": 0}

        def ok_gemini(*args, **kwargs):
            calls["count"] += 1
            return {
                "verdict": "legitimate",
                "confidence": 0.99,
                "impersonated_brand": "",
                "signals": [],
                "reason": "ok",
            }

        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "cache.sqlite3"
            cfg = dict(pa.DEFAULT_CONFIG)
            cfg["trusted_sender_min_count"] = 2
            cfg["flood_threshold"] = 20

            for i in range(1, 3):
                eml = (
                    "From: Ops <ops@corp.example>\nSubject: Report\n"
                    f"Message-ID: <corp-{i}@corp.example>\n"
                    "Authentication-Results: mx.example.com; dkim=pass header.d=corp.example; dmarc=pass\n"
                    "MIME-Version: 1.0\nContent-Type: text/plain; charset=UTF-8\n\n"
                    f"定例レポート #{i} です。\n"
                ).encode("utf-8")
                pa.analyze_email_bytes(
                    eml, cfg, api_key="k", use_cache=True, write_log=False, cache_db_path=db_path, caller_fn=ok_gemini
                )
            self.assertEqual(calls["count"], 2)

            # 添付ファイルありメールは高速パスさせず必ず AI へ
            attach_eml = (
                "From: Ops <ops@corp.example>\nSubject: Invoice\n"
                "Message-ID: <corp-att@corp.example>\n"
                "Authentication-Results: mx.example.com; dkim=pass header.d=corp.example; dmarc=pass\n"
                'MIME-Version: 1.0\nContent-Type: multipart/mixed; boundary="b1"\n\n'
                "--b1\nContent-Type: text/plain; charset=UTF-8\n\n添付ファイルをご確認ください。\n"
                '--b1\nContent-Type: application/zip; name="inv.zip"\n'
                'Content-Disposition: attachment; filename="inv.zip"\n\nPK\n--b1--\n'
            ).encode("utf-8")
            pa.analyze_email_bytes(
                attach_eml, cfg, api_key="k", use_cache=True, write_log=False, cache_db_path=db_path, caller_fn=ok_gemini
            )
            self.assertEqual(calls["count"], 3)

            # 認証失敗メールも高速パスさせない
            unauth_eml = (
                "From: Ops <ops@corp.example>\nSubject: Spoof\n"
                "Message-ID: <corp-spoof@corp.example>\n"
                "Authentication-Results: mx.example.com; spf=fail; dkim=none; dmarc=fail\n"
                "MIME-Version: 1.0\nContent-Type: text/plain; charset=UTF-8\n\n認証失敗テスト。\n"
            ).encode("utf-8")
            pa.analyze_email_bytes(
                unauth_eml, cfg, api_key="k", use_cache=True, write_log=False, cache_db_path=db_path, caller_fn=ok_gemini
            )
            self.assertEqual(calls["count"], 4)

    def test_lightweight_huge_email_fallback_parsing(self) -> None:
        raw = (
            "X-Mail-Filter-Lightweight: 1\n"
            "From: BigSender <sender@big.example>\n"
            "Subject: Huge Attachment Notice\n"
            "Message-ID: <huge-1@big.example>\n"
            "Authentication-Results: mx.example.com; spf=pass; dkim=pass header.d=big.example; dmarc=pass\n"
            'Content-Type: multipart/mixed; boundary="never-present-boundary"\n\n'
            "大容量添付付きメールの本文テキストです。確認先: https://big.example/doc\n"
        ).encode("utf-8")
        parsed = pa.parse_raw_email(raw, dict(pa.DEFAULT_CONFIG))
        self.assertEqual(parsed["from_addr"], "sender@big.example")
        self.assertEqual(parsed["auth"]["dmarc"], "pass")
        self.assertIn("大容量添付付きメール", parsed["body_text"])
        self.assertTrue(any(l["domain"] == "big.example" for l in parsed["links"]))

    def test_peek_accounts_parsing_and_skip_decision(self) -> None:
        import scan_inbox
        from mail_phishing_filter.mail_applescript import parse_peek_lines, update_account_order_hint

        raw_peek = "\n".join(
            [
                "AccEmpty\t\tEMPTY\tfront\t\t",
                "AccNoInbox\t\tNO_INBOX\tfront\t\t",
                "AccSame\ta@example.com\tOK\tfront\t100\t2026-12-04 12:00:00",
                "AccNew\tb@example.com\tOK\tback\t205\t2026-12-04 12:05:00",
            ]
        )
        rows = parse_peek_lines(raw_peek)
        self.assertEqual(len(rows), 4)
        self.assertFalse(scan_inbox._account_has_new_mail(rows[0], "2026-12-04 12:00:00", ["1"], False))
        self.assertFalse(scan_inbox._account_has_new_mail(rows[1], "2026-12-04 12:00:00", ["1"], False))
        # 同一秒かつ既処理ID一致 → 新着なし即スキップ
        self.assertFalse(scan_inbox._account_has_new_mail(rows[2], "2026-12-04 12:00:00", ["100"], False))
        # 同一秒でも未処理ID → 新着あり
        self.assertTrue(scan_inbox._account_has_new_mail(rows[2], "2026-12-04 12:00:00", ["99"], False))
        # 新しい秒 → 新着あり
        self.assertTrue(scan_inbox._account_has_new_mail(rows[3], "2026-12-04 12:00:00", ["200"], False))

        st: dict = {"accounts": {}}
        self.assertTrue(update_account_order_hint(st, "AccNew", "back"))
        self.assertFalse(update_account_order_hint(st, "AccNew", "back"))
        self.assertEqual(st["accounts"]["AccNew"]["order"], "back")

    def test_compact_prompt_excludes_to_and_indent(self) -> None:
        from mail_phishing_filter.gemini_client import build_analysis_prompt, build_batch_analysis_prompt

        parsed = pa.parse_raw_email(SAMPLE_LEGIT_EML, dict(pa.DEFAULT_CONFIG))
        single_prompt = build_analysis_prompt(parsed)
        batch_prompt = build_batch_analysis_prompt([parsed])
        self.assertNotIn('"to":', single_prompt)
        self.assertNotIn('\n  "subject"', single_prompt)
        self.assertNotIn('"to":', batch_prompt)
        self.assertNotIn('\n  "emails"', batch_prompt)


if __name__ == "__main__":
    unittest.main()
