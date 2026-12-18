"""フィッシング判定パイプライン（ローカル判定 → キャッシュ → Geminiバッチ判定）モジュール。"""

from __future__ import annotations

import math
from pathlib import Path
import re
import time
from typing import Any, Callable

_RE_SECRET_TOKEN = re.compile(
    r"(AIza[0-9A-Za-z_\-]{20,}|(?:api[_-]?key|x-goog-api-key|key)\s*[:=]\s*[^\s&\"']+)",
    re.IGNORECASE,
)

_ALLOWED_ITEM_KEYS = frozenset(
    {"decision", "confidence", "impersonated_brand", "signals", "reason"}
)
_ALLOWED_BATCH_ITEM_KEYS = _ALLOWED_ITEM_KEYS | frozenset({"index"})


def sanitize_error_text(text: str) -> str:
    """ログ出力前に万一のAPIキー・トークン文字列をマスクする。"""
    return _RE_SECRET_TOKEN.sub("<REDACTED>", str(text or ""))


def _sanitize_payload(value: Any, *, depth: int = 0) -> Any:
    """隔離記録へ保存する生レスポンス内のシークレット文字列を再帰的にマスクする。"""
    if depth > 6:
        return sanitize_error_text(repr(value)[:500])
    if isinstance(value, str):
        return sanitize_error_text(value[:8000])
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    if isinstance(value, list):
        return [_sanitize_payload(v, depth=depth + 1) for v in value[:100]]
    if isinstance(value, dict):
        return {
            sanitize_error_text(str(k)[:100]): _sanitize_payload(v, depth=depth + 1)
            for k, v in list(value.items())[:100]
        }
    return sanitize_error_text(repr(value)[:1000])


from .config import (
    CACHE_DB_PATH,
    DEFAULT_CONFIG,
    DEFAULT_QUARANTINE_LOG_DIR,
    HISTORY_LOG_PATH,
    get_api_key,
    load_config,
)
from .email_parser import parse_raw_email, strip_control_chars
from .gemini_client import (
    BATCH_RESPONSE_SCHEMA,
    InvalidAIResponseError,
    RESPONSE_SCHEMA,
    build_analysis_prompt,
    build_batch_analysis_prompt,
    call_gemini_with_retry,
)
from .local_rules import (
    are_links_trusted_for_sender,
    detect_obvious_nonsense,
    get_aligned_auth_domain,
    has_aligned_auth,
    matches_whitelist,
    prepare_whitelist,
)
from .storage import (
    append_history_batch,
    count_content_burst,
    count_sender_burst,
    get_cached_result,
    get_sender_trust,
    open_db_session,
    put_cached_result,
    record_content_events,
    record_sender_events,
    save_quarantine_record,
    update_sender_trust,
)


def validate_ai_decision_item(
    item: Any, *, expect_index: bool = False
) -> tuple[dict[str, Any] | None, str | None]:
    """AI の応答要素を厳格検証し、PASS / NG の2値仕様に完全一致する場合のみ正規化辞書を返す。"""
    if not isinstance(item, dict):
        return None, f"AI応答がJSONオブジェクトではありません（{type(item).__name__}）"

    allowed_keys = _ALLOWED_BATCH_ITEM_KEYS if expect_index else _ALLOWED_ITEM_KEYS
    extra_keys = set(item.keys()) - allowed_keys
    if extra_keys:
        return None, f"AI応答に想定外のキーが含まれています: {sorted(extra_keys)}"

    required_keys = _ALLOWED_BATCH_ITEM_KEYS if expect_index else _ALLOWED_ITEM_KEYS
    missing_keys = required_keys - set(item.keys())
    if missing_keys:
        return None, f"AI応答に必須キーが不足しています: {sorted(missing_keys)}"

    decision = item.get("decision")
    if not isinstance(decision, str) or decision not in ("PASS", "NG"):
        return None, f"AIのdecisionがPASS/NG以外です（decision={decision!r}）"

    raw_conf = item.get("confidence")
    if isinstance(raw_conf, bool) or not isinstance(raw_conf, (int, float)):
        return None, f"AIのconfidenceが数値ではありません（confidence={raw_conf!r}）"
    confidence = float(raw_conf)
    if not math.isfinite(confidence) or not (0.0 <= confidence <= 1.0):
        return None, f"AIのconfidenceが範囲外です（confidence={raw_conf!r}）"

    brand = item.get("impersonated_brand")
    if not isinstance(brand, str):
        return None, "AIのimpersonated_brandが文字列ではありません"

    signals = item.get("signals")
    if not isinstance(signals, list) or not all(isinstance(s, str) for s in signals):
        return None, "AIのsignalsが文字列配列ではありません"

    reason = item.get("reason")
    if not isinstance(reason, str):
        return None, "AIのreasonが文字列ではありません"

    if decision == "PASS":
        clean_brand = ""
        clean_signals: list[str] = []
        clean_reason = ""
    else:
        clean_brand = strip_control_chars(brand).strip()[:80]
        clean_signals = [strip_control_chars(s).strip()[:120] for s in signals[:8] if s.strip()]
        clean_reason = strip_control_chars(reason).strip()[:200]

    normalized = {
        "decision": decision,
        "confidence": confidence,
        "impersonated_brand": clean_brand,
        "signals": clean_signals,
        "reason": clean_reason,
    }
    return normalized, None


def decide_action(
    llm_result: dict[str, Any], cfg: dict[str, Any], dry_run: bool = False
) -> str:
    """PASS / NG 以外の応答は必ず QUARANTINE（フェイルクローズ）へ振り分ける。"""
    decision = llm_result.get("decision")
    if not isinstance(decision, str) or decision not in ("PASS", "NG"):
        action = "QUARANTINE"
    elif decision == "PASS":
        action = "OK"
    else:
        raw_conf = llm_result.get("confidence")
        if isinstance(raw_conf, bool) or not isinstance(raw_conf, (int, float)):
            action = "QUARANTINE"
        else:
            confidence = float(raw_conf)
            if not math.isfinite(confidence) or not (0.0 <= confidence <= 1.0):
                action = "QUARANTINE"
            else:
                junk_th = float(cfg.get("junk_confidence_threshold", 0.85))
                susp_action = str(cfg.get("action_on_suspicious", "highlight")).lower()
                if confidence >= junk_th:
                    action = "JUNK"
                else:
                    action = {
                        "junk": "JUNK",
                        "highlight": "SUSPICIOUS",
                        "none": "OK",
                    }.get(susp_action, "SUSPICIOUS")

    return "OK" if (dry_run or cfg.get("dry_run", False)) else action


def _format_window_label(seconds: int) -> str:
    return f"{seconds // 60}分間" if seconds % 60 == 0 else f"{seconds}秒間"


def _build_result_record(
    parsed: dict[str, Any],
    llm_res: dict[str, Any],
    cfg: dict[str, Any],
    model: str,
    dry_run: bool,
) -> dict[str, Any]:
    decision = llm_res["decision"]
    confidence = float(llm_res["confidence"])
    rec_action = decide_action(llm_res, cfg, dry_run=False)
    is_dry = dry_run or bool(cfg.get("dry_run", False))
    if decision == "PASS":
        verdict = "legitimate"
        brand = ""
    elif rec_action == "JUNK":
        verdict = "phishing"
        brand = str(llm_res.get("impersonated_brand", ""))
    else:
        verdict = "suspicious"
        brand = str(llm_res.get("impersonated_brand", ""))
    return {
        "action": "OK" if is_dry else rec_action,
        "recommended_action": rec_action,
        "decision": decision,
        "verdict": verdict,
        "confidence": confidence,
        "impersonated_brand": brand,
        "signals": list(llm_res.get("signals", [])),
        "reason": str(llm_res.get("reason", "")),
        "model": model,
        "cached": False,
        "dry_run": is_dry,
        "from": parsed["from_addr"],
        "subject": parsed["subject"],
        "auth": {
            "spf": parsed["auth"]["spf"],
            "dkim": parsed["auth"]["dkim"],
            "dmarc": parsed["auth"]["dmarc"],
        },
    }


def _build_local_rule_record(
    parsed: dict[str, Any],
    cfg: dict[str, Any],
    dry_run: bool,
    *,
    recommended_action: str,
    verdict: str,
    model_tag: str,
    signal: str,
    reason: str,
) -> dict[str, Any]:
    is_dry = dry_run or bool(cfg.get("dry_run", False))
    decision = "PASS" if recommended_action == "OK" else "NG"
    return {
        "action": "OK" if is_dry else recommended_action,
        "recommended_action": recommended_action,
        "decision": decision,
        "verdict": verdict,
        "confidence": 1.0,
        "impersonated_brand": "",
        "signals": [signal],
        "reason": reason,
        "model": model_tag,
        "cached": False,
        "dry_run": is_dry,
        "from": parsed["from_addr"],
        "subject": parsed["subject"],
    }


def _build_quarantine_record(
    parsed: dict[str, Any],
    cfg: dict[str, Any],
    dry_run: bool,
    *,
    category: str,
    signal: str,
    reason: str,
    model: str,
    raw_response: Any = None,
    write_log: bool = True,
) -> dict[str, Any]:
    """PASS/NG以外のAI応答やインジェクション検知メールをAI隔離レコード化し、書類フォルダへ保存する。"""
    is_dry = dry_run or bool(cfg.get("dry_run", False))
    safe_reason = sanitize_error_text(reason)
    saved_path: Path | None = None
    if write_log:
        q_dir = cfg.get("quarantine_log_dir") or DEFAULT_QUARANTINE_LOG_DIR
        log_payload = {
            "quarantine_category": category,
            "reason": safe_reason,
            "signal": sanitize_error_text(signal),
            "ai_model": model,
            "email": {
                "subject": parsed["subject"],
                "from": parsed["from_addr"],
                "from_display_name": parsed["from_name"],
                "date": parsed["date"],
                "message_id": parsed["message_id"],
                "auth": {
                    "spf": parsed["auth"]["spf"],
                    "dkim": parsed["auth"]["dkim"],
                    "dmarc": parsed["auth"]["dmarc"],
                },
                "heuristic_notes": list(parsed.get("heuristic_notes", [])),
                "injection_signals": list(parsed.get("injection_signals", [])),
            },
            "ai_raw_response": _sanitize_payload(raw_response),
        }
        saved_path = save_quarantine_record(log_payload, parsed["subject"], base_dir=q_dir)

    rec: dict[str, Any] = {
        "action": "OK" if is_dry else "QUARANTINE",
        "recommended_action": "QUARANTINE",
        "decision": "QUARANTINE",
        "verdict": "quarantine",
        "confidence": 0.0,
        "impersonated_brand": "",
        "signals": [sanitize_error_text(signal)],
        "reason": safe_reason,
        "model": model,
        "cached": False,
        "dry_run": is_dry,
        "from": parsed["from_addr"],
        "subject": parsed["subject"],
        "quarantine_category": category,
    }
    if saved_path is not None:
        rec["quarantine_record_path"] = str(saved_path)
    return rec


def _build_error_record(
    parsed: dict[str, Any], signal: str, reason: str, dry_run: bool
) -> dict[str, Any]:
    return {
        "action": "ERROR",
        "recommended_action": "OK",
        "decision": "ERROR",
        "verdict": "error",
        "confidence": 0.0,
        "impersonated_brand": "",
        "signals": [signal],
        "reason": sanitize_error_text(reason),
        "cached": False,
        "dry_run": dry_run,
        "from": parsed["from_addr"],
        "subject": parsed["subject"],
    }


def _chunk_pending_items(
    pending: list[tuple[int, dict[str, Any]]],
    batch_size: int,
    max_batch_body_chars: int,
) -> list[list[tuple[int, dict[str, Any]]]]:
    """件数上限と合計本文長上限の両方を満たすバッチに分割する。"""
    chunks: list[list[tuple[int, dict[str, Any]]]] = []
    cur: list[tuple[int, dict[str, Any]]] = []
    cur_chars = 0

    for item in pending:
        body_len = len(item[1]["body_text"]) + 400
        if cur and (len(cur) >= batch_size or cur_chars + body_len > max_batch_body_chars):
            chunks.append(cur)
            cur = []
            cur_chars = 0
        cur.append(item)
        cur_chars += body_len

    if cur:
        chunks.append(cur)
    return chunks


def analyze_emails_batch(
    raw_bytes_list: list[bytes],
    cfg: dict[str, Any] | None = None,
    *,
    api_key: str | None = None,
    use_cache: bool = True,
    dry_run: bool = False,
    write_log: bool = True,
    batch_size: int | None = None,
    cache_db_path: Path = CACHE_DB_PATH,
    history_log_path: Path = HISTORY_LOG_PATH,
    caller_fn: Callable[..., dict[str, Any]] | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
    progress_fn: Callable[[str], None] | None = None,
) -> list[dict[str, Any]]:
    """複数メールを1つのDBセッションでローカル判定・キャッシュ照合し、未判定分をバッチでGemini解析する。"""
    if not raw_bytes_list:
        return []

    cfg = cfg or load_config()
    eff_batch_size = max(1, int(batch_size or cfg.get("batch_size", 10)))
    max_batch_chars = int(cfg.get("max_batch_body_chars", 20000))
    batch_interval = float(cfg.get("batch_interval_seconds", 0.5))
    max_retries = int(cfg.get("max_retries", 3))
    model = str(cfg.get("model", DEFAULT_CONFIG["model"]))
    timeout_s = int(cfg.get("timeout_seconds", 35))
    flood_enabled = bool(cfg.get("flood_protection_enabled", True))
    flood_window = int(cfg.get("flood_window_seconds", 600))
    flood_threshold = int(cfg.get("flood_threshold", 8))
    content_flood_window = int(cfg.get("content_flood_window_seconds", 3600))
    content_flood_threshold = int(cfg.get("content_flood_threshold", 3))
    nonsense_enabled = bool(cfg.get("nonsense_filter_enabled", True))
    injection_guard_enabled = bool(cfg.get("prompt_injection_guard_enabled", True))
    fastpass_enabled = bool(cfg.get("trusted_sender_fastpass_enabled", True))
    fastpass_min_count = max(1, int(cfg.get("trusted_sender_min_count", 3)))
    fastpass_min_conf = float(cfg.get("trusted_sender_min_confidence", 0.95))
    is_dry = dry_run or bool(cfg.get("dry_run", False))

    wl_addrs, wl_domains, wl_require_auth = prepare_whitelist(cfg)
    parsed_items = [parse_raw_email(raw_bytes, cfg) for raw_bytes in raw_bytes_list]
    whitelisted_flags = [
        matches_whitelist(p, wl_addrs, wl_domains, wl_require_auth) for p in parsed_items
    ]
    # 偽装連投で正規送信者を巻き込まないよう、認証通過メールと未認証/偽装メールでフラッドバケットを分離
    sender_bucket_keys = [
        f"{'auth' if has_aligned_auth(p) else 'unauth'}:{p['from_addr']}" if p["from_addr"] else ""
        for p in parsed_items
    ]

    results: list[dict[str, Any] | None] = [None] * len(raw_bytes_list)
    pending: list[tuple[int, dict[str, Any]]] = []
    history_buffer: list[dict[str, Any]] = []
    trust_updates: list[tuple[str, str, bool, set[str]]] = []

    def _collect_trust_update(parsed_item: dict[str, Any], record: dict[str, Any]) -> None:
        aligned_dom = get_aligned_auth_domain(parsed_item)
        if not aligned_dom or not parsed_item["from_addr"]:
            return
        decision = record.get("decision")
        conf = float(record.get("confidence", 0.0))
        if (
            decision == "PASS"
            and conf >= fastpass_min_conf
            and not parsed_item["heuristic_notes"]
            and not parsed_item["attachments"]
            and not parsed_item.get("injection_signals")
        ):
            link_doms = {
                str(l.get("domain", "")).lower()
                for l in parsed_item.get("links", [])
                if l.get("domain") and not l.get("display_url_mismatch") and not l.get("is_punycode")
            }
            trust_updates.append((parsed_item["from_addr"], aligned_dom, True, link_doms))
        elif decision in ("NG", "QUARANTINE"):
            trust_updates.append((parsed_item["from_addr"], aligned_dom, False, set()))

    # フェーズ1: ローカル判定＋キャッシュ照合のみ DB セッション内で実行し、API 通信前にロックを完全解放する
    with open_db_session(cache_db_path) as conn:
        if flood_enabled:
            record_sender_events(
                conn,
                [
                    (bkey, p["cache_key"], p["date_ts"])
                    for p, is_wl, bkey in zip(parsed_items, whitelisted_flags, sender_bucket_keys)
                    if not is_wl and bkey
                ],
            )
            record_content_events(
                conn,
                [
                    (p["content_hash"], p["cache_key"], p["from_addr"], p["date_ts"])
                    for p, is_wl in zip(parsed_items, whitelisted_flags)
                    if not is_wl and p["content_hash"]
                ],
            )

        for idx, (parsed, is_wl, bkey) in enumerate(
            zip(parsed_items, whitelisted_flags, sender_bucket_keys)
        ):
            # プロンプトインジェクション検知時はホワイトリストやバッチ処理を通さず即AI隔離
            if injection_guard_enabled and parsed.get("injection_signals"):
                inj_detail = " / ".join(parsed["injection_signals"][:3])
                rec = _build_quarantine_record(
                    parsed,
                    cfg,
                    dry_run,
                    category="prompt_injection",
                    signal=parsed["injection_signals"][0],
                    reason=f"メール内容にプロンプトインジェクション兆候を検知したためAI隔離: {inj_detail}",
                    model="rule:prompt-injection-guard",
                    raw_response=None,
                    write_log=write_log,
                )
                results[idx] = rec
                history_buffer.append(rec)
                _collect_trust_update(parsed, rec)
                continue

            if is_wl:
                results[idx] = _build_local_rule_record(
                    parsed,
                    cfg,
                    dry_run,
                    recommended_action="OK",
                    verdict="legitimate",
                    model_tag="rule:whitelist",
                    signal="ホワイトリスト登録済み送信元（認証確認済み）",
                    reason="信頼済み送信元のためスキップ",
                )
                continue

            if flood_enabled and bkey:
                burst_count = count_sender_burst(
                    conn, bkey, parsed["date_ts"], flood_window
                )
                if burst_count >= flood_threshold:
                    win_label = _format_window_label(flood_window)
                    rec = _build_local_rule_record(
                        parsed,
                        cfg,
                        dry_run,
                        recommended_action="JUNK",
                        verdict="phishing",
                        model_tag="rule:sender-flood",
                        signal=f"同一送信元からの大量送信（{win_label}に{burst_count}通）",
                        reason=f"同一アドレスから{win_label}に{burst_count}通の大量送信を検知したため無条件で迷惑メール分類",
                    )
                    results[idx] = rec
                    history_buffer.append(rec)
                    continue

            if flood_enabled and parsed["content_hash"]:
                c_count, unique_senders = count_content_burst(
                    conn, parsed["content_hash"], parsed["date_ts"], content_flood_window
                )
                if (unique_senders >= 2 and c_count >= content_flood_threshold) or (
                    c_count >= flood_threshold
                ):
                    win_label = _format_window_label(content_flood_window)
                    rec = _build_local_rule_record(
                        parsed,
                        cfg,
                        dry_run,
                        recommended_action="JUNK",
                        verdict="phishing",
                        model_tag="rule:content-flood",
                        signal=f"同一内容の大量送信（{win_label}に{c_count}通 / 送信元{unique_senders}件）",
                        reason=f"異なる送信元を含む同一内容メールを{win_label}に{c_count}通検知したため無条件で迷惑メール分類",
                    )
                    results[idx] = rec
                    history_buffer.append(rec)
                    continue

            if nonsense_enabled:
                nonsense_reason = detect_obvious_nonsense(parsed)
                if nonsense_reason:
                    rec = _build_local_rule_record(
                        parsed,
                        cfg,
                        dry_run,
                        recommended_action="JUNK",
                        verdict="phishing",
                        model_tag="rule:nonsense",
                        signal=nonsense_reason,
                        reason=f"{nonsense_reason}のため無条件で迷惑メール分類",
                    )
                    results[idx] = rec
                    history_buffer.append(rec)
                    continue

            if use_cache:
                cached = get_cached_result(conn, parsed["cache_key"])
                if cached and cached.get("decision") in ("PASS", "NG"):
                    rec_action = decide_action(cached, cfg, dry_run=False)
                    cached["recommended_action"] = rec_action
                    cached["action"] = "OK" if is_dry else rec_action
                    cached["dry_run"] = is_dry
                    if cached.get("decision") == "PASS":
                        cached["impersonated_brand"] = ""
                    results[idx] = cached
                    continue

            # 安全ガード付き「認証済み常連送信者」高速パス（未知リンク・添付・異常ゼロ時のみAPIスキップ）
            if use_cache and fastpass_enabled:
                aligned_dom = get_aligned_auth_domain(parsed)
                if (
                    aligned_dom
                    and parsed["from_addr"]
                    and not parsed["heuristic_notes"]
                    and not parsed["attachments"]
                ):
                    trust = get_sender_trust(conn, parsed["from_addr"], aligned_dom)
                    if (
                        trust
                        and trust["bad_count"] == 0
                        and trust["clean_count"] >= fastpass_min_count
                        and are_links_trusted_for_sender(
                            parsed["links"], parsed["from_domain"], trust["known_link_domains"]
                        )
                    ):
                        results[idx] = _build_local_rule_record(
                            parsed,
                            cfg,
                            dry_run,
                            recommended_action="OK",
                            verdict="legitimate",
                            model_tag="rule:trusted-sender",
                            signal=f"認証済み常連送信者（過去{trust['clean_count']}通正規・既知リンクのみ）",
                            reason="認証整合・異常なし・既知リンクのみの常連送信者のため高速通過",
                        )
                        continue

            pending.append((idx, parsed))

    # フェーズ2: Gemini API 通信（DB ロックを保持しないため並列実行しても競合しない）
    new_cache_entries: list[tuple[str, dict[str, Any]]] = []
    if pending:
        key = api_key if api_key is not None else get_api_key()
        if not key:
            for idx, parsed in pending:
                rec = _build_error_record(
                    parsed,
                    "Gemini APIキー未設定",
                    "APIキーが未設定のため判定をスキップしました（setup.sh set-key で設定してください）",
                    dry_run,
                )
                results[idx] = rec
                history_buffer.append(rec)
        else:
            chunks = _chunk_pending_items(pending, eff_batch_size, max_batch_chars)
            for chunk_no, chunk in enumerate(chunks, 1):
                if chunk_no > 1 and batch_interval > 0:
                    sleep_fn(batch_interval)
                if progress_fn:
                    progress_fn(
                        f"  Gemini バッチ判定 {chunk_no}/{len(chunks)}（{len(chunk)}通を1リクエストで解析中）..."
                    )

                if len(chunk) == 1:
                    orig_idx, parsed = chunk[0]
                    try:
                        llm_res = call_gemini_with_retry(
                            key,
                            model,
                            build_analysis_prompt(parsed),
                            timeout_s,
                            schema=RESPONSE_SCHEMA,
                            max_output_tokens=512,
                            max_retries=max_retries,
                            caller_fn=caller_fn,
                            sleep_fn=sleep_fn,
                        )
                        validated, val_err = validate_ai_decision_item(llm_res, expect_index=False)
                        if validated is None:
                            rec = _build_quarantine_record(
                                parsed,
                                cfg,
                                dry_run,
                                category="invalid_ai_response",
                                signal="AI応答がPASS/NG仕様外",
                                reason=f"AI応答異常のためAI隔離: {val_err}",
                                model=model,
                                raw_response=llm_res,
                                write_log=write_log,
                            )
                            _collect_trust_update(parsed, rec)
                        else:
                            rec = _build_result_record(parsed, validated, cfg, model, dry_run)
                            if use_cache:
                                new_cache_entries.append((parsed["cache_key"], rec))
                            _collect_trust_update(parsed, rec)
                    except InvalidAIResponseError as exc:
                        rec = _build_quarantine_record(
                            parsed,
                            cfg,
                            dry_run,
                            category="invalid_ai_response",
                            signal="AI応答形式エラー",
                            reason=f"AI応答パース異常のためAI隔離: {str(exc)[:140]}",
                            model=model,
                            raw_response=exc.raw_response,
                            write_log=write_log,
                        )
                        _collect_trust_update(parsed, rec)
                    except Exception as exc:
                        rec = _build_error_record(
                            parsed,
                            "API呼び出しエラー",
                            f"判定エラー（フェイルセーフで受信トレイ維持）: {str(exc)[:140]}",
                            dry_run,
                        )
                    results[orig_idx] = rec
                    history_buffer.append(rec)
                    continue

                parsed_list = [p for _, p in chunk]
                max_out = min(4096, max(768, 240 * len(chunk)))
                batch_timeout = max(timeout_s, 30 + len(chunk) * 3)
                try:
                    batch_resp = call_gemini_with_retry(
                        key,
                        model,
                        build_batch_analysis_prompt(parsed_list),
                        batch_timeout,
                        schema=BATCH_RESPONSE_SCHEMA,
                        max_output_tokens=max_out,
                        max_retries=max_retries,
                        caller_fn=caller_fn,
                        sleep_fn=sleep_fn,
                    )
                    if not isinstance(batch_resp, dict) or not isinstance(
                        batch_resp.get("results"), list
                    ):
                        for orig_idx, parsed in chunk:
                            rec = _build_quarantine_record(
                                parsed,
                                cfg,
                                dry_run,
                                category="invalid_ai_response",
                                signal="バッチAI応答形式エラー",
                                reason="バッチ応答が results 配列ではないためAI隔離",
                                model=model,
                                raw_response=batch_resp,
                                write_log=write_log,
                            )
                            _collect_trust_update(parsed, rec)
                            results[orig_idx] = rec
                            history_buffer.append(rec)
                        continue

                    by_local_idx: dict[int, dict[str, Any]] = {}
                    duplicate_indices: set[int] = set()
                    for item in batch_resp["results"]:
                        if (
                            isinstance(item, dict)
                            and "index" in item
                            and not isinstance(item["index"], bool)
                            and isinstance(item["index"], int)
                        ):
                            idx_val = item["index"]
                            if idx_val in by_local_idx:
                                duplicate_indices.add(idx_val)
                            else:
                                by_local_idx[idx_val] = item

                    for local_i, (orig_idx, parsed) in enumerate(chunk):
                        if local_i in duplicate_indices:
                            rec = _build_quarantine_record(
                                parsed,
                                cfg,
                                dry_run,
                                category="invalid_ai_response",
                                signal="バッチ応答index重複",
                                reason=f"バッチ応答で index={local_i} が重複したためAI隔離",
                                model=model,
                                raw_response=batch_resp,
                                write_log=write_log,
                            )
                            _collect_trust_update(parsed, rec)
                        elif local_i not in by_local_idx:
                            rec = _build_quarantine_record(
                                parsed,
                                cfg,
                                dry_run,
                                category="batch_response_missing",
                                signal="バッチ応答欠落",
                                reason="バッチ判定の応答に該当メールが含まれなかったためAI隔離",
                                model=model,
                                raw_response=batch_resp,
                                write_log=write_log,
                            )
                            _collect_trust_update(parsed, rec)
                        else:
                            llm_item = by_local_idx[local_i]
                            validated, val_err = validate_ai_decision_item(
                                llm_item, expect_index=True
                            )
                            if validated is None:
                                rec = _build_quarantine_record(
                                    parsed,
                                    cfg,
                                    dry_run,
                                    category="invalid_ai_response",
                                    signal="AI応答がPASS/NG仕様外",
                                    reason=f"AI応答異常のためAI隔離: {val_err}",
                                    model=model,
                                    raw_response=llm_item,
                                    write_log=write_log,
                                )
                                _collect_trust_update(parsed, rec)
                            else:
                                rec = _build_result_record(parsed, validated, cfg, model, dry_run)
                                if use_cache:
                                    new_cache_entries.append((parsed["cache_key"], rec))
                                _collect_trust_update(parsed, rec)
                        results[orig_idx] = rec
                        history_buffer.append(rec)
                except InvalidAIResponseError as exc:
                    for orig_idx, parsed in chunk:
                        rec = _build_quarantine_record(
                            parsed,
                            cfg,
                            dry_run,
                            category="invalid_ai_response",
                            signal="バッチAI応答形式エラー",
                            reason=f"バッチAI応答パース異常のためAI隔離: {str(exc)[:140]}",
                            model=model,
                            raw_response=exc.raw_response,
                            write_log=write_log,
                        )
                        _collect_trust_update(parsed, rec)
                        results[orig_idx] = rec
                        history_buffer.append(rec)
                except Exception as exc:
                    err_msg = f"判定エラー（フェイルセーフで受信トレイ維持）: {str(exc)[:140]}"
                    for orig_idx, parsed in chunk:
                        rec = _build_error_record(parsed, "API呼び出しエラー", err_msg, dry_run)
                        results[orig_idx] = rec
                        history_buffer.append(rec)

    # フェーズ3: 新規キャッシュと送信者信頼プロファイルを短時間セッションで一括保存
    if new_cache_entries or trust_updates:
        with open_db_session(cache_db_path) as conn:
            for ckey, rec in new_cache_entries:
                put_cached_result(conn, ckey, rec)
            for addr, aligned_dom, is_clean, link_doms in trust_updates:
                update_sender_trust(
                    conn,
                    addr,
                    aligned_dom,
                    is_clean=is_clean,
                    link_domains=link_doms,
                )

    if write_log and history_buffer:
        log_level = str(cfg.get("log_level", "warn")).lower()
        max_entries = int(cfg.get("history_max_entries", 1000))
        if log_level == "all":
            to_write = history_buffer
        else:
            # 既定("warn"): 情報レベルの OK は保存せず、JUNK / SUSPICIOUS / QUARANTINE / ERROR のみ保持
            to_write = [
                rec
                for rec in history_buffer
                if rec.get("verdict") == "error"
                or rec.get("recommended_action") in ("JUNK", "SUSPICIOUS", "QUARANTINE")
            ]
        if to_write:
            append_history_batch(to_write, log_path=history_log_path, max_entries=max_entries)

    return [r for r in results if r is not None]


def analyze_email_bytes(
    raw_bytes: bytes,
    cfg: dict[str, Any] | None = None,
    *,
    api_key: str | None = None,
    use_cache: bool = True,
    dry_run: bool = False,
    write_log: bool = True,
    cache_db_path: Path = CACHE_DB_PATH,
    history_log_path: Path = HISTORY_LOG_PATH,
    caller_fn: Callable[..., dict[str, Any]] | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> dict[str, Any]:
    return analyze_emails_batch(
        [raw_bytes],
        cfg,
        api_key=api_key,
        use_cache=use_cache,
        dry_run=dry_run,
        write_log=write_log,
        batch_size=1,
        cache_db_path=cache_db_path,
        history_log_path=history_log_path,
        caller_fn=caller_fn,
        sleep_fn=sleep_fn,
    )[0]


def format_applescript_line(result: dict[str, Any]) -> str:
    """AppleScriptが安全にパースできる1行出力（パイプ区切り）を返す。"""
    def _clean(s: Any) -> str:
        return str(s or "").replace("|", "／").replace("\n", " ").replace("\r", " ").strip()

    return "|".join(
        [
            _clean(result.get("action", "OK")),
            f"{float(result.get('confidence', 0.0)):.2f}",
            _clean(result.get("verdict", "")),
            _clean(result.get("impersonated_brand", "")),
            _clean(result.get("reason", "")),
        ]
    )
