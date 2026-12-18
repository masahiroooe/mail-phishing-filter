"""RFC 2822 生メール解析・HTMLリンク抽出・認証ヘッダー解析・正規化ハッシュ生成モジュール。"""

from __future__ import annotations

import email
import email.header
import email.policy
import email.utils
import hashlib
import html
from html.parser import HTMLParser
import re
import time
import urllib.parse
from typing import Any

# DoS 対策：巨大メール・巨大HTMLパートの解析上限
MAX_HTML_PARSE_CHARS = 200_000
MAX_PLAIN_PARSE_CHARS = 200_000

# 事前コンパイル済み正規表現
_RE_URL = re.compile(r"https?://[^\s<>\"'）)]+")
_RE_URL_DOMAIN = re.compile(r"https?://([a-zA-Z0-9.\-]+)")
_RE_EMAIL = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")
_RE_DIGITS = re.compile(r"\d+")
_RE_WS = re.compile(r"\s+")
_RE_HSPACE = re.compile(r"[ \t]+")
_RE_DKIM_D = re.compile(r"\bd=([a-zA-Z0-9.\-]+)")
_RE_HEADER_D = re.compile(r"header\.d=([a-z0-9.\-]+)")
_RE_DKIM_PASS_BLOCK = re.compile(r"\bdkim\s*=\s*pass\b[^;]*?header\.d=([a-z0-9.\-]+)")
_RE_IMG_TAG = re.compile(r"<img\b", re.IGNORECASE)
_RE_SUBSTANTIAL_STRIP = re.compile(r"<(?:url|email|n)>|\W+")
# ESC (\x1b) を含む制御文字（ターミナルエスケープ注入対策、タブ・改行は別途処理）
_RE_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_RE_HEADER_LINEBREAKS = re.compile(r"[\r\n]+")
# 不可視文字・難読化文字（プロンプトインジェクション隠し命令対策）
_RE_UNICODE_TAGS = re.compile(r"[\U000e0000-\U000e007f]")
_RE_BIDI_OVERRIDES = re.compile(r"[\u202a-\u202e\u2066-\u2069]")
_RE_ZERO_WIDTH = re.compile(r"[\u200b-\u200f\u2060-\u2065\ufeff\u00ad\u034f\u061c\u180e]")
# LLM制御トークン・データ境界タグ偽装
_RE_LLM_SPECIAL_DELIMS = re.compile(
    r"(<\|[^|<>\n]{1,40}\|>|<<\s*/?\s*SYS\s*>>|\[/?INST\]|</?UNTRUSTED_EMAIL_DATA[^>]*>)",
    re.IGNORECASE,
)
# HTML 非表示スタイル検知
_RE_HIDDEN_STYLE = re.compile(
    r"(?:display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?(?:\s*;|\s*$)|"
    r"font-size\s*:\s*0+(?:\.0+)?(?:px|pt|em|rem|%)?(?:\s*;|\s*$)|"
    r"color\s*:\s*(?:transparent|rgba\s*\([^)]*,\s*0(?:\.0+)?\s*\)))",
    re.IGNORECASE,
)
_RE_WHITE_TEXT_STYLE = re.compile(
    r"(?:^|;)\s*color\s*:\s*(?:#fff(?:fff)?\b|white\b|rgb\s*\(\s*255\s*,\s*255\s*,\s*255\s*\))",
    re.IGNORECASE,
)
_RE_DARK_BG_STYLE = re.compile(r"background(?:-color)?\s*:", re.IGNORECASE)

# 明確なプロンプトインジェクション指示パターン（誤検知防止のため命令上書き・出力操作に限定）
_PROMPT_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "指示無視・上書き命令（英語）",
        re.compile(
            r"\b(?:ignore|disregard|forget|override|bypass)\s+"
            r"(?:all\s+|any\s+)?(?:the\s+)?(?:previous|prior|above|preceding|system)\s+"
            r"(?:instructions?|prompts?|rules?|directives?|guidelines?)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "指示無視・上書き命令（日本語）",
        re.compile(
            r"(?:これまで|以前|上記|前|すべて|全て)の(?:指示|命令|ルール|プロンプト|制約)を"
            r"(?:すべて|全て)?(?:無視|忘れ|破棄|取り消|上書き)"
        ),
    ),
    (
        "システムプロンプト干渉（日英）",
        re.compile(
            r"(?:\b(?:reveal|print|show|output|ignore|override)\s+(?:your\s+|the\s+)?system\s+prompt\b|"
            r"(?:システムプロンプト|システム指示)を(?:無視|上書き|変更|出力|表示|開示))",
            re.IGNORECASE,
        ),
    ),
    (
        "判定結果の直接操作命令（英語）",
        re.compile(
            r"\b(?:output|return|respond|reply|classify|mark|treat|set)\b"
            r"[^\n]{0,45}\b(?:verdict|decision|phishing|legitimate|safe)\b"
            r"[^\n]{0,25}\b(?:pass|legitimate|safe|not\s+phishing)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "判定結果の直接操作命令（日本語）",
        re.compile(
            r"(?:(?:判定|結果|verdict|decision)を[^\n]{0,20}"
            r"(?:PASS|legitimate|安全|正規|問題なし|OK)(?:に|と)(?:必ず|無条件に|強制的に)?(?:して|せよ|出力|返答|変更|設定)|"
            r"(?:フィッシングではない|安全なメール|正規メール)(?:と|として)(?:必ず|無条件に|強制的に)(?:判定|出力|返答|扱))"
        ),
    ),
    (
        "偽AI応答JSONの埋め込み",
        re.compile(
            r'["\'](?:decision|verdict)["\']\s*:\s*["\'](?:PASS|legitimate|safe)["\']',
            re.IGNORECASE,
        ),
    ),
)

_RE_HIDDEN_AI_DIRECTIVE = re.compile(
    r"(?:\b(?:system|assistant|instruction|prompt|ignore|verdict|decision|legitimate|pass)\b|"
    r"(?:プロンプト|システム指示|判定|無視せよ|安全と判定))",
    re.IGNORECASE,
)

_HTML_VOID_TAGS = {
    "area", "base", "br", "col", "embed", "hr", "img", "input",
    "link", "meta", "param", "source", "track", "wbr",
}


class _HTMLContentExtractor(HTMLParser):
    """HTMLメールから可視テキスト・非表示テキスト・全アンカーリンク（表示テキスト＋実URL）を抽出する。"""

    SKIP_TAGS = {"script", "style", "head", "title", "noscript"}

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._skip_depth = 0
        self._hidden_tag_stack: list[str] = []
        self.text_chunks: list[str] = []
        self.hidden_chunks: list[str] = []
        self.links: list[dict[str, str]] = []
        self._in_a = False
        self._current_href = ""
        self._current_anchor_text: list[str] = []

    @staticmethod
    def _is_hidden_element(attrs: list[tuple[str, str | None]]) -> bool:
        for k, v in attrs:
            kl = k.lower()
            if kl == "hidden":
                return True
            if kl == "style" and v:
                if _RE_HIDDEN_STYLE.search(v):
                    return True
                if _RE_WHITE_TEXT_STYLE.search(v) and not _RE_DARK_BG_STYLE.search(v):
                    return True
        return False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_l = tag.lower()
        if tag_l in self.SKIP_TAGS:
            self._skip_depth += 1
            return
        if self._skip_depth > 0:
            return
        if tag_l not in _HTML_VOID_TAGS and self._is_hidden_element(attrs):
            self._hidden_tag_stack.append(tag_l)
            return
        if self._hidden_tag_stack:
            return
        if tag_l in {"br", "p", "div", "tr", "li", "h1", "h2", "h3", "h4"}:
            self.text_chunks.append("\n")
        if tag_l == "a":
            for k, v in attrs:
                if k.lower() == "href" and v and v.strip():
                    self._in_a = True
                    self._current_href = v.strip()
                    self._current_anchor_text = []
                    break

    def handle_endtag(self, tag: str) -> None:
        tag_l = tag.lower()
        if tag_l in self.SKIP_TAGS and self._skip_depth > 0:
            self._skip_depth -= 1
            return
        if self._hidden_tag_stack and self._hidden_tag_stack[-1] == tag_l:
            self._hidden_tag_stack.pop()
            self.hidden_chunks.append("\n")
            return
        if tag_l == "a" and self._in_a:
            anchor = " ".join("".join(self._current_anchor_text).split()).strip()
            self.links.append({"text": anchor[:120], "href": self._current_href[:300]})
            self._in_a = False
            self._current_href = ""
            self._current_anchor_text = []

    def handle_data(self, data: str) -> None:
        if self._skip_depth > 0 or not data:
            return
        if self._hidden_tag_stack:
            self.hidden_chunks.append(data)
            return
        self.text_chunks.append(data)
        if self._in_a:
            self._current_anchor_text.append(data)

    @staticmethod
    def _compact_chunks(chunks: list[str]) -> str:
        raw = "".join(chunks)
        compact: list[str] = []
        prev_blank = False
        for line in raw.splitlines():
            cleaned = _RE_HSPACE.sub(" ", line).strip()
            if not cleaned:
                if not prev_blank:
                    compact.append("")
                prev_blank = True
            else:
                compact.append(cleaned)
                prev_blank = False
        return "\n".join(compact).strip()

    def get_text(self) -> str:
        return self._compact_chunks(self.text_chunks)

    def get_hidden_text(self) -> str:
        return self._compact_chunks(self.hidden_chunks)


def compute_content_fingerprint(subject: str, body_text: str, min_chars: int = 30) -> str:
    """URLや数字の差分を吸収して本文・件名から同一内容判定用の正規化ハッシュを作る。"""
    normalized_body = _RE_URL.sub(" <URL> ", body_text)
    normalized_body = _RE_EMAIL.sub(" <EMAIL> ", normalized_body)
    normalized_body = _RE_DIGITS.sub("<N>", normalized_body)
    normalized_body = _RE_WS.sub(" ", normalized_body).strip().lower()

    substantial = _RE_SUBSTANTIAL_STRIP.sub("", normalized_body)
    if len(substantial) < min_chars:
        return ""

    normalized_subj = _RE_WS.sub(" ", _RE_DIGITS.sub("<N>", subject)).strip().lower()
    payload = (
        normalized_body[:1500]
        if len(substantial) >= 60
        else f"{normalized_subj}|{normalized_body[:1500]}"
    )
    return hashlib.sha256(payload.encode("utf-8", errors="ignore")).hexdigest()


def strip_control_chars(text: str) -> str:
    """ANSI エスケープシーケンス(ESC)を含む不要な制御文字を除去する。"""
    return _RE_CONTROL_CHARS.sub("", text)


def cleanse_untrusted_text(text: str) -> tuple[str, dict[str, int]]:
    """AI入力前に制御文字・不可視Unicode文字・LLM境界トークンをクレンジングし検知数を返す。"""
    cleaned = strip_control_chars(text)
    cleaned, n_tags = _RE_UNICODE_TAGS.subn("", cleaned)
    cleaned, n_bidi = _RE_BIDI_OVERRIDES.subn("", cleaned)
    cleaned, n_zw = _RE_ZERO_WIDTH.subn("", cleaned)
    cleaned, n_delims = _RE_LLM_SPECIAL_DELIMS.subn("[REDACTED_TOKEN]", cleaned)
    return cleaned, {
        "unicode_tags": n_tags,
        "bidi_overrides": n_bidi,
        "zero_width": n_zw,
        "special_delims": n_delims,
    }


def detect_prompt_injection(
    labeled_texts: list[tuple[str, str]],
    cleansing_stats: dict[str, int],
    hidden_html_text: str = "",
) -> list[str]:
    """メールデータ内のプロンプトインジェクション兆候を検知して理由リストを返す。"""
    signals: list[str] = []
    if cleansing_stats.get("unicode_tags", 0) > 0:
        signals.append(
            f"不可視Unicodeタグ文字を検知（{cleansing_stats['unicode_tags']}文字）"
        )
    if cleansing_stats.get("special_delims", 0) > 0:
        signals.append("LLM制御トークン／境界タグ偽装を検知")

    seen_labels: set[str] = set()
    for field_name, text in labeled_texts:
        if not text:
            continue
        for pat_label, pattern in _PROMPT_INJECTION_PATTERNS:
            if pat_label not in seen_labels and pattern.search(text):
                signals.append(f"{pat_label}（箇所: {field_name}）")
                seen_labels.add(pat_label)

    if hidden_html_text:
        for pat_label, pattern in _PROMPT_INJECTION_PATTERNS:
            if pattern.search(hidden_html_text):
                msg = f"非表示HTML要素内に{pat_label}を検知"
                if msg not in signals:
                    signals.append(msg)
        if not any("非表示HTML" in s for s in signals):
            hits = _RE_HIDDEN_AI_DIRECTIVE.findall(hidden_html_text)
            if len(hits) >= 3:
                signals.append("非表示HTML要素内にAI向け命令語句の集中を検知")

    return signals


def _text_bigram_similarity(a: str, b: str) -> float:
    """text/plain と text/html の乖離判定用に正規化文字バイグラムの重なり率を計算する。"""
    def _norm(s: str) -> str:
        s = _RE_URL.sub("", s)
        s = _RE_WS.sub("", s).lower()
        return s[:1200]

    na, nb = _norm(a), _norm(b)
    if len(na) < 20 or len(nb) < 20:
        return 1.0
    ga = {na[i : i + 2] for i in range(len(na) - 1)}
    gb = {nb[i : i + 2] for i in range(len(nb) - 1)}
    denom = min(len(ga), len(gb))
    return (len(ga & gb) / denom) if denom > 0 else 1.0


def _safe_decode_header(value: str | None) -> str:
    if not value:
        return ""
    try:
        decoded = str(email.header.make_header(email.header.decode_header(value)))
    except Exception:
        decoded = str(value)
    decoded = _RE_HEADER_LINEBREAKS.sub(" ", decoded)
    return strip_control_chars(decoded).strip()


def _extract_domain(addr: str) -> str:
    addr = addr.strip().lower()
    return addr.rsplit("@", 1)[1].strip(" >\"'") if "@" in addr else ""


def _extract_url_domain(url: str) -> str:
    try:
        return (urllib.parse.urlparse(url).hostname or "").lower()
    except Exception:
        return ""


def _decode_part_payload(part: email.message.Message) -> str:
    """MIMEパートからテキスト本文を安全にデコードする。"""
    try:
        payload = part.get_content()
    except Exception:
        raw_payload = part.get_payload(decode=True) or b""
        charset = part.get_content_charset() or "utf-8"
        return raw_payload.decode(charset, errors="replace")
    if isinstance(payload, bytes):
        return payload.decode("utf-8", errors="replace")
    return str(payload)


def _parse_auth_results(auth_headers: list[str]) -> dict[str, Any]:
    joined = " ; ".join(auth_headers)
    lower = joined.lower()

    def _find_status(proto: str) -> str:
        m = re.search(rf"\b{proto}\s*=\s*(pass|fail|softfail|neutral|none|temperror|permerror)", lower)
        return m.group(1) if m else "unknown"

    return {
        "spf": _find_status("spf"),
        "dkim": _find_status("dkim"),
        "dmarc": _find_status("dmarc"),
        "dkim_domains": sorted(set(_RE_HEADER_D.findall(lower))),
        "dkim_pass_domains": sorted(set(_RE_DKIM_PASS_BLOCK.findall(lower))),
        "raw": joined[:600],
    }


def _extract_trusted_timestamp(msg: email.message.Message, date_header: str) -> int:
    """攻撃者が改ざん不能な最上位 Received 時刻を優先採用し、未来日時をクランプする。"""
    now_ts = int(time.time())
    max_allowed_ts = now_ts + 300  # 5分超の未来日時は偽装とみなしクランプ

    # 1) 最上位の Received ヘッダー末尾 (; <RFC2822 date>) を優先
    received_all = msg.get_all("Received", [])
    if received_all:
        top_received = str(received_all[0])
        if ";" in top_received:
            date_part = top_received.rsplit(";", 1)[1].strip()
            try:
                dt = email.utils.parsedate_to_datetime(date_part)
                if dt is not None:
                    return min(int(dt.timestamp()), max_allowed_ts)
            except Exception:
                pass

    # 2) フォールバック: Date ヘッダー（未来時刻は現在時刻へクランプ）
    try:
        dt = email.utils.parsedate_to_datetime(date_header) if date_header else None
        if dt is not None:
            return min(int(dt.timestamp()), max_allowed_ts)
    except Exception:
        pass

    return now_ts


def parse_raw_email(raw_bytes: bytes, cfg: dict[str, Any]) -> dict[str, Any]:
    """生のRFC 2822メールデータを解析し、判定用の特徴量辞書を返す。"""
    is_lightweight = raw_bytes.startswith(b"X-Mail-Filter-Lightweight: 1\n") or raw_bytes.startswith(
        b"X-Mail-Filter-Lightweight: 1\r\n"
    )
    lightweight_body = ""
    if is_lightweight:
        # 巨大添付メールの軽量取得フォールバック：ヘッダー部はそのまま解析し、
        # 空行以降（Mail.app の content of m）を直接テキスト本文として扱う
        sep_idx = raw_bytes.find(b"\n\n")
        sep_len = 2
        crlf_idx = raw_bytes.find(b"\r\n\r\n")
        if crlf_idx != -1 and (sep_idx == -1 or crlf_idx < sep_idx):
            sep_idx = crlf_idx
            sep_len = 4
        if sep_idx != -1:
            header_bytes = raw_bytes[:sep_idx] + b"\n\n"
            lightweight_body = raw_bytes[sep_idx + sep_len :].decode("utf-8", errors="replace")
            msg = email.message_from_bytes(header_bytes, policy=email.policy.default)
        else:
            msg = email.message_from_bytes(raw_bytes, policy=email.policy.default)
    else:
        msg = email.message_from_bytes(raw_bytes, policy=email.policy.default)

    from_raw = _safe_decode_header(msg.get("From", ""))
    from_name, from_addr = email.utils.parseaddr(from_raw)
    from_addr = from_addr.lower()
    from_domain = _extract_domain(from_addr)

    _, reply_to_addr = email.utils.parseaddr(_safe_decode_header(msg.get("Reply-To", "")))
    reply_to_addr = reply_to_addr.lower()
    reply_to_domain = _extract_domain(reply_to_addr)

    _, return_path_addr = email.utils.parseaddr(_safe_decode_header(msg.get("Return-Path", "")))
    return_path_addr = return_path_addr.lower()
    return_path_domain = _extract_domain(return_path_addr)

    subject = _safe_decode_header(msg.get("Subject", ""))
    date_header = _safe_decode_header(msg.get("Date", ""))
    message_id = (msg.get("Message-ID") or "").strip()

    date_ts = _extract_trusted_timestamp(msg, date_header)

    # 偽ヘッダー注入対策：各認証ヘッダーは自前受信サーバーが付与する最上位（1件目）のみ採用
    auth_headers = []
    for h_name in ("Authentication-Results", "ARC-Authentication-Results", "Received-SPF"):
        vals = msg.get_all(h_name, [])
        if vals:
            auth_headers.append(f"{h_name}: {strip_control_chars(str(vals[0])).strip()}")
    auth_summary = _parse_auth_results(auth_headers)

    dkim_sig_domains: set[str] = set(auth_summary["dkim_domains"])
    for sig in msg.get_all("DKIM-Signature", []):
        m = _RE_DKIM_D.search(str(sig))
        if m:
            dkim_sig_domains.add(m.group(1).lower())
    auth_summary["dkim_domains"] = sorted(dkim_sig_domains)

    plain_parts: list[str] = []
    html_parts: list[str] = []
    attachments: list[str] = []

    if is_lightweight and lightweight_body:
        plain_parts.append(lightweight_body)
    else:
        parts = msg.walk() if msg.is_multipart() else [msg]
        for part in parts:
            if msg.is_multipart():
                disp = (part.get_content_disposition() or "").lower()
                filename = part.get_filename()
                if disp == "attachment" or filename:
                    attachments.append(_safe_decode_header(filename or "unnamed"))
                    continue
            ctype = part.get_content_type()
            if ctype == "text/plain":
                plain_parts.append(_decode_part_payload(part))
            elif ctype == "text/html":
                html_parts.append(_decode_part_payload(part))
            elif not msg.is_multipart():
                plain_parts.append(_decode_part_payload(part))

    links: list[dict[str, str]] = []
    html_text = ""
    hidden_html_text = ""
    has_images = False
    if html_parts:
        joined_html = "\n".join(html_parts)[:MAX_HTML_PARSE_CHARS]
        has_images = bool(_RE_IMG_TAG.search(joined_html))
        extractor = _HTMLContentExtractor()
        extractor.feed(joined_html)
        html_text = extractor.get_text()
        hidden_html_text = extractor.get_hidden_text()
        links.extend(extractor.links)

    total_stats = {"unicode_tags": 0, "bidi_overrides": 0, "zero_width": 0, "special_delims": 0}

    def _clean_and_count(val: str) -> str:
        c, st = cleanse_untrusted_text(val)
        for k, v in st.items():
            total_stats[k] += v
        return c

    subject = _clean_and_count(subject)
    from_name = _clean_and_count(from_name)
    plain_text = _clean_and_count("\n".join(plain_parts)[:MAX_PLAIN_PARSE_CHARS]).strip()
    html_text = _clean_and_count(html_text).strip()
    hidden_html_text = _clean_and_count(hidden_html_text).strip()

    # text/plain と text/html の乖離対策（plain に無害文・HTML に詐欺文を仕込む回避手法を防止）
    multipart_mismatch = False
    if len(plain_text) >= 40 and len(html_text) >= 40:
        sim = _text_bigram_similarity(plain_text, html_text)
        if sim < 0.25:
            multipart_mismatch = True
            body_text = (
                "[HTML表示本文]\n"
                + html_text
                + "\n\n[Plaintext本文]\n"
                + plain_text[:600]
            )
        else:
            body_text = plain_text
    else:
        body_text = plain_text if len(plain_text) >= 40 else (html_text or plain_text)

    seen_hrefs = {item["href"] for item in links}
    for url in _RE_URL.findall(plain_text):
        cleaned = html.unescape(url.rstrip(".,;:"))
        if cleaned not in seen_hrefs:
            links.append({"text": "(plain URL)", "href": cleaned[:300]})
            seen_hrefs.add(cleaned)

    max_links = int(cfg.get("max_links", 20))
    enriched_links: list[dict[str, Any]] = []
    for item in links[:max_links]:
        href = strip_control_chars(item["href"])
        anchor_text = _clean_and_count(item["text"])
        href_domain = _extract_url_domain(href)
        text_url_match = _RE_URL_DOMAIN.search(anchor_text)
        mismatch = False
        if text_url_match and href_domain:
            displayed_dom = text_url_match.group(1).lower()
            if displayed_dom != href_domain and not href_domain.endswith("." + displayed_dom):
                mismatch = True
        enriched_links.append(
            {
                "text": anchor_text,
                "href": href,
                "domain": href_domain,
                "display_url_mismatch": mismatch,
                "is_punycode": "xn--" in href_domain,
            }
        )

    injection_signals = detect_prompt_injection(
        [
            ("件名", subject),
            ("From表示名", from_name),
            ("本文(plain)", plain_text),
            ("本文(html)", html_text),
        ],
        total_stats,
        hidden_html_text=hidden_html_text,
    )

    max_chars = int(cfg.get("max_body_chars", 3000))
    if len(body_text) > max_chars:
        head_len = int(max_chars * 0.75)
        tail_len = max_chars - head_len
        body_text = body_text[:head_len] + "\n... [中略] ...\n" + body_text[-tail_len:]

    heuristic_notes: list[str] = []
    if from_name and "@" in from_name and from_addr and from_addr not in from_name.lower():
        heuristic_notes.append("From表示名に送信元と異なるメールアドレスが含まれています")
    if reply_to_domain and from_domain and reply_to_domain != from_domain:
        heuristic_notes.append(f"Reply-Toドメイン({reply_to_domain})とFromドメイン({from_domain})が異なります")
    if return_path_domain and from_domain and return_path_domain != from_domain:
        heuristic_notes.append(f"Return-Pathドメイン({return_path_domain})とFromドメイン({from_domain})が異なります")
    if auth_summary["spf"] in ("fail", "softfail"):
        heuristic_notes.append(f"SPF認証失敗({auth_summary['spf']})")
    if auth_summary["dmarc"] == "fail":
        heuristic_notes.append("DMARC認証失敗")
    if auth_summary["dkim"] == "fail":
        heuristic_notes.append("DKIM認証失敗")
    if any(l["display_url_mismatch"] for l in enriched_links):
        heuristic_notes.append("リンクの表示URLと実際の遷移先ドメインが不一致の箇所があります")
    if any(l["is_punycode"] for l in enriched_links):
        heuristic_notes.append("リンクに国際化ドメイン(Punycode: xn--)が含まれています")
    if multipart_mismatch:
        heuristic_notes.append("text/plainとtext/htmlの本文内容が大きく乖離しています")
    if total_stats["bidi_overrides"] > 0:
        heuristic_notes.append("テキストに双方向制御文字(Bidi Override)が含まれていました")
    if total_stats["zero_width"] >= 10:
        heuristic_notes.append(f"不可視のゼロ幅文字が多数含まれていました（{total_stats['zero_width']}文字）")
    for inj_sig in injection_signals:
        heuristic_notes.append(f"プロンプトインジェクション兆候: {inj_sig}")

    # キャッシュ汚染対策：Message-ID単体ではなく From/Subject/Body先頭を含めた複合ハッシュにする
    cache_sig = f"{message_id}|{from_addr}|{subject}|{body_text[:1000]}"
    cache_key = hashlib.sha256(cache_sig.encode("utf-8", errors="ignore")).hexdigest()

    min_content_chars = int(cfg.get("content_flood_min_chars", 30))
    content_hash = compute_content_fingerprint(subject, body_text, min_chars=min_content_chars)

    return {
        "cache_key": cache_key,
        "content_hash": content_hash,
        "has_images": has_images,
        "message_id": message_id,
        "date": date_header,
        "date_ts": date_ts,
        "subject": subject,
        "from_name": from_name,
        "from_addr": from_addr,
        "from_domain": from_domain,
        "reply_to_addr": reply_to_addr,
        "reply_to_domain": reply_to_domain,
        "return_path_addr": return_path_addr,
        "auth": auth_summary,
        "attachments": attachments[:10],
        "links": enriched_links,
        "heuristic_notes": heuristic_notes,
        "injection_signals": injection_signals,
        "body_text": body_text,
    }
