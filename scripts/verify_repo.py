#!/usr/bin/env python3
"""mail-phishing-filter 自動コードレビュー・整合性検証スクリプト。

docs/code-review-guide.md の自動検証項目を Python 3 標準ライブラリのみで検証する。
"""

from __future__ import annotations

import argparse
import ast
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

# 後方互換のため phishing_analyzer.py / __init__.py で維持している公開シンボル
_COMPAT_EXPORTS = frozenset(
    {
        "API_KEY_FILE",
        "CONFIG_PATH",
        "KEYCHAIN_SERVICE",
        "compute_content_fingerprint",
        "save_default_config_if_missing",
    }
)

# 廃止・削除済みで README / モジュール仕様に再混入させてはいけない旧用語・旧シンボル
_FORBIDDEN_DOC_TERMS = (
    "legitimate",
    "quarantine_on_injection",
    "suspicious_confidence_threshold",
    "LIST_ACCOUNTS_SCRIPT",
    "list_accounts",
)

_RE_PERSONAL_PATH = re.compile(r"/Users/[A-Za-z0-9._-]+")
_RE_API_KEY = re.compile(r"AIza[0-9A-Za-z_\-]{20,}")
_RE_MD_LINK = re.compile(r"\[[^\]]+\]\(([^)]+)\)")
_RE_MERMAID_BLOCK = re.compile(r"```mermaid(.*?)```", re.DOTALL)
_RE_MERMAID_HTML = re.compile(r"<br\b|<[a-z]+>", re.IGNORECASE)
_RE_DEF_TEST = re.compile(r"^\s*def test_", re.MULTILINE)


def _iter_repo_files() -> list[Path]:
    """Git追跡対象および新規追加予定の主要ファイルを列挙する。"""
    files: set[Path] = set()
    try:
        tracked = subprocess.check_output(
            ["git", "ls-files"], cwd=str(ROOT), text=True
        ).splitlines()
        for rel in tracked:
            p = ROOT / rel
            if p.is_file():
                files.add(p)
    except Exception:
        pass
    for pattern in ("*.py", "*.md", "*.sh", "*.applescript"):
        for p in ROOT.rglob(pattern):
            if any(part in {".git", "__pycache__", ".venv"} for part in p.parts):
                continue
            files.add(p)
    return sorted(files)


def _check_syntax_and_dangerous_calls(py_files: list[Path], errors: list[str]) -> None:
    """全 Python ファイルの構文と危険なコード実行パターンを AST で検証する。"""
    for p in py_files:
        rel = p.relative_to(ROOT)
        try:
            tree = ast.parse(p.read_text(encoding="utf-8"), filename=str(rel))
        except SyntaxError as exc:
            errors.append(f"[syntax] {rel}: {exc}")
            continue

        if rel == Path("scripts/verify_repo.py"):
            continue

        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                func = node.func
                if isinstance(func, ast.Name) and func.id in {"eval", "exec"}:
                    errors.append(f"[security] 危険な関数呼び出し {func.id}() in {rel}:{node.lineno}")
                elif isinstance(func, ast.Attribute):
                    if isinstance(func.value, ast.Name) and func.value.id == "os" and func.attr == "system":
                        errors.append(f"[security] 危険な os.system() in {rel}:{node.lineno}")
                    if isinstance(func.value, ast.Name) and func.value.id == "pickle":
                        errors.append(f"[security] 危険な pickle.{func.attr}() in {rel}:{node.lineno}")
                for kw in node.keywords:
                    if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                        errors.append(f"[security] shell=True の使用 in {rel}:{node.lineno}")

    proc = subprocess.run(
        ["bash", "-n", str(ROOT / "setup.sh")],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        errors.append(f"[syntax] setup.sh: {proc.stderr.strip()}")


def _check_config_and_dead_items(py_files: list[Path], errors: list[str]) -> None:
    """未使用 DEFAULT_CONFIG キー・未使用 parsed キー・過剰再エクスポートを検証する。"""
    import mail_phishing_filter as mpf
    import phishing_analyzer as pa
    from mail_phishing_filter.config import DEFAULT_CONFIG

    prod_py = [
        p
        for p in py_files
        if p.name != "test_phishing_analyzer.py" and p.parent.name != "scripts"
    ]
    prod_texts = {str(p.relative_to(ROOT)): p.read_text(encoding="utf-8") for p in prod_py}
    prod_texts["setup.sh"] = (ROOT / "setup.sh").read_text(encoding="utf-8")

    # 1) 未使用 DEFAULT_CONFIG キーゼロ
    for key in DEFAULT_CONFIG:
        hits = [
            f
            for f, txt in prod_texts.items()
            if f != "mail_phishing_filter/config.py" and key in txt
        ]
        if not hits:
            errors.append(f"[dead-config] DEFAULT_CONFIG['{key}'] が本番コードから未参照です")

    # 2) parse_raw_email() の未使用戻り値キーゼロ
    sample = b"From: Sender <a@b.example>\nTo: u@d.example\nSubject: Hello\n\nBody text\n"
    parsed = pa.parse_raw_email(sample, dict(DEFAULT_CONFIG))
    all_py_texts = {
        str(p.relative_to(ROOT)): p.read_text(encoding="utf-8")
        for p in py_files
        if p.parent.name != "scripts"
    }
    for key in parsed:
        hits = [
            f
            for f, txt in all_py_texts.items()
            if f != "mail_phishing_filter/email_parser.py"
            and (
                f'["{key}"]' in txt
                or f'("{key}"' in txt
                or f"['{key}']" in txt
                or f"('{key}'" in txt
            )
        ]
        if not hits:
            errors.append(f"[dead-key] parse_raw_email() の戻り値キー '{key}' が未参照です")

    # 3) __init__.py と phishing_analyzer.py の過剰再エクスポート防止
    init_all = set(mpf.__all__)
    cli_all = set(pa.__all__) - {"main"}
    if init_all != cli_all:
        errors.append(
            f"[exports] __init__.__all__ と phishing_analyzer.__all__ が不一致です: "
            f"diff={sorted(init_all ^ cli_all)}"
        )
    for sym in sorted(init_all):
        if sym in _COMPAT_EXPORTS:
            continue
        used = any(
            sym in txt
            for f, txt in all_py_texts.items()
            if f not in {"mail_phishing_filter/__init__.py", "phishing_analyzer.py"}
        )
        if not used:
            errors.append(f"[dead-export] 再エクスポート '{sym}' が外部から未参照です")
        # 定義元ファイル以外（別モジュールまたはテスト）から参照されているかも確認
        external_hits = [
            f
            for f, txt in all_py_texts.items()
            if f not in {"mail_phishing_filter/__init__.py", "phishing_analyzer.py"}
            and sym in txt
        ]
        if len(external_hits) <= 1:
            errors.append(
                f"[over-export] 再エクスポート '{sym}' は定義元({external_hits})以外から参照されていません"
            )


def _check_docs_links_and_counts(errors: list[str]) -> int:
    """ドキュメント整合・旧用語残存・相対リンク・Mermaid・テスト実数一致を検証する。"""
    md_files = sorted(
        p
        for p in ROOT.rglob("*.md")
        if not any(part in {".git", ".venv"} for part in p.parts)
    )
    for md in md_files:
        rel = md.relative_to(ROOT)
        txt = md.read_text(encoding="utf-8")
        for m in _RE_MD_LINK.finditer(txt):
            href = m.group(1).strip()
            if href.startswith(("http://", "https://", "#", "mailto:")):
                continue
            target = (md.parent / href.split("#")[0]).resolve()
            if not target.exists():
                errors.append(f"[broken-link] {rel}: {href}")
        for mb in _RE_MERMAID_BLOCK.finditer(txt):
            if _RE_MERMAID_HTML.search(mb.group(1)):
                errors.append(f"[mermaid] HTMLタグが混入しています in {rel}")

    for doc_rel in ("README.md", "mail_phishing_filter/README.md"):
        doc_txt = (ROOT / doc_rel).read_text(encoding="utf-8")
        for term in _FORBIDDEN_DOC_TERMS:
            if term in doc_txt:
                errors.append(f"[legacy-doc] 旧用語/削除済みシンボル '{term}' が残存しています in {doc_rel}")

    # mail_rule.applescript に未定義の英語隔離フォルダ名が復活していないこと
    rule_txt = (ROOT / "mail_rule.applescript").read_text(encoding="utf-8")
    if '"Quarantine"' in rule_txt:
        errors.append('[redundant-rule] mail_rule.applescript に未使用フォルダ名 "Quarantine" が含まれています')

    # CHANGELOG 最新リリース記載のテスト件数と実テスト関数数の一致
    test_txt = (ROOT / "test_phishing_analyzer.py").read_text(encoding="utf-8")
    actual_tests = len(_RE_DEF_TEST.findall(test_txt))
    cl_txt = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    sections = re.split(r"^## \[", cl_txt, flags=re.MULTILINE)
    latest_section = sections[1] if len(sections) > 1 else cl_txt
    if f"計{actual_tests}件" not in latest_section:
        errors.append(
            f"[test-count] CHANGELOG.md 最新版に実テスト数 '計{actual_tests}件' の記載がありません"
        )
    return actual_tests


def _check_secrets_and_personal_paths(repo_files: list[Path], errors: list[str]) -> None:
    """個人絶対パスおよび実APIキーの混入を検証する。"""
    for p in repo_files:
        rel = p.relative_to(ROOT)
        content = p.read_text(encoding="utf-8", errors="ignore")
        if _RE_PERSONAL_PATH.search(content):
            errors.append(f"[privacy] 個人絶対パス (/Users/<name>) が含まれています in {rel}")
        if rel != Path("test_phishing_analyzer.py") and _RE_API_KEY.search(content):
            errors.append(f"[secret] APIキー形式の文字列が含まれています in {rel}")


def _run_unit_tests(errors: list[str]) -> None:
    proc = subprocess.run(
        [sys.executable, "-m", "unittest", "test_phishing_analyzer.py"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        out = (proc.stdout + "\n" + proc.stderr).strip()
        errors.append(f"[unittest] ユニットテスト失敗:\n{out}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="mail-phishing-filter 自動整合性・品質チェック")
    parser.add_argument("--skip-tests", action="store_true", help="ユニットテスト実行を省略し静的チェックのみ実行")
    args = parser.parse_args(argv)

    repo_files = _iter_repo_files()
    py_files = [p for p in repo_files if p.suffix == ".py"]
    errors: list[str] = []

    _check_syntax_and_dangerous_calls(py_files, errors)
    _check_config_and_dead_items(py_files, errors)
    test_count = _check_docs_links_and_counts(errors)
    _check_secrets_and_personal_paths(repo_files, errors)
    if not args.skip_tests:
        _run_unit_tests(errors)

    if errors:
        print(f"VERIFICATION FAILED ({len(errors)} issue(s)):")
        for err in errors:
            print(f"  - {err}")
        return 1

    mode = "static only" if args.skip_tests else f"{test_count} unit tests passed"
    print(f"ALL CHECKS PASSED ({len(repo_files)} files checked, {mode})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
