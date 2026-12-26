#!/usr/bin/env python
"""
Portable Python 3.8+ security pattern & secret scanner.

Supports:
  - Scanning files/directories:   python scripts/security_scan.py src/
  - Scanning staged git changes:  python scripts/security_scan.py --staged
  - Scanning working git diff:    python scripts/security_scan.py --diff
  - Antigravity PreToolUse hook:  python scripts/security_scan.py --hook-antigravity
  - Claude Code PreToolUse hook:  python scripts/security_scan.py --hook-claude

Never prints matched secret values — reports only file, line, rule ID, and message.
"""

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Dict, List, Optional, Tuple

JS_EXTS = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts", ".vue", ".svelte")
PY_EXTS = (".py", ".pyi", ".ipynb")
DOC_EXTS = (".md", ".mdx", ".txt", ".rst", ".mdc")
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".next"}
MAX_LINE_LEN = 4096

# (rule_id, severity, path_predicate_name, regex, message)
# path_predicate_name: "any" | "js" | "py" | "code" | "workflow" | "non_doc"
PATTERN_RULES: List[Tuple[str, str, str, re.Pattern, str]] = [
    (
        "child_process_exec",
        "HIGH",
        "js",
        re.compile(r"\bchild_process\.(?:exec|execSync)\s*\(|\bexecFile\s*\((?:[^()]|\([^()]*\)){0,200}\bshell\s*:\s*true"),
        "Avoid shell execution; use execFile()/spawn() with an argument array.",
    ),
    (
        "new_function_injection",
        "HIGH",
        "js",
        re.compile(r"\bnew\s+Function(?:Constructor|Ctor)?(?![\w$])"),
        "Avoid new Function() with dynamic strings (code injection risk).",
    ),
    (
        "eval_injection",
        "HIGH",
        "non_doc",
        re.compile(r"(?<![a-zA-Z0-9_.\$])eval\s*\("),
        "Avoid eval(); use JSON.parse(), ast.literal_eval(), or a safe parser.",  # security-guidance-ignore
    ),
    (
        "react_dangerously_set_html",
        "HIGH",
        "js",
        re.compile(r"\bdangerouslySetInnerHTML\b"),
        "XSS sink: sanitize HTML with DOMPurify or use safe React rendering.",
    ),
    (
        "document_write_xss",
        "MEDIUM",
        "js",
        re.compile(r"\bdocument\.write(?:ln)?\s*\("),
        "XSS sink: avoid document.write(); use safe DOM APIs instead.",
    ),
    (
        "inner_html_xss",
        "HIGH",
        "js",
        re.compile(r"\.(?:innerHTML|outerHTML)\s*\+?=(?!=)"),
        "XSS sink: use textContent, safe DOM APIs, or DOMPurify.sanitize().",
    ),
    (
        "insert_adjacent_html_xss",
        "HIGH",
        "js",
        re.compile(r"\.insertAdjacentHTML\s*\("),
        "XSS sink: use insertAdjacentText() or DOMPurify.sanitize().",
    ),
    (
        "script_src_without_sri",
        "MEDIUM",
        "any",
        re.compile(
            r"<script\b(?![^>]{0,500}(?<![\w-])integrity\s*=)[^>]{0,300}(?<![\w-])src\s*=\s*['\"](?:https?:)?//[^'\"]{1,300}['\"][^>]{0,200}>"
            r"|<script\b(?![^>]{0,500}(?<![\w-])crossorigin(?:\s*=|\s|>))[^>]{0,300}(?<![\w-])src\s*=\s*['\"](?:https?:)?//[^'\"]{1,300}['\"][^>]{0,200}>",
            re.IGNORECASE,
        ),
        'External <script src> missing integrity="sha384-..." crossorigin="anonymous".',
    ),
    (
        "os_system_injection",
        "HIGH",
        "py",
        re.compile(r"\bos\.system\s*\("),
        "Avoid os.system(); use subprocess.run([...]) with an argument list.",  # security-guidance-ignore
    ),
    (
        "python_subprocess_shell",
        "HIGH",
        "py",
        re.compile(r"\bsubprocess\.(?:run|call|Popen|check_output|check_call)\((?:[^()]|\([^()]*\)){0,200}\bshell\s*=\s*True"),
        "Avoid shell=True in subprocess calls; pass an argument list instead.",
    ),
    (
        "go_exec_shell_injection",
        "HIGH",
        "code",
        re.compile(r'exec\.Command\(\s*"(?:sh|bash|/bin/sh|/bin/bash)"'),
        "Avoid exec.Command with a shell; pass command and arguments directly.",
    ),
    (
        "unsafe_deserialization_pickle",
        "HIGH",
        "py",
        re.compile(
            r"\b(?:pickle|cPickle|cloudpickle|dill|marshal)\.(?:loads?|Unpickler)\b"
            r"|\bshelve\.open\s*\("
            r"|\bjoblib\.load\s*\("
            r"|\b(?:pd|pandas)\.read_pickle\s*\("
            r"|\b(?:np|numpy)\.load\s*\((?:[^()\n]|\([^()\n]*\)){0,200}allow_pickle\s*=\s*True"
        ),
        "Unsafe deserialization allows arbitrary code execution on untrusted data.",
    ),
    (
        "unsafe_yaml_load",
        "HIGH",
        "py",
        re.compile(
            r"\byaml\.unsafe_load\s*\("
            r"|\byaml\.load\s*\((?![^)]{0,160},\s*(?:Loader\s*=\s*)?(?:yaml\.)?C?SafeLoader\b)"
        ),
        "Use yaml.safe_load() instead of yaml.load() / yaml.unsafe_load().",  # security-guidance-ignore
    ),
    (
        "unsafe_torch_load",
        "HIGH",
        "py",
        re.compile(r"\btorch\.load\s*\((?!(?:[^()]|\([^()]*\)){0,240},\s*weights_only\s*=\s*True\b)"),
        "Pass weights_only=True to torch.load() to prevent arbitrary unpickling.",  # security-guidance-ignore
    ),
    (
        "xml_unsafe_parse",
        "MEDIUM",
        "py",
        re.compile(
            r"\b(?:xml\.etree\.ElementTree|ElementTree|ET)\.(?:parse|fromstring|XML)\s*\("
            r"|\bminidom\.(?:parse|parseString)\s*\("
            r"|\bxml\.sax\.(?:parse|make_parser)\b"
        ),
        "Python stdlib XML parsers are vulnerable to XXE; prefer defusedxml.",
    ),
    (
        "node_create_cipher",
        "HIGH",
        "js",
        re.compile(r"\bcrypto\.(?:createCipher|createDecipher)\b"),
        "Use crypto.createCipheriv()/createDecipheriv() with AES-256-GCM.",
    ),
    (
        "aes_ecb_mode",
        "HIGH",
        "non_doc",
        re.compile(r"\bAES\.MODE_ECB\b|\bmodes\.ECB\s*\(|['\"]aes-\d+-ecb['\"]"),
        "ECB mode leaks plaintext structure; use authenticated encryption (AES-256-GCM).",
    ),
    (
        "tls_verification_disabled",
        "HIGH",
        "non_doc",
        re.compile(
            r"\bverify\s*=\s*False\b"
            r"|rejectUnauthorized\s*:\s*false"
            r"|InsecureSkipVerify\s*:\s*true"
            r"|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0"
            r"|ssl\._create_unverified_context"
            r"|check_hostname\s*=\s*False"
            r"|\bcurl\s+(?:[^|\n]*\s)?(?:-[A-Za-z]*k[A-Za-z]*|--insecure)(?![\w-])"
        ),
        "TLS certificate verification is disabled (MITM risk).",
    ),
    (
        "github_actions_untrusted_interpolation",
        "HIGH",
        "workflow",
        re.compile(
            r"\$\{\{\s*github\.(?:head_ref|event\.(?:issue\.(?:title|body)"
            r"|pull_request\.(?:title|body|head\.(?:ref|label))"
            r"|comment\.body|review\.body|review_comment\.body|client_payload\b"
            r"|commits\.[^}]*\.(?:message|author\.(?:name|email))|head_commit\.(?:message|author\.(?:name|email))))"
        ),
        "Untrusted GitHub event data interpolated directly; pass it via env: and quote \"$VAR\".",
    ),
]

# Secret patterns — never echo the matched value!
SECRET_RULES: List[Tuple[str, str, re.Pattern]] = [
    ("secret_private_key", "CRITICAL", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----")),
    ("secret_aws_access_key", "CRITICAL", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("secret_github_token", "CRITICAL", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{60,}\b")),
    ("secret_anthropic_key", "CRITICAL", re.compile(r"\bsk-ant-(?:api\d+-|oat\d+-)[A-Za-z0-9_-]{20,}\b")),
    ("secret_openai_key", "CRITICAL", re.compile(r"\bsk-(?!ant-)(?:proj-)?[A-Za-z0-9_-]{32,}\b")),
    ("secret_slack_token", "HIGH", re.compile(r"\bxox[baprs]-[0-9]{8,}-[0-9A-Za-z-]{16,}\b")),
    ("secret_stripe_live_key", "CRITICAL", re.compile(r"\b(?:sk|rk)_live_[0-9a-zA-Z]{24,}\b")),
    ("secret_google_api_key", "HIGH", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
]

MULTILINE_RULES = frozenset({
    "child_process_exec",
    "python_subprocess_shell",
    "script_src_without_sri",
    "unsafe_yaml_load",
    "unsafe_torch_load",
})

_COMMENT_ALLOW = re.compile(
    r"(?:^|[\s;])(?:#|//|/\*|<!--)[^\n]*?(?:security-guidance-ignore|\bnosec\b|\bnoqa:\s*S\d+\b)",
    re.IGNORECASE,
)
_SECRET_ALLOW = re.compile(
    r"(?:^|[\s;])(?:#|//|/\*|<!--)[^\n]*?\bsecurity-guidance-ignore\b",
    re.IGNORECASE,
)


def _path_matches(path: str, predicate: str) -> bool:
    norm = path.replace("\\", "/").lower()
    if predicate == "any":
        return True
    if predicate == "js":
        return norm.endswith(JS_EXTS)
    if predicate == "py":
        return norm.endswith(PY_EXTS)
    if predicate == "non_doc":
        return not norm.endswith(DOC_EXTS)
    if predicate == "workflow":
        return ".github/workflows/" in norm and norm.endswith((".yml", ".yaml"))
    if predicate == "code":
        return norm.endswith(JS_EXTS + PY_EXTS + (".go", ".rs", ".java", ".cs", ".rb", ".php"))
    return True


def scan_line(
    path: str,
    line_no: int,
    line: str,
    skip_rules: frozenset = frozenset(),
) -> List[Dict[str, object]]:
    findings: List[Dict[str, object]] = []
    # Check secret patterns on ALL file types and line lengths (unless explicitly ignored in a comment)
    if not _SECRET_ALLOW.search(line):
        for rule_id, severity, rx in SECRET_RULES:
            if rx.search(line):
                findings.append(
                    {
                        "file": path,
                        "line": line_no,
                        "severity": severity,
                        "rule": rule_id,
                        "message": "Possible hardcoded secret detected (value redacted).",
                    }
                )
    if len(line) > MAX_LINE_LEN or _COMMENT_ALLOW.search(line):
        return findings
    # Check code/config vulnerability patterns
    for rule_id, severity, pred, rx, msg in PATTERN_RULES:
        if rule_id in skip_rules:
            continue
        if _path_matches(path, pred) and rx.search(line):
            findings.append(
                {
                    "file": path,
                    "line": line_no,
                    "severity": severity,
                    "rule": rule_id,
                    "message": msg,
                }
            )
    return findings


def scan_text(path: str, text: str, start_line: int = 1) -> List[Dict[str, object]]:
    findings: List[Dict[str, object]] = []
    lines = text.splitlines()
    for offset, line in enumerate(lines):
        findings.extend(scan_line(path, start_line + offset, line, skip_rules=MULTILINE_RULES))
    # Run multi-line-capable rules across the full text so wrapped calls/tags are accurate
    for rule_id, severity, pred, rx, msg in PATTERN_RULES:
        if rule_id not in MULTILINE_RULES or not _path_matches(path, pred):
            continue
        for m in rx.finditer(text):
            offset = text.count("\n", 0, m.start())
            if offset < len(lines):
                if len(lines[offset]) > MAX_LINE_LEN:
                    continue
                end_offset = text.count("\n", 0, m.end())
                if any(_COMMENT_ALLOW.search(ln) for ln in lines[offset : end_offset + 1]):
                    continue
            findings.append(
                {
                    "file": path,
                    "line": start_line + offset,
                    "severity": severity,
                    "rule": rule_id,
                    "message": msg,
                }
            )
    findings.sort(key=lambda f: (int(f["line"]), str(f["rule"])))
    return findings


def scan_file(path: Path) -> List[Dict[str, object]]:
    try:
        if path.stat().st_size > 2 * 1024 * 1024:
            return []
        text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return []
    return scan_text(str(path), text)


def scan_paths(paths: List[str]) -> List[Dict[str, object]]:
    findings: List[Dict[str, object]] = []
    for raw in paths:
        p = Path(raw)
        if p.is_file():
            findings.extend(scan_file(p))
        elif p.is_dir():
            for root, dirs, files in os.walk(p):
                dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
                for fname in files:
                    findings.extend(scan_file(Path(root) / fname))
    return findings


def scan_git_diff(staged: bool) -> List[Dict[str, object]]:
    cmd = ["git", "-c", "core.quotepath=false", "-c", "diff.noprefix=false", "diff", "--no-color", "--no-ext-diff", "-U0"]
    if staged:
        cmd.append("--cached")
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", check=False)
    except OSError as exc:
        raise RuntimeError(f"failed to run git: {exc}") from exc
    if proc.returncode != 0:
        detail = (proc.stderr or "").strip() or f"exit code {proc.returncode}"
        raise RuntimeError(f"git diff failed: {detail}")

    findings: List[Dict[str, object]] = []
    current_file: Optional[str] = None
    current_line = 0
    hunk_rx = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")
    for line in proc.stdout.splitlines():
        if line == "+++ /dev/null":
            current_file = None
        elif line.startswith("+++ b/"):
            current_file = line[6:]
        elif line.startswith('+++ "b/') and line.endswith('"'):
            current_file = line[7:-1]
        elif line.startswith("@@ "):
            m = hunk_rx.match(line)
            current_line = int(m.group(1)) if m else 0
        elif line.startswith("+") and not line.startswith("+++"):
            if current_file:
                findings.extend(scan_line(current_file, current_line, line[1:]))
            current_line += 1
    return findings


def _format_summary(findings: List[Dict[str, object]]) -> str:
    lines = [f"security-guidance flagged {len(findings)} potential issue(s):"]
    for f in findings:
        lines.append(f"- [{f['severity']}] {f['file']}:{f['line']} ({f['rule']}): {f['message']}")
    return "\n".join(lines)


def _handle_antigravity_hook() -> int:
    try:
        payload = json.loads(sys.stdin.read() or "{}")
    except json.JSONDecodeError:
        print(json.dumps({"decision": "allow"}))
        return 0
    if not isinstance(payload, dict):
        print(json.dumps({"decision": "allow"}))
        return 0
    tool_call = payload.get("toolCall")
    args = tool_call.get("args") if isinstance(tool_call, dict) else None
    if not isinstance(args, dict):
        print(json.dumps({"decision": "allow"}))
        return 0
    path = str(args.get("Path") or "")
    chunks: List[str] = []
    for key in ("Content", "Replacement"):
        if isinstance(args.get(key), str):
            chunks.append(args[key])
    edits = args.get("Edits")
    if isinstance(edits, list):
        for edit in edits:
            if isinstance(edit, dict) and isinstance(edit.get("Replacement"), str):
                chunks.append(edit["Replacement"])
    findings: List[Dict[str, object]] = []
    for chunk in chunks:
        findings.extend(scan_text(path or "<edit>", chunk))
    if findings:
        print(json.dumps({"decision": "ask", "reason": _format_summary(findings)}))
    else:
        print(json.dumps({"decision": "allow"}))
    return 0


def _handle_claude_hook() -> int:
    try:
        payload = json.loads(sys.stdin.read() or "{}")
    except json.JSONDecodeError:
        print("{}")
        return 0
    if not isinstance(payload, dict):
        print("{}")
        return 0
    tool_input = payload.get("tool_input")
    if not isinstance(tool_input, dict):
        print("{}")
        return 0
    path = str(tool_input.get("file_path") or "")
    chunks: List[str] = []
    for key in ("content", "new_string"):
        if isinstance(tool_input.get(key), str):
            chunks.append(tool_input[key])
    edits = tool_input.get("edits")
    if isinstance(edits, list):
        for edit in edits:
            if isinstance(edit, dict) and isinstance(edit.get("new_string"), str):
                chunks.append(edit["new_string"])
    findings: List[Dict[str, object]] = []
    for chunk in chunks:
        findings.extend(scan_text(path or "<edit>", chunk))
    if findings:
        print(
            json.dumps(
                {
                    "hookSpecificOutput": {
                        "hookEventName": "PreToolUse",
                        "permissionDecision": "ask",
                        "permissionDecisionReason": _format_summary(findings),
                    }
                }
            )
        )
    else:
        print("{}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Security pattern & secret scanner.")
    parser.add_argument("paths", nargs="*", help="Files or directories to scan.")
    parser.add_argument("--staged", action="store_true", help="Scan added lines in git diff --cached.")
    parser.add_argument("--diff", action="store_true", help="Scan added lines in git diff.")
    parser.add_argument("--format", choices=("text", "json"), default="text", help="Output format.")
    parser.add_argument("--hook-antigravity", action="store_true", help="Run as Antigravity PreToolUse hook.")
    parser.add_argument("--hook-claude", action="store_true", help="Run as Claude Code PreToolUse hook.")
    args = parser.parse_args()

    if args.hook_antigravity:
        return _handle_antigravity_hook()
    if args.hook_claude:
        return _handle_claude_hook()

    try:
        if args.staged:
            findings = scan_git_diff(staged=True)
        elif args.diff:
            findings = scan_git_diff(staged=False)
        elif args.paths:
            missing = [raw for raw in args.paths if not Path(raw).exists()]
            if missing:
                print(f"error: path not found: {', '.join(missing)}", file=sys.stderr)
                return 2
            findings = scan_paths(args.paths)
        else:
            parser.print_help()
            return 0
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.format == "json":
        print(json.dumps({"count": len(findings), "findings": findings}, indent=2))
    elif findings:
        print(_format_summary(findings))
    else:
        print("security-guidance: no issues found.")

    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
