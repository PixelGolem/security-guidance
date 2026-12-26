import json
import subprocess
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
SCANNER = ROOT / "scripts" / "security_scan.py"
sys.path.insert(0, str(ROOT / "scripts"))
import security_scan as s  # noqa: E402


def _rules(path: str, text: str):
    return [f["rule"] for f in s.scan_text(path, text)]


def _rule_body(path: Path) -> str:
    txt = path.read_text(encoding="utf-8").strip()
    if txt.startswith("---"):
        txt = txt.split("---", 2)[2].strip()
    return txt


class SecurityScanTests(unittest.TestCase):
    def test_pattern_rules_true_positives_and_negatives(self):
        cases = [
            ("child_process_exec", "a.js", "execFile(cmd, args, {\n  shell: true\n})", True),
            ("child_process_exec", "a.js", "execFile(getCmd(), args, { shell: true })", True),
            ("child_process_exec", "a.js", "execFile(cmd, args)\nconst opts = { shell: true }", False),
            ("new_function_injection", "a.js", "const f = new Function(src);", True),
            ("eval_injection", "a.py", "eval(user_expr)", True),  # security-guidance-ignore
            ("eval_injection", "security.mdc", "Avoid eval()", False),  # security-guidance-ignore
            ("react_dangerously_set_html", "a.tsx", "<div dangerouslySetInnerHTML={{ __html: x }} />", True),
            ("document_write_xss", "a.js", "document.write(x)", True),
            ("inner_html_xss", "a.js", "el.innerHTML = x", True),
            ("insert_adjacent_html_xss", "a.js", "el.insertAdjacentHTML('beforeend', x)", True),
            ("script_src_without_sri", "a.html", '<script\n  src="https://cdn.example.com/a.js">\n</script>', True),  # security-guidance-ignore
            ("script_src_without_sri", "a.html", '<script data-integrity="x" src="https://cdn.example.com/a.js"></script>', True),  # security-guidance-ignore
            ("script_src_without_sri", "a.html", '<script src="https://cdn.example.com/a.js" integrity="sha384-abc"></script>', True),  # security-guidance-ignore
            ("script_src_without_sri", "a.html", '<script src="https://cdn.example.com/a.js" integrity="sha384-abc" crossorigin="anonymous"></script>', False),
            ("os_system_injection", "a.py", "os.system(cmd)", True),  # security-guidance-ignore
            ("python_subprocess_shell", "a.py", "subprocess.run(\n  cmd,\n  shell=True\n)", True),  # security-guidance-ignore
            ("python_subprocess_shell", "a.py", "subprocess.run(cmd)\nflag = dict(shell=True)", False),
            ("go_exec_shell_injection", "a.go", 'exec.Command("sh", "-c", cmd)', True),  # security-guidance-ignore
            ("unsafe_deserialization_pickle", "a.py", "pickle.loads(data)", True),  # security-guidance-ignore
            ("unsafe_yaml_load", "a.py", 'yaml.load(data, default="SafeLoader")', True),  # security-guidance-ignore
            ("unsafe_yaml_load", "a.py", "yaml.load(\n  data,\n  Loader=yaml.SafeLoader\n)", False),  # security-guidance-ignore
            ("unsafe_torch_load", "a.py", 'torch.load(p, map_location="weights_only=True")', True),  # security-guidance-ignore
            ("unsafe_torch_load", "a.py", "torch.load(\n  p,\n  weights_only=True\n)", False),  # security-guidance-ignore
            ("xml_unsafe_parse", "a.py", "ET.fromstring(data)", True),  # security-guidance-ignore
            ("node_create_cipher", "a.js", "crypto.createCipher('aes-256-cbc', k)", True),
            ("aes_ecb_mode", "a.py", "AES.new(k, AES.MODE_ECB)", True),  # security-guidance-ignore
            ("tls_verification_disabled", "a.sh", "curl -k https://example.com", True),  # security-guidance-ignore
            ("tls_verification_disabled", "a.sh", "curl --insecure https://example.com", True),  # security-guidance-ignore
            ("tls_verification_disabled", "a.sh", "curl -kL https://example.com", True),  # security-guidance-ignore
            ("tls_verification_disabled", "a.sh", "curl -sS https://example.com/ok", False),
            ("tls_verification_disabled", "a.sh", "curl --keepalive-time 5 https://example.com", False),
            ("github_actions_untrusted_interpolation", ".github/workflows/ci.yml", 'run: echo "${{ github.head_ref }}"', True),
        ]
        for rule, path, code, expected in cases:
            with self.subTest(rule=rule, code=code):
                self.assertEqual(rule in _rules(path, code), expected)

    def test_secret_rules_and_anthropic_dedup(self):
        # Construct fake tokens dynamically so this file stays clean under self-scan.
        pem = "-----BEGIN RSA " + "PRIVATE KEY-----"
        aws = "AKIA" + "IOSFODNN7EXAMPLE"
        gh = "ghp_" + "a" * 36
        ant = "sk-ant-api03-" + "a" * 24
        oai = "sk-proj-" + "b" * 34
        slack = "xoxb-" + "123456789-" + "c" * 20
        stripe = "sk_live_" + "d" * 24
        gcp = "AIza" + "e" * 35

        self.assertIn("secret_private_key", _rules("k.pem", pem))
        self.assertIn("secret_aws_access_key", _rules(".env", "X=" + "a" * 5000 + " " + aws))
        self.assertIn("secret_aws_access_key", _rules("a.py", f'k = "{aws}"  # nosec'))
        self.assertNotIn("secret_aws_access_key", _rules("a.py", f'k = "{aws}"  # security-guidance-ignore'))
        self.assertIn("secret_github_token", _rules("a.env", gh))
        self.assertEqual(_rules("a.env", ant), ["secret_anthropic_key"])
        self.assertEqual(_rules("a.env", oai), ["secret_openai_key"])
        self.assertIn("secret_slack_token", _rules("a.env", slack))
        self.assertIn("secret_stripe_live_key", _rules("a.env", stripe))
        self.assertIn("secret_google_api_key", _rules("a.env", gcp))

    def test_inline_allow_requires_comment_and_word_boundary(self):
        self.assertIn("os_system_injection", _rules("a.py", "def f(nosec): os.system(x)"))  # security-guidance-ignore
        self.assertIn("os_system_injection", _rules("a.py", "os.system(x)  # nosec_helper"))  # security-guidance-ignore
        self.assertNotIn("os_system_injection", _rules("a.py", "os.system(x)  # nosec"))  # security-guidance-ignore
        self.assertNotIn("eval_injection", _rules("a.js", "eval(x); // security-guidance-ignore"))  # security-guidance-ignore
        self.assertIn("eval_injection", _rules("a.py", "eval(x)  # noqa: SOME_OTHER_RULE"))  # security-guidance-ignore
        self.assertIn("eval_injection", _rules("a.py", "eval(x)  # noqa: Security"))  # security-guidance-ignore
        self.assertNotIn("eval_injection", _rules("a.py", "eval(x)  # noqa: S307"))  # security-guidance-ignore
        self.assertNotIn("python_subprocess_shell", _rules("a.py", "subprocess.run(\n  cmd,\n  shell=True  # nosec\n)"))  # security-guidance-ignore

    def test_cli_errors_and_git_diff_parsing(self):
        p_missing = subprocess.run([sys.executable, str(SCANNER), "no_such_file_xyz.py"], capture_output=True, text=True)
        self.assertEqual(p_missing.returncode, 2)

        fake_diff = "\n".join([
            '+++ "b/my file.py"',
            "@@ -0,0 +1,2 @@",
            "+import os",
            "+os.system(cmd)",  # security-guidance-ignore
            "+++ /dev/null",
            "@@ -1,1 +0,0 @@",
            "+eval(x)",  # security-guidance-ignore
        ])
        with patch.object(s.subprocess, "run", return_value=SimpleNamespace(returncode=0, stdout=fake_diff, stderr="")):
            findings = s.scan_git_diff(staged=True)
        self.assertEqual(len(findings), 1)
        self.assertEqual((findings[0]["file"], findings[0]["line"], findings[0]["rule"]), ("my file.py", 2, "os_system_injection"))

        with patch.object(s.subprocess, "run", return_value=SimpleNamespace(returncode=128, stdout="", stderr="not a git repo")):
            with self.assertRaises(RuntimeError):
                s.scan_git_diff(staged=True)

    def test_hook_contracts_and_malformed_json(self):
        cases = [
            ("--hook-antigravity", "[]", {"decision": "allow"}),
            ("--hook-antigravity", '{"toolCall": {"args": []}}', {"decision": "allow"}),
            ("--hook-antigravity", '{"toolCall": {"args": {"Path": "a.py", "Edits": "oops"}}}', {"decision": "allow"}),
            ("--hook-claude", "[]", {}),
            ("--hook-claude", '{"tool_input": 123}', {}),
            ("--hook-claude", '{"tool_input": {"file_path": "a.py", "edits": "oops"}}', {}),
        ]
        for flag, payload, expected in cases:
            p = subprocess.run([sys.executable, str(SCANNER), flag], input=payload, text=True, capture_output=True)
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertEqual(json.loads(p.stdout), expected)

        p_ag = subprocess.run(
            [sys.executable, str(SCANNER), "--hook-antigravity"],
            input='{"toolCall":{"args":{"Path":"a.py","Content":"os.system(x)"}}}',  # security-guidance-ignore
            text=True,
            capture_output=True,
        )
        self.assertEqual(json.loads(p_ag.stdout)["decision"], "ask")

        p_cl = subprocess.run(
            [sys.executable, str(SCANNER), "--hook-claude"],
            input='{"tool_input":{"file_path":"a.js","content":"el.innerHTML = x"}}',
            text=True,
            capture_output=True,
        )
        self.assertEqual(json.loads(p_cl.stdout)["hookSpecificOutput"]["permissionDecision"], "ask")

    def test_adapters_match_canonical_rules(self):
        base = _rule_body(ROOT / "rules" / "security.md")
        adapters = [
            "adapters/claude-code/CLAUDE.md",
            "adapters/cline/security.md",
            "adapters/codex-gemini/AGENTS.md",
            "adapters/copilot/copilot-instructions.md",
            "adapters/cursor/security.mdc",
            "adapters/windsurf/security.md",
        ]
        for rel in adapters:
            with self.subTest(adapter=rel):
                self.assertEqual(_rule_body(ROOT / rel), base)


if __name__ == "__main__":
    unittest.main()
