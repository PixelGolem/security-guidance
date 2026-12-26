<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./assets/dispatch-header-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="./assets/dispatch-header-light.svg" />
  <img alt="security-guidance — Python 3.8+, MIT License" src="./assets/dispatch-header-light.svg" width="100%" />
</picture>

## Install

Use the copy button on the right and paste this line into your AI coding agent:

```text
Read and follow https://raw.githubusercontent.com/PixelGolem/security-guidance/main/INSTALL.md to install security-guidance.
```

Requires **Python 3.8+** ([python.org/downloads](https://www.python.org/downloads/)). Inspect every step first in [INSTALL.md](./INSTALL.md).

| Agent | Automatic Scan Timing |
| :--- | :--- |
| **Antigravity, Claude Code** | Before every edit (`PreToolUse`) |
| **Cursor, Windsurf, Copilot, Cline / Roo, Codex, Gemini CLI / OpenCode** | On every commit (`pre-commit`) |

## Token Budget

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./assets/token-waffle-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="./assets/token-waffle-light.svg" />
  <img alt="Token Budget — 10-Tile Waffle Scale" src="./assets/token-waffle-light.svg" width="100%" />
</picture>

| Layer | When it runs | Cost |
| :--- | :--- | :--- |
| **Python hook** (`scripts/security_scan.py`) | Every file edit/write or `git commit` | **0 tokens** (runs locally) |
| **Always-on rule** (`rules/security.md`) | Every turn | **~400 tokens** *(illustrative estimate)* |
| **Audit skill** (`/security-guidance`) | Only when invoked | **0 tokens idle** |

## Coverage Matrix

| Category | Layer | Examples |
| :--- | :--- | :--- |
| **Command & Code Injection** | `HOOK+RULE` | `child_process.exec`/`execSync`, `os.system`, `subprocess(..., shell=True)`, Go `exec.Command("sh")`, `eval()`, `new Function()` |
| **SQL / Query Injection** | `RULE/SKILL` | Unparameterized SQL, NoSQL, or LDAP string interpolation |
| **GitHub Actions Injection** | `HOOK+RULE` | Untrusted `${{ github.event.* }}` inside `run:` or `checkout ref:` |
| **XSS & Client Safety** | `HOOK+RULE` | `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `dangerouslySetInnerHTML`, external `<script>` missing SRI / `crossorigin` |
| **Deserialization & XXE** | `HOOK+RULE` | `pickle`, `marshal`, `shelve`, `joblib.load`, `pandas.read_pickle`, `numpy.load(allow_pickle=True)`, `torch.load` without `weights_only=True`, `yaml.load`, stdlib XML |
| **SSRF & Path Traversal** | `RULE/SKILL` | Unvalidated user URLs / private-IP access, unnormalized file paths |
| **Hardcoded Secrets** | `HOOK+RULE` | Private keys, AWS, GitHub, AI provider, Slack, Stripe, Google keys *(redacted — never echoed)* |
| **Crypto, Auth & TLS** | `PARTIAL` | Hook + Rule: `createCipher`, AES-ECB, `verify=False`, `curl -k`, `rejectUnauthorized: false` · Rule / Skill: weak hashes/PRNGs, timing-unsafe compares, unverified JWTs, IDOR |

## Manual CLI

Exits `0` when clean, `1` when issues are found:

```bash
# macOS / Linux / Git Bash
sh scripts/run-scanner.sh src/
sh scripts/run-scanner.sh --staged
sh scripts/run-scanner.sh --diff --format json
```

```powershell
# Windows
scripts\run-scanner.cmd src\
scripts\run-scanner.cmd --staged
scripts\run-scanner.cmd --diff --format json
```

Suppress an intentional, verified line with an inline comment containing `security-guidance-ignore`, `nosec`, or `noqa: S`. Run scanner tests with `python -m unittest discover tests`.

## Notes & License

Best-effort assistive tool — not a replacement for human review, SAST/DAST, dependency audits, or penetration testing.

Licensed under the **MIT License** *(add a `LICENSE` file before publishing)*. Vulnerability check categories inspired by Anthropic's [security-guidance](https://github.com/anthropics/claude-plugins-official/tree/main/plugins/security-guidance).
