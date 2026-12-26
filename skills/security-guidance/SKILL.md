---
name: security-guidance
description: "Security review skill for auditing code changes, diffs, and repositories for injection, XSS, SSRF, hardcoded secrets, unsafe deserialization, weak cryptography, auth bypass, and 25+ other vulnerability classes."
---

# Security Guidance

Perform a thorough security audit of the target code, diff, or pull request. Trace untrusted data from entry points (HTTP handlers, CLI args, env vars, workflow triggers, files) to sensitive sinks and verify mitigations.

## Workflow

1. **Determine scope**: Identify the files or git diff to review (`git diff`, `git diff --cached`, or specific paths named by the user). Skip lock files, vendored code, generated output, and docs unless explicitly requested. If the scanner is available, run `sh scripts/run-scanner.sh --diff` (macOS/Linux/Git Bash) or `scripts\run-scanner.cmd --diff` (Windows) — or `--staged` / `<paths>` — first for fast deterministic pattern and secret checks.
2. **Trace data flow**: For larger or multi-file changes, launch parallel read-only subagents (`invoke_subagent`, `TypeName: "research"`) to trace tainted inputs across files (controllers → services → database/shell/HTTP/DOM sinks) to catch IDOR, auth bypass, and cross-file SSRF.
3. **Check vulnerability classes**:
   - **Command & Code Injection**: `child_process.exec`/`execSync`/`execFile` with shell, `os.system`, `subprocess.*(..., shell=True)`, Go `exec.Command("sh"/"bash", ...)`, `eval()`, `new Function()`, SQL/NoSQL/LDAP string interpolation, and untrusted `${{ github.event.* }}` inside GitHub Actions `run:` or `checkout ref:` steps.
   - **XSS & Client-Side Injection**: `innerHTML`/`outerHTML`, `insertAdjacentHTML`, `document.write`, `dangerouslySetInnerHTML`, external `<script src>` missing SRI (`integrity` + `crossorigin`).
   - **Unsafe Deserialization & XXE**: `pickle`/`cPickle`/`cloudpickle`/`dill`/`marshal`/`shelve`, `joblib.load`, `pandas.read_pickle`, `numpy.load(..., allow_pickle=True)`, `torch.load` without `weights_only=True`, `yaml.load`/`unsafe_load` without `SafeLoader`, stdlib Python XML (`xml.etree.ElementTree`, `minidom`, `xml.sax`) instead of `defusedxml`.
   - **SSRF & Path Traversal**: User-controlled URLs passed to HTTP clients without scheme/host allowlist and private-IP blocking; user-controlled file paths without normalization and base-directory containment checks.
   - **Secrets & Credentials**: Hardcoded API keys, tokens, passwords, private keys without passphrases, or secrets leaked in logs/commits/URLs. **Never print secret values** — report only the file path, line number, and secret type.
   - **Cryptography & TLS**: `crypto.createCipher`/`createDecipher`, AES-ECB mode, fixed/reused nonces, weak password hashes (MD5/SHA-1/SHA-256 without KDF), raw hash used as MAC, weak key sizes, quantum-weak/outdated algorithms where modern/PQC-ready choices are required, timing-unsafe comparisons on MACs/tokens/passwords, non-CSPRNG (`Math.random`, Python `random`, Go `math/rand`, Rust `fastrand`/`SmallRng`) for secrets/tokens/nonces, unverified JWTs, fallback verification keys, and disabled TLS verification (`verify=False`, `rejectUnauthorized: false`, `InsecureSkipVerify: true`, `NODE_TLS_REJECT_UNAUTHORIZED=0`, `curl -k`, disabled SSH host key checking, old TLS versions).
   - **Access Control & Business Logic**: Missing authentication/authorization checks, IDOR (missing ownership/tenant checks), mass assignment, CSRF gaps, open redirects.
4. **Filter false positives**: Exclude pre-existing unrelated issues, code with explicit safety comments/mitigations, and test fixtures with clearly fake values. Verify every reported finding with concrete file/line evidence.
5. **Report findings**: Group by severity (`Critical`, `High`, `Medium`, `Low`). For each finding, provide:
   - File and line range
   - Vulnerability class and exact exploit path
   - Minimal, concrete remediation snippet
   If no issues are found, state clearly what was checked and any areas not inspected.
