---
trigger: always_on
description: "Always-on security guardrails against injection, XSS, SSRF, hardcoded secrets, unsafe deserialization, weak crypto, and TLS misconfigurations."
---

# Security Guardrails

When writing or editing code, scripts, workflows, or configs, avoid introducing the following vulnerabilities:

- **Command injection**: Do not build shell strings from untrusted input. Avoid `child_process.exec`/`execSync` (and `execFile` with `shell: true`), Python `os.system` / `subprocess.*(..., shell=True)`, and Go `exec.Command("sh"/"bash", ...)`. Pass argument arrays directly without a shell.
- **Code injection**: Avoid `eval()` and `new Function()` with dynamic strings. Use `JSON.parse()`, `ast.literal_eval()`, or safe parsers/lookups.
- **SQL / query injection**: Always use parameterized queries or prepared statements; never interpolate untrusted values into SQL, NoSQL, or LDAP queries.
- **GitHub Actions injection**: Never interpolate untrusted inputs (e.g., `github.event.issue.title`, `github.event.pull_request.title`/`body`, `github.event.comment.body`, `github.head_ref`, `github.event.client_payload.*`, commit messages/authors) directly inside `run:` scripts or unvalidated `actions/checkout` `ref:` values. Pass them through `env:` and reference `"$VAR"` in shell.
- **XSS & client safety**: Avoid `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, and `dangerouslySetInnerHTML` with untrusted content (use `textContent`, safe DOM APIs, or `DOMPurify.sanitize()`). Include `integrity="sha384-..."` and `crossorigin="anonymous"` on external `<script src>` tags.
- **Unsafe deserialization & XML**: Do not deserialize untrusted data with `pickle`/`cPickle`/`cloudpickle`/`dill`/`marshal`/`shelve`/`joblib.load`/`pandas.read_pickle`, `numpy.load(..., allow_pickle=True)`, or `torch.load` without `weights_only=True`. Use `yaml.safe_load()` (never `yaml.load`/`unsafe_load` without `SafeLoader`). Use `defusedxml` instead of Python stdlib XML parsers (`ElementTree`, `minidom`, `xml.sax`).
- **SSRF & path traversal**: Validate user-supplied URLs against an allowlist and block loopback/link-local/private IP ranges. Normalize user-supplied file paths and enforce containment within the intended base directory.
- **Hardcoded secrets**: Never hardcode live API keys, tokens, passwords, or private keys in source code, scripts, configs, or commits. Read them from environment variables or a secret manager. When reporting a leaked secret, cite only file, line, and type — never echo the secret value.
- **Cryptography & randomness**: Avoid `crypto.createCipher`/`createDecipher`, ECB mode (`AES.MODE_ECB`, `aes-*-ecb`), fixed/reused nonces, raw hashes as MACs, weak password hashes, and weak/legacy key sizes. Use authenticated encryption (e.g., AES-256-GCM), modern password KDFs (Argon2/scrypt/bcrypt), constant-time comparison (`timingSafeEqual`, `hmac.compare_digest`, `subtle.ConstantTimeCompare`) for secrets/MACs/tokens, and CSPRNGs (`crypto.randomBytes`, `secrets`, `crypto/rand`, `rand::rngs::OsRng`) instead of `Math.random`, Python `random`, Go `math/rand`, or Rust `fastrand`/`SmallRng`.
- **Auth, JWT & TLS**: Never skip JWT signature verification or fall back to weak/default verification keys. Enforce ownership/authorization checks to prevent IDOR and auth bypass. Never disable TLS or SSH verification (`verify=False`, `rejectUnauthorized: false`, `InsecureSkipVerify: true`, `NODE_TLS_REJECT_UNAUTHORIZED=0`, `ssl._create_unverified_context`, `check_hostname=False`, `curl -k`, disabled SSH host key checks, legacy TLS < 1.2).

If a pattern is genuinely safe or intentionally required, document why in a brief inline comment.
