# Universal Installation Guide — security-guidance

You are an AI coding agent installing **security-guidance** for the user. Follow these steps in order.

## Step 1: Verify Python 3.8+ (Required)

Check if Python 3.8+ is available. If it is **not** installed, **stop immediately** and tell the user to install Python 3.8+ from https://www.python.org/downloads/ (on Windows, check "Add Python to PATH"), then ask them to retry.

- **Windows (PowerShell):**
  ```powershell
  $pyOk = $false
  foreach ($cmd in @("py -3", "python", "python3")) {
      try {
          Invoke-Expression "$cmd -c `"import sys; raise SystemExit(0 if sys.version_info >= (3, 8) else 1)`"" 2>$null
          if ($LASTEXITCODE -eq 0) { $pyOk = $true; Write-Host "PYTHON_OK=$cmd"; break }
      } catch {}
  }
  if (-not $pyOk) { Write-Error "Python 3.8+ is required. Install from https://www.python.org/downloads/ and retry."; exit 1 }
  ```
- **macOS / Linux:**
  ```bash
  check_py() { "$@" -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 8) else 1)" >/dev/null 2>&1; }
  if (command -v python3 >/dev/null 2>&1 && check_py python3) || (command -v python >/dev/null 2>&1 && check_py python) || (command -v py >/dev/null 2>&1 && check_py py -3); then
    echo "PYTHON_OK"
  else
    echo "ERROR: Python 3.8+ is required. Install from https://www.python.org/downloads/ and retry." >&2
    exit 1
  fi
  ```

## Step 2: Clone Into a Temp Folder

- **Windows (PowerShell):**
  ```powershell
  $tmp = Join-Path $env:TEMP ("sg-" + [guid]::NewGuid().ToString("N"))
  git clone --depth 1 https://github.com/PixelGolem/security-guidance.git $tmp
  ```
- **macOS / Linux:**
  ```bash
  tmp="$(mktemp -d)"
  git clone --depth 1 https://github.com/PixelGolem/security-guidance.git "$tmp"
  ```

## Step 3: Auto-Detect Your Agent & Install (Hook Enabled by Default)

Install the files matching the agent you are running inside:

### Google Antigravity (`PreToolUse` hook enabled)
- **Windows:**
  ```powershell
  $dest = Join-Path $HOME ".gemini\config\plugins\security-guidance"
  New-Item -ItemType Directory -Path $dest -Force | Out-Null
  Copy-Item "$tmp\plugin.json", "$tmp\rules", "$tmp\skills", "$tmp\scripts" -Destination $dest -Recurse -Force
  Copy-Item "$tmp\adapters\antigravity\hooks.windows.json" "$dest\hooks.json" -Force
  ```
- **macOS / Linux:**
  ```bash
  dest="$HOME/.gemini/config/plugins/security-guidance"
  mkdir -p "$dest"
  cp -r "$tmp/plugin.json" "$tmp/rules" "$tmp/skills" "$tmp/scripts" "$dest/"
  cp "$tmp/adapters/antigravity/hooks.json" "$dest/hooks.json"
  chmod +x "$dest/scripts/run-scanner.sh" "$dest/scripts/install-git-hook.sh"
  ```

### Claude Code (`PreToolUse` hook enabled)
- **Windows:**
  ```powershell
  New-Item -ItemType Directory -Path "$HOME\.claude\skills", "$HOME\.claude\security-guidance" -Force | Out-Null
  Copy-Item "$tmp\skills\security-guidance" "$HOME\.claude\skills\security-guidance" -Recurse -Force
  Copy-Item "$tmp\scripts\security_scan.py", "$tmp\scripts\run-scanner.cmd", "$tmp\scripts\run-scanner.sh" "$HOME\.claude\security-guidance\" -Force
  Add-Content -Path "CLAUDE.md" -Value (Get-Content "$tmp\adapters\claude-code\CLAUDE.md" -Raw)
  ```
  Then merge `hooks.PreToolUse` from `$tmp\adapters\claude-code\hooks.windows.json` into `~/.claude/settings.json` (preserving existing settings).
- **macOS / Linux:**
  ```bash
  mkdir -p "$HOME/.claude/skills" "$HOME/.claude/security-guidance"
  cp -r "$tmp/skills/security-guidance" "$HOME/.claude/skills/"
  cp "$tmp/scripts/security_scan.py" "$tmp/scripts/run-scanner.sh" "$tmp/scripts/run-scanner.cmd" "$HOME/.claude/security-guidance/"
  chmod +x "$HOME/.claude/security-guidance/run-scanner.sh"
  cat "$tmp/adapters/claude-code/CLAUDE.md" >> CLAUDE.md
  ```
  Then merge `hooks.PreToolUse` from `$tmp/adapters/claude-code/hooks.json` into `~/.claude/settings.json` (preserving existing settings).

### Other Editors (Rules + Automatic Git `pre-commit` Hook)
Copy/append the matching rule file in the project root:

| Agent | Adapter source | Destination |
| :--- | :--- | :--- |
| **Cursor** | `adapters/cursor/security.mdc` | `.cursor/rules/security.mdc` *(copy)* |
| **Windsurf** | `adapters/windsurf/security.md` | `.windsurf/rules/security.md` *(copy)* |
| **GitHub Copilot** | `adapters/copilot/copilot-instructions.md` | `.github/copilot-instructions.md` *(append)* |
| **Cline** | `adapters/cline/security.md` | `.clinerules/security.md` *(copy)* |
| **Roo Code** | `adapters/cline/security.md` | `.roorules` *(append)* |
| **OpenAI Codex CLI** | `adapters/codex-gemini/AGENTS.md` | `AGENTS.md` *(append)* |
| **Gemini CLI / OpenCode** | `adapters/codex-gemini/AGENTS.md` | `GEMINI.md` *(append)* |

Then copy the scanner scripts into `.security-guidance/` and install the git `pre-commit` hook (if `.git` exists):
- **macOS / Linux:**
  ```bash
  mkdir -p .security-guidance
  cp "$tmp/scripts/security_scan.py" "$tmp/scripts/run-scanner.sh" "$tmp/scripts/run-scanner.cmd" .security-guidance/
  chmod +x .security-guidance/run-scanner.sh
  if [ -d .git ]; then
    if [ -e .git/hooks/pre-commit ] && ! grep -q "run-scanner.sh" .git/hooks/pre-commit; then
      echo "WARN: existing .git/hooks/pre-commit found; merge manually to call: sh \".security-guidance/run-scanner.sh\" --staged" >&2
    else
      printf '#!/usr/bin/env sh\nsh ".security-guidance/run-scanner.sh" --staged\n' > .git/hooks/pre-commit
      chmod +x .git/hooks/pre-commit
    fi
  fi
  ```
- **Windows (PowerShell):**
  ```powershell
  New-Item -ItemType Directory -Path ".security-guidance" -Force | Out-Null
  Copy-Item "$tmp\scripts\security_scan.py", "$tmp\scripts\run-scanner.sh", "$tmp\scripts\run-scanner.cmd" ".security-guidance\" -Force
  if (Test-Path ".git") {
      $hookPath = (git rev-parse --git-path hooks/pre-commit).Trim()
      $hookDir = Split-Path -Parent $hookPath
      if ($hookDir) { New-Item -ItemType Directory -Path $hookDir -Force | Out-Null }
      $hookBody = "#!/usr/bin/env sh`nsh `".security-guidance/run-scanner.sh`" --staged`n"
      $targetHook = if ([System.IO.Path]::IsPathRooted($hookPath)) { $hookPath } else { Join-Path (Get-Location).Path $hookPath }
      if ((Test-Path $targetHook) -and -not (Select-String -Path $targetHook -SimpleMatch "run-scanner.sh" -Quiet)) {
          Write-Warning "Existing pre-commit hook at $targetHook found; merge manually to call: sh `".security-guidance/run-scanner.sh`" --staged"
      } else {
          [System.IO.File]::WriteAllText($targetHook, $hookBody, (New-Object System.Text.UTF8Encoding $false))
      }
  }
  ```

## Step 4: Clean Up & Verify

1. Delete the temp clone folder (`Remove-Item $tmp -Recurse -Force` on Windows, `rm -rf "$tmp"` on macOS/Linux).
2. Run a quick smoke test on the installed launcher:
   - Antigravity (Windows): `'{"toolCall":{"name":"write_file","args":{"Path":"app.py","Content":"import os\nos.system(cmd)\n"}}}' | & "$HOME\.gemini\config\plugins\security-guidance\scripts\run-scanner.cmd" --hook-antigravity`
   - Antigravity (macOS/Linux): `printf '%s' '{"toolCall":{"name":"write_file","args":{"Path":"app.py","Content":"import os\nos.system(cmd)\n"}}}' | sh "$HOME/.gemini/config/plugins/security-guidance/scripts/run-scanner.sh" --hook-antigravity`
   - Claude Code: test with `{"tool_input":{"file_path":"app.js","content":"el.innerHTML = x;"}}` and `--hook-claude`.
   - Other editors: run `.security-guidance/run-scanner.sh --help` (or `.security-guidance\run-scanner.cmd --help`).
3. Confirm to the user which agent rules, skill, and automatic Python hook are installed and ready.
