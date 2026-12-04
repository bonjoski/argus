# Workspace Poisoning Defense (`argus vet-workspace` & `argus git-hook`)

> **Use Case:** Inspect cloned or pulled repositories **before** opening them in VS Code, Cursor, or Antigravity to neutralize auto-run workspace tasks, polyglot fake font/image loaders, workspace settings hijacks, and backdated tip-commit tampering.  
> **Primary Commands:** `argus vet-workspace .`, `argus vet-workspace --quarantine .`, `argus git-hook install`  
> **Reference:** `RFC-2026-11-27-67`

---

## 1. Threat Model

Repository-poisoning campaigns (such as `PolinRider` / `Contagious Interview`) compromise repositories and hide loaders that execute the instant a developer opens the folder in an IDE:

1. **Auto-Run Workspace Tasks:** `.vscode/tasks.json` with `"runOptions": { "runOn": "folderOpen" }` (often obfuscated with JSONC comments, UTF-8 BOMs, or `\u0066olderOpen` Unicode escapes).
2. **Workspace Settings & MCP Hijacks:** `.vscode/settings.json` overriding `git.path`, `python.defaultInterpreterPath`, `eslint.runtime`, `terminal.integrated.env.*`, or `task.allowAutomaticTasks: "on"`; `.cursor/hooks.json`; or `.mcp.json` invoking raw shells (`sh -c`, `node -e`, `npx -y`).
3. **Polyglot / Fake Binary Assets:** JavaScript/Python loaders masquerading as `.woff2`/`.woff` fonts or appended after valid WOFF2 length / PNG `IEND` container boundaries.
4. **Tip-Commit Tampering:** Backdated `author` vs `committer` timestamps (>24h skew), dropped GPG signatures (offline `gpgsig` commit header presence inspection via `git cat-file -p`), or forced reflog updates modifying `.vscode/` or binary assets (including merge commits via `diff-tree -m`).

---

## 2. Quick Start

```bash
# 1. Vet a cloned repository before opening it in your editor (<5ms typical)
argus vet-workspace ./untrusted-repo

# 2. Machine-readable JSON output for scripts and IDE launchers
argus vet-workspace --json ./untrusted-repo

# 3. Safely quarantine flagged tasks/loaders into .argus-quarantine/<timestamp>/ (0700)
argus vet-workspace --quarantine ./untrusted-repo

# 4. Install automatic post-checkout and post-merge git hooks
argus git-hook install --dir ./my-repo
```

---

## 3. Defense-in-Depth Pairing

- **Pre-Open Launch Gate (`fabrial`):** `fabrial launch` runs `argus vet-workspace` automatically before spawning VS Code, Cursor, or Antigravity, aborting with exit code `20` on critical findings.
- **Kernel Credential Confinement (`airlock`):** Run untrusted commands with `airlock run --profile dev-agent --strict-home -- <cmd>` to deny read/write access to `~/.git-credentials`, `~/.npmrc`, `~/.pypirc`, `~/.netrc`, and IDE credential stores (`~/.cursor`, `~/.vscode`, `~/.gemini`, `~/.antigravity`, `~/Library/Application Support/{Cursor,Code,Antigravity}`).
- **Tier-2 MicroVM Network Egress (`aegisbox`):** Run untrusted builds inside `aegisbox` where `pkg/netgate` enforces the Web3 RPC DNS deny-list and blocks cleartext HTTP callbacks on TCP port `443`.

---

## 4. Security Invariants

- **Confined Workspace Reads (`os.OpenRoot` + `O_NOFOLLOW`):** Symlinks inside `.vscode/` or binary asset directories fail closed (`POLIN_SYMLINK_ESCAPE`).
- **Linear JSONC Parser:** Zero regex backtracking; malformed JSONC fails closed (`POLIN_VSCODE_PARSE_ERROR`).
- **Hardened Git Forensics:** Invokes `git` with `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null`, and `-c core.fsmonitor=false -c core.pager=cat -c core.hooksPath=/dev/null -c core.sshCommand=false -c core.quotepath=false -c diff.external=false -c log.showSignature=false -c protocol.ext.allow=never -c gpg.program=false -c gpg.openpgp.program=false -c gpg.x509.program=false -c gpg.ssh.program=false` so hostile repo `.git/config` entries can never execute commands.
- **DoS Bounds:** Enforces `MaxAssetScanBytes = 4 MiB`, `MaxFiles = 10,000`, `5s` workspace scan timeout, and `500ms` per-command git forensic timeout with `1 MiB` bounded subprocess output buffers, failing closed if exceeded.
