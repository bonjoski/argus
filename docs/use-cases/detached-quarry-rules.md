# Detached Quarry Rule Packs (`argus rules`)

Update Project Quarry detection rules independently of the `argus` binary release cycle. Rule packs use monotonic calendar versioning (`YYYY.MM.DD.N`), SHA-512 per-file digests, and domain-separated **ML-DSA-87** detached signatures verified offline before activation.

## Why Detached Rule Packs?

- **Zero binary churn:** Threat-advisory YAML updates ship as `rules-YYYY.MM.DD.N` release packs without bumping `VERSION` or rebuilding Homebrew bottles.
- **Zero hot-path network I/O:** Scans read verified local files tracked by `~/.argus/rules/active.version` → `generations/<pack_version>` (or the compiled `//go:embed` baseline) with zero network requests during `argus vet`, `argus add`, or `argus mcp`.
- **Fail-closed fallback:** Any missing key, invalid ML-DSA-87 signature, SHA-512 mismatch, symlink escape, oversized file, or version rollback automatically falls back to the compiled embedded baseline and reports `fallback_reason`.

## Recipes

### 1. Inspect the active rule pack

```bash
argus rules status
argus rules status --json
```

### 2. Verify a rule-pack directory offline

```bash
argus rules verify --key /path/to/trusted_pubkeys.pem
# Or inspect a specific extracted directory:
argus rules verify --dir /path/to/pack-dir --key /path/to/trusted_pubkeys.pem
```

### 3. Update from a signed archive or GitHub release URL

```bash
# Local signed archive
argus rules update \
  --from ./argus-rules-2026.12.28.1.tar.gz \
  --key /path/to/trusted_pubkeys.pem

# Allowlisted HTTPS GitHub release asset
argus rules update \
  --from https://github.com/bonjoski/argus/releases/download/rules-2026.12.28.1/argus-rules-2026.12.28.1.tar.gz \
  --key /path/to/trusted_pubkeys.pem
```

### 4. Build and sign a rule-pack archive

```bash
argus rules pack \
  --dir rules/quarry \
  --pack-version 2026.12.28.1 \
  --out dist/argus-rules-2026.12.28.1.tar.gz \
  --sign-key /path/to/mldsa87_priv.pem
```

## Security Guarantees

| Control | Bound / Invariant |
| :--- | :--- |
| Signature binding | Domain-separated `"argus-rulepack-v1\x00"` + `ML-DSA-87` (`4627`-byte signature, strict parameter check) |
| Integrity | Lowercase 128-hex `SHA-512` digest + exact byte size verified before YAML parsing (zero TOCTOU) |
| Path confinement | `os.OpenRoot`, symlink/non-regular rejection, strict allowlist `^[a-z0-9][a-z0-9_-]{0,127}\.yaml$` |
| Size / count caps | `<= 2 MiB` total YAML, `<= 64 KiB` per file, `<= 512` rule files, `<= 4 MiB` download |
| Rollback defense | Monotonic numeric `YYYY.MM.DD.N` floor against `max(embedded, active)` unless `--allow-downgrade` |
| Concurrency | Immutable generation directories activated via atomic `active.version` pointer file under `flock` (Unix) / `LockFileEx` (Windows) |
