package quarry

import (
	"crypto/mldsa"
	"crypto/subtle"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"bonjoski/argus/rules"
)

func ResolveActiveRulePackDir(stateDir string) (string, string, error) {
	if strings.TrimSpace(stateDir) == "" {
		return "", "", errors.New("stateDir is empty")
	}
	rulesBase := filepath.Join(stateDir, "rules")
	root, err := os.OpenRoot(rulesBase)
	if err != nil {
		return "", "", err
	}
	defer func() { _ = root.Close() }()
	raw, err := readRootRegularFile(root, RulePackActiveVersionFile, 64)
	if err != nil {
		return "", "", err
	}
	ver := strings.TrimSpace(string(raw))
	if _, vErr := parsePackVersionTuple(ver); vErr != nil {
		return "", "", fmt.Errorf("invalid active.version: %w", vErr)
	}
	genDir := filepath.Join(rulesBase, "generations", ver)
	fi, err := os.Lstat(genDir) //nolint:gosec // G703: ver validated by parsePackVersionTuple
	if err != nil {
		return "", "", err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return "", "", fmt.Errorf("generation path %q must be a real non-symlink directory", genDir)
	}
	return ver, genDir, nil
}

func verifyAndLoadRulePackDir(dir string, trustedKeys []*mldsa.PublicKey, minPackVersion, currentArgusVersion string) (*RulePackManifest, []*Rule, []*CompiledRule, string, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, nil, nil, "", fmt.Errorf("open rulepack dir: %w", err)
	}
	defer func() { _ = root.Close() }()

	manifestBytes, err := readRootRegularFile(root, RulePackManifestFile, MaxRulePackManifestSize)
	if err != nil {
		return nil, nil, nil, "", fmt.Errorf("read %s: %w", RulePackManifestFile, err)
	}
	sigBytes, err := readRootRegularFile(root, RulePackSignatureFile, MLDSA87SignatureSize+16)
	if err != nil {
		return nil, nil, nil, "", fmt.Errorf("read %s: %w", RulePackSignatureFile, err)
	}

	// Verify signature strictly BEFORE JSON decoding or reading any YAML rule files.
	if vErr := VerifyRulePackSignature(manifestBytes, sigBytes, trustedKeys); vErr != nil {
		return nil, nil, nil, "", vErr
	}

	manifest, err := parseStrictManifest(manifestBytes)
	if err != nil {
		return nil, nil, nil, "", err
	}
	if err := checkMinArgusCompatibility(manifest.MinArgusVersion, currentArgusVersion); err != nil {
		return nil, nil, nil, "", err
	}

	if strings.TrimSpace(minPackVersion) != "" {
		cmp, err := ComparePackVersion(manifest.PackVersion, minPackVersion)
		if err != nil {
			return nil, nil, nil, "", err
		}
		if cmp < 0 {
			return nil, nil, nil, "", fmt.Errorf("rulepack rollback rejected: %s < minimum floor %s", manifest.PackVersion, minPackVersion)
		}
	}

	var rulesOut []*Rule
	var compiledOut []*CompiledRule
	var totalRead int64
	for _, entry := range manifest.Files {
		data, err := readRootRegularFile(root, entry.Path, MaxRulePackFileBytes)
		if err != nil {
			return nil, nil, nil, "", fmt.Errorf("read rule %q: %w", entry.Path, err)
		}
		if int64(len(data)) != entry.Size {
			return nil, nil, nil, "", fmt.Errorf("rule %q size mismatch: got %d, want %d", entry.Path, len(data), entry.Size)
		}
		totalRead += int64(len(data))
		if totalRead > MaxRulePackTotalBytes {
			return nil, nil, nil, "", fmt.Errorf("rule pack total bytes exceeded %d", MaxRulePackTotalBytes)
		}
		gotHex := sha512Hex(data)
		if subtle.ConstantTimeCompare([]byte(gotHex), []byte(entry.SHA512)) != 1 {
			return nil, nil, nil, "", fmt.Errorf("rule %q SHA-512 digest mismatch", entry.Path)
		}
		// Parse strictly directly from the verified in-memory slice (zero TOCTOU).
		parsed, err := ParseRulesStrict(data)
		if err != nil {
			return nil, nil, nil, "", fmt.Errorf("parse rule %q: %w", entry.Path, err)
		}
		if len(rulesOut)+len(parsed) > MaxRulePackFiles {
			return nil, nil, nil, "", fmt.Errorf("rule pack total rule count exceeds %d", MaxRulePackFiles)
		}
		for _, r := range parsed {
			cr, err := CompileRule(r)
			if err != nil {
				return nil, nil, nil, "", fmt.Errorf("compile rule %q (%s): %w", r.Name, entry.Path, err)
			}
			compiledOut = append(compiledOut, cr)
		}
		rulesOut = append(rulesOut, parsed...)
	}

	return manifest, rulesOut, compiledOut, sha512Hex(manifestBytes), nil
}

// VerifyRulePackDir validates signature, manifest schema, allowlisted filenames,
// os.OpenRoot regular-file bounds, SHA-512 digests, strict YAML decoding, rule count cap,
// min_argus_version compatibility, and monotonic version floor.
func VerifyRulePackDir(dir string, trustedKeys []*mldsa.PublicKey, minPackVersion string) (*RulePackManifest, error) {
	manifest, _, _, _, err := verifyAndLoadRulePackDir(dir, trustedKeys, minPackVersion, getCurrentArgusVersion())
	return manifest, err
}

// LoadVerifiedRules returns the active verified detached rule pack from
// <stateDir>/rules/active.version -> generations/<pack_version> if valid and monotonic
// (>= embeddedVersion); otherwise it fails closed to embeddedFS with FallbackReason set.
func LoadVerifiedRules(stateDir string, embeddedFS fs.FS, embeddedVersion string, trustedKeys []*mldsa.PublicKey) ([]*Rule, *RulePackStatus, error) {
	if strings.TrimSpace(embeddedVersion) == "" {
		embeddedVersion = EmbeddedPackVersion()
	}
	status := &RulePackStatus{
		Source:          RulePackSourceEmbedded,
		PackVersion:     embeddedVersion,
		EmbeddedVersion: embeddedVersion,
		ManifestSHA512:  sha512Hex(rules.EmbeddedRulePackManifest),
	}

	if strings.TrimSpace(stateDir) != "" {
		activeVer, activeDir, err := ResolveActiveRulePackDir(stateDir)
		if err == nil {
			status.ActiveDir = activeDir
			if len(trustedKeys) == 0 {
				status.FallbackReason = "no trusted ML-DSA-87 public keys configured"
			} else if m, parsed, _, mHex, vErr := verifyAndLoadRulePackDir(activeDir, trustedKeys, embeddedVersion, getCurrentArgusVersion()); vErr == nil {
				if m.PackVersion != activeVer {
					status.FallbackReason = fmt.Sprintf("active.version %s does not match manifest pack_version %s", activeVer, m.PackVersion)
				} else {
					status.Source = RulePackSourceDetached
					status.PackVersion = m.PackVersion
					status.MinArgusVersion = m.MinArgusVersion
					status.FileCount = len(m.Files)
					status.RuleCount = len(parsed)
					status.ManifestSHA512 = mHex
					return parsed, status, nil
				}
			} else {
				status.FallbackReason = vErr.Error()
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			status.FallbackReason = fmt.Sprintf("resolve active rulepack: %v", err)
		}
	}

	fallbackRules, err := loadRulesFromFS(embeddedFS)
	if err != nil {
		return nil, status, err
	}
	if m, mErr := EmbeddedRulePackManifestData(); mErr == nil {
		status.FileCount = len(m.Files)
		status.MinArgusVersion = m.MinArgusVersion
	}
	status.RuleCount = len(fallbackRules)
	return fallbackRules, status, nil
}

// EvaluateActivePackageAdvisoryForEcosystem evaluates the active verified detached
// rule pack (cached in-process per stateDir + active.version + key digest) and fails
// closed to the compiled embedded baseline whenever no detached pack is active or any
// verification check fails.
func EvaluateActivePackageAdvisoryForEcosystem(ecosystem, pkgName, version, rawCmd string) ([]*Alert, error) {
	compiled, err := loadActiveCompiledRules()
	if err != nil {
		return nil, err
	}
	return evaluateCompiledAdvisoryRules(compiled, ecosystem, pkgName, version, rawCmd), nil
}

func loadActiveCompiledRules() ([]*CompiledRule, error) {
	initEmbeddedCompiledRules()
	if embeddedErr != nil {
		return nil, embeddedErr
	}

	stateDir := strings.TrimSpace(os.Getenv("ARGUS_STATE_DIR"))
	if stateDir == "" {
		if home, err := os.UserHomeDir(); err == nil {
			stateDir = filepath.Join(home, ".argus")
		}
	}
	if stateDir == "" {
		return embeddedRules, nil
	}

	activeVer, activeDir, err := ResolveActiveRulePackDir(stateDir)
	if err != nil {
		return embeddedRules, nil
	}

	keyPath := strings.TrimSpace(os.Getenv("ARGUS_RULEPACK_PUBKEY"))
	if keyPath == "" {
		keyPath = filepath.Join(stateDir, "rules", "trusted_pubkeys.pem")
	}
	keyBytes, err := readBoundedRegularFile(keyPath, MaxRulePackKeyBytes)
	if err != nil {
		return embeddedRules, nil
	}
	keyDigest := sha512Hex(keyBytes)
	curVer := getCurrentArgusVersion()
	cacheKey := stateDir + "\x00" + activeVer + "\x00" + keyDigest + "\x00" + curVer

	activeCacheMu.RLock()
	if activeCacheKey == cacheKey && activeCacheRules != nil {
		cached := activeCacheRules
		activeCacheMu.RUnlock()
		return cached, nil
	}
	activeCacheMu.RUnlock()

	trustedKeys, err := ParseMLDSA87PublicKeyPEM(keyBytes)
	if err != nil {
		return embeddedRules, nil
	}
	m, _, compiled, _, err := verifyAndLoadRulePackDir(activeDir, trustedKeys, EmbeddedPackVersion(), curVer)
	if err != nil || m.PackVersion != activeVer {
		return embeddedRules, nil
	}

	activeCacheMu.Lock()
	activeCacheKey = cacheKey
	activeCacheRules = compiled
	activeCacheMu.Unlock()
	return compiled, nil
}

// ResetActiveRulePackCache clears the in-process active detached rule-pack cache.
func ResetActiveRulePackCache() {
	activeCacheMu.Lock()
	activeCacheKey = ""
	activeCacheRules = nil
	activeCacheMu.Unlock()
}

func loadRulesFromFS(src fs.FS) ([]*Rule, error) {
	if src == nil {
		return LoadEmbeddedRules()
	}
	entries, err := fs.ReadDir(src, "quarry")
	if err != nil {
		return nil, fmt.Errorf("read embedded quarry rules: %w", err)
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if strings.HasSuffix(strings.ToLower(e.Name()), ".yaml") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	var out []*Rule
	for _, name := range names {
		data, err := fs.ReadFile(src, "quarry/"+name)
		if err != nil {
			return nil, fmt.Errorf("read embedded rule %s: %w", name, err)
		}
		parsed, err := ParseRules(data)
		if err != nil {
			return nil, fmt.Errorf("parse embedded rule %s: %w", name, err)
		}
		out = append(out, parsed...)
	}
	return out, nil
}

// BuildRulePackTarGz scans dir for allowlisted *.yaml files, builds a deterministic
// rulepack.manifest.json, signs it with ML-DSA-87 if priv != nil, and writes a .tar.gz archive.
