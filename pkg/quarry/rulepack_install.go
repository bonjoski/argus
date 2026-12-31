package quarry

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/mldsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	kitintegrity "github.com/bonjoski/kit/integrity"
	kitsafehttp "github.com/bonjoski/kit/safehttp"
)

func BuildRulePackTarGz(rulesDir, packVersion, minArgusVersion, outTarGz string, priv *mldsa.PrivateKey) (*RulePackManifest, error) {
	if _, err := parsePackVersionTuple(packVersion); err != nil {
		return nil, err
	}
	if !semverSimpleRe.MatchString(strings.TrimSpace(minArgusVersion)) {
		return nil, fmt.Errorf("invalid min_argus_version %q", minArgusVersion)
	}

	yamlNames, manifestEntries, fileContents, err := collectRulePackYAMLFiles(rulesDir)
	if err != nil {
		return nil, err
	}

	manifest := &RulePackManifest{
		SchemaVersion:   RulePackSchemaVersion,
		PackVersion:     packVersion,
		MinArgusVersion: minArgusVersion,
		CreatedAt:       time.Now().UTC().Format(time.RFC3339),
		Files:           manifestEntries,
	}
	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, err
	}
	manifestBytes = append(manifestBytes, '\n')

	var sigBytes []byte
	if priv != nil {
		if sigBytes, err = SignRulePackManifest(manifestBytes, priv); err != nil {
			return nil, err
		}
	}

	if err := writeRulePackTarGz(outTarGz, manifestBytes, sigBytes, yamlNames, fileContents); err != nil {
		return nil, err
	}
	return manifest, nil
}

func collectRulePackYAMLFiles(rulesDir string) ([]string, []RulePackEntry, map[string][]byte, error) {
	root, err := os.OpenRoot(rulesDir)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("open rules dir: %w", err)
	}
	defer func() { _ = root.Close() }()

	entries, err := os.ReadDir(rulesDir)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("read rules dir: %w", err)
	}
	var yamlNames []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".yaml") {
			continue
		}
		if !rulePackFilenameRe.MatchString(e.Name()) {
			return nil, nil, nil, fmt.Errorf("disallowed rule filename %q", e.Name())
		}
		yamlNames = append(yamlNames, e.Name())
	}
	sort.Strings(yamlNames)
	if len(yamlNames) == 0 || len(yamlNames) > MaxRulePackFiles {
		return nil, nil, nil, fmt.Errorf("rule file count %d out of bounds (1..%d)", len(yamlNames), MaxRulePackFiles)
	}

	var manifestEntries []RulePackEntry
	fileContents := make(map[string][]byte, len(yamlNames))
	var totalBytes int64
	totalRules := 0
	for _, name := range yamlNames {
		data, err := readRootRegularFile(root, name, MaxRulePackFileBytes)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("read rule %q: %w", name, err)
		}
		if len(data) == 0 {
			return nil, nil, nil, fmt.Errorf("empty rule file %q", name)
		}
		totalBytes += int64(len(data))
		if totalBytes > MaxRulePackTotalBytes {
			return nil, nil, nil, fmt.Errorf("rule pack total size exceeds %d bytes", MaxRulePackTotalBytes)
		}
		parsed, err := ParseRulesStrict(data)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("parse rule %q: %w", name, err)
		}
		totalRules += len(parsed)
		if totalRules > MaxRulePackFiles {
			return nil, nil, nil, fmt.Errorf("rule pack total rule count exceeds %d", MaxRulePackFiles)
		}
		for _, r := range parsed {
			if _, err := CompileRule(r); err != nil {
				return nil, nil, nil, fmt.Errorf("compile rule %q (%s): %w", r.Name, name, err)
			}
		}
		manifestEntries = append(manifestEntries, RulePackEntry{
			Path:   name,
			SHA512: sha512Hex(data),
			Size:   int64(len(data)),
		})
		fileContents[name] = data
	}
	return yamlNames, manifestEntries, fileContents, nil
}

func writeRulePackTarGz(outTarGz string, manifestBytes, sigBytes []byte, yamlNames []string, fileContents map[string][]byte) error {
	if err := os.MkdirAll(filepath.Dir(filepath.Clean(outTarGz)), 0o700); err != nil {
		return err
	}
	tmpFile, err := os.CreateTemp(filepath.Dir(filepath.Clean(outTarGz)), ".rulepack-*.tar.gz")
	if err != nil {
		return err
	}
	tmpPath := tmpFile.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	gw := gzip.NewWriter(tmpFile)
	tw := tar.NewWriter(gw)
	writeTarEntry := func(name string, data []byte) error {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(data))}); err != nil {
			return err
		}
		_, err := tw.Write(data)
		return err
	}

	if err := writeTarEntry(RulePackManifestFile, manifestBytes); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if len(sigBytes) > 0 {
		if err := writeTarEntry(RulePackSignatureFile, sigBytes); err != nil {
			_ = tmpFile.Close()
			return err
		}
	}
	for _, name := range yamlNames {
		if err := writeTarEntry(name, fileContents[name]); err != nil {
			_ = tmpFile.Close()
			return err
		}
	}
	if err := tw.Close(); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := gw.Close(); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, outTarGz); err != nil {
		return err
	}
	cleanupTmp = false
	return nil
}

// InstallRulePackFromTarGz safely extracts a rule-pack archive into a staging
// generation directory under stateDir, verifies signature, digests, schema, and
// monotonic version floor, and atomically updates <stateDir>/rules/active.version under lock.
func InstallRulePackFromTarGz(stateDir, tarGzPath string, trustedKeys []*mldsa.PublicKey, minPackVersion string, allowDowngrade bool) (*RulePackManifest, error) {
	if strings.TrimSpace(stateDir) == "" {
		return nil, errors.New("stateDir is required")
	}
	data, err := readBoundedRegularFile(tarGzPath, MaxRulePackDownloadSize)
	if err != nil {
		return nil, fmt.Errorf("read rulepack archive: %w", err)
	}
	return installRulePackFromBytes(stateDir, data, trustedKeys, minPackVersion, allowDowngrade)
}

func installRulePackFromBytes(stateDir string, tarGzBytes []byte, trustedKeys []*mldsa.PublicKey, minPackVersion string, allowDowngrade bool) (*RulePackManifest, error) {
	rulesBase := filepath.Join(stateDir, "rules")
	generationsDir := filepath.Join(rulesBase, "generations")
	if err := os.MkdirAll(generationsDir, 0o700); err != nil {
		return nil, fmt.Errorf("create rulepack directories: %w", err)
	}

	lockPath := filepath.Join(rulesBase, ".update.lock")
	lock, err := acquireRulePackUpdateLock(context.Background(), lockPath)
	if err != nil {
		return nil, err
	}
	defer lock.Unlock()

	// Embedded baseline minPackVersion stays a hard floor even with allowDowngrade=true;
	// allowDowngrade only relaxes the current active detached pack floor.
	effectiveFloor := strings.TrimSpace(minPackVersion)
	if !allowDowngrade {
		if activeVer, activeDir, rErr := ResolveActiveRulePackDir(stateDir); rErr == nil {
			if cur, _, _, _, vErr := verifyAndLoadRulePackDir(activeDir, trustedKeys, "", getCurrentArgusVersion()); vErr == nil && cur.PackVersion == activeVer {
				if effectiveFloor == "" {
					effectiveFloor = cur.PackVersion
				} else if cmp, cErr := ComparePackVersion(cur.PackVersion, effectiveFloor); cErr == nil && cmp > 0 {
					effectiveFloor = cur.PackVersion
				}
			}
		}
	}

	stagingDir, err := os.MkdirTemp(generationsDir, ".staging-*")
	if err != nil {
		return nil, fmt.Errorf("create staging dir: %w", err)
	}
	cleanupStaging := true
	defer func() {
		if cleanupStaging {
			_ = os.RemoveAll(stagingDir)
		}
	}()

	if sErr := extractRulePackTarGz(tarGzBytes, stagingDir); sErr != nil {
		return nil, sErr
	}

	manifest, _, _, stagedManifestHex, err := verifyAndLoadRulePackDir(stagingDir, trustedKeys, effectiveFloor, getCurrentArgusVersion())
	if err != nil {
		return nil, err
	}

	targetDir := filepath.Join(generationsDir, manifest.PackVersion)
	fi, statErr := os.Lstat(targetDir)
	if errors.Is(statErr, os.ErrNotExist) {
		if err := os.Rename(stagingDir, targetDir); err != nil {
			return nil, fmt.Errorf("activate generation directory: %w", err)
		}
		cleanupStaging = false
	} else if statErr == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			return nil, fmt.Errorf("existing generation path %q is not a real directory", targetDir)
		}
		existing, _, _, existingHex, vErr := verifyAndLoadRulePackDir(targetDir, trustedKeys, effectiveFloor, getCurrentArgusVersion())
		if vErr != nil {
			return nil, fmt.Errorf("existing generation %s failed verification: %w", manifest.PackVersion, vErr)
		}
		if existing.PackVersion != manifest.PackVersion || existingHex != stagedManifestHex {
			return nil, fmt.Errorf("existing generation %s content differs from staged archive", manifest.PackVersion)
		}
	} else {
		return nil, statErr
	}

	if err := writeActiveVersionPointer(rulesBase, manifest.PackVersion); err != nil {
		return nil, err
	}
	ResetActiveRulePackCache()
	return manifest, nil
}

func writeActiveVersionPointer(rulesBase, packVersion string) error {
	tmpPtr, err := os.CreateTemp(rulesBase, ".active-version-*")
	if err != nil {
		return fmt.Errorf("create temp active.version: %w", err)
	}
	tmpPtrPath := tmpPtr.Name()
	if _, err := tmpPtr.WriteString(packVersion + "\n"); err != nil {
		_ = tmpPtr.Close()
		_ = os.Remove(tmpPtrPath)
		return fmt.Errorf("write temp active.version: %w", err)
	}
	if err := tmpPtr.Chmod(0o600); err != nil {
		_ = tmpPtr.Close()
		_ = os.Remove(tmpPtrPath)
		return fmt.Errorf("chmod temp active.version: %w", err)
	}
	if err := tmpPtr.Sync(); err != nil {
		_ = tmpPtr.Close()
		_ = os.Remove(tmpPtrPath)
		return fmt.Errorf("sync temp active.version: %w", err)
	}
	if err := tmpPtr.Close(); err != nil {
		_ = os.Remove(tmpPtrPath)
		return fmt.Errorf("close temp active.version: %w", err)
	}
	activePtrPath := filepath.Join(rulesBase, RulePackActiveVersionFile)
	if err := os.Rename(tmpPtrPath, activePtrPath); err != nil {
		_ = os.Remove(tmpPtrPath)
		return fmt.Errorf("atomic active.version rename: %w", err)
	}
	return nil
}

func extractRulePackTarGz(tarGzBytes []byte, destDir string) error {
	gr, err := gzip.NewReader(bytes.NewReader(tarGzBytes))
	if err != nil {
		return fmt.Errorf("open gzip stream: %w", err)
	}
	defer func() { _ = gr.Close() }()

	// Hard cap on total uncompressed tar bytes (defeats PAX/GNU long-header gzip bombs).
	lr := &io.LimitedReader{R: gr, N: MaxRulePackUncompressedBytes + 1}

	root, err := os.OpenRoot(destDir)
	if err != nil {
		return fmt.Errorf("open staging root: %w", err)
	}
	defer func() { _ = root.Close() }()

	tr := tar.NewReader(lr)
	seen := make(map[string]bool)
	var totalBytes int64
	entryCount := 0
	for {
		hdr, err := tr.Next()
		if lr.N <= 0 {
			return fmt.Errorf("rulepack uncompressed stream exceeded %d bytes", MaxRulePackUncompressedBytes)
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("read tar entry: %w", err)
		}
		entryCount++
		if entryCount > MaxRulePackArchiveFiles {
			return fmt.Errorf("rulepack archive exceeds max entry count %d", MaxRulePackArchiveFiles)
		}
		if hdr.Typeflag != tar.TypeReg {
			return fmt.Errorf("refusing non-regular tar entry %q (type %d)", hdr.Name, hdr.Typeflag)
		}
		name := hdr.Name
		if name != RulePackManifestFile && name != RulePackSignatureFile && !rulePackFilenameRe.MatchString(name) {
			return fmt.Errorf("disallowed archive entry name %q", name)
		}
		if seen[name] {
			return fmt.Errorf("duplicate archive entry %q", name)
		}
		seen[name] = true

		limit := int64(MaxRulePackFileBytes)
		switch name {
		case RulePackManifestFile:
			limit = MaxRulePackManifestSize
		case RulePackSignatureFile:
			limit = MLDSA87SignatureSize
		}
		if hdr.Size <= 0 || hdr.Size > limit {
			return fmt.Errorf("archive entry %q size %d out of bounds (1..%d)", name, hdr.Size, limit)
		}
		if name != RulePackManifestFile && name != RulePackSignatureFile {
			totalBytes += hdr.Size
			if totalBytes > MaxRulePackTotalBytes {
				return fmt.Errorf("uncompressed rule YAML exceeds %d bytes", MaxRulePackTotalBytes)
			}
		}

		data, err := io.ReadAll(io.LimitReader(tr, limit+1))
		if err != nil {
			return fmt.Errorf("extract %q: %w", name, err)
		}
		if lr.N <= 0 {
			return fmt.Errorf("rulepack uncompressed stream exceeded %d bytes", MaxRulePackUncompressedBytes)
		}
		if int64(len(data)) != hdr.Size {
			return fmt.Errorf("archive entry %q truncated or oversized", name)
		}

		f, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return fmt.Errorf("create %q in staging dir: %w", name, err)
		}
		if _, err := f.Write(data); err != nil {
			_ = f.Close()
			return fmt.Errorf("write %q: %w", name, err)
		}
		if err := f.Close(); err != nil {
			return fmt.Errorf("close %q: %w", name, err)
		}
	}
	return nil
}

// UpdateRulePack installs a signed detached rule pack from a local .tar.gz path
// or an allowlisted HTTPS GitHub release asset URL.
func UpdateRulePack(ctx context.Context, stateDir, sourceURLOrPath string, trustedKeys []*mldsa.PublicKey, minPackVersion string, allowDowngrade bool) (*RulePackManifest, error) {
	src := strings.TrimSpace(sourceURLOrPath)
	if src == "" {
		return nil, errors.New("rulepack source path or HTTPS URL is required")
	}
	lower := strings.ToLower(src)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		if err := validateRulePackURL(src); err != nil {
			return nil, err
		}
		data, err := downloadRulePack(ctx, src)
		if err != nil {
			return nil, err
		}
		return installRulePackFromBytes(stateDir, data, trustedKeys, minPackVersion, allowDowngrade) //nolint:contextcheck // acquireRulePackUpdateLock uses bounded background lock
	}
	return InstallRulePackFromTarGz(stateDir, src, trustedKeys, minPackVersion, allowDowngrade) //nolint:contextcheck // InstallRulePackFromTarGz is sync API
}

func validateRulePackURL(rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("parse rulepack URL: %w", err)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return fmt.Errorf("refusing non-HTTPS rulepack URL scheme %q", u.Scheme)
	}
	host := strings.ToLower(u.Hostname())
	if !allowedRulePackHosts[host] {
		return fmt.Errorf("refusing disallowed rulepack host %q", host)
	}
	if port := u.Port(); port != "" && port != "443" {
		return fmt.Errorf("refusing non-443 port %q in rulepack URL", port)
	}
	if u.User != nil {
		return errors.New("refusing userinfo in rulepack URL")
	}
	return nil
}

func downloadRulePack(ctx context.Context, rawURL string) ([]byte, error) {
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	tr := &http.Transport{
		DialContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			ips, err := net.DefaultResolver.LookupIPAddr(dctx, host)
			if err != nil {
				return nil, err
			}
			if len(ips) == 0 {
				return nil, fmt.Errorf("no IP addresses resolved for %s", host)
			}
			for _, ip := range ips {
				if isBlockedIP(ip.IP) {
					return nil, fmt.Errorf("refusing connection to non-public IP %s for %s", ip.IP, host)
				}
			}
			return dialer.DialContext(dctx, network, net.JoinHostPort(ips[0].IP.String(), port))
		},
	}
	client := &http.Client{
		Timeout:   rulePackDownloadTimeout,
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("too many redirects downloading rulepack")
			}
			return validateRulePackURL(req.URL.String())
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("download rulepack: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("download rulepack returned HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, MaxRulePackDownloadSize+1))
	if err != nil {
		return nil, fmt.Errorf("read rulepack body: %w", err)
	}
	if len(data) > MaxRulePackDownloadSize {
		return nil, fmt.Errorf("rulepack download exceeds %d bytes", MaxRulePackDownloadSize)
	}
	return data, nil
}

func isBlockedIP(ip net.IP) bool {
	return kitsafehttp.IsBlockedIP(ip)
}

func sha512Hex(data []byte) string {
	return kitintegrity.HashBytes(data).SHA512
}
