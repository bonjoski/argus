package quarry

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/mldsa"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"bonjoski/argus/rules"
)

const (
	// RulePackSchemaVersion is the canonical manifest schema identifier.
	RulePackSchemaVersion = "argus-rulepack-v1"
	// RulePackManifestFile is the canonical manifest filename inside a pack.
	RulePackManifestFile = "rulepack.manifest.json"
	// RulePackSignatureFile is the detached ML-DSA-87 signature filename.
	RulePackSignatureFile = "rulepack.manifest.json.sig"
	// RulePackActiveVersionFile is the atomic cross-OS pointer file holding active pack_version.
	RulePackActiveVersionFile = "active.version"

	// RulePackDomainSeparator binds ML-DSA-87 signatures strictly to rule-pack manifests.
	RulePackDomainSeparator = "argus-rulepack-v1\x00"

	// PEM block types for ML-DSA-87 rule-pack signing keys.
	PEMLabelMLDSA87Public  = "ARGUS ML-DSA-87 PUBLIC KEY"
	PEMLabelMLDSA87Private = "ARGUS ML-DSA-87 PRIVATE KEY"

	// Hard fail-closed bounds preventing memory/disk DoS and gzip/PAX header bombs.
	MaxRulePackTotalBytes        = 2 << 20   // 2 MiB total uncompressed YAML
	MaxRulePackUncompressedBytes = 4 << 20   // 4 MiB total uncompressed tar stream (incl. headers/PAX)
	MaxRulePackFileBytes         = 64 << 10  // 64 KiB per YAML file
	MaxRulePackFiles             = 512       // Max YAML rule files AND max total parsed rules per pack
	MaxRulePackArchiveFiles      = 515       // Max tar entries (512 YAML + manifest + sig + slack)
	MaxRulePackManifestSize      = 512 << 10 // 512 KiB manifest JSON
	MaxRulePackDownloadSize      = 4 << 20   // 4 MiB compressed tarball download cap
	MaxRulePackKeyBytes          = 64 << 10  // 64 KiB PEM key file cap
	MLDSA87SignatureSize         = 4627      // FIPS 204 ML-DSA-87 detached signature byte length

	rulePackDownloadTimeout = 30 * time.Second
)

var (
	rulePackFilenameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,127}\.yaml$`)
	rulePackVersionRe  = regexp.MustCompile(`^(\d{4})\.(\d{2})\.(\d{2})\.(0|[1-9]\d{0,3})$`)
	sha512HexRe        = regexp.MustCompile(`^[0-9a-f]{128}$`)
	semverSimpleRe     = regexp.MustCompile(`^v?(\d+)\.(\d+)\.(\d+)(?:-[0-9A-Za-z.-]+)?$`)

	allowedRulePackHosts = map[string]bool{
		"github.com":                           true,
		"objects.githubusercontent.com":        true,
		"release-assets.githubusercontent.com": true,
	}

	blockedCIDRPrefixes = []netip.Prefix{
		netip.MustParsePrefix("100.64.0.0/10"),   // CGNAT (incl. 100.100.100.200)
		netip.MustParsePrefix("192.0.0.0/24"),    // IETF protocol assignments
		netip.MustParsePrefix("192.0.2.0/24"),    // TEST-NET-1
		netip.MustParsePrefix("198.18.0.0/15"),   // Benchmarking (RFC 2544)
		netip.MustParsePrefix("198.51.100.0/24"), // TEST-NET-2
		netip.MustParsePrefix("203.0.113.0/24"),  // TEST-NET-3
		netip.MustParsePrefix("240.0.0.0/4"),     // Reserved
		netip.MustParsePrefix("64:ff9b::/96"),    // NAT64 well-known prefix
		netip.MustParsePrefix("64:ff9b:1::/48"),  // NAT64 local-use prefix
	}

	activeCacheMu      sync.RWMutex
	activeCacheKey     string
	activeCacheRules   []*CompiledRule
	currentArgusVerMu  sync.RWMutex
	currentArgusVerVal string
)

// SetCurrentArgusVersion registers the running binary SemVer used to enforce
// manifest.MinArgusVersion compatibility checks on detached rule packs.
func SetCurrentArgusVersion(v string) {
	currentArgusVerMu.Lock()
	currentArgusVerVal = strings.TrimSpace(v)
	currentArgusVerMu.Unlock()
}

func getCurrentArgusVersion() string {
	currentArgusVerMu.RLock()
	v := currentArgusVerVal
	currentArgusVerMu.RUnlock()
	return v
}

// RulePackSource identifies which verified rule set is active.
type RulePackSource string

const (
	RulePackSourceEmbedded RulePackSource = "embedded"
	RulePackSourceDetached RulePackSource = "detached"
)

// RulePackManifest binds every detached Quarry YAML file to a monotonic
// pack version and SHA-512 digest verified before activation.
type RulePackManifest struct {
	SchemaVersion   string          `json:"schema_version"`
	PackVersion     string          `json:"pack_version"` // YYYY.MM.DD.N
	MinArgusVersion string          `json:"min_argus_version"`
	CreatedAt       string          `json:"created_at"`
	Files           []RulePackEntry `json:"files"`
}

// RulePackEntry describes a single allowlisted YAML rule file in a pack.
type RulePackEntry struct {
	Path   string `json:"path"`
	SHA512 string `json:"sha512"`
	Size   int64  `json:"size"`
}

// RulePackStatus reports the active rule pack provenance and diagnostics.
type RulePackStatus struct {
	Source          RulePackSource `json:"source"`
	PackVersion     string         `json:"pack_version"`
	EmbeddedVersion string         `json:"embedded_version"`
	MinArgusVersion string         `json:"min_argus_version,omitempty"`
	FileCount       int            `json:"file_count"`
	RuleCount       int            `json:"rule_count"`
	ManifestSHA512  string         `json:"manifest_sha512"`
	FallbackReason  string         `json:"fallback_reason,omitempty"`
	ActiveDir       string         `json:"active_dir,omitempty"`
}

// EmbeddedRulePackManifestData parses the compiled baseline rulepack.manifest.json.
func EmbeddedRulePackManifestData() (*RulePackManifest, error) {
	m, err := parseStrictManifest(rules.EmbeddedRulePackManifest)
	if err != nil {
		return nil, fmt.Errorf("parse embedded rulepack manifest: %w", err)
	}
	return m, nil
}

// EmbeddedPackVersion returns the pack_version from the compiled baseline manifest.
func EmbeddedPackVersion() string {
	m, err := EmbeddedRulePackManifestData()
	if err != nil || m.PackVersion == "" {
		return "0000.00.00.0"
	}
	return m.PackVersion
}

// ComparePackVersion compares two canonical YYYY.MM.DD.N rule-pack versions numerically.
func ComparePackVersion(a, b string) (int, error) {
	pa, err := parsePackVersionTuple(a)
	if err != nil {
		return 0, err
	}
	pb, err := parsePackVersionTuple(b)
	if err != nil {
		return 0, err
	}
	for i := 0; i < 4; i++ {
		if pa[i] < pb[i] {
			return -1, nil
		}
		if pa[i] > pb[i] {
			return 1, nil
		}
	}
	return 0, nil
}

func parsePackVersionTuple(v string) ([4]int, error) {
	var out [4]int
	m := rulePackVersionRe.FindStringSubmatch(strings.TrimSpace(v))
	if m == nil {
		return out, fmt.Errorf("invalid pack_version %q (expected canonical YYYY.MM.DD.N without leading zeros in N)", v)
	}
	for i := 0; i < 4; i++ {
		n, err := strconv.Atoi(m[i+1])
		if err != nil {
			return out, fmt.Errorf("invalid numeric component in pack_version %q: %w", v, err)
		}
		out[i] = n
	}
	// Reject impossible calendar dates (e.g. 2026.02.31.1).
	t := time.Date(out[0], time.Month(out[1]), out[2], 0, 0, 0, 0, time.UTC)
	if t.Year() != out[0] || int(t.Month()) != out[1] || t.Day() != out[2] {
		return out, fmt.Errorf("invalid calendar date in pack_version %q", v)
	}
	return out, nil
}

// CompareSemVer compares the numeric MAJOR.MINOR.PATCH tuple of two SemVer strings.
func CompareSemVer(a, b string) (int, error) {
	pa, err := parseSemVerCore(a)
	if err != nil {
		return 0, err
	}
	pb, err := parseSemVerCore(b)
	if err != nil {
		return 0, err
	}
	for i := 0; i < 3; i++ {
		if pa[i] < pb[i] {
			return -1, nil
		}
		if pa[i] > pb[i] {
			return 1, nil
		}
	}
	return 0, nil
}

func parseSemVerCore(v string) ([3]int, error) {
	var out [3]int
	m := semverSimpleRe.FindStringSubmatch(strings.TrimSpace(v))
	if m == nil {
		return out, fmt.Errorf("invalid semver %q", v)
	}
	for i := 0; i < 3; i++ {
		n, err := strconv.Atoi(m[i+1])
		if err != nil {
			return out, err
		}
		out[i] = n
	}
	return out, nil
}

func checkMinArgusCompatibility(minArgusVersion, currentArgusVersion string) error {
	if strings.TrimSpace(currentArgusVersion) == "" {
		return nil
	}
	// Ignore synthetic non-semver dev builds gracefully only if they fail semver parsing.
	if _, err := parseSemVerCore(currentArgusVersion); err != nil {
		return nil
	}
	cmp, err := CompareSemVer(currentArgusVersion, minArgusVersion)
	if err != nil {
		return err
	}
	if cmp < 0 {
		return fmt.Errorf("rulepack requires argus >= %s (running %s)", minArgusVersion, currentArgusVersion)
	}
	return nil
}

// EncodeMLDSA87PublicKeyPEM encodes an ML-DSA-87 public key to PEM.
func EncodeMLDSA87PublicKeyPEM(pub *mldsa.PublicKey) ([]byte, error) {
	if pub == nil {
		return nil, errors.New("nil ML-DSA-87 public key")
	}
	if pub.Parameters() != mldsa.MLDSA87() {
		return nil, fmt.Errorf("unsupported ML-DSA parameter set %v (requires ML-DSA-87)", pub.Parameters())
	}
	return pem.EncodeToMemory(&pem.Block{
		Type:  PEMLabelMLDSA87Public,
		Bytes: pub.Bytes(),
	}), nil
}

// ParseMLDSA87PublicKeyPEM strictly parses one or more pinned ML-DSA-87 public keys from PEM,
// rejecting leading/trailing non-whitespace bytes and unauthenticated PEM headers.
func ParseMLDSA87PublicKeyPEM(pemData []byte) ([]*mldsa.PublicKey, error) {
	rest := bytes.TrimSpace(pemData)
	if !bytes.HasPrefix(rest, []byte("-----BEGIN ")) {
		return nil, errors.New("unexpected leading data before ML-DSA-87 public key PEM block")
	}
	var keys []*mldsa.PublicKey
	for len(rest) > 0 {
		if !bytes.HasPrefix(rest, []byte("-----BEGIN ")) {
			return nil, errors.New("unexpected trailing data in ML-DSA-87 public key PEM")
		}
		block, next := pem.Decode(rest)
		if block == nil {
			return nil, errors.New("malformed PEM block in ML-DSA-87 public key input")
		}
		if len(block.Headers) != 0 {
			return nil, errors.New("unexpected PEM headers in ML-DSA-87 public key block")
		}
		if block.Type != PEMLabelMLDSA87Public {
			return nil, fmt.Errorf("unexpected PEM block type %q (expected %q)", block.Type, PEMLabelMLDSA87Public)
		}
		pub, err := mldsa.NewPublicKey(mldsa.MLDSA87(), block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("invalid ML-DSA-87 public key: %w", err)
		}
		if pub.Parameters() != mldsa.MLDSA87() {
			return nil, errors.New("key parameter mismatch (requires ML-DSA-87)")
		}
		keys = append(keys, pub)
		rest = bytes.TrimSpace(next)
	}
	if len(keys) == 0 {
		return nil, errors.New("no ML-DSA-87 public keys found in PEM input")
	}
	return keys, nil
}

// EncodeMLDSA87PrivateKeyPEM encodes an ML-DSA-87 private key seed to PEM.
func EncodeMLDSA87PrivateKeyPEM(priv *mldsa.PrivateKey) ([]byte, error) {
	if priv == nil {
		return nil, errors.New("nil ML-DSA-87 private key")
	}
	if priv.PublicKey().Parameters() != mldsa.MLDSA87() {
		return nil, errors.New("unsupported ML-DSA parameter set (requires ML-DSA-87)")
	}
	return pem.EncodeToMemory(&pem.Block{
		Type:  PEMLabelMLDSA87Private,
		Bytes: priv.Bytes(),
	}), nil
}

// ParseMLDSA87PrivateKeyPEM strictly parses exactly one ML-DSA-87 private key seed from PEM,
// rejecting leading/trailing non-whitespace bytes and unauthenticated PEM headers.
func ParseMLDSA87PrivateKeyPEM(pemData []byte) (*mldsa.PrivateKey, error) {
	trimmed := bytes.TrimSpace(pemData)
	if !bytes.HasPrefix(trimmed, []byte("-----BEGIN ")) {
		return nil, errors.New("unexpected leading data before ML-DSA-87 private key PEM block")
	}
	block, rest := pem.Decode(trimmed)
	if block == nil {
		return nil, errors.New("no PEM block found for ML-DSA-87 private key")
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("unexpected trailing data after ML-DSA-87 private key PEM block")
	}
	if len(block.Headers) != 0 {
		return nil, errors.New("unexpected PEM headers in ML-DSA-87 private key block")
	}
	if block.Type != PEMLabelMLDSA87Private {
		return nil, fmt.Errorf("unexpected PEM block type %q (expected %q)", block.Type, PEMLabelMLDSA87Private)
	}
	priv, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("invalid ML-DSA-87 private key: %w", err)
	}
	return priv, nil
}

// LoadMLDSA87PublicKeysFile reads pinned ML-DSA-87 public keys from a confined regular file.
func LoadMLDSA87PublicKeysFile(path string) ([]*mldsa.PublicKey, error) {
	data, err := readBoundedRegularFile(path, MaxRulePackKeyBytes)
	if err != nil {
		return nil, fmt.Errorf("read trusted public key file: %w", err)
	}
	return ParseMLDSA87PublicKeyPEM(data)
}

// LoadMLDSA87PrivateKeyFile reads an ML-DSA-87 private signing key from a confined regular file.
func LoadMLDSA87PrivateKeyFile(path string) (*mldsa.PrivateKey, error) {
	data, err := readBoundedRegularFile(path, MaxRulePackKeyBytes)
	if err != nil {
		return nil, fmt.Errorf("read signing key file: %w", err)
	}
	return ParseMLDSA87PrivateKeyPEM(data)
}

// SignRulePackManifest produces a domain-separated deterministic ML-DSA-87 signature.
func SignRulePackManifest(manifestBytes []byte, priv *mldsa.PrivateKey) ([]byte, error) {
	if priv == nil {
		return nil, errors.New("nil ML-DSA-87 private key")
	}
	if priv.PublicKey().Parameters() != mldsa.MLDSA87() {
		return nil, errors.New("signing key must be ML-DSA-87")
	}
	msg := domainSeparatedManifest(manifestBytes)
	sig, err := priv.SignDeterministic(msg, nil)
	if err != nil {
		return nil, fmt.Errorf("sign rulepack manifest: %w", err)
	}
	if len(sig) != MLDSA87SignatureSize {
		return nil, fmt.Errorf("unexpected ML-DSA-87 signature size %d", len(sig))
	}
	return sig, nil
}

// VerifyRulePackSignature strictly validates a domain-separated ML-DSA-87 signature
// against pinned trusted keys, rejecting empty key sets and parameter mismatches.
func VerifyRulePackSignature(manifestBytes, sigBytes []byte, trustedKeys []*mldsa.PublicKey) error {
	if len(trustedKeys) == 0 {
		return errors.New("no trusted ML-DSA-87 public keys configured (fail-closed)")
	}
	if len(sigBytes) != MLDSA87SignatureSize {
		return fmt.Errorf("invalid ML-DSA-87 signature length %d (expected %d)", len(sigBytes), MLDSA87SignatureSize)
	}
	msg := domainSeparatedManifest(manifestBytes)
	for _, pub := range trustedKeys {
		if pub == nil || pub.Parameters() != mldsa.MLDSA87() {
			continue
		}
		if err := mldsa.Verify(pub, msg, sigBytes, nil); err == nil {
			return nil
		}
	}
	return errors.New("rulepack ML-DSA-87 signature verification failed")
}

func domainSeparatedManifest(manifestBytes []byte) []byte {
	msg := make([]byte, 0, len(RulePackDomainSeparator)+len(manifestBytes))
	msg = append(msg, RulePackDomainSeparator...)
	msg = append(msg, manifestBytes...)
	return msg
}

func parseStrictManifest(data []byte) (*RulePackManifest, error) {
	if len(data) == 0 || len(data) > MaxRulePackManifestSize {
		return nil, fmt.Errorf("manifest size %d out of bounds (1..%d)", len(data), MaxRulePackManifestSize)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var m RulePackManifest
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("decode manifest JSON: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, errors.New("unexpected trailing data in rulepack manifest JSON")
	}
	if err := validateManifest(&m); err != nil {
		return nil, err
	}
	return &m, nil
}

func validateManifest(m *RulePackManifest) error {
	if m.SchemaVersion != RulePackSchemaVersion {
		return fmt.Errorf("unsupported schema_version %q (expected %q)", m.SchemaVersion, RulePackSchemaVersion)
	}
	if _, err := parsePackVersionTuple(m.PackVersion); err != nil {
		return err
	}
	if !semverSimpleRe.MatchString(strings.TrimSpace(m.MinArgusVersion)) {
		return fmt.Errorf("invalid min_argus_version %q", m.MinArgusVersion)
	}
	if _, err := time.Parse(time.RFC3339, m.CreatedAt); err != nil {
		return fmt.Errorf("invalid created_at %q (expected RFC3339): %w", m.CreatedAt, err)
	}
	if len(m.Files) == 0 || len(m.Files) > MaxRulePackFiles {
		return fmt.Errorf("manifest file count %d out of bounds (1..%d)", len(m.Files), MaxRulePackFiles)
	}
	seen := make(map[string]bool, len(m.Files))
	var totalBytes int64
	for _, entry := range m.Files {
		if !rulePackFilenameRe.MatchString(entry.Path) {
			return fmt.Errorf("disallowed rule filename %q", entry.Path)
		}
		if seen[entry.Path] {
			return fmt.Errorf("duplicate rule filename %q in manifest", entry.Path)
		}
		seen[entry.Path] = true
		if !sha512HexRe.MatchString(entry.SHA512) {
			return fmt.Errorf("invalid SHA-512 hex digest for %q", entry.Path)
		}
		if entry.Size <= 0 || entry.Size > MaxRulePackFileBytes {
			return fmt.Errorf("rule file %q size %d out of bounds (1..%d)", entry.Path, entry.Size, MaxRulePackFileBytes)
		}
		totalBytes += entry.Size
		if totalBytes > MaxRulePackTotalBytes {
			return fmt.Errorf("rule pack total size exceeds %d bytes", MaxRulePackTotalBytes)
		}
	}
	return nil
}

// readRootRegularFile reads a single non-symlink regular file confined inside root,
// opening non-blocking on Unix and verifying regular-file mode post-open to prevent FIFO hangs.
func readRootRegularFile(root *os.Root, name string, maxBytes int64) ([]byte, error) {
	fi, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("refusing symlink %q", name)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("refusing non-regular file %q", name)
	}
	if fi.Size() > maxBytes {
		return nil, fmt.Errorf("file %q exceeds max size %d bytes", name, maxBytes)
	}
	f, err := root.OpenFile(name, openReadOnlyNoBlockFlags, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	ofi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !ofi.Mode().IsRegular() {
		return nil, fmt.Errorf("refusing non-regular file %q after open", name)
	}
	if ofi.Size() > maxBytes {
		return nil, fmt.Errorf("file %q exceeds max size %d bytes after open", name, maxBytes)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("file %q exceeded max size %d bytes during read", name, maxBytes)
	}
	return data, nil
}

func readBoundedRegularFile(path string, maxBytes int64) ([]byte, error) {
	clean := filepath.Clean(path)
	dir := filepath.Dir(clean)
	base := filepath.Base(clean)
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	return readRootRegularFile(root, base, maxBytes)
}

// ResolveActiveRulePackDir reads the atomic active.version pointer file under stateDir
// and returns the resolved immutable generation directory path.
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
	if _, err := parsePackVersionTuple(ver); err != nil {
		return "", "", fmt.Errorf("invalid active.version: %w", err)
	}
	genDir := filepath.Join(rulesBase, "generations", ver)
	fi, err := os.Lstat(genDir)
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
	if err := VerifyRulePackSignature(manifestBytes, sigBytes, trustedKeys); err != nil {
		return nil, nil, nil, "", err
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
		sum := sha512.Sum512(data)
		gotHex := hex.EncodeToString(sum[:])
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
func BuildRulePackTarGz(rulesDir, packVersion, minArgusVersion, outTarGz string, priv *mldsa.PrivateKey) (*RulePackManifest, error) {
	if _, err := parsePackVersionTuple(packVersion); err != nil {
		return nil, err
	}
	if !semverSimpleRe.MatchString(strings.TrimSpace(minArgusVersion)) {
		return nil, fmt.Errorf("invalid min_argus_version %q", minArgusVersion)
	}
	root, err := os.OpenRoot(rulesDir)
	if err != nil {
		return nil, fmt.Errorf("open rules dir: %w", err)
	}
	defer func() { _ = root.Close() }()

	entries, err := os.ReadDir(rulesDir)
	if err != nil {
		return nil, fmt.Errorf("read rules dir: %w", err)
	}
	var yamlNames []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".yaml") {
			continue
		}
		if !rulePackFilenameRe.MatchString(e.Name()) {
			return nil, fmt.Errorf("disallowed rule filename %q", e.Name())
		}
		yamlNames = append(yamlNames, e.Name())
	}
	sort.Strings(yamlNames)
	if len(yamlNames) == 0 || len(yamlNames) > MaxRulePackFiles {
		return nil, fmt.Errorf("rule file count %d out of bounds (1..%d)", len(yamlNames), MaxRulePackFiles)
	}

	var manifestEntries []RulePackEntry
	fileContents := make(map[string][]byte, len(yamlNames))
	var totalBytes int64
	totalRules := 0
	for _, name := range yamlNames {
		data, err := readRootRegularFile(root, name, MaxRulePackFileBytes)
		if err != nil {
			return nil, fmt.Errorf("read rule %q: %w", name, err)
		}
		if len(data) == 0 {
			return nil, fmt.Errorf("empty rule file %q", name)
		}
		totalBytes += int64(len(data))
		if totalBytes > MaxRulePackTotalBytes {
			return nil, fmt.Errorf("rule pack total size exceeds %d bytes", MaxRulePackTotalBytes)
		}
		parsed, err := ParseRulesStrict(data)
		if err != nil {
			return nil, fmt.Errorf("parse rule %q: %w", name, err)
		}
		totalRules += len(parsed)
		if totalRules > MaxRulePackFiles {
			return nil, fmt.Errorf("rule pack total rule count exceeds %d", MaxRulePackFiles)
		}
		for _, r := range parsed {
			if _, err := CompileRule(r); err != nil {
				return nil, fmt.Errorf("compile rule %q (%s): %w", r.Name, name, err)
			}
		}
		manifestEntries = append(manifestEntries, RulePackEntry{
			Path:   name,
			SHA512: sha512Hex(data),
			Size:   int64(len(data)),
		})
		fileContents[name] = data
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
		sigBytes, err = SignRulePackManifest(manifestBytes, priv)
		if err != nil {
			return nil, err
		}
	}

	if err := os.MkdirAll(filepath.Dir(filepath.Clean(outTarGz)), 0o700); err != nil {
		return nil, err
	}
	tmpFile, err := os.CreateTemp(filepath.Dir(filepath.Clean(outTarGz)), ".rulepack-*.tar.gz")
	if err != nil {
		return nil, err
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
		hdr := &tar.Header{
			Name: name,
			Mode: 0o600,
			Size: int64(len(data)),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		_, err := tw.Write(data)
		return err
	}

	if err := writeTarEntry(RulePackManifestFile, manifestBytes); err != nil {
		_ = tmpFile.Close()
		return nil, err
	}
	if len(sigBytes) > 0 {
		if err := writeTarEntry(RulePackSignatureFile, sigBytes); err != nil {
			_ = tmpFile.Close()
			return nil, err
		}
	}
	for _, name := range yamlNames {
		if err := writeTarEntry(name, fileContents[name]); err != nil {
			_ = tmpFile.Close()
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		_ = tmpFile.Close()
		return nil, err
	}
	if err := gw.Close(); err != nil {
		_ = tmpFile.Close()
		return nil, err
	}
	if err := tmpFile.Close(); err != nil {
		return nil, err
	}
	if err := os.Rename(tmpPath, outTarGz); err != nil {
		return nil, err
	}
	cleanupTmp = false
	return manifest, nil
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
	lockFile, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open update lock: %w", err)
	}
	defer func() { _ = lockFile.Close() }()
	if err := lockFileExclusive(lockFile); err != nil {
		return nil, err
	}
	defer unlockFile(lockFile)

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

	if err := extractRulePackTarGz(tarGzBytes, stagingDir); err != nil {
		return nil, err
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

	// Atomically write active.version pointer file (cross-OS, zero symlink privileges required).
	tmpPtr, err := os.CreateTemp(rulesBase, ".active-version-*")
	if err != nil {
		return nil, fmt.Errorf("create temp active.version: %w", err)
	}
	tmpPtrPath := tmpPtr.Name()
	if _, err := tmpPtr.WriteString(manifest.PackVersion + "\n"); err != nil {
		_ = tmpPtr.Close()
		_ = os.Remove(tmpPtrPath)
		return nil, fmt.Errorf("write temp active.version: %w", err)
	}
	if err := tmpPtr.Chmod(0o600); err != nil {
		_ = tmpPtr.Close()
		_ = os.Remove(tmpPtrPath)
		return nil, fmt.Errorf("chmod temp active.version: %w", err)
	}
	if err := tmpPtr.Sync(); err != nil {
		_ = tmpPtr.Close()
		_ = os.Remove(tmpPtrPath)
		return nil, fmt.Errorf("sync temp active.version: %w", err)
	}
	if err := tmpPtr.Close(); err != nil {
		_ = os.Remove(tmpPtrPath)
		return nil, fmt.Errorf("close temp active.version: %w", err)
	}
	activePtrPath := filepath.Join(rulesBase, RulePackActiveVersionFile)
	if err := os.Rename(tmpPtrPath, activePtrPath); err != nil {
		_ = os.Remove(tmpPtrPath)
		return nil, fmt.Errorf("atomic active.version rename: %w", err)
	}
	ResetActiveRulePackCache()
	return manifest, nil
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
		if err == io.EOF {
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
		if name == RulePackManifestFile {
			limit = MaxRulePackManifestSize
		} else if name == RulePackSignatureFile {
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
		return installRulePackFromBytes(stateDir, data, trustedKeys, minPackVersion, allowDowngrade)
	}
	return InstallRulePackFromTarGz(stateDir, src, trustedKeys, minPackVersion, allowDowngrade)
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
	if ip == nil ||
		ip.IsLoopback() ||
		ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() ||
		ip.IsUnspecified() ||
		ip.IsMulticast() {
		return true
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true
	}
	addr = addr.Unmap()
	for _, p := range blockedCIDRPrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func sha512Hex(data []byte) string {
	sum := sha512.Sum512(data)
	return hex.EncodeToString(sum[:])
}
