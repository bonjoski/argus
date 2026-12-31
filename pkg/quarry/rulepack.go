package quarry

import (
	"bytes"
	"crypto/mldsa"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"bonjoski/argus/rules"
	kitfsconfine "github.com/bonjoski/kit/fsconfine"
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
	return kitfsconfine.ReadConfinedFileBounded(path, maxBytes)
}

// ResolveActiveRulePackDir reads the atomic active.version pointer file under stateDir
// and returns the resolved immutable generation directory path.
