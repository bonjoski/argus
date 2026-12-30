package quarry

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/mldsa"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"bonjoski/argus/rules"
)

const sampleValidRuleYAML = `name: test_detached_rule
version: 1.0
description: "Test rule for detached rule-pack verification"
severity: HIGH
window: 60s
action: kill
causal_sequence:
  - step: vulnerable_package_resolution
    events:
      - layer: supply_chain
        action: package_install
        package_name_matches: "^evil-detached-pkg$"
        vulnerable_versions: "<1.0.0"
`

func generateTestMLDSA87KeyPair(t *testing.T) (*mldsa.PrivateKey, *mldsa.PublicKey) {
	t.Helper()
	priv, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatalf("GenerateKey(MLDSA87): %v", err)
	}
	return priv, priv.PublicKey()
}

func writeSampleRuleDir(t *testing.T, name, content string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
		t.Fatalf("write sample rule: %v", err)
	}
	return dir
}

func buildCustomTarGz(t *testing.T, entries []struct {
	name     string
	data     []byte
	typeflag byte
	linkname string
}) string {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	for _, e := range entries {
		tf := e.typeflag
		if tf == 0 {
			tf = tar.TypeReg
		}
		hdr := &tar.Header{
			Name:     e.name,
			Mode:     0o600,
			Size:     int64(len(e.data)),
			Typeflag: tf,
			Linkname: e.linkname,
		}
		if tf != tar.TypeReg {
			hdr.Size = 0
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("tar WriteHeader(%s): %v", e.name, err)
		}
		if tf == tar.TypeReg {
			if _, err := tw.Write(e.data); err != nil {
				t.Fatalf("tar Write(%s): %v", e.name, err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("tar Close: %v", err)
	}
	if err := gw.Close(); err != nil {
		t.Fatalf("gzip Close: %v", err)
	}
	out := filepath.Join(t.TempDir(), "custom.tar.gz")
	if err := os.WriteFile(out, buf.Bytes(), 0o600); err != nil {
		t.Fatalf("write tar.gz: %v", err)
	}
	return out
}

func TestEmbeddedRulePackManifestParity(t *testing.T) {
	manifest, err := EmbeddedRulePackManifestData()
	if err != nil {
		t.Fatalf("EmbeddedRulePackManifestData: %v", err)
	}
	if manifest.SchemaVersion != RulePackSchemaVersion {
		t.Fatalf("unexpected schema_version %q", manifest.SchemaVersion)
	}
	if _, err := parsePackVersionTuple(manifest.PackVersion); err != nil {
		t.Fatalf("invalid embedded pack_version: %v", err)
	}
	if len(manifest.Files) == 0 {
		t.Fatal("expected non-empty embedded manifest files")
	}
	for _, entry := range manifest.Files {
		data, err := rules.QuarryYAMLFS.ReadFile("quarry/" + entry.Path)
		if err != nil {
			t.Fatalf("missing embedded rule %q referenced in manifest: %v", entry.Path, err)
		}
		if int64(len(data)) != entry.Size {
			t.Fatalf("embedded rule %q size mismatch: manifest=%d actual=%d", entry.Path, entry.Size, len(data))
		}
		if got := sha512Hex(data); got != entry.SHA512 {
			t.Fatalf("embedded rule %q SHA-512 mismatch", entry.Path)
		}
	}
}

func TestRulePackSignVerifyInstallLoadRoundTrip(t *testing.T) {
	priv, pub := generateTestMLDSA87KeyPair(t)
	rulesDir := writeSampleRuleDir(t, "detached_test.yaml", sampleValidRuleYAML)
	stateDir := t.TempDir()
	tarPath := filepath.Join(t.TempDir(), "argus-rules-2026.12.28.1.tar.gz")

	built, err := BuildRulePackTarGz(rulesDir, "2026.12.28.1", "0.12.12", tarPath, priv)
	if err != nil {
		t.Fatalf("BuildRulePackTarGz: %v", err)
	}
	if built.PackVersion != "2026.12.28.1" {
		t.Fatalf("unexpected pack version %q", built.PackVersion)
	}

	installed, err := InstallRulePackFromTarGz(stateDir, tarPath, []*mldsa.PublicKey{pub}, "2026.12.27.1", false)
	if err != nil {
		t.Fatalf("InstallRulePackFromTarGz: %v", err)
	}
	if installed.PackVersion != "2026.12.28.1" {
		t.Fatalf("unexpected installed pack version %q", installed.PackVersion)
	}

	loaded, status, err := LoadVerifiedRules(stateDir, rules.QuarryYAMLFS, "2026.12.27.1", []*mldsa.PublicKey{pub})
	if err != nil {
		t.Fatalf("LoadVerifiedRules: %v", err)
	}
	if status.Source != RulePackSourceDetached {
		t.Fatalf("expected detached source, got %q (fallback=%q)", status.Source, status.FallbackReason)
	}
	if status.PackVersion != "2026.12.28.1" || len(loaded) != 1 || loaded[0].Name != "test_detached_rule" {
		t.Fatalf("unexpected loaded state: status=%+v rules=%d", status, len(loaded))
	}

	// PEM encode/decode round-trip check.
	pubPEM, err := EncodeMLDSA87PublicKeyPEM(pub)
	if err != nil {
		t.Fatalf("EncodeMLDSA87PublicKeyPEM: %v", err)
	}
	parsedPubs, err := ParseMLDSA87PublicKeyPEM(pubPEM)
	if err != nil || len(parsedPubs) != 1 {
		t.Fatalf("ParseMLDSA87PublicKeyPEM: %v (len=%d)", err, len(parsedPubs))
	}
	privPEM, err := EncodeMLDSA87PrivateKeyPEM(priv)
	if err != nil {
		t.Fatalf("EncodeMLDSA87PrivateKeyPEM: %v", err)
	}
	if _, err := ParseMLDSA87PrivateKeyPEM(privPEM); err != nil {
		t.Fatalf("ParseMLDSA87PrivateKeyPEM: %v", err)
	}
}

func TestRulePackAdversarialSignatureAndTampering(t *testing.T) {
	priv, pub := generateTestMLDSA87KeyPair(t)
	_, wrongPub := generateTestMLDSA87KeyPair(t)
	rulesDir := writeSampleRuleDir(t, "detached_test.yaml", sampleValidRuleYAML)
	stateDir := t.TempDir()
	tarPath := filepath.Join(t.TempDir(), "pack.tar.gz")

	if _, err := BuildRulePackTarGz(rulesDir, "2026.12.28.1", "0.12.12", tarPath, priv); err != nil {
		t.Fatalf("BuildRulePackTarGz: %v", err)
	}

	// Wrong trusted key must reject.
	if _, err := InstallRulePackFromTarGz(stateDir, tarPath, []*mldsa.PublicKey{wrongPub}, "2026.12.27.1", false); err == nil {
		t.Fatal("expected rejection with wrong ML-DSA-87 public key")
	}

	// Empty key set must fail closed.
	if _, err := InstallRulePackFromTarGz(stateDir, tarPath, nil, "2026.12.27.1", false); err == nil {
		t.Fatal("expected rejection with empty trusted key set")
	}

	// Install valid pack, then tamper with YAML in place and confirm fail-closed fallback.
	if _, err := InstallRulePackFromTarGz(stateDir, tarPath, []*mldsa.PublicKey{pub}, "2026.12.27.1", false); err != nil {
		t.Fatalf("InstallRulePackFromTarGz: %v", err)
	}
	_, activeDir, err := ResolveActiveRulePackDir(stateDir)
	if err != nil {
		t.Fatalf("ResolveActiveRulePackDir: %v", err)
	}
	activeYAML := filepath.Join(activeDir, "detached_test.yaml")
	if err := os.WriteFile(activeYAML, []byte(sampleValidRuleYAML+"# tampered\n"), 0o600); err != nil {
		t.Fatalf("tamper yaml: %v", err)
	}
	_, status, err := LoadVerifiedRules(stateDir, rules.QuarryYAMLFS, "2026.12.27.1", []*mldsa.PublicKey{pub})
	if err != nil {
		t.Fatalf("LoadVerifiedRules should fail closed to embedded, got error: %v", err)
	}
	if status.Source != RulePackSourceEmbedded || !strings.Contains(status.FallbackReason, "size mismatch") {
		t.Fatalf("expected embedded fallback with size mismatch, got %+v", status)
	}

	// Verify extra unmanifested YAML is never loaded.
	stateDir2 := t.TempDir()
	if _, err := InstallRulePackFromTarGz(stateDir2, tarPath, []*mldsa.PublicKey{pub}, "2026.12.27.1", false); err != nil {
		t.Fatalf("install stateDir2: %v", err)
	}
	_, activeDir2, err := ResolveActiveRulePackDir(stateDir2)
	if err != nil {
		t.Fatalf("ResolveActiveRulePackDir stateDir2: %v", err)
	}
	extra := filepath.Join(activeDir2, "smuggled_extra.yaml")
	if err := os.WriteFile(extra, []byte(strings.ReplaceAll(sampleValidRuleYAML, "test_detached_rule", "smuggled_rule")), 0o600); err != nil {
		t.Fatalf("write extra yaml: %v", err)
	}
	loaded, status, err := LoadVerifiedRules(stateDir2, rules.QuarryYAMLFS, "2026.12.27.1", []*mldsa.PublicKey{pub})
	if err != nil || status.Source != RulePackSourceDetached || len(loaded) != 1 || loaded[0].Name != "test_detached_rule" {
		t.Fatalf("expected unmanifested extra YAML to be ignored: err=%v status=%+v loaded=%d", err, status, len(loaded))
	}
}

func TestRulePackAdversarialArchiveAndRollback(t *testing.T) {
	priv, pub := generateTestMLDSA87KeyPair(t)
	stateDir := t.TempDir()

	// Reject symlink, traversal, uppercase, and dotfile archive entries.
	badEntries := []struct {
		name     string
		typeflag byte
		linkname string
	}{
		{"../escape.yaml", tar.TypeReg, ""},
		{"sub/nested.yaml", tar.TypeReg, ""},
		{".hidden.yaml", tar.TypeReg, ""},
		{"Uppercase.yaml", tar.TypeReg, ""},
		{"symlink.yaml", tar.TypeSymlink, "/etc/passwd"},
		{"hardlink.yaml", tar.TypeLink, "rulepack.manifest.json"},
	}
	for _, tc := range badEntries {
		tarPath := buildCustomTarGz(t, []struct {
			name     string
			data     []byte
			typeflag byte
			linkname string
		}{{name: tc.name, data: []byte(sampleValidRuleYAML), typeflag: tc.typeflag, linkname: tc.linkname}})
		if _, err := InstallRulePackFromTarGz(stateDir, tarPath, []*mldsa.PublicKey{pub}, "2026.12.27.1", false); err == nil {
			t.Fatalf("expected archive entry %q (type %d) to be rejected", tc.name, tc.typeflag)
		}
	}

	// Reject oversized single file (>64 KiB).
	bigDir := writeSampleRuleDir(t, "oversized.yaml", sampleValidRuleYAML+strings.Repeat("#", MaxRulePackFileBytes+1))
	bigTar := filepath.Join(t.TempDir(), "big.tar.gz")
	if _, err := BuildRulePackTarGz(bigDir, "2026.12.28.1", "0.12.12", bigTar, priv); err == nil {
		t.Fatal("expected oversized rule file to be rejected")
	}

	// Reject rollback below active pack version unless allowDowngrade=true.
	rulesDir := writeSampleRuleDir(t, "detached_test.yaml", sampleValidRuleYAML)
	v2Tar := filepath.Join(t.TempDir(), "v2.tar.gz")
	v1Tar := filepath.Join(t.TempDir(), "v1.tar.gz")
	if _, err := BuildRulePackTarGz(rulesDir, "2026.12.28.10", "0.12.12", v2Tar, priv); err != nil {
		t.Fatalf("build v2: %v", err)
	}
	if _, err := BuildRulePackTarGz(rulesDir, "2026.12.28.2", "0.12.12", v1Tar, priv); err != nil {
		t.Fatalf("build v1: %v", err)
	}
	if _, err := InstallRulePackFromTarGz(stateDir, v2Tar, []*mldsa.PublicKey{pub}, "2026.12.27.1", false); err != nil {
		t.Fatalf("install v2: %v", err)
	}
	if _, err := InstallRulePackFromTarGz(stateDir, v1Tar, []*mldsa.PublicKey{pub}, "2026.12.27.1", false); err == nil {
		t.Fatal("expected numeric rollback 2026.12.28.2 < 2026.12.28.10 to be rejected")
	}
	// Break-glass allowDowngrade=true permits explicit rollback to >= embedded baseline.
	if _, err := InstallRulePackFromTarGz(stateDir, v1Tar, []*mldsa.PublicKey{pub}, "2026.12.27.1", true); err != nil {
		t.Fatalf("expected explicit allowDowngrade=true to succeed: %v", err)
	}
	// Even allowDowngrade=true must reject rolling below embedded baseline floor.
	belowEmbTar := filepath.Join(t.TempDir(), "below.tar.gz")
	if _, err := BuildRulePackTarGz(rulesDir, "2026.12.26.1", "0.12.12", belowEmbTar, priv); err != nil {
		t.Fatalf("build belowEmb: %v", err)
	}
	if _, err := InstallRulePackFromTarGz(stateDir, belowEmbTar, []*mldsa.PublicKey{pub}, "2026.12.27.1", true); err == nil {
		t.Fatal("expected rollback below embedded floor to be rejected even with allowDowngrade=true")
	}

	// Reject symlinked rule file during VerifyRulePackDir.
	symDir := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside.yaml")
	if err := os.WriteFile(outside, []byte(sampleValidRuleYAML), 0o600); err != nil {
		t.Fatalf("write outside: %v", err)
	}
	if err := os.Symlink(outside, filepath.Join(symDir, "link.yaml")); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	m := RulePackManifest{
		SchemaVersion:   RulePackSchemaVersion,
		PackVersion:     "2026.12.28.1",
		MinArgusVersion: "0.12.12",
		CreatedAt:       time.Now().UTC().Format(time.RFC3339),
		Files:           []RulePackEntry{{Path: "link.yaml", SHA512: sha512Hex([]byte(sampleValidRuleYAML)), Size: int64(len(sampleValidRuleYAML))}},
	}
	mBytes, _ := json.Marshal(m)
	sig, _ := SignRulePackManifest(mBytes, priv)
	_ = os.WriteFile(filepath.Join(symDir, RulePackManifestFile), mBytes, 0o600)
	_ = os.WriteFile(filepath.Join(symDir, RulePackSignatureFile), sig, 0o600)
	if _, err := VerifyRulePackDir(symDir, []*mldsa.PublicKey{pub}, "2026.12.27.1"); err == nil {
		t.Fatal("expected symlinked YAML inside rulepack dir to be rejected")
	}
}

func TestRulePackURLAllowlistSSRF(t *testing.T) {
	_, pub := generateTestMLDSA87KeyPair(t)
	stateDir := t.TempDir()
	badURLs := []string{
		"http://github.com/bonjoski/argus/releases/download/rules-2026.12.28.1/pack.tar.gz",
		"HTTP://github.com/bonjoski/argus/releases/download/rules-2026.12.28.1/pack.tar.gz",
		"https://github.com:8443/bonjoski/argus/releases/download/rules-2026.12.28.1/pack.tar.gz",
		"https://evil.example.com/pack.tar.gz",
		"https://127.0.0.1/pack.tar.gz",
		"https://169.254.169.254/latest/meta-data/",
		"https://user:pass@github.com/bonjoski/argus/releases/download/rules-1/pack.tar.gz",
	}
	for _, u := range badURLs {
		if _, err := UpdateRulePack(context.Background(), stateDir, u, []*mldsa.PublicKey{pub}, "2026.12.27.1", false); err == nil {
			t.Fatalf("expected URL %q to be rejected", u)
		}
	}
	for _, ipStr := range []string{"100.64.0.1", "100.100.100.200", "198.18.0.1", "192.0.2.1", "240.0.0.1", "64:ff9b::1", "::ffff:100.64.0.1"} {
		if !isBlockedIP(net.ParseIP(ipStr)) {
			t.Fatalf("expected IP %s to be blocked", ipStr)
		}
	}
}

func TestRulePackRound1Regressions(t *testing.T) {
	priv, pub := generateTestMLDSA87KeyPair(t)
	stateDir := t.TempDir()

	// 1. All 101 embedded Quarry YAML files must pass ParseRulesStrict (KnownFields).
	manifest, err := EmbeddedRulePackManifestData()
	if err != nil {
		t.Fatalf("EmbeddedRulePackManifestData: %v", err)
	}
	for _, entry := range manifest.Files {
		data, err := rules.QuarryYAMLFS.ReadFile("quarry/" + entry.Path)
		if err != nil {
			t.Fatalf("read %s: %v", entry.Path, err)
		}
		if _, err := ParseRulesStrict(data); err != nil {
			t.Fatalf("embedded rule %s failed ParseRulesStrict: %v", entry.Path, err)
		}
	}

	// 2. Reject gzip/PAX header bomb (> MaxRulePackUncompressedBytes).
	// Write raw USTAR 'x' (TypeXHeader) blocks directly to gzip because tar.Writer forbids manual TypeXHeader.
	var bombBuf bytes.Buffer
	gw := gzip.NewWriter(&bombBuf)
	paxPayload := []byte(strings.Repeat("10 a=b\n", 100000)) // ~700 KiB per header
	writeRawTarBlock := func(name string, typeflag byte, data []byte) {
		var hdr [512]byte
		copy(hdr[0:100], name)
		copy(hdr[100:108], "0000600\x00")
		copy(hdr[108:116], "0000000\x00")
		copy(hdr[116:124], "0000000\x00")
		copy(hdr[124:136], fmt.Sprintf("%011o\x00", len(data)))
		copy(hdr[136:148], "00000000000\x00")
		copy(hdr[148:156], "        ")
		hdr[156] = typeflag
		copy(hdr[257:263], "ustar\x00")
		copy(hdr[263:265], "00")
		var sum int64
		for _, b := range hdr {
			sum += int64(b)
		}
		copy(hdr[148:156], fmt.Sprintf("%06o\x00 ", sum))
		_, _ = gw.Write(hdr[:])
		_, _ = gw.Write(data)
		if pad := (512 - (len(data) % 512)) % 512; pad > 0 {
			var zeros [512]byte
			_, _ = gw.Write(zeros[:pad])
		}
	}
	for i := 0; i < 8; i++ {
		writeRawTarBlock(fmt.Sprintf("PaxHeader/%d", i), tar.TypeXHeader, paxPayload)
	}
	var eofZeros [1024]byte
	_, _ = gw.Write(eofZeros[:])
	_ = gw.Close()
	bombPath := filepath.Join(t.TempDir(), "bomb.tar.gz")
	if err := os.WriteFile(bombPath, bombBuf.Bytes(), 0o600); err != nil {
		t.Fatalf("write bomb: %v", err)
	}
	if _, err := InstallRulePackFromTarGz(stateDir, bombPath, []*mldsa.PublicKey{pub}, "2026.12.27.1", false); err == nil {
		t.Fatal("expected PAX header gzip bomb to be rejected")
	}

	// 3. Runtime EvaluateActivePackageAdvisoryForEcosystem enforces detached pack.
	rtDir := t.TempDir()
	pubPEM, _ := EncodeMLDSA87PublicKeyPEM(pub)
	pubPath := filepath.Join(rtDir, "trusted_pubkeys.pem")
	_ = os.WriteFile(pubPath, pubPEM, 0o600)
	rulesDir := writeSampleRuleDir(t, "detached_test.yaml", sampleValidRuleYAML)
	packTar := filepath.Join(rtDir, "pack.tar.gz")
	if _, err := BuildRulePackTarGz(rulesDir, "2026.12.28.5", "0.12.12", packTar, priv); err != nil {
		t.Fatalf("build rt pack: %v", err)
	}
	if _, err := InstallRulePackFromTarGz(rtDir, packTar, []*mldsa.PublicKey{pub}, "2026.12.27.1", false); err != nil {
		t.Fatalf("install rt pack: %v", err)
	}
	t.Setenv("ARGUS_STATE_DIR", rtDir)
	t.Setenv("ARGUS_RULEPACK_PUBKEY", pubPath)
	ResetActiveRulePackCache()
	t.Cleanup(ResetActiveRulePackCache)
	alerts, err := EvaluateActivePackageAdvisoryForEcosystem("npm", "evil-detached-pkg", "0.5.0", "")
	if err != nil || len(alerts) == 0 || alerts[0].RuleName != "test_detached_rule" {
		t.Fatalf("expected runtime advisory gate to fire detached rule, got alerts=%+v err=%v", alerts, err)
	}

	// 4. Reject re-signed same pack_version with different content.
	rulesDirAlt := writeSampleRuleDir(t, "detached_test.yaml", strings.ReplaceAll(sampleValidRuleYAML, "evil-detached-pkg", "other-pkg"))
	altTar := filepath.Join(rtDir, "pack-alt.tar.gz")
	if _, err := BuildRulePackTarGz(rulesDirAlt, "2026.12.28.5", "0.12.12", altTar, priv); err != nil {
		t.Fatalf("build alt pack: %v", err)
	}
	if _, err := InstallRulePackFromTarGz(rtDir, altTar, []*mldsa.PublicKey{pub}, "2026.12.27.1", false); err == nil {
		t.Fatal("expected same pack_version with differing content to be rejected")
	}

	// 5. Reject strict PEM trailing/leading garbage & headers.
	if _, err := ParseMLDSA87PublicKeyPEM(append([]byte("garbage\n"), pubPEM...)); err == nil {
		t.Fatal("expected leading garbage before PEM to be rejected")
	}
	if _, err := ParseMLDSA87PublicKeyPEM(append(pubPEM, []byte("trailing\n")...)); err == nil {
		t.Fatal("expected trailing garbage after PEM to be rejected")
	}
	privPEM, _ := EncodeMLDSA87PrivateKeyPEM(priv)
	if _, err := ParseMLDSA87PrivateKeyPEM(append(privPEM, []byte("trailing\n")...)); err == nil {
		t.Fatal("expected trailing garbage after private PEM to be rejected")
	}

	// 6. Reject unknown YAML fields and >512 multi-document rules.
	unknownYAML := sampleValidRuleYAML + "unexpected_key: true\n"
	unknownDir := writeSampleRuleDir(t, "unknown.yaml", unknownYAML)
	if _, err := BuildRulePackTarGz(unknownDir, "2026.12.28.1", "0.12.12", filepath.Join(t.TempDir(), "u.tar.gz"), priv); err == nil {
		t.Fatal("expected unknown YAML field to be rejected")
	}
	var multiDoc strings.Builder
	for i := 0; i < MaxRulePackFiles+1; i++ {
		if i > 0 {
			multiDoc.WriteString("---\n")
		}
		multiDoc.WriteString(strings.ReplaceAll(sampleValidRuleYAML, "test_detached_rule", fmt.Sprintf("r_%d", i)))
	}
	multiDir := t.TempDir()
	chunk := MaxRulePackFiles + 1
	perFile := 10
	for i := 0; i < (chunk+perFile-1)/perFile; i++ {
		var sb strings.Builder
		for j := 0; j < perFile && i*perFile+j < chunk; j++ {
			if j > 0 {
				sb.WriteString("---\n")
			}
			sb.WriteString(strings.ReplaceAll(sampleValidRuleYAML, "test_detached_rule", fmt.Sprintf("r_%d", i*perFile+j)))
		}
		_ = os.WriteFile(filepath.Join(multiDir, fmt.Sprintf("chunk_%02d.yaml", i)), []byte(sb.String()), 0o600)
	}
	if _, err := BuildRulePackTarGz(multiDir, "2026.12.28.1", "0.12.12", filepath.Join(t.TempDir(), "m.tar.gz"), priv); err == nil {
		t.Fatal("expected >512 total parsed rules to be rejected")
	}

	// 7. Reject impossible calendar date & leading-zero pack_version.
	for _, badVer := range []string{"2026.02.31.1", "2026.12.28.01", "2026.13.01.1"} {
		if _, err := parsePackVersionTuple(badVer); err == nil {
			t.Fatalf("expected invalid pack_version %q to be rejected", badVer)
		}
	}

	// 8. Reject min_argus_version > current argus version.
	SetCurrentArgusVersion("0.12.12")
	t.Cleanup(func() { SetCurrentArgusVersion("") })
	futureTar := filepath.Join(t.TempDir(), "future.tar.gz")
	if _, err := BuildRulePackTarGz(rulesDir, "2026.12.29.1", "99.0.0", futureTar, priv); err != nil {
		t.Fatalf("build futureTar: %v", err)
	}
	if _, err := InstallRulePackFromTarGz(t.TempDir(), futureTar, []*mldsa.PublicKey{pub}, "2026.12.27.1", false); err == nil {
		t.Fatal("expected min_argus_version 99.0.0 > 0.12.12 to be rejected")
	}
}

func TestRulePackConcurrentN8Race(t *testing.T) {
	priv, pub := generateTestMLDSA87KeyPair(t)
	rulesDir := writeSampleRuleDir(t, "detached_test.yaml", sampleValidRuleYAML)
	stateDir := t.TempDir()

	tars := make([]string, 4)
	for i := range tars {
		p := filepath.Join(t.TempDir(), fmt.Sprintf("pack-%d.tar.gz", i))
		ver := fmt.Sprintf("2026.12.28.%d", i+1)
		if _, err := BuildRulePackTarGz(rulesDir, ver, "0.12.12", p, priv); err != nil {
			t.Fatalf("build pack %s: %v", ver, err)
		}
		tars[i] = p
	}

	var wg sync.WaitGroup
	errCh := make(chan error, 16)
	// 8 concurrent readers + 2 concurrent updaters.
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				loaded, status, err := LoadVerifiedRules(stateDir, rules.QuarryYAMLFS, "2026.12.27.1", []*mldsa.PublicKey{pub})
				if err != nil {
					errCh <- fmt.Errorf("reader error: %w", err)
					return
				}
				if len(loaded) == 0 || (status.Source != RulePackSourceEmbedded && status.Source != RulePackSourceDetached) {
					errCh <- fmt.Errorf("unexpected reader state: %+v len=%d", status, len(loaded))
					return
				}
			}
		}()
	}
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for _, tp := range tars {
				if _, err := InstallRulePackFromTarGz(stateDir, tp, []*mldsa.PublicKey{pub}, "2026.12.27.1", false); err != nil {
					// Monotonic rollback rejection between racing updaters is expected and fail-closed.
					if !strings.Contains(err.Error(), "rollback rejected") {
						errCh <- fmt.Errorf("updater %d unexpected error: %w", id, err)
						return
					}
				}
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
}

func TestConcurrentInstallRulePackFromTarGz_N8(t *testing.T) {
	stateDir := t.TempDir()
	priv, pub := generateTestMLDSA87KeyPair(t)
	rulesDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(rulesDir, "r1.yaml"), []byte(sampleValidRuleYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	tars := make([]string, 8)
	for i := range tars {
		p := filepath.Join(t.TempDir(), fmt.Sprintf("pack-%d.tar.gz", i))
		ver := fmt.Sprintf("2026.12.29.%d", i+1)
		if _, err := BuildRulePackTarGz(rulesDir, ver, "0.12.12", p, priv); err != nil {
			t.Fatal(err)
		}
		tars[i] = p
	}
	var wg sync.WaitGroup
	errCh := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			if _, err := InstallRulePackFromTarGz(stateDir, tars[idx], []*mldsa.PublicKey{pub}, "2026.12.27.1", false); err != nil {
				if !strings.Contains(err.Error(), "rollback rejected") {
					errCh <- err
				}
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent N=8 rulepack install error: %v", err)
	}
}

func FuzzVerifyRulePackManifest(f *testing.F) {
	f.Add(rules.EmbeddedRulePackManifest)
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"schema_version":"argus-rulepack-v1","unknown":true}`))
	f.Add([]byte(`{"schema_version":"argus-rulepack-v1","pack_version":"2026.12.27.1","min_argus_version":"0.12.12","created_at":"2026-12-27T00:00:00Z","files":[{"path":"../a.yaml","sha512":"` + strings.Repeat("a", 128) + `","size":10}]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		m, err := parseStrictManifest(data)
		if err != nil {
			return
		}
		if m.SchemaVersion != RulePackSchemaVersion {
			t.Fatalf("accepted invalid schema_version %q", m.SchemaVersion)
		}
		for _, entry := range m.Files {
			if !rulePackFilenameRe.MatchString(entry.Path) {
				t.Fatalf("accepted disallowed path %q", entry.Path)
			}
			if entry.Size <= 0 || entry.Size > MaxRulePackFileBytes {
				t.Fatalf("accepted out-of-bounds size %d", entry.Size)
			}
		}
	})
}
