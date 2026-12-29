package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"bonjoski/argus/internal/cache"
	"bonjoski/argus/internal/model"
)

func seedCLICacheEntry(t *testing.T, dbPath string, eco model.Ecosystem, pkg, ver, hash string) {
	t.Helper()
	store, err := cache.NewSQLiteStore(dbPath)
	if err != nil {
		t.Fatalf("open cache %s: %v", dbPath, err)
	}
	defer store.Close()

	ctx := context.Background()
	if err := store.SetProvenance(ctx, &model.PackageProvenance{
		Name:            pkg,
		Ecosystem:       eco,
		ResolvedVersion: ver,
		IntegrityHash:   hash,
	}, "etag", time.Hour); err != nil {
		t.Fatalf("SetProvenance: %v", err)
	}
	if err := store.SetReport(ctx, &model.RiskReport{
		Package:         pkg,
		Ecosystem:       eco,
		ResolvedVersion: ver,
		IntegrityHash:   hash,
		TotalScore:      10,
		RiskLevel:       model.RiskLevelLow,
	}, "etag", time.Hour); err != nil {
		t.Fatalf("SetReport: %v", err)
	}
}

func TestCacheCLI_DeleteAndClear(t *testing.T) {
	stateDir := t.TempDir()
	t.Setenv("ARGUS_STATE_DIR", stateDir)
	dbPath := filepath.Join(stateDir, "cache.db")

	seedCLICacheEntry(t, dbPath, model.EcosystemNPM, "fsevents", "2.3.3", "sha512-fs")
	seedCLICacheEntry(t, dbPath, model.EcosystemNPM, "lodash", "4.17.20", "sha512-l1")
	seedCLICacheEntry(t, dbPath, model.EcosystemNPM, "lodash", "4.17.21", "sha512-l2")
	seedCLICacheEntry(t, dbPath, model.EcosystemNPM, "express", "4.19.2", "sha512-ex")
	seedCLICacheEntry(t, dbPath, model.EcosystemPyPI, "requests", "2.32.0", "sha256-req")

	// 1. Delete via <ecosystem>:<package>@<version>
	var out, errBuf bytes.Buffer
	if code := executeArgs([]string{"cache", "delete", "npm:fsevents@2.3.3"}, &out, &errBuf); code != 0 {
		t.Fatalf("cache delete npm:fsevents@2.3.3 exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "Deleted 2 cache entries for npm:fsevents@2.3.3") {
		t.Fatalf("unexpected output: %q", out.String())
	}

	// 2. Delete all versions via <ecosystem> <package>
	out.Reset()
	errBuf.Reset()
	if code := executeArgs([]string{"cache", "delete", "npm", "lodash"}, &out, &errBuf); code != 0 {
		t.Fatalf("cache delete npm lodash exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "Deleted 4 cache entries for npm:lodash") {
		t.Fatalf("unexpected output: %q", out.String())
	}

	// 3. Delete via -e <ecosystem> <package>@<version>
	out.Reset()
	errBuf.Reset()
	if code := executeArgs([]string{"cache", "delete", "-e", "npm", "express@4.19.2"}, &out, &errBuf); code != 0 {
		t.Fatalf("cache delete -e npm express@4.19.2 exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "Deleted 2 cache entries for npm:express@4.19.2") {
		t.Fatalf("unexpected output: %q", out.String())
	}

	// 4. Clear remaining (pypi:requests@2.32.0 = 2 rows)
	out.Reset()
	errBuf.Reset()
	if code := executeArgs([]string{"cache", "clear"}, &out, &errBuf); code != 0 {
		t.Fatalf("cache clear exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "Cleared 2 cache entries") {
		t.Fatalf("unexpected output: %q", out.String())
	}

	// 5. Clear must reject unexpected positional arguments (cobra.NoArgs).
	out.Reset()
	errBuf.Reset()
	if code := executeArgs([]string{"cache", "clear", "npm:lodash"}, &out, &errBuf); code == 0 {
		t.Fatalf("expected cache clear with stray arg to fail, got exit=0 stdout=%q", out.String())
	}
}

func TestCacheCLI_MissingDBDoesNotMaterializeFile(t *testing.T) {
	stateDir := t.TempDir()
	t.Setenv("ARGUS_STATE_DIR", stateDir)
	dbPath := filepath.Join(stateDir, "cache.db")

	var out, errBuf bytes.Buffer
	if code := executeArgs([]string{"cache", "delete", "npm:fsevents@2.3.3"}, &out, &errBuf); code != 0 {
		t.Fatalf("cache delete missing db exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "Deleted 0 cache entries for npm:fsevents@2.3.3") {
		t.Fatalf("unexpected delete output: %q", out.String())
	}
	if _, err := os.Lstat(dbPath); !os.IsNotExist(err) {
		t.Fatalf("expected cache delete not to create %s, err=%v", dbPath, err)
	}

	out.Reset()
	errBuf.Reset()
	if code := executeArgs([]string{"cache", "clear"}, &out, &errBuf); code != 0 {
		t.Fatalf("cache clear missing db exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "Cleared 0 cache entries") {
		t.Fatalf("unexpected clear output: %q", out.String())
	}
	if _, err := os.Lstat(dbPath); !os.IsNotExist(err) {
		t.Fatalf("expected cache clear not to create %s, err=%v", dbPath, err)
	}
}
