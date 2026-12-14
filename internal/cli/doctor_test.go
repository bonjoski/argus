package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"bonjoski/argus/internal/cache"
	"bonjoski/argus/pkg/ux"
)

func TestArgusDoctor_CleanHomeIsReadOnly(t *testing.T) {
	home := t.TempDir()
	work := t.TempDir()
	t.Setenv("HOME", home)
	oldWd, _ := os.Getwd()
	_ = os.Chdir(work)
	defer func() { _ = os.Chdir(oldWd) }()

	rep := runArgusDoctor(false)
	if rep.HasFailures || rep.HasWarnings {
		t.Fatalf("clean home should have 0 failures/warnings, got %+v", rep)
	}
	if rep.OverallStatus != "PASS" {
		t.Errorf("expected PASS overall on clean home, got %q", rep.OverallStatus)
	}
	if _, err := os.Lstat(filepath.Join(home, ".argus")); !os.IsNotExist(err) {
		t.Errorf("doctor created ~/.argus on clean home without --fix")
	}
}

func TestArgusDoctor_RefusesSymlinkedWALSidecarAndCorruptPolicy(t *testing.T) {
	home := t.TempDir()
	work := t.TempDir()
	t.Setenv("HOME", home)
	oldWd, _ := os.Getwd()
	_ = os.Chdir(work)
	defer func() { _ = os.Chdir(oldWd) }()

	dbPath, err := cache.DefaultCachePath()
	if err != nil {
		t.Fatal(err)
	}
	store, err := cache.NewSQLiteStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	_ = store.Close()

	// Replace -wal with symlink -> must FAIL closed
	walPath := dbPath + "-wal"
	_ = os.Remove(walPath)
	outside := filepath.Join(t.TempDir(), "outside.wal")
	_ = os.WriteFile(outside, []byte("evil"), 0600)
	if err := os.Symlink(outside, walPath); err != nil {
		t.Skipf("symlink creation unsupported: %v", err)
	}

	// Corrupt .argusrc.yaml -> policy-config check must FAIL
	if err := os.WriteFile(filepath.Join(work, ".argusrc.yaml"), []byte("threshold: [unclosed\n"), 0600); err != nil {
		t.Fatal(err)
	}

	rep := runArgusDoctor(false)
	if !rep.HasFailures {
		t.Fatalf("expected HasFailures=true on symlinked WAL and corrupt policy, got %+v", rep)
	}
	byID := map[string]DoctorCheck{}
	for _, c := range rep.Checks {
		byID[c.ID] = c
	}
	if byID["cache-sqlite"].Status != "FAIL" {
		t.Errorf("expected cache-sqlite FAIL on symlinked -wal, got %+v", byID["cache-sqlite"])
	}
	if byID["policy-config"].Status != "FAIL" {
		t.Errorf("expected policy-config FAIL on invalid YAML, got %+v", byID["policy-config"])
	}
}

func TestArgusDoctor_CLIFixRepairsLoosePerms(t *testing.T) {
	home := t.TempDir()
	work := t.TempDir()
	t.Setenv("HOME", home)
	oldWd, _ := os.Getwd()
	_ = os.Chdir(work)
	defer func() { _ = os.Chdir(oldWd) }()

	dbPath, err := cache.DefaultCachePath()
	if err != nil {
		t.Fatal(err)
	}
	store, err := cache.NewSQLiteStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	_ = store.Close()

	// Loosen mode to 0644 -> doctor warns, --strict fails, --fix restores 0600
	_ = os.Chmod(dbPath, 0644)
	repWarn := runArgusDoctor(false)
	if !repWarn.HasWarnings {
		t.Fatalf("expected warning on 0644 cache.db, got %+v", repWarn)
	}

	var buf bytes.Buffer
	oldStdout := os.Stdout
	r, w, _ := os.Pipe()
	os.Stdout = w
	jsonOutput = true
	cmd := newDoctorCmd()
	cmd.SetArgs([]string{"--fix"})
	execErr := cmd.Execute()
	_ = w.Close()
	os.Stdout = oldStdout
	jsonOutput = false
	_, _ = buf.ReadFrom(r)

	if execErr != nil {
		t.Fatalf("doctor --fix failed: %v", execErr)
	}
	var fixedRep DoctorReport
	if err := json.Unmarshal(buf.Bytes(), &fixedRep); err != nil {
		t.Fatalf("invalid doctor --json output: %v\n%s", err, buf.String())
	}
	if fixedRep.HasFailures || fixedRep.HasWarnings || len(fixedRep.FixesApplied) == 0 {
		t.Errorf("expected doctor --fix to resolve loose perms, got %+v", fixedRep)
	}
	fi, _ := os.Lstat(dbPath)
	if fi.Mode().Perm() != 0600 {
		t.Errorf("expected 0600 after --fix, got %04o", fi.Mode().Perm())
	}
}

func TestArgusDoctor_LooseDirDoesNotShortCircuitSymlinkedWAL(t *testing.T) {
	home := t.TempDir()
	work := t.TempDir()
	t.Setenv("HOME", home)
	oldWd, _ := os.Getwd()
	_ = os.Chdir(work)
	defer func() { _ = os.Chdir(oldWd) }()

	dbPath, err := cache.DefaultCachePath()
	if err != nil {
		t.Fatal(err)
	}
	store, err := cache.NewSQLiteStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	_ = store.Close()
	_ = os.Chmod(filepath.Dir(dbPath), 0o755)
	walPath := dbPath + "-wal"
	_ = os.Remove(walPath)
	outside := filepath.Join(t.TempDir(), "outside.wal")
	_ = os.WriteFile(outside, []byte("evil"), 0600)
	if err := os.Symlink(outside, walPath); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	rep := runArgusDoctor(false)
	if !rep.HasFailures {
		t.Fatalf("expected failure for symlinked WAL despite loose dir, got %+v", rep)
	}
}

func TestArgusDoctor_RegressionHardening(t *testing.T) {
	home := t.TempDir()
	work := t.TempDir()
	t.Setenv("HOME", home)
	oldWd, _ := os.Getwd()
	_ = os.Chdir(work)
	defer func() { _ = os.Chdir(oldWd) }()

	// (a) 0775 group-writable ~/.argus/quarantine fails quarantine-dir check
	qDir := filepath.Join(home, ".argus", "quarantine")
	if err := os.MkdirAll(qDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Dir(qDir), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(qDir, 0775); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(qDir, 0700) })

	// (b) 0400 read-only cache.db passes cache-sqlite (proving file: mode=ro)
	dbPath, err := cache.DefaultCachePath()
	if err != nil {
		t.Fatal(err)
	}
	store, err := cache.NewSQLiteStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	_ = store.Close()
	_ = os.Remove(dbPath + "-wal")
	_ = os.Remove(dbPath + "-shm")
	if err := os.Chmod(dbPath, 0400); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dbPath, 0600) })

	rep := runArgusDoctor(false)
	if !rep.HasFailures {
		t.Fatalf("expected HasFailures=true on 0775 quarantine dir, got %+v", rep)
	}
	byID := map[string]DoctorCheck{}
	for _, c := range rep.Checks {
		byID[c.ID] = c
	}
	if byID["quarantine-store"].Status != "FAIL" {
		t.Errorf("expected quarantine-store FAIL on 0775 dir, got %+v", byID["quarantine-store"])
	}
	if byID["cache-sqlite"].Status != "PASS" {
		t.Errorf("expected cache-sqlite PASS on 0400 read-only DB, got %+v", byID["cache-sqlite"])
	}

	// (c) Positional args return *ux.FixForwardError with ExitCode == 2
	cmd := newDoctorCmd()
	cmd.SetArgs([]string{"extra"})
	execErr := cmd.Execute()
	var ffErr *ux.FixForwardError
	if !errors.As(execErr, &ffErr) || ffErr.ExitCode != 2 {
		t.Errorf("expected *ux.FixForwardError with ExitCode=2, got %v", execErr)
	}
}
