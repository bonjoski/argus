package cache

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"bonjoski/argus/internal/model"
)

func TestSQLiteStore_ProvenanceAndReport(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := context.Background()
		store, err := NewSQLiteStore(":memory:")
		if err != nil {
			t.Fatalf("failed to create in-memory store: %v", err)
		}
		defer func() { _ = store.Close() }()

		prov := &model.PackageProvenance{
			Name:            "test-pkg",
			Ecosystem:       model.EcosystemNPM,
			ResolvedVersion: "1.0.0",
			IntegrityHash:   "sha512-abc123xyz",
			WeeklyDownloads: 5000,
			TotalReleases:   3,
		}

		// 1. Set Provenance with 1 hour TTL
		if err = store.SetProvenance(ctx, prov, "etag-1", time.Hour); err != nil {
			t.Fatalf("failed to set provenance: %v", err)
		}

		// 2. Get Provenance (Cache Hit)
		gotProv, etag, hit, err := store.GetProvenance(ctx, model.EcosystemNPM, "test-pkg", "1.0.0", "sha512-abc123xyz")
		if err != nil {
			t.Fatalf("failed to get provenance: %v", err)
		}
		if !hit {
			t.Fatalf("expected cache hit, got miss")
		}
		if gotProv.Name != "test-pkg" || gotProv.WeeklyDownloads != 5000 || etag != "etag-1" {
			t.Errorf("unexpected provenance data: %+v, etag: %s", gotProv, etag)
		}

		// 3. Set Report with short TTL and test expiry
		report := &model.RiskReport{
			Package:         "test-pkg",
			Ecosystem:       model.EcosystemNPM,
			ResolvedVersion: "1.0.0",
			TotalScore:      15,
			RiskLevel:       model.RiskLevelLow,
		}
		if err = store.SetReport(ctx, report, "etag-2", 10*time.Millisecond); err != nil {
			t.Fatalf("failed to set report: %v", err)
		}

		time.Sleep(25 * time.Millisecond)

		// Report should be expired now
		_, gotEtag, hit, err := store.GetReport(ctx, model.EcosystemNPM, "test-pkg", "1.0.0")
		if err != nil {
			t.Fatalf("unexpected error getting report: %v", err)
		}
		if hit {
			t.Errorf("expected expired report to not be a hit")
		}
		if gotEtag != "etag-2" {
			t.Errorf("expected etag 'etag-2', got %s", gotEtag)
		}

		// 4. Test Prune
		pruned, err := store.Prune(ctx)
		if err != nil {
			t.Fatalf("failed to prune: %v", err)
		}
		if pruned != 1 {
			t.Errorf("expected 1 pruned entry, got %d", pruned)
		}

		// 5. Test Stats
		stats, err := store.Stats(ctx)
		if err != nil {
			t.Fatalf("failed to get stats: %v", err)
		}
		if stats.TotalEntries != 1 {
			t.Errorf("expected 1 remaining total entry, got %d", stats.TotalEntries)
		}
	})
}

func TestSQLiteStore_DeleteAndClear(t *testing.T) {
	ctx := context.Background()
	store, err := NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatalf("failed to create in-memory store: %v", err)
	}
	defer func() { _ = store.Close() }()

	seed := func(eco model.Ecosystem, pkg, ver, hash string) {
		t.Helper()
		p := &model.PackageProvenance{
			Name:            pkg,
			Ecosystem:       eco,
			ResolvedVersion: ver,
			IntegrityHash:   hash,
		}
		if err := store.SetProvenance(ctx, p, "etag", time.Hour); err != nil {
			t.Fatalf("SetProvenance(%s:%s@%s): %v", eco, pkg, ver, err)
		}
		r := &model.RiskReport{
			Package:         pkg,
			Ecosystem:       eco,
			ResolvedVersion: ver,
			IntegrityHash:   hash,
			TotalScore:      10,
			RiskLevel:       model.RiskLevelLow,
		}
		if err := store.SetReport(ctx, r, "etag", time.Hour); err != nil {
			t.Fatalf("SetReport(%s:%s@%s): %v", eco, pkg, ver, err)
		}
	}

	seed(model.EcosystemNPM, "alpha", "1.0.0", "sha512-a1")
	seed(model.EcosystemNPM, "alpha", "2.0.0", "sha512-a2")
	seed(model.EcosystemPyPI, "alpha", "1.0.0", "sha256-py1")
	seed(model.EcosystemNPM, "beta", "1.0.0", "sha512-b1")

	// Version-scoped delete only removes npm:alpha@1.0.0 (prov + report = 2 rows).
	deleted, err := store.Delete(ctx, model.EcosystemNPM, "alpha", "1.0.0")
	if err != nil {
		t.Fatalf("Delete version-scoped: %v", err)
	}
	if deleted != 2 {
		t.Fatalf("expected 2 deleted rows for npm:alpha@1.0.0, got %d", deleted)
	}
	if _, _, hit, _ := store.GetReport(ctx, model.EcosystemNPM, "alpha", "1.0.0"); hit {
		t.Fatalf("expected npm:alpha@1.0.0 to be deleted")
	}
	if _, _, hit, _ := store.GetReport(ctx, model.EcosystemNPM, "alpha", "2.0.0"); !hit {
		t.Fatalf("expected npm:alpha@2.0.0 to remain")
	}
	if _, _, hit, _ := store.GetReport(ctx, model.EcosystemPyPI, "alpha", "1.0.0"); !hit {
		t.Fatalf("expected pypi:alpha@1.0.0 to remain (ecosystem isolation)")
	}

	// Empty-version delete removes remaining npm:alpha versions (2.0.0 prov + report = 2 rows).
	deleted, err = store.Delete(ctx, model.EcosystemNPM, "alpha", "")
	if err != nil {
		t.Fatalf("Delete all versions: %v", err)
	}
	if deleted != 2 {
		t.Fatalf("expected 2 deleted rows for npm:alpha, got %d", deleted)
	}
	if _, _, hit, _ := store.GetReport(ctx, model.EcosystemPyPI, "alpha", "1.0.0"); !hit {
		t.Fatalf("expected pypi:alpha@1.0.0 to remain after deleting npm:alpha")
	}

	// Clear removes all remaining entries (pypi:alpha@1.0.0 + npm:beta@1.0.0 = 4 rows).
	cleared, err := store.Clear(ctx)
	if err != nil {
		t.Fatalf("Clear: %v", err)
	}
	if cleared != 4 {
		t.Fatalf("expected 4 cleared rows, got %d", cleared)
	}
	stats, err := store.Stats(ctx)
	if err != nil {
		t.Fatalf("Stats: %v", err)
	}
	if stats.TotalEntries != 0 {
		t.Fatalf("expected 0 entries after Clear, got %d", stats.TotalEntries)
	}
}

func TestSQLiteStore_PoolBoundsAndPragmasBurst(t *testing.T) {
	ctx := context.Background()

	// 1. In-memory DB must stay pinned to a single non-recycling connection.
	memStore, err := NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatalf("NewSQLiteStore(:memory:): %v", err)
	}
	defer func() { _ = memStore.Close() }()
	if got := memStore.db.Stats().MaxOpenConnections; got != 1 {
		t.Fatalf("expected :memory: MaxOpenConnections=1, got %d", got)
	}

	// 2. File-backed DB must configure bounded pool + WAL/busy_timeout/foreign_keys/wal_autocheckpoint.
	dbPath := filepath.Join(t.TempDir(), "pool test#1.db")
	store, err := NewSQLiteStore(dbPath)
	if err != nil {
		t.Fatalf("NewSQLiteStore(file): %v", err)
	}
	defer func() { _ = store.Close() }()

	if got := store.db.Stats().MaxOpenConnections; got != defaultSQLiteMaxOpenConns {
		t.Fatalf("expected MaxOpenConnections=%d, got %d", defaultSQLiteMaxOpenConns, got)
	}

	assertSQLitePragmas(t, ctx, "primary", store.db)

	// Verify DSN _pragma= settings also apply on a second distinct pooled *sql.Conn.
	c1, err := store.db.Conn(ctx)
	if err != nil {
		t.Fatalf("db.Conn 1: %v", err)
	}
	defer func() { _ = c1.Close() }()
	c2, err := store.db.Conn(ctx)
	if err != nil {
		t.Fatalf("db.Conn 2: %v", err)
	}
	defer func() { _ = c2.Close() }()

	assertSQLitePragmas(t, ctx, "conn2", c2)
	_ = c1.Close()
	_ = c2.Close()

	// 3. Burst N=16 concurrent readers/writers and verify OpenConnections never exceeds the cap.
	const workers = 16
	var wg sync.WaitGroup
	errCh := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			pkg := fmt.Sprintf("burst-pkg-%d", id)
			prov := &model.PackageProvenance{
				Name:            pkg,
				Ecosystem:       model.EcosystemNPM,
				ResolvedVersion: "1.0.0",
				IntegrityHash:   fmt.Sprintf("sha512-%d", id),
			}
			if err := store.SetProvenance(ctx, prov, "etag", time.Hour); err != nil {
				errCh <- fmt.Errorf("SetProvenance %d: %w", id, err)
				return
			}
			if open := store.db.Stats().OpenConnections; open > defaultSQLiteMaxOpenConns {
				errCh <- fmt.Errorf("OpenConnections %d exceeded cap %d", open, defaultSQLiteMaxOpenConns)
				return
			}
			if _, _, hit, err := store.GetProvenance(ctx, model.EcosystemNPM, pkg, "1.0.0", prov.IntegrityHash); err != nil || !hit {
				errCh <- fmt.Errorf("GetProvenance %d: hit=%v err=%w", id, hit, err)
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for burstErr := range errCh {
		t.Error(burstErr)
	}
}

type sqliteRowQuerier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func assertSQLitePragmas(t *testing.T, ctx context.Context, label string, q sqliteRowQuerier) {
	t.Helper()

	var journalMode string
	if err := q.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&journalMode); err != nil {
		t.Fatalf("%s PRAGMA journal_mode: %v", label, err)
	}
	if !strings.EqualFold(journalMode, "wal") {
		t.Fatalf("%s expected journal_mode=wal, got %q", label, journalMode)
	}

	var busyTimeout, foreignKeys, synchronous, autocheckpoint int
	if err := q.QueryRowContext(ctx, "PRAGMA busy_timeout").Scan(&busyTimeout); err != nil {
		t.Fatalf("%s PRAGMA busy_timeout: %v", label, err)
	}
	if busyTimeout != 5000 {
		t.Fatalf("%s expected busy_timeout=5000, got %d", label, busyTimeout)
	}
	if err := q.QueryRowContext(ctx, "PRAGMA foreign_keys").Scan(&foreignKeys); err != nil {
		t.Fatalf("%s PRAGMA foreign_keys: %v", label, err)
	}
	if foreignKeys != 1 {
		t.Fatalf("%s expected foreign_keys=1, got %d", label, foreignKeys)
	}
	if err := q.QueryRowContext(ctx, "PRAGMA synchronous").Scan(&synchronous); err != nil {
		t.Fatalf("%s PRAGMA synchronous: %v", label, err)
	}
	if synchronous != 1 {
		t.Fatalf("%s expected synchronous=1 (NORMAL), got %d", label, synchronous)
	}
	if err := q.QueryRowContext(ctx, "PRAGMA wal_autocheckpoint").Scan(&autocheckpoint); err != nil {
		t.Fatalf("%s PRAGMA wal_autocheckpoint: %v", label, err)
	}
	if autocheckpoint != 1000 {
		t.Fatalf("%s expected wal_autocheckpoint=1000, got %d", label, autocheckpoint)
	}
}

func TestBuildSQLiteDSN_SpecialCharsAndWindowsPaths(t *testing.T) {
	cases := []struct {
		name    string
		rawPath string
		isAbs   bool
		want    string
	}{
		{
			name:    "posix_special_chars",
			rawPath: "/tmp/argus ?#%100/cache #1.db",
			isAbs:   true,
			want:    "file:///tmp/argus%20%3F%23%25100/cache%20%231.db?" + sqlitePragmaQuery,
		},
		{
			name:    "windows_drive_backslash",
			rawPath: `C:\Users\alice\.argus\cache #1.db`,
			isAbs:   true,
			want:    "file:///C:/Users/alice/.argus/cache%20%231.db?" + sqlitePragmaQuery,
		},
		{
			name:    "windows_unc_backslash",
			rawPath: `\\server\share\argus\cache.db`,
			isAbs:   true,
			want:    "file:////server/share/argus/cache.db?" + sqlitePragmaQuery,
		},
		{
			name:    "relative_fallback_omits_host",
			rawPath: "sub/cache ?#1.db",
			isAbs:   false,
			want:    "file:sub/cache%20%3F%231.db?" + sqlitePragmaQuery,
		},
		{
			name:    "relative_bare_filename",
			rawPath: "cache.db",
			isAbs:   false,
			want:    "file:cache.db?" + sqlitePragmaQuery,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := formatSQLiteFileURI(tc.rawPath, tc.isAbs)
			if got != tc.want {
				t.Fatalf("formatSQLiteFileURI(%q, %v) = %q, want %q", tc.rawPath, tc.isAbs, got, tc.want)
			}
		})
	}
}

func TestNewSQLiteStore_RejectsSymlinkedSidecar(t *testing.T) {
	for _, suffix := range []string{"-wal", "-shm"} {
		t.Run(suffix, func(t *testing.T) {
			dir := t.TempDir()
			target := filepath.Join(dir, "victim.txt")
			if err := os.WriteFile(target, []byte("keep"), 0644); err != nil {
				t.Fatalf("write target: %v", err)
			}
			dbPath := filepath.Join(dir, "cache.db")
			sidecar := dbPath + suffix
			if err := os.Symlink(target, sidecar); err != nil {
				t.Fatalf("symlink sidecar: %v", err)
			}

			store, err := NewSQLiteStore(dbPath)
			if err == nil {
				_ = store.Close()
				t.Fatalf("expected NewSQLiteStore to reject symlinked sidecar %s", sidecar)
			}
			if !strings.Contains(err.Error(), "symlink") {
				t.Fatalf("expected symlink error, got: %v", err)
			}
			fi, statErr := os.Stat(target)
			if statErr != nil {
				t.Fatalf("stat target: %v", statErr)
			}
			if fi.Mode().Perm() != 0644 {
				t.Fatalf("target permissions mutated through symlink: got %o", fi.Mode().Perm())
			}
		})
	}
}
