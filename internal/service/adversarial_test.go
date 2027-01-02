package service

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"bonjoski/argus/internal/cache"
	"bonjoski/argus/internal/heuristics"
	"bonjoski/argus/internal/model"
	"bonjoski/argus/internal/registry"
	"bonjoski/argus/internal/vcs"
)

type stubAdapter struct {
	calls   atomic.Int64
	prov    *model.PackageProvenance
	entered chan struct{}
	release chan struct{}
}

func (a *stubAdapter) Ecosystem() model.Ecosystem { return model.EcosystemNPM }
func (a *stubAdapter) FetchProvenance(_ context.Context, _, _ string) (*model.PackageProvenance, string, error) {
	a.calls.Add(1)
	if a.entered != nil {
		select {
		case a.entered <- struct{}{}:
		default:
		}
	}
	if a.release != nil {
		<-a.release
	}
	cp := *a.prov
	return &cp, "etag-stub", nil
}

type failingVCSVerifier struct{}

func (failingVCSVerifier) Verify(_ context.Context, _ model.Ecosystem, _, _ string) (*vcs.VCSResult, error) {
	return nil, errors.New("simulated VCS timeout")
}

// ARG-04 & ARG-07: Never cache degraded sub-probe ALLOW verdicts, enforce 0600 IntegrityHash-bound cache,
// and deduplicate N=8 concurrent identical Vet requests via singleflight.
func TestAdversarial_ARG04_DegradedSubProbeNotCachedAndIntegrityBound(t *testing.T) {
	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "cache.db")

	store, err := cache.NewSQLiteStore(dbPath)
	if err != nil {
		t.Fatalf("NewSQLiteStore failed: %v", err)
	}
	defer func() { _ = store.Close() }()

	fi, err := os.Lstat(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if perm := fi.Mode().Perm(); perm != 0600 {
		t.Fatalf("expected 0600 permissions on cache.db, got %04o", perm)
	}

	adapter := &stubAdapter{
		prov: &model.PackageProvenance{
			Name:              "established-lib",
			Ecosystem:         model.EcosystemNPM,
			ResolvedVersion:   "2.0.0",
			FirstReleaseDate:  time.Now().Add(-400 * 24 * time.Hour),
			LatestReleaseDate: time.Now().Add(-30 * 24 * time.Hour),
			TotalReleases:     12,
			WeeklyDownloads:   100000,
			IntegrityHash:     "sha512-authentic-v200",
			RepositoryURL:     "https://github.com/org/established-lib",
		},
	}

	// 1. With failing VCS sub-probe, ALLOW report MUST NOT be cached for 24h
	degradedSvc := NewVettingService(store, []registry.Adapter{adapter}, failingVCSVerifier{}, heuristics.DefaultEngine(), 24*time.Hour)
	rep, err := degradedSvc.Vet(context.Background(), model.EcosystemNPM, "established-lib", "2.0.0")
	if err != nil {
		t.Fatalf("Vet failed: %v", err)
	}
	if rep.TotalScore >= 50 {
		t.Fatalf("expected low score, got %d", rep.TotalScore)
	}
	if _, _, hit, _ := store.GetReport(context.Background(), model.EcosystemNPM, "established-lib", "2.0.0"); hit {
		t.Fatalf("SECURITY BYPASS: degraded sub-probe ALLOW verdict was cached in SQLite!")
	}

	// 2. Healthy Vet under N=8 concurrency coalesces via singleflight and binds cache to IntegrityHash
	synctest.Test(t, func(t *testing.T) {
		adapter.calls.Store(0)
		adapter.entered = make(chan struct{}, 1)
		adapter.release = make(chan struct{})
		healthySvc := NewVettingService(store, []registry.Adapter{adapter}, nil, heuristics.DefaultEngine(), 24*time.Hour)

		var wg sync.WaitGroup
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				r, vErr := healthySvc.Vet(context.Background(), model.EcosystemNPM, "established-lib", "2.0.0")
				if vErr != nil || r == nil {
					t.Errorf("concurrent Vet failed: %v", vErr)
				}
			}()
		}
		<-adapter.entered
		synctest.Wait()
		close(adapter.release)
		wg.Wait()

		if calls := adapter.calls.Load(); calls != 1 {
			t.Errorf("expected singleflight to coalesce N=8 concurrent requests into 1 registry fetch, got %d", calls)
		}
	})
	adapter.entered = nil
	adapter.release = nil
	healthySvc := NewVettingService(store, []registry.Adapter{adapter}, nil, heuristics.DefaultEngine(), 24*time.Hour)

	// Mismatched expected IntegrityHash MUST miss cache and fail closed against upstream mismatch
	if _, _, hit, _ := store.GetReportWithIntegrity(context.Background(), model.EcosystemNPM, "established-lib", "2.0.0", "sha512-tampered"); hit {
		t.Fatalf("SECURITY BYPASS: GetReportWithIntegrity returned cache hit on tampered integrity hash!")
	}
	if _, err := healthySvc.VetWithIntegrity(context.Background(), model.EcosystemNPM, "established-lib", "2.0.0", "sha512-tampered"); err == nil {
		t.Fatalf("SECURITY BYPASS: VetWithIntegrity allowed mismatched registry integrity hash!")
	}
}

func TestVettingService_DoesNotCacheDegradedDownloadsWarn50(t *testing.T) {
	store, err := cache.NewSQLiteStore(filepath.Join(t.TempDir(), "argus.db"))
	if err != nil {
		t.Fatalf("cache open: %v", err)
	}
	defer func() { _ = store.Close() }()

	recentAuthor := time.Now().Add(-5 * 24 * time.Hour)
	adapter := &stubAdapter{
		prov: &model.PackageProvenance{
			Name:                       "degraded-sleeper-pkg",
			Ecosystem:                  model.EcosystemNPM,
			ResolvedVersion:            "0.0.2",
			IntegrityHash:              "sha512-degraded",
			FirstReleaseDate:           time.Now().Add(-35 * 24 * time.Hour),
			LatestReleaseDate:          time.Now().Add(-2 * 24 * time.Hour),
			TotalReleases:              2,
			WeeklyDownloads:            0,
			WeeklyDownloadsUnavailable: true,
			HasInstallScripts:          true, // HR-09 (+15)
			AuthorCreatedAt:            &recentAuthor,
			AuthorTotalPackages:        1,                   // HR-07 (+15)
			VCSStatus:                  model.VCSStatusNone, // HR-05A (+20) => total 50, non-blocked WARN
		},
	}

	svc := NewVettingService(store, []registry.Adapter{adapter}, nil, heuristics.DefaultEngine(), time.Hour)

	report, err := svc.Vet(context.Background(), model.EcosystemNPM, "degraded-sleeper-pkg", "0.0.2")
	if err != nil {
		t.Fatalf("Vet failed: %v", err)
	}
	if report.TotalScore != 50 || report.Blocked {
		t.Fatalf("expected non-blocked WARN score=50, got score=%d blocked=%v", report.TotalScore, report.Blocked)
	}

	// Degraded non-BLOCK report scoring 50-79 MUST NOT be cached.
	if _, _, hit, _ := store.GetReport(context.Background(), model.EcosystemNPM, "degraded-sleeper-pkg", "0.0.2"); hit {
		t.Fatalf("SECURITY BYPASS: degraded WARN report (score=50, WeeklyDownloadsUnavailable=true) was cached!")
	}
}

func TestVettingService_BypassCacheReadWritesThrough(t *testing.T) {
	ctx := context.Background()
	store, err := cache.NewSQLiteStore(filepath.Join(t.TempDir(), "cache.db"))
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	defer func() { _ = store.Close() }()

	// Seed a stale BLOCK report for npm:stale-pkg@2.3.3.
	stale := &model.RiskReport{
		Package:         "stale-pkg",
		Ecosystem:       model.EcosystemNPM,
		ResolvedVersion: "2.3.3",
		IntegrityHash:   "sha512-stale-pkg",
		TotalScore:      55,
		RiskLevel:       model.RiskLevelMedium,
		Verdict:         model.VerdictBlock,
		Blocked:         true,
		Safe:            false,
		Action:          "block",
	}
	if err := store.SetReport(ctx, stale, "etag-old", time.Hour); err != nil {
		t.Fatalf("SetReport stale: %v", err)
	}

	adapter := &stubAdapter{
		prov: &model.PackageProvenance{
			Name:              "stale-pkg",
			Ecosystem:         model.EcosystemNPM,
			ResolvedVersion:   "2.3.3",
			IntegrityHash:     "sha512-stale-pkg",
			FirstReleaseDate:  time.Now().Add(-400 * 24 * time.Hour),
			LatestReleaseDate: time.Now().Add(-30 * 24 * time.Hour),
			TotalReleases:     12,
			WeeklyDownloads:   100000,
			VCSStatus:         model.VCSStatusVerified,
		},
	}

	// Normal service still reads the stale cached BLOCK entry.
	normalSvc := NewVettingService(store, []registry.Adapter{adapter}, nil, heuristics.DefaultEngine(), time.Hour)
	gotStale, err := normalSvc.VetWithIntegrity(ctx, model.EcosystemNPM, "stale-pkg", "2.3.3", "sha512-stale-pkg")
	if err != nil {
		t.Fatalf("normal VetWithIntegrity: %v", err)
	}
	if !gotStale.Cached || !gotStale.Blocked || gotStale.TotalScore != 55 {
		t.Fatalf("expected cached stale BLOCK (55), got cached=%v blocked=%v score=%d", gotStale.Cached, gotStale.Blocked, gotStale.TotalScore)
	}

	// BypassCacheRead skips the stale read and writes through the fresh ALLOW result.
	freshSvc := NewVettingService(store, []registry.Adapter{adapter}, nil, heuristics.DefaultEngine(), time.Hour).WithBypassCacheRead(true)
	gotFresh, err := freshSvc.VetWithIntegrity(ctx, model.EcosystemNPM, "stale-pkg", "2.3.3", "sha512-stale-pkg")
	if err != nil {
		t.Fatalf("fresh VetWithIntegrity: %v", err)
	}
	if gotFresh.Cached || gotFresh.Blocked || gotFresh.TotalScore >= 50 {
		t.Fatalf("expected fresh non-cached ALLOW, got cached=%v blocked=%v score=%d", gotFresh.Cached, gotFresh.Blocked, gotFresh.TotalScore)
	}

	// Subsequent normal call must now hit the freshly written-through ALLOW entry.
	gotAfter, err := normalSvc.VetWithIntegrity(ctx, model.EcosystemNPM, "stale-pkg", "2.3.3", "sha512-stale-pkg")
	if err != nil {
		t.Fatalf("post-refresh VetWithIntegrity: %v", err)
	}
	if !gotAfter.Cached || gotAfter.Blocked || gotAfter.TotalScore >= 50 {
		t.Fatalf("expected cached fresh ALLOW after write-through, got cached=%v blocked=%v score=%d", gotAfter.Cached, gotAfter.Blocked, gotAfter.TotalScore)
	}
}

type goStubAdapter struct {
	calls atomic.Int64
	prov  *model.PackageProvenance
}

func (a *goStubAdapter) Ecosystem() model.Ecosystem { return model.EcosystemGo }
func (a *goStubAdapter) FetchProvenance(_ context.Context, _, _ string) (*model.PackageProvenance, string, error) {
	a.calls.Add(1)
	cp := *a.prov
	return &cp, "etag-go", nil
}

func TestVettingService_GoModOnlyIntegrityVerification(t *testing.T) {
	store, err := cache.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()

	adapter := &goStubAdapter{
		prov: &model.PackageProvenance{
			Name:               "github.com/google/go-cmp",
			Ecosystem:          model.EcosystemGo,
			ResolvedVersion:    "v0.5.2",
			IntegrityHash:      "h1:zip-hash-good=",
			GoModIntegrityHash: "h1:gomod-hash-good=",
			FirstReleaseDate:   time.Now().Add(-400 * 24 * time.Hour),
			LatestReleaseDate:  time.Now().Add(-30 * 24 * time.Hour),
			TotalReleases:      10,
			InGoChecksumDB:     true,
			VCSStatus:          model.VCSStatusVerified,
		},
	}
	svc := NewVettingService(store, []registry.Adapter{adapter}, nil, heuristics.DefaultEngine(), time.Hour)
	ctx := context.Background()

	// 1. Typed VetLocked with GoModOnly matches GoModIntegrityHash and populates cache
	rep, err := svc.VetLocked(ctx, model.EcosystemGo, "github.com/google/go-cmp", "v0.5.2", "", "h1:gomod-hash-good=")
	if err != nil || rep.Cached {
		t.Fatalf("expected uncached match on GoModOnly VetLocked, got cached=%v err=%v", rep != nil && rep.Cached, err)
	}
	// 2. Second GoModOnly lookup hits SQLite cache (zero extra upstream fetch)
	rep2, err := svc.VetLocked(ctx, model.EcosystemGo, "github.com/google/go-cmp", "v0.5.2", "", "h1:gomod-hash-good=")
	if err != nil || !rep2.Cached || adapter.calls.Load() != 1 {
		t.Fatalf("expected SQLite cache hit for GoModOnly (calls=1), got cached=%v calls=%d err=%v", rep2 != nil && rep2.Cached, adapter.calls.Load(), err)
	}
	// 3. Both zip and go.mod hashes match -> cache hit
	if rep3, err := svc.VetLocked(ctx, model.EcosystemGo, "github.com/google/go-cmp", "v0.5.2", "h1:zip-hash-good=", "h1:gomod-hash-good="); err != nil || !rep3.Cached {
		t.Fatalf("expected cache hit when both zip and go.mod hashes match, got cached=%v err=%v", rep3 != nil && rep3.Cached, err)
	}
	// 4. Tampered go.mod hash -> cache miss + fails closed
	if _, err := svc.VetLocked(ctx, model.EcosystemGo, "github.com/google/go-cmp", "v0.5.2", "", "h1:gomod-tampered="); err == nil {
		t.Fatalf("SECURITY BYPASS: tampered go.mod hash must fail closed")
	}
	// 5. Raw go.mod hash passed as zip hash -> fails closed against zip IntegrityHash
	if _, err := svc.VetLocked(ctx, model.EcosystemGo, "github.com/google/go-cmp", "v0.5.2", "h1:gomod-hash-good=", ""); err == nil {
		t.Fatalf("SECURITY BYPASS: go.mod hash passed as zip hash must fail closed")
	}
	// 6. Missing GoModIntegrityHash from checksum DB -> fails closed
	missingAdapter := &goStubAdapter{
		prov: &model.PackageProvenance{
			Name:              "github.com/google/no-gomod",
			Ecosystem:         model.EcosystemGo,
			ResolvedVersion:   "v0.1.0",
			IntegrityHash:     "h1:zip-only=",
			FirstReleaseDate:  time.Now().Add(-400 * 24 * time.Hour),
			LatestReleaseDate: time.Now().Add(-30 * 24 * time.Hour),
			TotalReleases:     5,
			InGoChecksumDB:    true,
			VCSStatus:         model.VCSStatusVerified,
		},
	}
	missingSvc := NewVettingService(nil, []registry.Adapter{missingAdapter}, nil, heuristics.DefaultEngine(), time.Hour)
	if _, err := missingSvc.VetLocked(ctx, model.EcosystemGo, "github.com/google/no-gomod", "v0.1.0", "", "h1:anything="); err == nil {
		t.Fatalf("SECURITY BYPASS: missing GoModIntegrityHash must fail closed")
	}
}
