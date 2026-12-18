package service

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"bonjoski/argus/internal/cache"
	"bonjoski/argus/internal/heuristics"
	"bonjoski/argus/internal/model"
	"bonjoski/argus/internal/registry"
	"bonjoski/argus/internal/sigstore"
	"bonjoski/argus/internal/vcs"
)

type stubVCSStatus struct {
	status model.VCSStatus
}

func (v *stubVCSStatus) Verify(ctx context.Context, eco model.Ecosystem, pkgName, repoURL string) (*vcs.VCSResult, error) {
	return &vcs.VCSResult{Status: v.status, RepoURL: repoURL, AgeMonths: 24}, nil
}

type stubSigstore struct {
	res *sigstore.Result
	err error
}

func (s *stubSigstore) VerifyNPMAttestation(ctx context.Context, attestURL, pkgName, version, integrityHash, declaredRepoURL string) (*sigstore.Result, error) {
	return s.res, s.err
}

func baseNPMProv() *model.PackageProvenance {
	return &model.PackageProvenance{
		Name:                  "@acme/safe-pkg",
		Ecosystem:             model.EcosystemNPM,
		ResolvedVersion:       "1.2.3",
		IntegrityHash:         "sha512-abc",
		FirstReleaseDate:      time.Now().AddDate(-1, 0, 0),
		LatestReleaseDate:     time.Now().AddDate(0, 0, -2),
		TotalReleases:         12,
		WeeklyDownloads:       50000,
		HasSigstoreProvenance: true,
		AttestationURL:        "https://registry.npmjs.org/-/npm/v1/attestations/@acme%2fsafe-pkg@1.2.3",
		RepositoryURL:         "https://github.com/acme/safe-pkg",
	}
}

func TestVettingService_SigstoreRepoBinding(t *testing.T) {
	ctx := context.Background()

	t.Run("verified and repo-bound suppresses HR-05B and caches report", func(t *testing.T) {
		store, err := cache.NewSQLiteStore(filepath.Join(t.TempDir(), "cache.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer store.Close()

		svc := NewVettingService(store, []registry.Adapter{&stubAdapter{prov: baseNPMProv()}}, &stubVCSStatus{status: model.VCSStatusMismatch}, heuristics.DefaultEngine(), time.Hour).
			WithSigstoreVerifier(&stubSigstore{res: &sigstore.Result{
				Verified:         true,
				RepoBound:        true,
				SourceRepository: "https://github.com/acme/safe-pkg",
			}})
		rep, err := svc.Vet(ctx, model.EcosystemNPM, "@acme/safe-pkg", "1.2.3")
		if err != nil {
			t.Fatal(err)
		}
		if !rep.Provenance.SigstoreRepoVerified || !rep.Provenance.HasSigstoreProvenance {
			t.Fatalf("expected SigstoreRepoVerified & HasSigstoreProvenance true, got %+v", rep.Provenance)
		}
		for _, p := range rep.Penalties {
			if p.RuleID == "HR-05B" && p.Triggered {
				t.Fatalf("expected HR-05B suppressed when Sigstore repo verified")
			}
		}
		if _, _, hit, _ := store.GetReport(ctx, model.EcosystemNPM, "@acme/safe-pkg", "1.2.3"); !hit {
			t.Fatalf("expected verified report to be cached")
		}
	})

	t.Run("verified but wrong repo clears HasSigstoreProvenance and keeps HR-05B", func(t *testing.T) {
		svc := NewVettingService(nil, []registry.Adapter{&stubAdapter{prov: baseNPMProv()}}, &stubVCSStatus{status: model.VCSStatusMismatch}, heuristics.DefaultEngine(), time.Hour).
			WithSigstoreVerifier(&stubSigstore{res: &sigstore.Result{
				Verified:         true,
				RepoBound:        false,
				SourceRepository: "https://github.com/attacker/evil",
			}})
		rep, err := svc.Vet(ctx, model.EcosystemNPM, "@acme/safe-pkg", "1.2.3")
		if err != nil {
			t.Fatal(err)
		}
		if rep.Provenance.HasSigstoreProvenance || rep.Provenance.SigstoreRepoVerified {
			t.Fatalf("expected HasSigstoreProvenance & SigstoreRepoVerified false, got %+v", rep.Provenance)
		}
		hr05b := false
		for _, p := range rep.Penalties {
			if p.RuleID == "HR-05B" && p.Triggered {
				hr05b = true
			}
		}
		if !hr05b {
			t.Fatalf("expected HR-05B to trigger on repo mismatch")
		}
		for _, o := range rep.Offsets {
			if o.OffsetID == "MO-01" && o.Triggered {
				t.Fatalf("expected MO-01 to be withheld on repo mismatch")
			}
		}
	})

	t.Run("forged bundle clears HasSigstoreProvenance", func(t *testing.T) {
		svc := NewVettingService(nil, []registry.Adapter{&stubAdapter{prov: baseNPMProv()}}, &stubVCSStatus{status: model.VCSStatusMismatch}, heuristics.DefaultEngine(), time.Hour).
			WithSigstoreVerifier(&stubSigstore{res: &sigstore.Result{Verified: false}, err: errors.New("bad sig")})
		rep, err := svc.Vet(ctx, model.EcosystemNPM, "@acme/safe-pkg", "1.2.3")
		if err != nil {
			t.Fatal(err)
		}
		if rep.Provenance.HasSigstoreProvenance {
			t.Fatalf("expected HasSigstoreProvenance false on forged bundle")
		}
		for _, o := range rep.Offsets {
			if o.OffsetID == "MO-01" && o.Triggered {
				t.Fatalf("expected MO-01 withheld on forged bundle")
			}
		}
	})

	t.Run("degraded attestation fetch clears HasSigstoreProvenance and skips caching", func(t *testing.T) {
		store, err := cache.NewSQLiteStore(filepath.Join(t.TempDir(), "cache.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer store.Close()

		prov := baseNPMProv()
		prov.FirstReleaseDate = time.Now().AddDate(0, 0, -1) // force high score (>=50) so cache guard is tested for BLOCK too
		prov.TotalReleases = 1
		prov.WeeklyDownloads = 0
		svc := NewVettingService(store, []registry.Adapter{&stubAdapter{prov: prov}}, &stubVCSStatus{status: model.VCSStatusMismatch}, heuristics.DefaultEngine(), time.Hour).
			WithSigstoreVerifier(&stubSigstore{res: &sigstore.Result{Degraded: true}})
		rep, err := svc.Vet(ctx, model.EcosystemNPM, "@acme/safe-pkg", "1.2.3")
		if err != nil {
			t.Fatal(err)
		}
		if rep.Provenance.HasSigstoreProvenance {
			t.Fatalf("expected HasSigstoreProvenance false during degraded Sigstore fetch")
		}
		if _, _, hit, _ := store.GetReport(ctx, model.EcosystemNPM, "@acme/safe-pkg", "1.2.3"); hit {
			t.Fatalf("expected degraded Sigstore probe to skip caching verdict even on BLOCK")
		}
	})

	t.Run("missing attestation URL or nil verifier clears HasSigstoreProvenance", func(t *testing.T) {
		noURL := baseNPMProv()
		noURL.AttestationURL = ""
		svc1 := NewVettingService(nil, []registry.Adapter{&stubAdapter{prov: noURL}}, &stubVCSStatus{status: model.VCSStatusMismatch}, heuristics.DefaultEngine(), time.Hour)
		rep1, err := svc1.Vet(ctx, model.EcosystemNPM, "@acme/safe-pkg", "1.2.3")
		if err != nil {
			t.Fatal(err)
		}
		if rep1.Provenance.HasSigstoreProvenance {
			t.Fatalf("expected HasSigstoreProvenance false when AttestationURL is empty")
		}

		svc2 := NewVettingService(nil, []registry.Adapter{&stubAdapter{prov: baseNPMProv()}}, &stubVCSStatus{status: model.VCSStatusMismatch}, heuristics.DefaultEngine(), time.Hour).
			WithSigstoreVerifier(nil)
		rep2, err := svc2.Vet(ctx, model.EcosystemNPM, "@acme/safe-pkg", "1.2.3")
		if err != nil {
			t.Fatal(err)
		}
		if rep2.Provenance.HasSigstoreProvenance {
			t.Fatalf("expected HasSigstoreProvenance false when sigstore verifier is nil")
		}
	})
}
