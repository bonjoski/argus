package service

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"bonjoski/argus/internal/cache"
	"bonjoski/argus/internal/heuristics"
	"bonjoski/argus/internal/inspector"
	"bonjoski/argus/internal/model"
	"bonjoski/argus/internal/registry"
	"bonjoski/argus/internal/sigstore"
	"bonjoski/argus/internal/singleflight"
	"bonjoski/argus/internal/vcs"
	"bonjoski/argus/pkg/quarry"
)

type VettingService struct {
	cache           cache.Store
	adapters        map[model.Ecosystem]registry.Adapter
	vcs             vcs.Verifier
	sigstore        sigstore.Verifier
	evaluator       heuristics.Evaluator
	defaultTTL      time.Duration
	bypassCacheRead bool
	flight          singleflight.Group[*model.RiskReport]
}

func NewVettingService(
	cacheStore cache.Store,
	adapters []registry.Adapter,
	vcsVerifier vcs.Verifier,
	evaluator heuristics.Evaluator,
	ttl time.Duration,
) *VettingService {
	adapterMap := make(map[model.Ecosystem]registry.Adapter)
	for _, a := range adapters {
		adapterMap[a.Ecosystem()] = a
	}

	if ttl <= 0 {
		ttl = 24 * time.Hour
	}

	var sv sigstore.Verifier
	if v, err := sigstore.NewHTTPVerifier(nil, nil); err == nil {
		sv = v
	}

	return &VettingService{
		cache:      cacheStore,
		adapters:   adapterMap,
		vcs:        vcsVerifier,
		sigstore:   sv,
		evaluator:  evaluator,
		defaultTTL: ttl,
	}
}

// WithSigstoreVerifier configures a custom Sigstore attestation verifier (primarily for testing).
func (s *VettingService) WithSigstoreVerifier(v sigstore.Verifier) *VettingService {
	s.sigstore = v
	return s
}

// WithBypassCacheRead skips Stage 0 cache reads while still writing fresh non-degraded
// results through to the cache so stale entries are overwritten.
func (s *VettingService) WithBypassCacheRead(bypass bool) *VettingService {
	s.bypassCacheRead = bypass
	return s
}

// Vet coordinates the full pre-flight verification pipeline.
func (s *VettingService) Vet(ctx context.Context, eco model.Ecosystem, pkgName, version string) (*model.RiskReport, error) {
	return s.VetWithIntegrity(ctx, eco, pkgName, version, "")
}

// VetWithIntegrity coordinates pre-flight verification while binding cache lookups and
// stored verdicts to the concrete artifact IntegrityHash (ARG-04).
func (s *VettingService) VetWithIntegrity(ctx context.Context, eco model.Ecosystem, pkgName, version, expectedIntegrity string) (*model.RiskReport, error) {
	return s.VetLocked(ctx, eco, pkgName, version, expectedIntegrity, "")
}

// VetLocked coordinates pre-flight verification while binding both artifact zip integrity
// and (for Go modules) /go.mod integrity without in-band string sentinels.
func (s *VettingService) VetLocked(ctx context.Context, eco model.Ecosystem, pkgName, version, expectedZipIntegrity, expectedGoModIntegrity string) (*model.RiskReport, error) {
	start := time.Now()

	// 0. Stage -1: Offline Project Quarry SemVer Advisory Gate (active verified detached pack or embedded baseline, <0.05ms, fail-closed)
	quarryAlerts, quarryErr := quarry.EvaluateActivePackageAdvisoryForEcosystem(string(eco), pkgName, version, "")
	if quarryErr != nil {
		return nil, fmt.Errorf("embedded quarry ruleset evaluation failed (fail-closed): %w", quarryErr)
	}
	if len(quarryAlerts) > 0 {
		penalties := make([]model.HeuristicFinding, 0, len(quarryAlerts))
		for _, a := range quarryAlerts {
			desc, _ := a.Details["description"].(string)
			if desc == "" {
				desc = "Matched embedded Project Quarry vulnerable version rule."
			}
			penalties = append(penalties, model.HeuristicFinding{
				RuleID:      "QUARRY-" + a.RuleName,
				Name:        "Project Quarry Advisory",
				Description: desc,
				Points:      100,
				Triggered:   true,
			})
		}
		return &model.RiskReport{
			Package:         pkgName,
			Ecosystem:       eco,
			ResolvedVersion: version,
			IntegrityHash:   expectedZipIntegrity,
			TotalScore:      100,
			TotalPenalties:  100,
			RiskLevel:       model.RiskLevelCritical,
			Verdict:         model.VerdictBlock,
			Blocked:         true,
			Safe:            false,
			Action:          "block",
			Penalties:       penalties,
			LatencyMs:       time.Since(start).Milliseconds(),
		}, nil
	}

	// 1. Stage 0: Cache Check (bound to expected zip and /go.mod hashes when provided)
	if !s.bypassCacheRead && s.cache != nil && version != "" && version != "latest" {
		if cachedReport, _, hit, err := s.cache.GetReportWithIntegrity(ctx, eco, pkgName, version, expectedZipIntegrity); err == nil && hit {
			if expectedGoModIntegrity == "" || cachedReport.Provenance.GoModIntegrityHash == expectedGoModIntegrity {
				cloned := cloneRiskReport(cachedReport)
				cloned.Cached = true
				cloned.LatencyMs = time.Since(start).Milliseconds()
				return cloned, nil
			}
		}
	}

	flightKey := fmt.Sprintf("%s:%s@%s#%s#%s", eco, pkgName, version, expectedZipIntegrity, expectedGoModIntegrity)
	shared, err, _ := s.flight.Do(flightKey, func() (*model.RiskReport, error) {
		return s.vetUncached(ctx, start, eco, pkgName, version, expectedZipIntegrity, expectedGoModIntegrity)
	})
	if err != nil {
		return nil, err
	}
	return cloneRiskReport(shared), nil
}

func (s *VettingService) vetUncached(ctx context.Context, start time.Time, eco model.Ecosystem, pkgName, version, expectedZipIntegrity, expectedGoModIntegrity string) (*model.RiskReport, error) {
	adapter, ok := s.adapters[eco]
	if !ok {
		return nil, fmt.Errorf("unsupported ecosystem: %s", eco)
	}

	// 2. Stage 1: Registry Metadata Fetch
	prov, etag, err := adapter.FetchProvenance(ctx, pkgName, version)
	if err != nil {
		return nil, fmt.Errorf("registry resolution failed: %w", err)
	}

	if err := verifyExpectedIntegrity(eco, pkgName, prov, expectedZipIntegrity, expectedGoModIntegrity); err != nil {
		return nil, err
	}

	// 3. Stage 2: Fan-Out Parallel Probes (VCS Verification, Sigstore, & Pre-Flight AST Inspection)
	subProbeDegraded, sigstoreDegraded := s.runVettingSubProbes(ctx, eco, prov)

	// 4. Stage 3: In-Memory Scoring Evaluation
	report := s.evaluator.Evaluate(prov)
	report.IntegrityHash = prov.IntegrityHash
	report.LatencyMs = time.Since(start).Milliseconds()
	report.Cached = false

	// 5. Cache the Result ONLY if sub-probes did not time out / degrade on a non-BLOCK verdict (or during a Sigstore outage) (ARG-04)
	isNonBlocked := !report.Blocked && report.RiskLevel != model.RiskLevelCritical
	if s.cache != nil && report.ResolvedVersion != "" && !sigstoreDegraded && (!subProbeDegraded || !isNonBlocked) {
		_ = s.cache.SetReport(ctx, report, etag, s.defaultTTL)
		_ = s.cache.SetProvenance(ctx, prov, etag, s.defaultTTL)
	}

	return report, nil
}

func verifyExpectedIntegrity(eco model.Ecosystem, pkgName string, prov *model.PackageProvenance, expectedZipIntegrity, expectedGoModIntegrity string) error {
	if eco == model.EcosystemPyPI {
		return nil
	}
	if expectedZipIntegrity != "" && prov.IntegrityHash != "" && prov.IntegrityHash != expectedZipIntegrity {
		return fmt.Errorf("package %s@%s integrity mismatch: expected %s, registry reported %s",
			pkgName, prov.ResolvedVersion, expectedZipIntegrity, prov.IntegrityHash)
	}
	if expectedGoModIntegrity != "" && eco == model.EcosystemGo {
		if prov.GoModIntegrityHash == "" {
			return fmt.Errorf("package %s@%s go.mod integrity unavailable from checksum DB (fail-closed)",
				pkgName, prov.ResolvedVersion)
		}
		if prov.GoModIntegrityHash != expectedGoModIntegrity {
			return fmt.Errorf("package %s@%s go.mod integrity mismatch: expected %s, registry reported %s",
				pkgName, prov.ResolvedVersion, expectedGoModIntegrity, prov.GoModIntegrityHash)
		}
	}
	return nil
}

func (s *VettingService) runVettingSubProbes(ctx context.Context, eco model.Ecosystem, prov *model.PackageProvenance) (subProbeDegraded, sigstoreDegraded bool) {
	var wg sync.WaitGroup
	var degraded atomic.Bool
	if prov.WeeklyDownloadsUnavailable {
		degraded.Store(true)
	}

	if prov.RepositoryURL == "" {
		prov.VCSStatus = model.VCSStatusNone
	} else if s.vcs != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.probeVCS(ctx, eco, prov, &degraded)
		}()
	}

	var (
		sigRes *sigstore.Result
		sigErr error
	)
	if prov.Ecosystem == model.EcosystemNPM && prov.AttestationURL != "" && s.sigstore != nil {
		wg.Add(1)
		go func(attestURL, pkgName, ver, integrity, repoURL string) {
			defer wg.Done()
			sigCtx, cancel := context.WithTimeout(ctx, 2000*time.Millisecond)
			defer cancel()
			sigRes, sigErr = s.sigstore.VerifyNPMAttestation(sigCtx, attestURL, pkgName, ver, integrity, repoURL)
		}(prov.AttestationURL, prov.Name, prov.ResolvedVersion, prov.IntegrityHash, prov.RepositoryURL)
	}

	if prov.HasInstallScripts {
		if prov.TarballURL == "" {
			degraded.Store(true)
		} else {
			wg.Add(1)
			go func() {
				defer wg.Done()
				probeInstallScriptsAST(ctx, prov, &degraded)
			}()
		}
	}
	wg.Wait()

	sigstoreDegraded = s.reconcileSigstoreProbe(prov, sigRes, sigErr, &degraded)
	return degraded.Load(), sigstoreDegraded
}

func (s *VettingService) probeVCS(ctx context.Context, eco model.Ecosystem, prov *model.PackageProvenance, degraded *atomic.Bool) {
	vcsCtx, cancel := context.WithTimeout(ctx, 4000*time.Millisecond)
	defer cancel()

	var (
		res    *vcs.VCSResult
		vcsErr error
	)
	if ov, ok := s.vcs.(vcs.OptionsVerifier); ok {
		res, vcsErr = ov.VerifyWithOptions(vcsCtx, eco, prov.Name, prov.RepositoryURL, vcs.VerifyOptions{
			Directory: prov.RepositoryDirectory,
			Version:   prov.ResolvedVersion,
		})
	} else {
		res, vcsErr = s.vcs.Verify(vcsCtx, eco, prov.Name, prov.RepositoryURL)
	}
	if vcsErr != nil || res == nil {
		degraded.Store(true)
		prov.VCSStatus = model.VCSStatusInconclusive
		return
	}
	if res.Degraded {
		degraded.Store(true)
	}
	prov.VCSStatus = res.Status
	prov.RepositoryManifestName = res.ManifestName
	prov.RepositoryAgeMonths = res.AgeMonths
}

func probeInstallScriptsAST(ctx context.Context, prov *model.PackageProvenance, degraded *atomic.Bool) {
	inspCtx, cancel := context.WithTimeout(ctx, 600*time.Millisecond)
	defer cancel()

	res, inspErr := inspector.New(nil).InspectURL(inspCtx, prov.TarballURL)
	if inspErr != nil || res == nil {
		degraded.Store(true)
		return
	}
	if res.IsDangerous {
		prov.HasSuspiciousAST = true
		for _, f := range res.Findings {
			prov.SuspiciousFindings = append(prov.SuspiciousFindings,
				fmt.Sprintf("%s:%d: [%s] %s", f.File, f.Line, f.Category, f.Snippet))
		}
	}
}

func (s *VettingService) reconcileSigstoreProbe(prov *model.PackageProvenance, sigRes *sigstore.Result, sigErr error, degraded *atomic.Bool) bool {
	if prov.Ecosystem != model.EcosystemNPM || !prov.HasSigstoreProvenance {
		return false
	}
	switch {
	case prov.AttestationURL == "" || s.sigstore == nil:
		prov.HasSigstoreProvenance = false
	case sigRes != nil && sigRes.Degraded:
		degraded.Store(true)
		prov.HasSigstoreProvenance = false
		return true
	case sigErr != nil || sigRes == nil || !sigRes.Verified:
		prov.HasSigstoreProvenance = false
	case sigRes.Verified:
		prov.SigstoreSourceRepository = sigRes.SourceRepository
		prov.SigstoreRepoVerified = sigRes.RepoBound
		if prov.RepositoryURL != "" && !sigRes.RepoBound {
			prov.HasSigstoreProvenance = false
		}
	}
	return false
}

func cloneRiskReport(src *model.RiskReport) *model.RiskReport {
	if src == nil {
		return nil
	}
	cp := *src
	if len(src.Penalties) > 0 {
		cp.Penalties = append([]model.HeuristicFinding(nil), src.Penalties...)
	}
	if len(src.Offsets) > 0 {
		cp.Offsets = append([]model.MitigatingOffsetFinding(nil), src.Offsets...)
	}
	if len(src.Provenance.SuspiciousFindings) > 0 {
		cp.Provenance.SuspiciousFindings = append([]string(nil), src.Provenance.SuspiciousFindings...)
	}
	return &cp
}
