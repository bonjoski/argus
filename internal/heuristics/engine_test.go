package heuristics

import (
	"testing"
	"time"

	"bonjoski/argus/internal/model"
)

func TestEngine_ScenarioA_DayOneLegitimatePackage(t *testing.T) {
	authorCreated := time.Now().Add(-400 * 24 * time.Hour) // > 1 year
	yesterday := time.Now().Add(-24 * time.Hour)

	prov := &model.PackageProvenance{
		Name:                   "pytest-tempo",
		Ecosystem:              model.EcosystemPyPI,
		ResolvedVersion:        "0.1.0",
		FirstReleaseDate:       yesterday,
		LatestReleaseDate:      yesterday,
		TotalReleases:          1,
		HasBinaryWheels:        true,
		HasPEP740Attestation:   true,
		RepositoryURL:          "https://github.com/established-author/pytest-tempo",
		VCSStatus:              model.VCSStatusVerified,
		RepositoryManifestName: "pytest-tempo",
		RepositoryAgeMonths:    12,
		AuthorName:             "established-author",
		AuthorCreatedAt:        &authorCreated,
		AuthorTotalPackages:    5,
	}

	engine := DefaultEngine()
	report := engine.Evaluate(prov)

	if report.TotalScore > 20 {
		t.Fatalf("expected legitimate day-one package score <= 20, got %d (penalties=%d, offsets=%d)",
			report.TotalScore, report.TotalPenalties, report.TotalOffsets)
	}

	if report.RiskLevel != model.RiskLevelLow {
		t.Errorf("expected RiskLevelLow, got %s", report.RiskLevel)
	}
}

func TestEngine_ScenarioB_The31DaySleeper(t *testing.T) {
	created := time.Now().Add(-35 * 24 * time.Hour) // 35 days ago
	updated := time.Now().Add(-2 * 24 * time.Hour)  // 2 days ago

	prov := &model.PackageProvenance{
		Name:              "hallucinated-sleeper-auth",
		Ecosystem:         model.EcosystemNPM,
		ResolvedVersion:   "0.0.2",
		FirstReleaseDate:  created,
		LatestReleaseDate: updated,
		TotalReleases:     2,
		WeeklyDownloads:   12,
		HasInstallScripts: true,
		VCSStatus:         model.VCSStatusNone,
	}

	engine := DefaultEngine()
	report := engine.Evaluate(prov)

	// Negligible (+15) + Sudden Sleeper (+25) + Install Hooks (+15) + Detached VCS (+20) = 75
	if report.TotalScore < 60 {
		t.Fatalf("expected sleeper attack score >= 60, got %d", report.TotalScore)
	}
}

func TestEngine_ScenarioC_FakeVCSImpersonation(t *testing.T) {
	yesterday := time.Now().Add(-24 * time.Hour)

	prov := &model.PackageProvenance{
		Name:                   "react-ai-auth-utils",
		Ecosystem:              model.EcosystemNPM,
		ResolvedVersion:        "1.0.0",
		FirstReleaseDate:       yesterday,
		LatestReleaseDate:      yesterday,
		TotalReleases:          1,
		WeeklyDownloads:        5,
		RepositoryURL:          "https://github.com/facebook/react",
		VCSStatus:              model.VCSStatusMismatch,
		RepositoryManifestName: "react",
	}

	engine := DefaultEngine()
	report := engine.Evaluate(prov)

	// HR-01 (+35) + HR-03 (+15) + HR-04 (+15) + HR-05B (+35) = 100
	if report.TotalScore < 80 {
		t.Fatalf("expected spoofed VCS package score >= 80, got %d", report.TotalScore)
	}

	if report.RiskLevel != model.RiskLevelCritical {
		t.Errorf("expected RiskLevelCritical, got %s", report.RiskLevel)
	}
}

func TestEngine_HR06_LexicalConflation(t *testing.T) {
	engine := DefaultEngine()

	// Package "express-auth-helpers" blends express + auth + helpers
	prov := &model.PackageProvenance{
		Name:      "express-auth-helpers",
		Ecosystem: model.EcosystemNPM,
	}

	report := engine.Evaluate(prov)
	var foundHR06 bool
	for _, p := range report.Penalties {
		if p.RuleID == "HR-06" && p.Triggered {
			foundHR06 = true
			break
		}
	}
	if !foundHR06 {
		t.Errorf("expected HR-06 (Lexical Conflation) to trigger for express-auth-helpers")
	}
}

func TestEngine_MO04_ApprovedNamespace(t *testing.T) {
	engine := DefaultEngine()

	prov := &model.PackageProvenance{
		Name:      "@types/express-session",
		Ecosystem: model.EcosystemNPM,
		IsScoped:  true,
	}

	report := engine.Evaluate(prov)
	var foundMO04 bool
	for _, o := range report.Offsets {
		if o.OffsetID == "MO-04" && o.Triggered {
			foundMO04 = true
			break
		}
	}
	if !foundMO04 {
		t.Errorf("expected MO-04 (Approved Namespace) to trigger for registry-enforced @types/express-session")
	}

	// Verify that HR-06 was NOT triggered due to verified org scope exemption
	for _, p := range report.Penalties {
		if p.RuleID == "HR-06" && p.Triggered {
			t.Errorf("expected HR-06 to be suppressed for verified org scope @types/express-session")
		}
	}

	// Verify unscoped public prefix (pytest-*) does NOT receive MO-04 credit (ARG-06)
	unscopedReport := engine.Evaluate(&model.PackageProvenance{
		Name:      "pytest-fastapi-auth",
		Ecosystem: model.EcosystemPyPI,
	})
	for _, o := range unscopedReport.Offsets {
		if o.OffsetID == "MO-04" && o.Triggered {
			t.Errorf("MO-04 must NOT trigger for unscoped public prefix pytest-fastapi-auth")
		}
	}
}

func TestEngine_SecurityTombstone_Lodahs(t *testing.T) {
	engine := DefaultEngine()

	prov := &model.PackageProvenance{
		Name:                "lodahs",
		Ecosystem:           model.EcosystemNPM,
		ResolvedVersion:     "0.0.1-security",
		IsSecurityTombstone: true,
		TotalReleases:       1,
		VCSStatus:           model.VCSStatusMismatch,
		RepositoryURL:       "https://github.com/npm/security-holder",
		IntegrityHash:       "sha512-4sdlXpUyy6...",
	}

	report := engine.Evaluate(prov)

	if report.TotalScore < 80 {
		t.Fatalf("expected lodahs to score CRITICAL (>=80), got %d", report.TotalScore)
	}
	if report.RiskLevel != model.RiskLevelCritical {
		t.Errorf("expected RiskLevelCritical, got %s", report.RiskLevel)
	}
	if !report.Blocked {
		t.Errorf("expected lodahs to be blocked")
	}
	if report.Safe {
		t.Errorf("expected lodahs NOT to be safe")
	}
	if report.Verdict != model.VerdictBlock {
		t.Errorf("expected verdict BLOCK, got %s", report.Verdict)
	}

	// MO-05 must NOT be triggered
	for _, o := range report.Offsets {
		if o.OffsetID == "MO-05" && o.Triggered {
			t.Errorf("MO-05 Clean Provenance Profile must NOT trigger for security tombstone / mismatched VCS")
		}
	}
}

func TestEngine_Typosquat_Expresss(t *testing.T) {
	engine := DefaultEngine()

	prov := &model.PackageProvenance{
		Name:            "expresss",
		Ecosystem:       model.EcosystemNPM,
		ResolvedVersion: "0.0.0",
		TotalReleases:   1,
		VCSStatus:       model.VCSStatusNone,
		IntegrityHash:   "sha512-dnfKMF9...",
	}

	report := engine.Evaluate(prov)

	if report.TotalScore < 50 {
		t.Fatalf("expected expresss typosquat to score >= 50, got %d", report.TotalScore)
	}
	if report.Verdict != model.VerdictBlock {
		t.Errorf("expected verdict BLOCK, got %s", report.Verdict)
	}
	if report.Safe {
		t.Errorf("expected expresss NOT to be safe")
	}
}

func TestEngine_MO05_RefusesInconclusiveVCS(t *testing.T) {
	engine := DefaultEngine()
	prov := &model.PackageProvenance{
		Name:             "some-pkg",
		Ecosystem:        model.EcosystemNPM,
		ResolvedVersion:  "1.2.3",
		TotalReleases:    5,
		FirstReleaseDate: time.Now().AddDate(0, -6, 0),
		VCSStatus:        model.VCSStatusInconclusive,
		IntegrityHash:    "sha512-abc",
	}

	report := engine.Evaluate(prov)
	for _, o := range report.Offsets {
		if o.OffsetID == "MO-05" && o.Triggered {
			t.Errorf("MO-05 Clean Provenance Profile must NOT trigger when VCSStatus is INCONCLUSIVE")
		}
	}
}

func TestEngine_WeeklyDownloadsUnavailableSuppressesHR04AndHR08(t *testing.T) {
	engine := DefaultEngine()
	created := time.Now().Add(-35 * 24 * time.Hour)
	updated := time.Now().Add(-2 * 24 * time.Hour)

	base := model.PackageProvenance{
		Name:              "sample-pkg",
		Ecosystem:         model.EcosystemNPM,
		ResolvedVersion:   "0.0.2",
		FirstReleaseDate:  created,
		LatestReleaseDate: updated,
		TotalReleases:     2,
		WeeklyDownloads:   0,
		VCSStatus:         model.VCSStatusVerified,
	}

	// When downloads endpoint failed/rate-limited, HR-04 and HR-08 must NOT fire and record skipped_reason.
	degraded := base
	degraded.WeeklyDownloadsUnavailable = true
	degradedReport := engine.Evaluate(&degraded)
	for _, p := range degradedReport.Penalties {
		if p.RuleID == "HR-04" || p.RuleID == "HR-08" {
			if p.Triggered {
				t.Errorf("expected %s to be suppressed when WeeklyDownloadsUnavailable=true", p.RuleID)
			}
			if got := p.Metadata["skipped_reason"]; got != "weekly_downloads_unavailable" {
				t.Errorf("expected %s skipped_reason=weekly_downloads_unavailable, got %v", p.RuleID, got)
			}
		}
	}

	// When downloads endpoint succeeded with genuinely low downloads, both HR-04 and HR-08 must still fire.
	low := base
	low.WeeklyDownloadsUnavailable = false
	low.WeeklyDownloads = 5
	lowReport := engine.Evaluate(&low)
	var sawHR04, sawHR08 bool
	for _, p := range lowReport.Penalties {
		if p.RuleID == "HR-04" && p.Triggered {
			sawHR04 = true
		}
		if p.RuleID == "HR-08" && p.Triggered {
			sawHR08 = true
		}
	}
	if !sawHR04 || !sawHR08 {
		t.Errorf("expected HR-04 and HR-08 to trigger on low confirmed downloads (sawHR04=%v, sawHR08=%v)", sawHR04, sawHR08)
	}
}

func TestEngine_HR05B_SigstoreRepoVerifiedBinding(t *testing.T) {
	engine := DefaultEngine()
	base := model.PackageProvenance{
		Name:                  "@acme/monorepo-pkg",
		Ecosystem:             model.EcosystemNPM,
		ResolvedVersion:       "1.0.0",
		TotalReleases:         10,
		WeeklyDownloads:       10000,
		FirstReleaseDate:      time.Now().AddDate(-1, 0, 0),
		VCSStatus:             model.VCSStatusMismatch,
		RepositoryURL:         "https://github.com/acme/monorepo",
		IntegrityHash:         "sha512-abc",
		HasSigstoreProvenance: true,
	}

	// Unverified / non-repo-bound Sigstore must NOT suppress HR-05B.
	unverified := base
	unverified.SigstoreRepoVerified = false
	r1 := engine.Evaluate(&unverified)
	hr05b1 := false
	for _, p := range r1.Penalties {
		if p.RuleID == "HR-05B" && p.Triggered {
			hr05b1 = true
		}
	}
	if !hr05b1 {
		t.Fatalf("expected HR-05B to trigger when SigstoreRepoVerified is false")
	}

	// Verified & repo-bound Sigstore MUST suppress HR-05B and report metadata on MO-01.
	verified := base
	verified.SigstoreRepoVerified = true
	verified.SigstoreSourceRepository = "https://github.com/acme/monorepo"
	r2 := engine.Evaluate(&verified)
	for _, p := range r2.Penalties {
		if p.RuleID == "HR-05B" && p.Triggered {
			t.Fatalf("expected HR-05B to be suppressed when SigstoreRepoVerified is true")
		}
	}
	mo01OK := false
	for _, o := range r2.Offsets {
		if o.OffsetID == "MO-01" && o.Triggered {
			if v, ok := o.Metadata["sigstore_repo_verified"].(bool); ok && v {
				mo01OK = true
			}
		}
	}
	if !mo01OK {
		t.Fatalf("expected MO-01 metadata sigstore_repo_verified=true")
	}
}
