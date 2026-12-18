package registry

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"bonjoski/argus/internal/model"
)

type NPMAdapter struct {
	client           *http.Client
	registryURL      string
	downloadURL      string
	maxResponseBytes int64
}

// npmPackumentSem bounds concurrent large packument read+unmarshal operations to limit peak RSS.
var npmPackumentSem = make(chan struct{}, 2)

func NewNPMAdapter(client *http.Client) *NPMAdapter {
	if client == nil {
		client = &http.Client{
			Timeout: 10 * time.Second,
		}
	}
	return &NPMAdapter{
		client:           client,
		registryURL:      "https://registry.npmjs.org",
		downloadURL:      "https://api.npmjs.org/downloads/point/last-week",
		maxResponseBytes: npmRegistryMaxBytes,
	}
}

func (a *NPMAdapter) effectiveMaxResponseBytes() int64 {
	if a.maxResponseBytes <= 0 {
		return npmRegistryMaxBytes
	}
	return a.maxResponseBytes
}

func (a *NPMAdapter) SetRegistryURL(u string) {
	a.registryURL = u
}

func (a *NPMAdapter) SetDownloadURL(u string) {
	a.downloadURL = u
}

func (a *NPMAdapter) Ecosystem() model.Ecosystem {
	return model.EcosystemNPM
}

type npmPackageDoc struct {
	Name        string                   `json:"name"`
	Description string                   `json:"description"`
	DistTags    map[string]string        `json:"dist-tags"`
	Time        map[string]string        `json:"time"`
	Versions    map[string]npmVersionDoc `json:"versions"`
	Repository  any                      `json:"repository"`
	Author      any                      `json:"author"`
	Maintainers []struct {
		Name  string `json:"name"`
		Email string `json:"email"`
	} `json:"maintainers"`
}

type npmAttestationDoc struct {
	URL        string `json:"url"`
	Provenance any    `json:"provenance"`
}

type npmVersionDoc struct {
	Name        string            `json:"name"`
	Version     string            `json:"version"`
	Description string            `json:"description"`
	Repository  any               `json:"repository"`
	Scripts     map[string]string `json:"scripts"`
	Dist        struct {
		Integrity    string             `json:"integrity"`
		Shasum       string             `json:"shasum"`
		Tarball      string             `json:"tarball"`
		Signatures   []any              `json:"signatures"`
		Attestations *npmAttestationDoc `json:"attestations"`
	} `json:"dist"`
}

func (a *NPMAdapter) FetchProvenance(ctx context.Context, pkgName, version string) (*model.PackageProvenance, string, error) {
	pkgURL := fmt.Sprintf("%s/%s", a.registryURL, urlEncodePkg(pkgName))
	req, err := http.NewRequestWithContext(ctx, "GET", pkgURL, nil)
	if err != nil {
		return nil, "", fmt.Errorf("failed to create npm request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "Argus/1.0")

	resp, err := a.client.Do(req)
	if err != nil {
		return nil, "", fmt.Errorf("failed to query npm registry: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return nil, "", fmt.Errorf("package %q not found on npm", pkgName)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, "", fmt.Errorf("npm registry returned HTTP %d", resp.StatusCode)
	}

	etag := resp.Header.Get("ETag")

	var doc npmPackageDoc
	if err := func() error {
		select {
		case npmPackumentSem <- struct{}{}:
		case <-ctx.Done():
			return fmt.Errorf("cancelled waiting to read npm response: %w", ctx.Err())
		}
		defer func() { <-npmPackumentSem }()

		body, err := readBoundedResponse(resp.Body, a.effectiveMaxResponseBytes())
		if err != nil {
			return fmt.Errorf("failed to read npm response: %w", err)
		}

		if err := json.Unmarshal(body, &doc); err != nil {
			return fmt.Errorf("failed to parse npm response: %w", err)
		}
		return nil
	}(); err != nil {
		return nil, "", err
	}

	targetVersion, verDoc, err := ResolveNPMVersion(version, doc.DistTags, doc.Versions)
	if err != nil {
		return nil, "", fmt.Errorf("failed to resolve version %q for npm package %q: %w", version, pkgName, err)
	}

	prov := &model.PackageProvenance{
		Name:            pkgName,
		Ecosystem:       model.EcosystemNPM,
		ResolvedVersion: targetVersion,
		TotalReleases:   len(doc.Versions),
		IsScoped:        strings.HasPrefix(pkgName, "@"),
	}

	// Parse timestamps
	if createdStr, ok := doc.Time["created"]; ok {
		if t, err := time.Parse(time.RFC3339, createdStr); err == nil {
			prov.FirstReleaseDate = t
		}
	}
	if modifiedStr, ok := doc.Time["modified"]; ok {
		if t, err := time.Parse(time.RFC3339, modifiedStr); err == nil {
			prov.LatestReleaseDate = t
		}
	}

	// Parse Version-specific details from concrete resolved version entry
	prov.IntegrityHash = verDoc.Dist.Integrity
	if prov.IntegrityHash == "" && verDoc.Dist.Shasum != "" {
		prov.IntegrityHash = "sha1-" + verDoc.Dist.Shasum
	}
	prov.TarballURL = verDoc.Dist.Tarball

	// Check for dangerous install scripts
	for scriptName := range verDoc.Scripts {
		if scriptName == "preinstall" || scriptName == "install" || scriptName == "postinstall" {
			prov.HasInstallScripts = true
			break
		}
	}

	// Check for npm --provenance (Sigstore / GitHub Actions OIDC)
	// Dist.Signatures are standard npm registry signatures attached to all packages.
	// Only dist.attestations indicates authentic Sigstore / GitHub Actions OIDC provenance.
	if verDoc.Dist.Attestations != nil && (verDoc.Dist.Attestations.Provenance != nil || verDoc.Dist.Attestations.URL != "") {
		prov.HasSigstoreProvenance = true
		prov.AttestationURL = verDoc.Dist.Attestations.URL
	}

	// Parse Repository URL and optional monorepo directory (prefer version-level over packument-level).
	// Never pair a version-level directory with a different packument-level URL.
	verURL, verDir := parseRepoInfo(verDoc.Repository)
	docURL, docDir := parseRepoInfo(doc.Repository)
	if verURL != "" {
		prov.RepositoryURL = verURL
		if verDir != "" {
			prov.RepositoryDirectory = verDir
		} else if normalizedRepoMatch(verURL, docURL) {
			prov.RepositoryDirectory = docDir
		}
	} else {
		prov.RepositoryURL = docURL
		prov.RepositoryDirectory = docDir
	}

	// Detect npm security placeholder / tombstone packages (e.g. 0.0.1-security)
	verDesc := verDoc.Description
	if targetVersion == "0.0.1-security" || strings.HasSuffix(targetVersion, "-security") ||
		doc.Description == "security holding package" || verDesc == "security holding package" ||
		strings.Contains(prov.RepositoryURL, "github.com/npm/security-holder") {
		prov.IsSecurityTombstone = true
	}

	// Parse Author info
	if len(doc.Maintainers) > 0 {
		prov.AuthorName = doc.Maintainers[0].Name
	}

	// Query weekly downloads in parallel or directly
	downloads, dlErr := a.fetchWeeklyDownloads(ctx, pkgName)
	if dlErr != nil {
		if ctx.Err() != nil || errors.Is(dlErr, context.Canceled) || errors.Is(dlErr, context.DeadlineExceeded) {
			return nil, "", dlErr
		}
		prov.WeeklyDownloadsUnavailable = true
	} else {
		prov.WeeklyDownloads = downloads
	}

	return prov, etag, nil
}

func (a *NPMAdapter) fetchWeeklyDownloads(ctx context.Context, pkgName string) (int64, error) {
	dlURL := fmt.Sprintf("%s/%s", a.downloadURL, urlEncodePkg(pkgName))
	req, err := http.NewRequestWithContext(ctx, "GET", dlURL, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("User-Agent", "Argus/1.0")

	resp, err := a.client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return 0, nil
	}
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("npm downloads endpoint returned HTTP %d", resp.StatusCode)
	}

	body, err := readBoundedResponse(resp.Body, 1*1024*1024)
	if err != nil {
		return 0, err
	}

	var res struct {
		Downloads int64 `json:"downloads"`
	}
	if err := json.Unmarshal(body, &res); err != nil {
		return 0, err
	}

	return res.Downloads, nil
}

func urlEncodePkg(name string) string {
	// For scoped packages like @foo/bar, npm API expects @foo%2Fbar
	return strings.ReplaceAll(name, "/", "%2F")
}

func normalizedRepoMatch(a, b string) bool {
	norm := func(s string) string {
		s = strings.ToLower(strings.TrimSpace(s))
		s = strings.TrimPrefix(s, "git+")
		s = strings.TrimSuffix(s, "/")
		s = strings.TrimSuffix(s, ".git")
		s = strings.TrimSuffix(s, "/")
		return s
	}
	na, nb := norm(a), norm(b)
	return na != "" && na == nb
}

func parseRepoInfo(repo any) (url string, directory string) {
	switch v := repo.(type) {
	case string:
		return v, ""
	case map[string]any:
		if u, ok := v["url"].(string); ok {
			url = u
		}
		if d, ok := v["directory"].(string); ok {
			directory = d
		}
	}
	return url, directory
}

func parseRepoURL(repo any) string {
	u, _ := parseRepoInfo(repo)
	return u
}
