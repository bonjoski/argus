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

// NuGetAdapter queries the NuGet v3 Registration API for .NET package provenance.
type NuGetAdapter struct {
	client      *http.Client
	registryURL string
}

// NewNuGetAdapter creates a new NuGetAdapter.
func NewNuGetAdapter(client *http.Client) *NuGetAdapter {
	if client == nil {
		client = &http.Client{
			Timeout: 3 * time.Second,
		}
	}
	return &NuGetAdapter{
		client:      client,
		registryURL: "https://api.nuget.org/v3/registration5-semver1",
	}
}

// SetRegistryURL overrides the base NuGet registration URL (used for testing).
func (a *NuGetAdapter) SetRegistryURL(u string) {
	a.registryURL = strings.TrimRight(u, "/")
}

// SetBaseURL provides an alias for SetRegistryURL.
func (a *NuGetAdapter) SetBaseURL(u string) {
	a.SetRegistryURL(u)
}

// Ecosystem returns model.EcosystemNuGet.
func (a *NuGetAdapter) Ecosystem() model.Ecosystem {
	return model.EcosystemNuGet
}

type nugetRegistrationIndex struct {
	Count int                     `json:"count"`
	Items []nugetRegistrationPage `json:"items"`
}

type nugetRegistrationPage struct {
	ID    string                      `json:"@id"`
	Count int                         `json:"count"`
	Items []nugetRegistrationLeafItem `json:"items"`
	Lower string                      `json:"lower"`
	Upper string                      `json:"upper"`
}

type nugetRegistrationLeafItem struct {
	ID             string                 `json:"@id"`
	CatalogEntry   *nugetLeafCatalogEntry `json:"catalogEntry"`
	PackageContent string                 `json:"packageContent"`
}

type nugetLeafCatalogEntry struct {
	ID                   string `json:"id"`
	Version              string `json:"version"`
	Authors              string `json:"authors"`
	Description          string `json:"description"`
	Published            string `json:"published"`
	ProjectURL           string `json:"projectUrl"`
	PackageContent       string `json:"packageContent"`
	PackageHash          string `json:"packageHash"`
	PackageHashAlgorithm string `json:"packageHashAlgorithm"`
	Listed               bool   `json:"listed"`
	Downloads            int64  `json:"downloads"`
}

// FetchProvenance retrieves package metadata, release timeline, and integrity hashes from NuGet.
func (a *NuGetAdapter) FetchProvenance(ctx context.Context, pkgName, version string) (*model.PackageProvenance, string, error) {
	pkgName = strings.TrimSpace(pkgName)
	if pkgName == "" {
		return nil, "", fmt.Errorf("empty nuget package name")
	}

	lowerID := strings.ToLower(pkgName)
	pkgURL := fmt.Sprintf("%s/%s/index.json", a.registryURL, lowerID)

	req, err := http.NewRequestWithContext(ctx, "GET", pkgURL, nil)
	if err != nil {
		return nil, "", fmt.Errorf("failed to create nuget request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "Argus/1.0")

	resp, err := a.client.Do(req)
	if err != nil {
		return nil, "", fmt.Errorf("failed to query nuget registry: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return nil, "", fmt.Errorf("package %q not found on nuget", pkgName)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, "", fmt.Errorf("nuget returned HTTP %d", resp.StatusCode)
	}

	etag := resp.Header.Get("ETag")

	body, err := readBoundedResponse(resp.Body, defaultRegistryMaxBytes)
	if err != nil {
		return nil, "", fmt.Errorf("failed to read nuget response: %w", err)
	}

	var index nugetRegistrationIndex
	if err := json.Unmarshal(body, &index); err != nil {
		return nil, "", fmt.Errorf("failed to parse nuget registration index: %w", err)
	}

	allLeaves, err := a.collectNuGetLeaves(ctx, &index)
	if err != nil {
		return nil, "", err
	}
	if len(allLeaves) == 0 {
		return nil, "", fmt.Errorf("no versions found for package %q on nuget", pkgName)
	}

	prov, err := buildNuGetProvenance(pkgName, version, allLeaves)
	if err != nil {
		return nil, "", err
	}
	return prov, etag, nil
}

func (a *NuGetAdapter) collectNuGetLeaves(ctx context.Context, index *nugetRegistrationIndex) ([]nugetRegistrationLeafItem, error) {
	const maxNuGetPages = 20
	fetchedPages := 0
	var allLeaves []nugetRegistrationLeafItem
	for _, page := range index.Items {
		if len(page.Items) > 0 {
			allLeaves = append(allLeaves, page.Items...)
			continue
		}
		if page.ID == "" || fetchedPages >= maxNuGetPages {
			continue
		}
		fetchedPages++
		items, err := a.fetchNuGetRegistrationPage(ctx, page.ID)
		if err != nil {
			return nil, err
		}
		allLeaves = append(allLeaves, items...)
	}
	return allLeaves, nil
}

func (a *NuGetAdapter) fetchNuGetRegistrationPage(ctx context.Context, pageID string) ([]nugetRegistrationLeafItem, error) {
	pageReq, err := http.NewRequestWithContext(ctx, "GET", pageID, nil)
	if err != nil {
		return nil, nil
	}
	pageReq.Header.Set("Accept", "application/json")
	pageReq.Header.Set("User-Agent", "Argus/1.0")
	pageResp, err := a.client.Do(pageReq)
	if err != nil {
		return nil, nil
	}
	defer func() { _ = pageResp.Body.Close() }()
	if pageResp.StatusCode != http.StatusOK {
		return nil, nil
	}
	pageBody, err := readBoundedResponse(pageResp.Body, 5*1024*1024)
	if err != nil {
		if errors.Is(err, ErrResponseTooLarge) {
			return nil, fmt.Errorf("failed to read nuget registration page: %w", err)
		}
		return nil, nil
	}
	var fetchedPage nugetRegistrationPage
	if err := json.Unmarshal(pageBody, &fetchedPage); err != nil {
		return nil, nil
	}
	return fetchedPage.Items, nil
}

func buildNuGetProvenance(pkgName, version string, allLeaves []nugetRegistrationLeafItem) (*model.PackageProvenance, error) {
	targetVersion := version
	var selectedEntry *nugetLeafCatalogEntry
	var selectedLeaf *nugetRegistrationLeafItem

	if targetVersion != "" && targetVersion != "latest" {
		for i := range allLeaves {
			entry := allLeaves[i].CatalogEntry
			if entry != nil && (strings.EqualFold(entry.Version, targetVersion) || strings.EqualFold(entry.Version, "v"+targetVersion)) {
				selectedEntry = entry
				selectedLeaf = &allLeaves[i]
				break
			}
		}
	}
	if selectedEntry == nil {
		for i := len(allLeaves) - 1; i >= 0; i-- {
			if allLeaves[i].CatalogEntry != nil {
				selectedEntry = allLeaves[i].CatalogEntry
				selectedLeaf = &allLeaves[i]
				targetVersion = selectedEntry.Version
				break
			}
		}
	}
	if selectedEntry == nil {
		return nil, fmt.Errorf("could not resolve version for package %q on nuget", pkgName)
	}

	prov := &model.PackageProvenance{
		Name: pkgName, Ecosystem: model.EcosystemNuGet, ResolvedVersion: targetVersion,
		TotalReleases: len(allLeaves), AuthorName: selectedEntry.Authors,
		IsScoped: strings.Contains(pkgName, "."), RepositoryURL: selectedEntry.ProjectURL,
	}
	if selectedLeaf != nil && selectedLeaf.PackageContent != "" {
		prov.TarballURL = selectedLeaf.PackageContent
	} else if selectedEntry.PackageContent != "" {
		prov.TarballURL = selectedEntry.PackageContent
	}
	if selectedEntry.PackageHash != "" {
		algo := strings.ToLower(selectedEntry.PackageHashAlgorithm)
		if algo == "" || algo == "sha512" {
			prov.IntegrityHash = "sha512-" + selectedEntry.PackageHash
		} else {
			prov.IntegrityHash = fmt.Sprintf("%s-%s", algo, selectedEntry.PackageHash)
		}
	}

	var earliestTime, latestTime time.Time
	for _, leaf := range allLeaves {
		if leaf.CatalogEntry == nil || leaf.CatalogEntry.Published == "" {
			continue
		}
		t, err := time.Parse(time.RFC3339, leaf.CatalogEntry.Published)
		if err != nil {
			t, err = time.Parse("2006-01-02T15:04:05.9999999Z", leaf.CatalogEntry.Published)
		}
		if err == nil && t.Year() > 1900 {
			if earliestTime.IsZero() || t.Before(earliestTime) {
				earliestTime = t
			}
			if latestTime.IsZero() || t.After(latestTime) {
				latestTime = t
			}
		}
	}
	prov.FirstReleaseDate = earliestTime
	prov.LatestReleaseDate = latestTime
	return prov, nil
}
