package registry

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"bonjoski/argus/internal/model"
)

// GoModAdapter queries the Go Proxy (proxy.golang.org) and Checksum DB (sum.golang.org).
type GoModAdapter struct {
	client   *http.Client
	proxyURL string
	sumURL   string
}

// NewGoModAdapter creates a new GoModAdapter with standard timeouts.
func NewGoModAdapter(client *http.Client) *GoModAdapter {
	if client == nil {
		client = &http.Client{
			Timeout: 3 * time.Second,
		}
	}
	return &GoModAdapter{
		client:   client,
		proxyURL: "https://proxy.golang.org",
		sumURL:   "https://sum.golang.org",
	}
}

// SetProxyURL overrides proxy.golang.org endpoint (for testing).
func (a *GoModAdapter) SetProxyURL(u string) {
	a.proxyURL = strings.TrimRight(u, "/")
}

// SetSumURL overrides sum.golang.org endpoint (for testing).
func (a *GoModAdapter) SetSumURL(u string) {
	a.sumURL = strings.TrimRight(u, "/")
}

// Ecosystem returns model.EcosystemGo.
func (a *GoModAdapter) Ecosystem() model.Ecosystem {
	return model.EcosystemGo
}

type goModInfoDoc struct {
	Version string    `json:"Version"`
	Time    time.Time `json:"Time"`
}

// FetchProvenance inspects Go proxy metadata, checksum DB inclusion, and repository origin.
func (a *GoModAdapter) FetchProvenance(ctx context.Context, pkgName, version string) (*model.PackageProvenance, string, error) {
	escapedMod := escapeModulePath(pkgName)

	targetVersion, releaseTime, err := a.resolveGoModVersion(ctx, pkgName, escapedMod, version)
	if err != nil {
		return nil, "", err
	}

	totalReleases := a.fetchGoModReleaseCount(ctx, escapedMod)
	prov := &model.PackageProvenance{
		Name:              pkgName,
		Ecosystem:         model.EcosystemGo,
		ResolvedVersion:   targetVersion,
		FirstReleaseDate:  releaseTime,
		LatestReleaseDate: releaseTime,
		TotalReleases:     totalReleases,
		TarballURL:        fmt.Sprintf("%s/%s/@v/%s.zip", a.proxyURL, escapedMod, escapeModulePath(targetVersion)),
	}

	prov.InGoChecksumDB, prov.IntegrityHash, prov.GoModIntegrityHash = a.lookupChecksumDB(ctx, pkgName, targetVersion)
	prov.RepositoryURL, prov.AuthorName = a.resolveVCS(ctx, pkgName)
	return prov, "", nil
}

func (a *GoModAdapter) resolveGoModVersion(ctx context.Context, pkgName, escapedMod, version string) (string, time.Time, error) {
	if version == "" || version == "latest" {
		latestURL := fmt.Sprintf("%s/%s/@latest", a.proxyURL, escapedMod)
		req, err := http.NewRequestWithContext(ctx, "GET", latestURL, nil)
		if err != nil {
			return "", time.Time{}, fmt.Errorf("failed to create @latest request: %w", err)
		}
		req.Header.Set("User-Agent", "Argus/1.0")
		resp, err := a.client.Do(req)
		if err != nil {
			return "", time.Time{}, fmt.Errorf("failed to query go proxy @latest: %w", err)
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode == http.StatusNotFound {
			return "", time.Time{}, fmt.Errorf("module %q not found on go proxy", pkgName)
		}
		if resp.StatusCode != http.StatusOK {
			return "", time.Time{}, fmt.Errorf("go proxy returned HTTP %d for @latest", resp.StatusCode)
		}
		body, err := readBoundedResponse(resp.Body, 1024*1024)
		if err != nil {
			return "", time.Time{}, fmt.Errorf("failed to read @latest body: %w", err)
		}
		var info goModInfoDoc
		if err := json.Unmarshal(body, &info); err != nil {
			return "", time.Time{}, fmt.Errorf("failed to parse @latest json: %w", err)
		}
		return info.Version, info.Time, nil
	}

	targetVersion := version
	if !strings.HasPrefix(targetVersion, "v") {
		targetVersion = "v" + targetVersion
	}
	infoURL := fmt.Sprintf("%s/%s/@v/%s.info", a.proxyURL, escapedMod, escapeModulePath(targetVersion))
	req, err := http.NewRequestWithContext(ctx, "GET", infoURL, nil)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("failed to create version info request: %w", err)
	}
	req.Header.Set("User-Agent", "Argus/1.0")
	resp, err := a.client.Do(req)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("failed to query go proxy version info: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound {
		return "", time.Time{}, fmt.Errorf("module %q version %q not found on go proxy", pkgName, targetVersion)
	}
	var releaseTime time.Time
	if resp.StatusCode == http.StatusOK {
		body, err := readBoundedResponse(resp.Body, 1024*1024)
		if err != nil {
			if errors.Is(err, ErrResponseTooLarge) {
				return "", time.Time{}, fmt.Errorf("failed to read go proxy version info: %w", err)
			}
		} else {
			var info goModInfoDoc
			if err := json.Unmarshal(body, &info); err == nil {
				releaseTime = info.Time
			}
		}
	}
	return targetVersion, releaseTime, nil
}

func (a *GoModAdapter) fetchGoModReleaseCount(ctx context.Context, escapedMod string) int {
	listURL := fmt.Sprintf("%s/%s/@v/list", a.proxyURL, escapedMod)
	req, err := http.NewRequestWithContext(ctx, "GET", listURL, nil)
	if err != nil {
		return 1
	}
	req.Header.Set("User-Agent", "Argus/1.0")
	resp, err := a.client.Do(req)
	if err != nil {
		return 1
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return 1
	}
	scanner := bufio.NewScanner(io.LimitReader(resp.Body, 2*1024*1024))
	count := 0
	for scanner.Scan() {
		if strings.TrimSpace(scanner.Text()) != "" {
			count++
		}
	}
	if count > 0 {
		return count
	}
	return 1
}

// lookupChecksumDB queries sum.golang.org/lookup/{module}@{version} to verify cryptographic inclusion
// and extracts both the module zip hash and the /go.mod hash.
func (a *GoModAdapter) lookupChecksumDB(ctx context.Context, module, version string) (bool, string, string) {
	lookupURL := fmt.Sprintf("%s/lookup/%s@%s", a.sumURL, escapeModulePath(module), escapeModulePath(version))
	req, err := http.NewRequestWithContext(ctx, "GET", lookupURL, nil)
	if err != nil {
		return false, "", ""
	}
	req.Header.Set("User-Agent", "Argus/1.0")

	resp, err := a.client.Do(req)
	if err != nil {
		return false, "", ""
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return false, "", ""
	}

	body, err := readBoundedResponse(resp.Body, 64*1024)
	if err != nil {
		return false, "", ""
	}

	// Extract both module zip and /go.mod entry hashes
	scanner := bufio.NewScanner(strings.NewReader(string(body)))
	var zipHash, goModHash string
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		parts := strings.Fields(line)
		if len(parts) < 3 || parts[0] != module {
			continue
		}
		switch parts[1] {
		case version + "/go.mod":
			goModHash = parts[2]
		case version:
			zipHash = parts[2]
		}
		if zipHash != "" && goModHash != "" {
			break
		}
	}

	return true, zipHash, goModHash
}

// resolveVCS extracts repository URL and maintainer author from module name or vanity import meta tags.
func (a *GoModAdapter) resolveVCS(ctx context.Context, module string) (string, string) {
	parts := strings.Split(module, "/")
	if len(parts) >= 3 {
		host := parts[0]
		if host == "github.com" || host == "gitlab.com" || host == "bitbucket.org" {
			repoURL := fmt.Sprintf("https://%s/%s/%s", host, parts[1], parts[2])
			return repoURL, parts[1]
		}
	}

	// For vanity imports (e.g. go.uber.org/zap), probe HTML with ?go-get=1
	vanityURL := fmt.Sprintf("https://%s?go-get=1", module)
	req, err := http.NewRequestWithContext(ctx, "GET", vanityURL, nil)
	if err == nil {
		req.Header.Set("User-Agent", "Argus/1.0")
		if resp, err := a.client.Do(req); err == nil {
			defer func() { _ = resp.Body.Close() }()
			if resp.StatusCode == http.StatusOK {
				body, err := readBoundedResponse(resp.Body, 64*1024)
				if err == nil {
					re := regexp.MustCompile(`<meta\s+name=["']go-import["']\s+content=["']([^"']+)["']`)
					matches := re.FindSubmatch(body)
					if len(matches) > 1 {
						fields := strings.Fields(string(matches[1]))
						if len(fields) >= 3 {
							return fields[2], parts[0]
						}
					}
				}
			}
		}
	}

	return "https://" + module, parts[0]
}

// escapeModulePath replaces uppercase ASCII characters with '!' followed by lowercase.
// Complies with Go proxy specification (golang.org/x/mod/module.EscapePath).
func escapeModulePath(path string) string {
	var sb strings.Builder
	for _, r := range path {
		if r >= 'A' && r <= 'Z' {
			sb.WriteRune('!')
			sb.WriteRune(r + ('a' - 'A'))
		} else {
			sb.WriteRune(r)
		}
	}
	return sb.String()
}
