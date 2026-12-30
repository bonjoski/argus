package vcs

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path"
	"regexp"
	"strings"
	"time"

	"bonjoski/argus/internal/model"
)

type Verifier interface {
	Verify(ctx context.Context, eco model.Ecosystem, pkgName, repoURL string) (*VCSResult, error)
}

type VerifyOptions struct {
	Directory string
	Version   string
}

type OptionsVerifier interface {
	VerifyWithOptions(ctx context.Context, eco model.Ecosystem, pkgName, repoURL string, opts VerifyOptions) (*VCSResult, error)
}

type VCSResult struct {
	Status        model.VCSStatus
	RepoURL       string
	Owner         string
	Repo          string
	ManifestFound bool
	ManifestName  string
	AgeMonths     int
	Degraded      bool
}

type HTTPVerifier struct {
	client                  *http.Client
	allowInsecureTestClient bool
}

var (
	safeRepoSegmentRe    = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
	safeSubpathSegmentRe = regexp.MustCompile(`^[A-Za-z0-9._@-]+$`)
	safeGitTagVersionRe  = regexp.MustCompile(`^[A-Za-z0-9._+-]+$`)
)

func NewHTTPVerifier(client *http.Client) *HTTPVerifier {
	if client == nil {
		return &HTTPVerifier{
			client:                  NewSafeHTTPClient(800 * time.Millisecond),
			allowInsecureTestClient: false,
		}
	}
	return &HTTPVerifier{
		client:                  client,
		allowInsecureTestClient: true,
	}
}

func isValidRepoSegment(seg string) bool {
	if seg == "" || seg == "." || seg == ".." || len(seg) > 128 {
		return false
	}
	return safeRepoSegmentRe.MatchString(seg)
}

func sanitizeRepoSubpath(raw string) (string, bool) {
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c < 0x20 || c == 0x7f || c == '\\' {
			return "", false
		}
	}
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > 256 || strings.HasPrefix(s, "/") {
		return "", false
	}
	s = strings.TrimSuffix(s, "/")
	if s == "" {
		return "", false
	}
	parts := strings.Split(s, "/")
	if len(parts) == 0 || len(parts) > 8 {
		return "", false
	}
	for _, p := range parts {
		if p == "" || p == "." || p == ".." || len(p) > 128 || !safeSubpathSegmentRe.MatchString(p) {
			return "", false
		}
	}
	return strings.Join(parts, "/"), true
}

func sanitizeGitTagVersion(raw string) (string, bool) {
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c < 0x20 || c == 0x7f {
			return "", false
		}
	}
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > 64 || s == "." || strings.Contains(s, "..") || strings.HasPrefix(s, "v") || strings.HasPrefix(s, "V") {
		return "", false
	}
	if !safeGitTagVersionRe.MatchString(s) {
		return "", false
	}
	return s, true
}

func sanitizeGoTagVersion(raw string) (string, bool) {
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c < 0x20 || c == 0x7f {
			return "", false
		}
	}
	s := strings.TrimSpace(raw)
	s = strings.TrimSuffix(s, "+incompatible")
	if s == "" || len(s) > 64 || strings.Contains(s, "..") || strings.ContainsAny(s, "/\\") {
		return "", false
	}
	if strings.HasPrefix(s, "v") || strings.HasPrefix(s, "V") {
		s = s[1:]
	}
	if s == "" || s == "." || strings.HasPrefix(s, "v") || strings.HasPrefix(s, "V") || !safeGitTagVersionRe.MatchString(s) {
		return "", false
	}
	return "v" + s, true
}

func goModuleBaseAndMajor(modPath string) (base, major string) {
	idx := strings.LastIndexByte(modPath, '/')
	if idx <= 0 || idx+1 >= len(modPath) {
		return modPath, ""
	}
	last := modPath[idx+1:]
	if len(last) < 2 || last[0] != 'v' {
		return modPath, ""
	}
	digits := last[1:]
	if digits[0] < '1' || digits[0] > '9' {
		return modPath, ""
	}
	for i := 1; i < len(digits); i++ {
		if digits[i] < '0' || digits[i] > '9' {
			return modPath, ""
		}
	}
	if digits == "1" {
		return modPath, ""
	}
	return modPath[:idx], last
}

func escapeRelPath(relPath string) string {
	parts := strings.Split(relPath, "/")
	for i, p := range parts {
		parts[i] = url.PathEscape(p)
	}
	return strings.Join(parts, "/")
}

// NormalizeRepoURL strips prefixes like git+, ssh://, .git suffix to return a clean URL.
func NormalizeRepoURL(raw string) (scheme, host, owner, repo string, err error) {
	clean := strings.TrimSpace(raw)
	if strings.ContainsAny(clean, "\x00\r\n \t") {
		return "", "", "", "", fmt.Errorf("invalid whitespace or control characters in repository URL")
	}
	clean = strings.TrimPrefix(clean, "git+")
	clean = strings.TrimPrefix(clean, "git://")
	clean = strings.TrimPrefix(clean, "ssh://")
	clean = strings.TrimSuffix(clean, ".git")

	// Handle scp-like git@host:owner/repo syntax
	if strings.HasPrefix(clean, "git@") {
		clean = strings.TrimPrefix(clean, "git@")
		clean = strings.Replace(clean, ":", "/", 1)
		clean = "https://" + clean
	}

	scheme = "https"
	if strings.HasPrefix(clean, "http://") {
		scheme = "http"
	} else if strings.HasPrefix(clean, "https://") {
		scheme = "https"
	} else if strings.Contains(clean, "://") {
		return "", "", "", "", fmt.Errorf("unsupported repository URL scheme in %q", raw)
	} else {
		clean = "https://" + clean
	}

	u, err := url.Parse(clean)
	if err != nil {
		return "", "", "", "", err
	}
	if u.User != nil {
		return "", "", "", "", fmt.Errorf("userinfo credentials forbidden in repository URL")
	}
	if u.Hostname() == "" {
		return "", "", "", "", fmt.Errorf("missing hostname in repository URL")
	}

	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(parts) < 2 {
		return "", "", "", "", fmt.Errorf("invalid repository path structure: %s", u.Path)
	}
	if !isValidRepoSegment(parts[0]) || !isValidRepoSegment(parts[1]) {
		return "", "", "", "", fmt.Errorf("unsafe owner/repo characters in %s", u.Path)
	}

	return scheme, u.Host, parts[0], parts[1], nil
}

func (v *HTTPVerifier) Verify(ctx context.Context, eco model.Ecosystem, pkgName, repoURL string) (*VCSResult, error) {
	return v.VerifyWithOptions(ctx, eco, pkgName, repoURL, VerifyOptions{})
}

func (v *HTTPVerifier) VerifyWithOptions(ctx context.Context, eco model.Ecosystem, pkgName, repoURL string, opts VerifyOptions) (*VCSResult, error) {
	if strings.TrimSpace(repoURL) == "" {
		return &VCSResult{Status: model.VCSStatusNone}, nil
	}

	scheme, host, owner, repo, err := NormalizeRepoURL(repoURL)
	if err != nil {
		return &VCSResult{Status: model.VCSStatusMissing, RepoURL: repoURL}, nil
	}

	parsedHostURL, uErr := url.Parse(fmt.Sprintf("%s://%s", scheme, host))
	if uErr != nil {
		return &VCSResult{Status: model.VCSStatusMissing, RepoURL: repoURL}, nil
	}
	hostname := strings.ToLower(parsedHostURL.Hostname())

	// Production SSRF & HTTPS-only pre-flight checks before dispatching any outbound request
	if !v.allowInsecureTestClient {
		if scheme != "https" {
			return &VCSResult{Status: model.VCSStatusInconclusive, RepoURL: repoURL}, nil
		}
		if hostname == "localhost" || strings.HasSuffix(hostname, ".localhost") || strings.HasSuffix(hostname, ".internal") {
			return &VCSResult{Status: model.VCSStatusInconclusive, RepoURL: repoURL}, nil
		}
		if ip, ipErr := netip.ParseAddr(hostname); ipErr == nil && !IsPublicAddr(ip) {
			return &VCSResult{Status: model.VCSStatusInconclusive, RepoURL: repoURL}, nil
		}
	}

	result := &VCSResult{
		RepoURL: fmt.Sprintf("%s://%s/%s/%s", scheme, host, owner, repo),
		Owner:   owner,
		Repo:    repo,
	}

	// Exact hostname matching ONLY (blocks evil-github.com / github.com.attacker.tld spoofing: ARG-05)
	switch hostname {
	case "github.com":
		return v.verifyGitHub(ctx, eco, pkgName, owner, repo, opts, result)
	case "gitlab.com":
		return v.verifyGitLab(ctx, eco, pkgName, owner, repo, opts, result)
	}

	// Generic VCS host check: verify repository reachability AND reciprocal manifest
	req, err := http.NewRequestWithContext(ctx, "HEAD", result.RepoURL, nil)
	if err != nil {
		result.Status = model.VCSStatusInconclusive
		return result, nil
	}
	req.Header.Set("User-Agent", "Argus/1.0")

	resp, err := v.client.Do(req)
	if err != nil {
		result.Status = model.VCSStatusInconclusive
		result.Degraded = true
		return result, nil
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusNotFound:
		result.Status = model.VCSStatusMissing
		return result, nil
	case http.StatusOK:
		// Repository exists, but NEVER grant VCSStatusVerified (-25 pts) unless a matching manifest is found!
		return v.verifyManifests(ctx, eco, pkgName, opts, result, "", func(ref, relPath string) string {
			return fmt.Sprintf("%s/raw/%s/%s", result.RepoURL, escapeRelPath(ref), escapeRelPath(relPath))
		}), nil
	default:
		result.Status = model.VCSStatusInconclusive
		result.Degraded = true
		return result, nil
	}
}

func (v *HTTPVerifier) verifyGitHub(ctx context.Context, eco model.Ecosystem, pkgName, owner, repo string, opts VerifyOptions, result *VCSResult) (*VCSResult, error) {
	apiURL := fmt.Sprintf("https://api.github.com/repos/%s/%s", url.PathEscape(owner), url.PathEscape(repo))
	req, err := http.NewRequestWithContext(ctx, "GET", apiURL, nil)
	if err != nil {
		result.Status = model.VCSStatusInconclusive
		return result, nil
	}

	token := os.Getenv("GITHUB_TOKEN")
	if token == "" {
		token = os.Getenv("GH_TOKEN")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	req.Header.Set("User-Agent", "Argus/1.0")

	resp, err := v.client.Do(req)
	if err != nil {
		result.Status = model.VCSStatusInconclusive
		result.Degraded = true
		return result, nil
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		result.Status = model.VCSStatusMissing
		return result, nil
	}

	if resp.StatusCode != http.StatusOK {
		result.Status = model.VCSStatusInconclusive
		result.Degraded = true
		return result, nil
	}

	var ghRepo struct {
		CreatedAt time.Time `json:"created_at"`
		Archived  bool      `json:"archived"`
		Fork      bool      `json:"fork"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 256*1024)).Decode(&ghRepo); err == nil && !ghRepo.CreatedAt.IsZero() {
		months := int(time.Since(ghRepo.CreatedAt).Hours() / 24 / 30)
		result.AgeMonths = months
	}

	// Perform strict Reciprocal Linkage Check (never grant VCSStatusVerified without a matching manifest!)
	return v.verifyManifests(ctx, eco, pkgName, opts, result, token, func(ref, relPath string) string {
		return fmt.Sprintf("https://raw.githubusercontent.com/%s/%s/%s/%s",
			url.PathEscape(owner), url.PathEscape(repo), escapeRelPath(ref), escapeRelPath(relPath))
	}), nil
}

func (v *HTTPVerifier) verifyGitLab(ctx context.Context, eco model.Ecosystem, pkgName, owner, repo string, opts VerifyOptions, result *VCSResult) (*VCSResult, error) {
	projectID := url.PathEscape(owner + "/" + repo)
	apiURL := fmt.Sprintf("https://gitlab.com/api/v4/projects/%s", projectID)
	req, err := http.NewRequestWithContext(ctx, "GET", apiURL, nil)
	if err != nil {
		result.Status = model.VCSStatusInconclusive
		return result, nil
	}
	req.Header.Set("User-Agent", "Argus/1.0")

	resp, err := v.client.Do(req)
	if err != nil {
		result.Status = model.VCSStatusInconclusive
		result.Degraded = true
		return result, nil
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		result.Status = model.VCSStatusMissing
		return result, nil
	}
	if resp.StatusCode != http.StatusOK {
		result.Status = model.VCSStatusInconclusive
		result.Degraded = true
		return result, nil
	}

	return v.verifyManifests(ctx, eco, pkgName, opts, result, "", func(ref, relPath string) string {
		return fmt.Sprintf("https://gitlab.com/%s/%s/-/raw/%s/%s",
			url.PathEscape(owner), url.PathEscape(repo), escapeRelPath(ref), escapeRelPath(relPath))
	}), nil
}

func (v *HTTPVerifier) verifyManifests(
	ctx context.Context,
	eco model.Ecosystem,
	pkgName string,
	opts VerifyOptions,
	result *VCSResult,
	token string,
	rawURLForRefAndPath func(ref, relPath string) string,
) *VCSResult {
	manifestPath := manifestPathForEcosystem(eco, pkgName)
	if manifestPath == "" {
		result.Status = model.VCSStatusInconclusive
		return result
	}

	// 1. Fetch root manifest at HEAD first (default-deny root-first invariant).
	rootURL := rawURLForRefAndPath("HEAD", manifestPath)
	rootBody, rootStatus, rootErr := v.fetchManifestBody(ctx, rootURL, token)
	if rootErr != nil || (rootStatus != http.StatusOK && rootStatus != http.StatusNotFound) {
		result.Status = model.VCSStatusInconclusive
		result.Degraded = true
		return result
	}
	if rootStatus == http.StatusNotFound {
		result.Status = model.VCSStatusInconclusive
		return result
	}
	matched, rootName, found := matchManifestBody(eco, pkgName, rootBody)
	if !found {
		result.Status = model.VCSStatusInconclusive
		return result
	}

	result.ManifestFound = true
	result.ManifestName = rootName
	if matched {
		if eco == model.EcosystemNPM && isNPMManifestPrivate(rootBody) {
			result.Status = model.VCSStatusInconclusive
			return result
		}
		result.Status = model.VCSStatusVerified
		return result
	}

	// 2. Go multi-module and major-version verification; other non-npm ecosystems fail closed.
	if eco == model.EcosystemGo {
		return v.verifyGoManifests(ctx, pkgName, rootName, opts, result, token, rawURLForRefAndPath)
	}
	if eco != model.EcosystemNPM {
		result.Status = model.VCSStatusMismatch
		return result
	}
	rootPrivate, workspaces := parseNPMWorkspaceMeta(rootBody)

	// 3. Explicit monorepo repository.directory (ONLY if allowed by root non-negated workspaces).
	if dir, ok := sanitizeRepoSubpath(opts.Directory); ok && len(workspaces) > 0 && workspaceMatches(dir, workspaces) {
		dirURL := rawURLForRefAndPath("HEAD", dir+"/"+manifestPath)
		dirBody, dirStatus, dirErr := v.fetchManifestBody(ctx, dirURL, token)
		if dirErr != nil || (dirStatus != http.StatusOK && dirStatus != http.StatusNotFound) {
			result.Status = model.VCSStatusInconclusive
			result.Degraded = true
			return result
		}
		if dirStatus == http.StatusOK {
			if dMatched, dName, dFound := matchManifestBody(eco, pkgName, dirBody); dFound {
				result.ManifestName = dName
				if dMatched && !isNPMManifestPrivate(dirBody) {
					result.Status = model.VCSStatusVerified
				} else {
					result.Status = model.VCSStatusMismatch
				}
				return result
			}
		}
	}

	// 4. Bounded workspace candidate probe (max 4, filtered by workspaceMatches).
	sawPrivateStagedEntry := false
	if len(workspaces) > 0 {
		for _, cand := range workspaceCandidateDirs(pkgName, workspaces, 4) {
			candURL := rawURLForRefAndPath("HEAD", cand+"/"+manifestPath)
			candBody, candStatus, candErr := v.fetchManifestBody(ctx, candURL, token)
			if candErr != nil || (candStatus != http.StatusOK && candStatus != http.StatusNotFound) {
				result.Status = model.VCSStatusInconclusive
				result.Degraded = true
				return result
			}
			if candStatus == http.StatusNotFound {
				continue
			}
			cMatched, cName, cFound := matchManifestBody(eco, pkgName, candBody)
			if !cFound {
				continue
			}
			if cMatched && !isNPMManifestPrivate(candBody) {
				result.ManifestName = cName
				result.Status = model.VCSStatusVerified
				return result
			}
			if rootPrivate && isNPMManifestPrivate(candBody) && strings.EqualFold(result.Repo, pkgName) && isStagedNameLinked(cName, pkgName, result.Owner, result.Repo) {
				sawPrivateStagedEntry = true
			}
		}
	}

	// 5. Historical release tag fallback (monorepo/private root only, downgraded to INCONCLUSIVE).
	if len(workspaces) > 0 || rootPrivate {
		if ver, ok := sanitizeGitTagVersion(opts.Version); ok {
			tagURL := rawURLForRefAndPath("v"+ver, manifestPath)
			tagBody, tagStatus, tagErr := v.fetchManifestBody(ctx, tagURL, token)
			if tagErr != nil || (tagStatus != http.StatusOK && tagStatus != http.StatusNotFound) {
				result.Status = model.VCSStatusInconclusive
				result.Degraded = true
				return result
			}
			if tagStatus == http.StatusOK {
				if tMatched, tName, tFound := matchManifestBody(eco, pkgName, tagBody); tFound && tMatched && !isNPMManifestPrivate(tagBody) {
					result.ManifestName = tName
					result.Status = model.VCSStatusInconclusive
					return result
				}
			}
		}
	}

	// 6. Build-staged private monorepo fallback (never grants VCSStatusVerified credit).
	if sawPrivateStagedEntry {
		result.Status = model.VCSStatusInconclusive
		return result
	}

	// 7. Default fail-closed.
	result.Status = model.VCSStatusMismatch
	return result
}

func (v *HTTPVerifier) verifyGoManifests(
	ctx context.Context,
	pkgName string,
	rootName string,
	opts VerifyOptions,
	result *VCSResult,
	token string,
	rawURLForRefAndPath func(ref, relPath string) string,
) *VCSResult {
	rootBase, _ := goModuleBaseAndMajor(rootName)
	pkgBase, pkgMajor := goModuleBaseAndMajor(pkgName)
	rootPrefix := rootBase + "/"

	var subNoMajor string
	hasSubNoMajor := false
	if rootBase != "" && strings.HasPrefix(pkgBase, rootPrefix) && len(pkgBase) > len(rootPrefix) {
		rawSubNoMajor := pkgBase[len(rootPrefix):]
		if clean, ok := sanitizeRepoSubpath(rawSubNoMajor); ok && !isNonPublishableDir(clean) {
			subNoMajor = clean
			hasSubNoMajor = true
		}
	}

	// Probe 1: Go sub-module or major-version subdir at HEAD.
	probeHEAD := func(sub string) (done bool) {
		subURL := rawURLForRefAndPath("HEAD", sub+"/go.mod")
		body, status, err := v.fetchManifestBody(ctx, subURL, token)
		if err != nil || (status != http.StatusOK && status != http.StatusNotFound) {
			result.Status = model.VCSStatusInconclusive
			result.Degraded = true
			return true
		}
		if status == http.StatusOK {
			if matched, foundName, found := matchManifestBody(model.EcosystemGo, pkgName, body); found && matched {
				result.ManifestName = foundName
				result.Status = model.VCSStatusVerified
				return true
			}
		}
		return false
	}

	if rootBase != "" && strings.HasPrefix(pkgName, rootPrefix) && len(pkgName) > len(rootPrefix) {
		rawSub := pkgName[len(rootPrefix):]
		if sub, ok := sanitizeRepoSubpath(rawSub); ok && !isNonPublishableDir(sub) {
			if probeHEAD(sub) {
				return result
			}
		}
	}
	if pkgMajor != "" && hasSubNoMajor {
		if probeHEAD(subNoMajor) {
			return result
		}
	}

	// Probe 2: Go exact release-tag fallback for major-version drift or module-path migration at HEAD
	// (downgraded to INCONCLUSIVE: no HR-05B, no unearned MO-03 credit).
	probeTag := func(ref, relPath string) (done bool) {
		tagURL := rawURLForRefAndPath(ref, relPath)
		body, status, err := v.fetchManifestBody(ctx, tagURL, token)
		if err != nil || (status != http.StatusOK && status != http.StatusNotFound) {
			result.Status = model.VCSStatusInconclusive
			result.Degraded = true
			return true
		}
		if status == http.StatusOK {
			if matched, foundName, found := matchManifestBody(model.EcosystemGo, pkgName, body); found && matched {
				result.ManifestName = foundName
				result.Status = model.VCSStatusInconclusive
				return true
			}
		}
		return false
	}

	if tagVer, ok := sanitizeGoTagVersion(opts.Version); ok {
		if hasSubNoMajor {
			if probeTag(subNoMajor+"/"+tagVer, subNoMajor+"/go.mod") {
				return result
			}
		}
		if probeTag(tagVer, "go.mod") {
			return result
		}
	}

	result.Status = model.VCSStatusMismatch
	return result
}

func unscopedNPMName(pkgName string) string {
	if strings.HasPrefix(pkgName, "@") {
		if idx := strings.IndexByte(pkgName, '/'); idx >= 0 && idx+1 < len(pkgName) {
			return pkgName[idx+1:]
		}
	}
	return pkgName
}

func isStagedNameLinked(candidateName, pkgName, owner, repo string) bool {
	if strings.EqualFold(candidateName, pkgName) {
		return true
	}
	if strings.HasPrefix(candidateName, "@") {
		if idx := strings.IndexByte(candidateName, '/'); idx > 1 && idx+1 < len(candidateName) {
			scope := candidateName[1:idx]
			member := candidateName[idx+1:]
			if strings.EqualFold(member, pkgName) && (strings.EqualFold(scope, owner) || strings.EqualFold(scope, repo)) {
				return true
			}
		}
	}
	return false
}

func isNonPublishableDir(dir string) bool {
	for _, seg := range strings.Split(dir, "/") {
		switch strings.ToLower(seg) {
		case "examples", "example", "test", "tests", "__tests__", "testdata", "fixtures", "fixture", "__fixtures__",
			"docs", "doc", "benchmarks", "benchmark", "scripts", "tools", "demo", "demos":
			return true
		}
	}
	return false
}

func normalizeWorkspacePattern(raw string) (pat string, negated bool) {
	p := strings.TrimSpace(raw)
	if strings.HasPrefix(p, "!") {
		negated = true
		p = strings.TrimSpace(strings.TrimPrefix(p, "!"))
	}
	p = strings.TrimPrefix(p, "./")
	p = strings.TrimSuffix(p, "/")
	return p, negated
}

func matchWorkspacePattern(dir, pat string) bool {
	if pat == "" {
		return false
	}
	dirLower := strings.ToLower(dir)
	patLower := strings.ToLower(pat)
	if strings.EqualFold(dir, pat) {
		return true
	}
	if strings.HasSuffix(patLower, "/**") {
		prefix := strings.TrimSuffix(patLower, "/**")
		return prefix != "" && strings.HasPrefix(dirLower, prefix+"/")
	}
	if strings.HasSuffix(patLower, "/*") {
		prefix := strings.TrimSuffix(patLower, "/*")
		if prefix == "" || !strings.HasPrefix(dirLower, prefix+"/") {
			return false
		}
		rest := dirLower[len(prefix)+1:]
		return rest != "" && !strings.Contains(rest, "/")
	}
	if strings.ContainsAny(patLower, "*?[") {
		ok, err := path.Match(patLower, dirLower)
		return err == nil && ok
	}
	return false
}

func workspaceMatches(dir string, patterns []string) bool {
	matchedExact := false
	matchedWildcard := false
	for _, raw := range patterns {
		pat, negated := normalizeWorkspacePattern(raw)
		if pat == "" {
			continue
		}
		if matchWorkspacePattern(dir, pat) {
			if negated {
				return false
			}
			if strings.ContainsAny(pat, "*?[") {
				matchedWildcard = true
			} else {
				matchedExact = true
			}
		}
	}
	if !matchedExact && !matchedWildcard {
		return false
	}
	if !matchedExact && matchedWildcard && isNonPublishableDir(dir) {
		return false
	}
	return true
}

func isNPMManifestPrivate(body []byte) bool {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(body, &raw); err != nil {
		return true
	}
	val, ok := raw["private"]
	if !ok {
		return false
	}
	s := strings.TrimSpace(string(val))
	return s != "false" && s != "null"
}

func parseNPMWorkspaceMeta(body []byte) (rootPrivate bool, patterns []string) {
	var raw struct {
		Private    bool            `json:"private"`
		Workspaces json.RawMessage `json:"workspaces"`
	}
	if err := json.Unmarshal(body, &raw); err != nil {
		return false, nil
	}
	rootPrivate = raw.Private
	if len(raw.Workspaces) == 0 {
		return rootPrivate, nil
	}
	var list []string
	if err := json.Unmarshal(raw.Workspaces, &list); err == nil {
		return rootPrivate, list
	}
	var obj struct {
		Packages []string `json:"packages"`
	}
	if err := json.Unmarshal(raw.Workspaces, &obj); err == nil {
		return rootPrivate, obj.Packages
	}
	return rootPrivate, nil
}

func workspaceCandidateDirs(pkgName string, patterns []string, maxCandidates int) []string {
	if maxCandidates <= 0 {
		return nil
	}
	unscoped := unscopedNPMName(pkgName)

	seen := make(map[string]struct{}, maxCandidates)
	var out []string
	add := func(raw string) {
		if len(out) >= maxCandidates {
			return
		}
		clean, ok := sanitizeRepoSubpath(raw)
		if !ok {
			return
		}
		if !workspaceMatches(clean, patterns) {
			return
		}
		if _, dup := seen[clean]; dup {
			return
		}
		seen[clean] = struct{}{}
		out = append(out, clean)
	}

	for _, raw := range patterns {
		if len(out) >= maxCandidates {
			break
		}
		p, negated := normalizeWorkspacePattern(raw)
		if p == "" || negated {
			continue
		}
		switch {
		case strings.HasSuffix(p, "/**"):
			prefix := strings.TrimSuffix(p, "/**")
			add(prefix + "/" + unscoped)
		case strings.HasSuffix(p, "/*"):
			prefix := strings.TrimSuffix(p, "/*")
			add(prefix + "/" + unscoped)
		case !strings.ContainsAny(p, "*?["):
			last := p
			if idx := strings.LastIndexByte(p, '/'); idx >= 0 {
				last = p[idx+1:]
			}
			if strings.EqualFold(last, unscoped) || strings.EqualFold(last, pkgName) {
				add(p)
			}
		}
	}
	return out
}

func manifestPathForEcosystem(eco model.Ecosystem, pkgName string) string {
	switch eco {
	case model.EcosystemNPM:
		return "package.json"
	case model.EcosystemPyPI:
		return "pyproject.toml"
	case model.EcosystemCargo:
		return "Cargo.toml"
	case model.EcosystemGo:
		return "go.mod"
	case model.EcosystemPackagist:
		return "composer.json"
	case model.EcosystemMaven:
		return "pom.xml"
	case model.EcosystemRubyGems:
		if !isValidRepoSegment(pkgName) {
			return ""
		}
		return pkgName + ".gemspec"
	default:
		return ""
	}
}

func (v *HTTPVerifier) fetchManifestBody(ctx context.Context, rawURL, token string) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", rawURL, nil)
	if err != nil {
		return nil, 0, err
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	req.Header.Set("User-Agent", "Argus/1.0")

	resp, err := v.client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, resp.StatusCode, nil
	}

	const maxManifestBytes = 256 * 1024
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxManifestBytes+1))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	if len(body) > maxManifestBytes {
		return nil, resp.StatusCode, fmt.Errorf("manifest exceeds %d bytes limit", maxManifestBytes)
	}

	return body, resp.StatusCode, nil
}

func matchManifestBody(eco model.Ecosystem, pkgName string, body []byte) (matched bool, manifestName string, found bool) {
	switch eco {
	case model.EcosystemNPM, model.EcosystemPackagist:
		var pkg struct {
			Name string `json:"name"`
		}
		if err := json.Unmarshal(body, &pkg); err == nil && strings.TrimSpace(pkg.Name) != "" {
			return strings.EqualFold(pkg.Name, pkgName), pkg.Name, true
		}
	case model.EcosystemPyPI, model.EcosystemCargo:
		re := regexp.MustCompile(`(?m)^\s*name\s*=\s*["']([^"']+)["']`)
		matches := re.FindSubmatch(body)
		if len(matches) > 1 {
			foundName := string(matches[1])
			return strings.EqualFold(foundName, pkgName), foundName, true
		}
	case model.EcosystemGo:
		re := regexp.MustCompile(`(?m)^\s*module\s+([^\s]+)`)
		matches := re.FindSubmatch(body)
		if len(matches) > 1 {
			foundMod := string(matches[1])
			return foundMod == pkgName, foundMod, true
		}
	case model.EcosystemMaven:
		re := regexp.MustCompile(`(?s)<artifactId>\s*([^<\s]+)\s*</artifactId>`)
		matches := re.FindSubmatch(body)
		if len(matches) > 1 {
			foundArtifact := string(matches[1])
			if strings.Contains(pkgName, ":") {
				parts := strings.Split(pkgName, ":")
				return strings.EqualFold(parts[1], foundArtifact), foundArtifact, true
			}
			return strings.EqualFold(pkgName, foundArtifact), foundArtifact, true
		}
	case model.EcosystemRubyGems:
		re := regexp.MustCompile(`(?m)\.name\s*=\s*["']([^"']+)["']`)
		matches := re.FindSubmatch(body)
		if len(matches) > 1 {
			foundName := string(matches[1])
			return strings.EqualFold(foundName, pkgName), foundName, true
		}
		// Never default to verified when .gemspec lacks an explicit .name declaration
		return false, "", false
	}

	return false, "", false
}
