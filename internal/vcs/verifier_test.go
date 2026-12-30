package vcs

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"bonjoski/argus/internal/model"
)

func TestNormalizeRepoURL(t *testing.T) {
	cases := []struct {
		input      string
		wantScheme string
		wantHost   string
		wantOwner  string
		wantRepo   string
		wantErr    bool
	}{
		{"https://github.com/facebook/react", "https", "github.com", "facebook", "react", false},
		{"git+https://github.com/facebook/react.git", "https", "github.com", "facebook", "react", false},
		{"git@github.com:facebook/react.git", "https", "github.com", "facebook", "react", false},
		{"https://gitlab.com/owner/subrepo.git", "https", "gitlab.com", "owner", "subrepo", false},
	}

	for _, c := range cases {
		scheme, host, owner, repo, err := NormalizeRepoURL(c.input)
		if (err != nil) != c.wantErr {
			t.Errorf("NormalizeRepoURL(%q) err = %v, wantErr %v", c.input, err, c.wantErr)
			continue
		}
		if scheme != c.wantScheme || host != c.wantHost || owner != c.wantOwner || repo != c.wantRepo {
			t.Errorf("NormalizeRepoURL(%q) = (%q, %q, %q, %q), want (%q, %q, %q, %q)", c.input, scheme, host, owner, repo, c.wantScheme, c.wantHost, c.wantOwner, c.wantRepo)
		}
	}
}

func TestHTTPVerifier_GenericEndpoints(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/owner/missing":
			w.WriteHeader(http.StatusNotFound)
		case "/owner/ratelimited":
			w.WriteHeader(http.StatusForbidden)
		case "/owner/valid":
			// Repo reachable on HEAD, but has NO reciprocal manifest -> must be INCONCLUSIVE (ARG-05)
			w.WriteHeader(http.StatusOK)
		case "/owner/valid/raw/HEAD/package.json":
			w.WriteHeader(http.StatusNotFound)
		case "/owner/verified":
			w.WriteHeader(http.StatusOK)
		case "/owner/verified/raw/HEAD/package.json":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"name": "my-pkg"}`))
		case "/owner/hijacked":
			w.WriteHeader(http.StatusOK)
		case "/owner/hijacked/raw/HEAD/package.json":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"name": "legit-popular-pkg"}`))
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer server.Close()

	v := NewHTTPVerifier(server.Client())
	ctx := context.Background()

	// 1. Missing repo
	res1, _ := v.Verify(ctx, model.EcosystemNPM, "my-pkg", server.URL+"/owner/missing")
	if res1.Status != model.VCSStatusMissing {
		t.Errorf("expected MISSING, got %v", res1.Status)
	}

	// 2. Rate-limited (403) -> Inconclusive (Not penalizing)
	res2, _ := v.Verify(ctx, model.EcosystemNPM, "my-pkg", server.URL+"/owner/ratelimited")
	if res2.Status != model.VCSStatusInconclusive {
		t.Errorf("expected INCONCLUSIVE on 403, got %v", res2.Status)
	}

	// 3. Repo exists without root manifest -> Inconclusive (never VCSStatusVerified -25 credit!)
	res3, _ := v.Verify(ctx, model.EcosystemNPM, "my-pkg", server.URL+"/owner/valid")
	if res3.Status != model.VCSStatusInconclusive {
		t.Errorf("expected INCONCLUSIVE when no root manifest exists, got %v", res3.Status)
	}

	// 4. Repo exists WITH matching reciprocal manifest -> Verified
	res4, _ := v.Verify(ctx, model.EcosystemNPM, "my-pkg", server.URL+"/owner/verified")
	if res4.Status != model.VCSStatusVerified {
		t.Errorf("expected VERIFIED when reciprocal manifest matches, got %v", res4.Status)
	}

	// 5. Repo exists with mismatched manifest -> Mismatch (spoofed VCS!)
	res5, _ := v.Verify(ctx, model.EcosystemNPM, "my-pkg", server.URL+"/owner/hijacked")
	if res5.Status != model.VCSStatusMismatch {
		t.Errorf("expected MISMATCH when reciprocal manifest declares another package, got %v", res5.Status)
	}
}

func TestHTTPVerifier_MonorepoResolution(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pathKey := r.URL.Path
		if r.URL.RawPath != "" {
			pathKey = r.URL.RawPath
		}
		switch pathKey {
		case "/org/monorepo-dir", "/org/monorepo-ws-arr", "/org/monorepo-ws-obj",
			"/org/monorepo-tag", "/org/monorepo-spoof", "/org/typescript",
			"/org/monorepo-neg", "/org/monorepo-priv-member", "/org/monorepo-transient",
			"/org/monorepo-at", "/org/unrelated", "/org/monorepo-deep",
			"/org/other-scope", "/org/oversized":
			w.WriteHeader(http.StatusOK)
		case "/org/head-403":
			w.WriteHeader(http.StatusForbidden)

		// Explicit repository.directory case
		case "/org/monorepo-dir/raw/HEAD/packages/typescript-estree/package.json":
			_, _ = w.Write([]byte(`{"name": "@typescript-eslint/typescript-estree"}`))
		case "/org/monorepo-dir/raw/HEAD/packages/other/package.json":
			_, _ = w.Write([]byte(`{"name": "other-pkg"}`))
		case "/org/monorepo-dir/raw/HEAD/examples/demo/package.json":
			_, _ = w.Write([]byte(`{"name": "demo"}`))
		case "/org/monorepo-dir/raw/HEAD/package.json":
			_, _ = w.Write([]byte(`{"name": "@typescript-eslint/typescript-eslint", "private": true, "workspaces": ["packages/*"]}`))

		// Workspace negation and non-publishable directory exclusion
		case "/org/monorepo-neg/raw/HEAD/package.json":
			_, _ = w.Write([]byte(`{"name": "@acme/repo", "private": true, "workspaces": ["packages/*", "!packages/fixtures"]}`))
		case "/org/monorepo-neg/raw/HEAD/packages/fixtures/package.json":
			_, _ = w.Write([]byte(`{"name": "fixtures-evil"}`))

		// Private workspace member with matching name must NEVER be VERIFIED
		case "/org/monorepo-priv-member/raw/HEAD/package.json":
			_, _ = w.Write([]byte(`{"name": "@acme/repo", "private": true, "workspaces": ["packages/*"]}`))
		case "/org/monorepo-priv-member/raw/HEAD/packages/secret-pkg/package.json":
			_, _ = w.Write([]byte(`{"name": "secret-pkg", "private": true}`))

		// Workspace array form
		case "/org/monorepo-ws-arr/raw/HEAD/package.json":
			_, _ = w.Write([]byte(`{"name": "@acme/repo", "private": true, "workspaces": ["packages/*"]}`))
		case "/org/monorepo-ws-arr/raw/HEAD/packages/widget/package.json":
			_, _ = w.Write([]byte(`{"name": "@acme/widget"}`))
		case "/org/monorepo-ws-arr/raw/HEAD/packages/foo/package.json":
			_, _ = w.Write([]byte(`{"name": "foo"}`))

		// Workspace object form
		case "/org/monorepo-ws-obj/raw/HEAD/package.json":
			_, _ = w.Write([]byte(`{"name": "@acme/repo", "private": true, "workspaces": {"packages": ["libs/*"]}}`))
		case "/org/monorepo-ws-obj/raw/HEAD/libs/core/package.json":
			_, _ = w.Write([]byte(`{"name": "@acme/core"}`))

		// Post-migration historical release tag fallback (like typescript@5.9.3)
		case "/org/monorepo-tag/raw/HEAD/package.json":
			_, _ = w.Write([]byte(`{"name": "@typescript/repo", "private": true, "workspaces": ["packages/*"]}`))
		case "/org/monorepo-tag/raw/HEAD/packages/typescript/package.json":
			_, _ = w.Write([]byte(`{"name": "@typescript/typescript"}`))
		case "/org/monorepo-tag/raw/v5.9.3/package.json":
			_, _ = w.Write([]byte(`{"name": "typescript"}`))
		case "/org/monorepo-tag/raw/v5.9.3+build.1/package.json":
			_, _ = w.Write([]byte(`{"name": "typescript"}`))

		// Build-staged private monorepo member (like microsoft/TypeScript v7.x)
		case "/org/typescript/raw/HEAD/package.json":
			_, _ = w.Write([]byte(`{"name": "@typescript/repo", "private": true, "workspaces": ["packages/*"]}`))
		case "/org/typescript/raw/HEAD/packages/typescript/package.json":
			_, _ = w.Write([]byte(`{"name": "@typescript/typescript", "private": true}`))
		case "/org/typescript/raw/v7.1.2/package.json":
			_, _ = w.Write([]byte(`{"name": "@typescript/repo", "private": true, "workspaces": ["packages/*"]}`))

		// Staged private entry with UNRELATED name must stay MISMATCH
		case "/org/unrelated/raw/HEAD/package.json":
			_, _ = w.Write([]byte(`{"name": "@acme/repo", "private": true, "workspaces": ["packages/*"]}`))
		case "/org/unrelated/raw/HEAD/packages/unrelated/package.json":
			_, _ = w.Write([]byte(`{"name": "totally-different", "private": true}`))

		// Transient 403 / 500 during workspace candidate probe -> INCONCLUSIVE + Degraded
		case "/org/monorepo-transient/raw/HEAD/package.json":
			_, _ = w.Write([]byte(`{"name": "@acme/repo", "private": true, "workspaces": ["packages/*"]}`))
		case "/org/monorepo-transient/raw/HEAD/packages/flaky/package.json":
			w.WriteHeader(http.StatusForbidden)
		case "/org/monorepo-transient/raw/HEAD/packages/err500/package.json":
			w.WriteHeader(http.StatusInternalServerError)

		// @-segment in explicit directory (RFC 3986 pchar preserved by url.PathEscape)
		case "/org/monorepo-at/raw/HEAD/package.json":
			_, _ = w.Write([]byte(`{"name": "@acme/repo", "private": true, "workspaces": ["packages/@scope/*"]}`))
		case "/org/monorepo-at/raw/HEAD/packages/@scope/pkg/package.json":
			_, _ = w.Write([]byte(`{"name": "@scope/pkg"}`))

		// Nested non-publishable dirs under wildcard workspaces
		case "/org/monorepo-deep/raw/HEAD/package.json":
			_, _ = w.Write([]byte(`{"name": "@acme/repo", "private": true, "workspaces": ["packages/**"]}`))
		case "/org/monorepo-deep/raw/HEAD/packages/core/test/fixtures/evil-pkg/package.json":
			_, _ = w.Write([]byte(`{"name": "evil-pkg"}`))
		case "/org/monorepo-deep/raw/HEAD/packages/fixtures/package.json":
			_, _ = w.Write([]byte(`{"name": "fixtures-evil"}`))
		case "/org/monorepo-deep/raw/HEAD/packages/__fixtures__/package.json":
			_, _ = w.Write([]byte(`{"name": "dunder-fixtures-evil"}`))

		// Unrelated scope on staged private member (owner/repo != scope)
		case "/org/other-scope/raw/HEAD/package.json":
			_, _ = w.Write([]byte(`{"name": "@acme/repo", "private": true, "workspaces": ["packages/*"]}`))
		case "/org/other-scope/raw/HEAD/packages/other-scope/package.json":
			_, _ = w.Write([]byte(`{"name": "@unrelated/other-scope", "private": true}`))

		// Oversized root manifest (>256 KiB)
		case "/org/oversized/raw/HEAD/package.json":
			big := `{"name":"big","pad":"` + string(make([]byte, 260*1024)) + `"}`
			_, _ = w.Write([]byte(big))

		// Spoofed package pointing at a monorepo root (must stay MISMATCH / HR-05B)
		case "/org/monorepo-spoof/raw/HEAD/package.json":
			_, _ = w.Write([]byte(`{"name": "react-monorepo", "private": true, "workspaces": ["packages/*"]}`))

		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	v := NewHTTPVerifier(server.Client())
	ctx := context.Background()

	// 1. Explicit directory inside declared workspace matching package name -> VERIFIED
	res, _ := v.VerifyWithOptions(ctx, model.EcosystemNPM, "@typescript-eslint/typescript-estree", server.URL+"/org/monorepo-dir", VerifyOptions{
		Directory: "packages/typescript-estree",
	})
	if res.Status != model.VCSStatusVerified {
		t.Errorf("explicit matching directory: got %v, want VERIFIED", res.Status)
	}

	// 2. Explicit directory pointing at another package -> MISMATCH
	res, _ = v.VerifyWithOptions(ctx, model.EcosystemNPM, "evil-pkg", server.URL+"/org/monorepo-dir", VerifyOptions{
		Directory: "packages/other",
	})
	if res.Status != model.VCSStatusMismatch {
		t.Errorf("explicit mismatched directory: got %v, want MISMATCH", res.Status)
	}

	// 3. Explicit directory outside declared workspaces (e.g. examples/demo) -> MISMATCH
	res, _ = v.VerifyWithOptions(ctx, model.EcosystemNPM, "demo", server.URL+"/org/monorepo-dir", VerifyOptions{
		Directory: "examples/demo",
	})
	if res.Status != model.VCSStatusMismatch {
		t.Errorf("directory outside workspace: got %v, want MISMATCH", res.Status)
	}

	// 4. Explicit directory matching negated workspace pattern -> MISMATCH
	res, _ = v.VerifyWithOptions(ctx, model.EcosystemNPM, "fixtures-evil", server.URL+"/org/monorepo-neg", VerifyOptions{
		Directory: "packages/fixtures",
	})
	if res.Status != model.VCSStatusMismatch {
		t.Errorf("negated workspace directory: got %v, want MISMATCH", res.Status)
	}

	// 5. Private workspace member with matching name -> NEVER VERIFIED
	res, _ = v.VerifyWithOptions(ctx, model.EcosystemNPM, "secret-pkg", server.URL+"/org/monorepo-priv-member", VerifyOptions{
		Directory: "packages/secret-pkg",
	})
	if res.Status == model.VCSStatusVerified {
		t.Errorf("private workspace member must NEVER achieve VERIFIED, got %v", res.Status)
	}
	if res.Status != model.VCSStatusMismatch {
		t.Errorf("private workspace member: got %v, want MISMATCH", res.Status)
	}

	// 6. Workspace array form without directory -> VERIFIED
	res, _ = v.VerifyWithOptions(ctx, model.EcosystemNPM, "@acme/widget", server.URL+"/org/monorepo-ws-arr", VerifyOptions{})
	if res.Status != model.VCSStatusVerified {
		t.Errorf("workspace array form: got %v, want VERIFIED", res.Status)
	}

	// 7. Workspace object form without directory -> VERIFIED
	res, _ = v.VerifyWithOptions(ctx, model.EcosystemNPM, "@acme/core", server.URL+"/org/monorepo-ws-obj", VerifyOptions{})
	if res.Status != model.VCSStatusVerified {
		t.Errorf("workspace object form: got %v, want VERIFIED", res.Status)
	}

	// 8. Historical release tag fallback -> INCONCLUSIVE (no HR-05B, no unearned MO-03 credit)
	res, _ = v.VerifyWithOptions(ctx, model.EcosystemNPM, "typescript", server.URL+"/org/monorepo-tag", VerifyOptions{
		Version: "5.9.3",
	})
	if res.Status != model.VCSStatusInconclusive {
		t.Errorf("historical tag fallback: got %v, want INCONCLUSIVE", res.Status)
	}

	// 9. Historical release tag with +build metadata -> INCONCLUSIVE
	res, _ = v.VerifyWithOptions(ctx, model.EcosystemNPM, "typescript", server.URL+"/org/monorepo-tag", VerifyOptions{
		Version: "5.9.3+build.1",
	})
	if res.Status != model.VCSStatusInconclusive {
		t.Errorf("historical tag +build fallback: got %v, want INCONCLUSIVE", res.Status)
	}

	// 10. Spoofed package pointing at monorepo root -> MUST stay MISMATCH
	res, _ = v.VerifyWithOptions(ctx, model.EcosystemNPM, "evil-pkg", server.URL+"/org/monorepo-spoof", VerifyOptions{
		Version: "1.0.0",
	})
	if res.Status != model.VCSStatusMismatch {
		t.Errorf("spoofed monorepo root: got %v, want MISMATCH", res.Status)
	}

	// 11. Scoped package @scope/foo must NOT match unscoped workspace member foo
	res, _ = v.VerifyWithOptions(ctx, model.EcosystemNPM, "@evil/foo", server.URL+"/org/monorepo-ws-arr", VerifyOptions{})
	if res.Status != model.VCSStatusMismatch {
		t.Errorf("scoped/unscoped confusion: got %v, want MISMATCH", res.Status)
	}

	// 12. Build-staged private monorepo member matching repo name & linked name -> INCONCLUSIVE (no HR-05B, no VERIFIED credit)
	res, _ = v.VerifyWithOptions(ctx, model.EcosystemNPM, "typescript", server.URL+"/org/typescript", VerifyOptions{
		Version: "7.1.2",
	})
	if res.Status != model.VCSStatusInconclusive {
		t.Errorf("build-staged private monorepo member: got %v, want INCONCLUSIVE", res.Status)
	}

	// 13. Build-staged private monorepo member with UNRELATED name -> MISMATCH
	res, _ = v.VerifyWithOptions(ctx, model.EcosystemNPM, "unrelated", server.URL+"/org/unrelated", VerifyOptions{})
	if res.Status != model.VCSStatusMismatch {
		t.Errorf("unrelated private staged member: got %v, want MISMATCH", res.Status)
	}

	// 14. Spoofed package pointing at /org/typescript (repo name != evil-pkg) -> MISMATCH
	res, _ = v.VerifyWithOptions(ctx, model.EcosystemNPM, "evil-pkg", server.URL+"/org/typescript", VerifyOptions{
		Version: "7.1.2",
	})
	if res.Status != model.VCSStatusMismatch {
		t.Errorf("spoofed package on /org/typescript: got %v, want MISMATCH", res.Status)
	}

	// 15. Transient 403 / 500 during workspace probe -> INCONCLUSIVE + Degraded=true
	for _, pkg := range []string{"flaky", "err500"} {
		res, _ = v.VerifyWithOptions(ctx, model.EcosystemNPM, pkg, server.URL+"/org/monorepo-transient", VerifyOptions{})
		if res.Status != model.VCSStatusInconclusive || !res.Degraded {
			t.Errorf("transient error (%s): got (status=%v, degraded=%v), want (INCONCLUSIVE, true)", pkg, res.Status, res.Degraded)
		}
	}

	// 16. @-segment in explicit directory (RFC 3986 pchar preserved by url.PathEscape)
	res, _ = v.VerifyWithOptions(ctx, model.EcosystemNPM, "@scope/pkg", server.URL+"/org/monorepo-at", VerifyOptions{
		Directory: "packages/@scope/pkg",
	})
	if res.Status != model.VCSStatusVerified {
		t.Errorf("@-segment directory: got %v, want VERIFIED", res.Status)
	}

	// 17. Nested non-publishable directories (and __fixtures__) must be blocked under wildcard workspaces
	for _, tc := range []struct {
		pkg string
		dir string
	}{
		{"evil-pkg", "packages/core/test/fixtures/evil-pkg"},
		{"fixtures-evil", "packages/fixtures"},
		{"dunder-fixtures-evil", "packages/__fixtures__"},
	} {
		res, _ = v.VerifyWithOptions(ctx, model.EcosystemNPM, tc.pkg, server.URL+"/org/monorepo-deep", VerifyOptions{
			Directory: tc.dir,
		})
		if res.Status != model.VCSStatusMismatch {
			t.Errorf("non-publishable wildcard dir (%s): got %v, want MISMATCH", tc.dir, res.Status)
		}
	}

	// 18. Staged private member with unrelated scope (scope != owner && scope != repo) -> MISMATCH
	res, _ = v.VerifyWithOptions(ctx, model.EcosystemNPM, "other-scope", server.URL+"/org/other-scope", VerifyOptions{})
	if res.Status != model.VCSStatusMismatch {
		t.Errorf("unrelated-scope private staged member: got %v, want MISMATCH", res.Status)
	}

	// 19. Outer generic HEAD 403 -> INCONCLUSIVE + Degraded=true
	res, _ = v.VerifyWithOptions(ctx, model.EcosystemNPM, "pkg", server.URL+"/org/head-403", VerifyOptions{})
	if res.Status != model.VCSStatusInconclusive || !res.Degraded {
		t.Errorf("generic HEAD 403: got (status=%v, degraded=%v), want (INCONCLUSIVE, true)", res.Status, res.Degraded)
	}

	// 20. Oversized manifest (>256 KiB) -> INCONCLUSIVE + Degraded=true (not silent truncation)
	res, _ = v.VerifyWithOptions(ctx, model.EcosystemNPM, "big", server.URL+"/org/oversized", VerifyOptions{})
	if res.Status != model.VCSStatusInconclusive || !res.Degraded {
		t.Errorf("oversized manifest: got (status=%v, degraded=%v), want (INCONCLUSIVE, true)", res.Status, res.Degraded)
	}
}

func TestIsNPMManifestPrivate_FailClosed(t *testing.T) {
	mustBePrivate := []string{
		`{"name":"a","private":true}`,
		`{"name":"a","private":"true"}`,
		`{"name":"a","private":1}`,
		`{"name":"a","private":true,"Private":false}`,
		`{invalid json`,
	}
	for _, body := range mustBePrivate {
		if !isNPMManifestPrivate([]byte(body)) {
			t.Errorf("isNPMManifestPrivate(%s) = false, want true (fail-closed)", body)
		}
	}
	mustBePublic := []string{
		`{"name":"a"}`,
		`{"name":"a","private":false}`,
		`{"name":"a","private":null}`,
	}
	for _, body := range mustBePublic {
		if isNPMManifestPrivate([]byte(body)) {
			t.Errorf("isNPMManifestPrivate(%s) = true, want false", body)
		}
	}
}

func TestVerifyGoManifests_SubmodulesAndFailClosed(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pathKey := r.URL.Path
		if r.URL.RawPath != "" {
			pathKey = r.URL.RawPath
		}
		switch pathKey {
		case "/bonjoski/kit", "/owner/modrepo", "/google/go-github", "/owner/incompat", "/owner/tagsub":
			w.WriteHeader(http.StatusOK)

		// 1. Go sub-module at HEAD: bonjoski/kit -> uds/go.mod
		case "/bonjoski/kit/raw/HEAD/go.mod":
			_, _ = w.Write([]byte("module github.com/bonjoski/kit\n\ngo 1.25\n"))
		case "/bonjoski/kit/raw/HEAD/uds/go.mod":
			_, _ = w.Write([]byte("module github.com/bonjoski/kit/uds\n\ngo 1.25\n"))

		// 2. Go major-version sub-module at HEAD (sub/go.mod and sub/v2/go.mod)
		case "/owner/modrepo/raw/HEAD/go.mod":
			_, _ = w.Write([]byte("module github.com/owner/modrepo\n"))
		case "/owner/modrepo/raw/HEAD/sub/go.mod":
			_, _ = w.Write([]byte("module github.com/owner/modrepo/sub/v2\n"))
		case "/owner/modrepo/raw/HEAD/v2dir/v2/go.mod":
			_, _ = w.Write([]byte("module github.com/owner/modrepo/v2dir/v2\n"))
		// Mismatched sub-module tag probe
		case "/owner/modrepo/raw/badsub/v2.0.0/badsub/go.mod":
			_, _ = w.Write([]byte("module github.com/other/spoof/v2\n"))
		// Non-publishable subpath that would match if allowed
		case "/owner/modrepo/raw/HEAD/examples/evil/go.mod":
			_, _ = w.Write([]byte("module github.com/owner/modrepo/examples/evil\n"))

		// 3. Go major-version drift at HEAD (go-github v80 at HEAD, v66 at tag v66.0.0)
		case "/google/go-github/raw/HEAD/go.mod":
			_, _ = w.Write([]byte("module github.com/google/go-github/v80\n"))
		case "/google/go-github/raw/v66.0.0/go.mod":
			_, _ = w.Write([]byte("module github.com/google/go-github/v66\n"))

		// 4. +incompatible release tag stripping
		case "/owner/incompat/raw/HEAD/go.mod":
			_, _ = w.Write([]byte("module github.com/owner/incompat/v3\n"))
		case "/owner/incompat/raw/v2.0.0/go.mod":
			_, _ = w.Write([]byte("module github.com/owner/incompat/v2\n"))

		// 5. Sub-module historical tag fallback (must preserve '/' in tag ref)
		case "/owner/tagsub/raw/HEAD/go.mod":
			_, _ = w.Write([]byte("module github.com/owner/tagsub\n"))
		case "/owner/tagsub/raw/sub/v2.1.0/sub/go.mod":
			_, _ = w.Write([]byte("module github.com/owner/tagsub/sub/v2\n"))

		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	v := NewHTTPVerifier(server.Client())
	ctx := context.Background()

	// 1. Sub-module at HEAD -> VERIFIED
	res, err := v.VerifyWithOptions(ctx, model.EcosystemGo, "github.com/bonjoski/kit/uds", server.URL+"/bonjoski/kit", VerifyOptions{
		Version: "v0.1.0",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.Status != model.VCSStatusVerified || res.ManifestName != "github.com/bonjoski/kit/uds" {
		t.Errorf("go sub-module at HEAD: got (status=%v, manifest=%q), want (VERIFIED, github.com/bonjoski/kit/uds)", res.Status, res.ManifestName)
	}

	// 2a. Major-version sub-module at sub/go.mod -> VERIFIED
	res, _ = v.VerifyWithOptions(ctx, model.EcosystemGo, "github.com/owner/modrepo/sub/v2", server.URL+"/owner/modrepo", VerifyOptions{
		Version: "v2.0.0",
	})
	if res.Status != model.VCSStatusVerified {
		t.Errorf("go major sub-module (sub/go.mod): got %v, want VERIFIED", res.Status)
	}

	// 2b. Major-version sub-module at v2dir/v2/go.mod -> VERIFIED
	res, _ = v.VerifyWithOptions(ctx, model.EcosystemGo, "github.com/owner/modrepo/v2dir/v2", server.URL+"/owner/modrepo", VerifyOptions{
		Version: "v2.0.0",
	})
	if res.Status != model.VCSStatusVerified {
		t.Errorf("go major sub-module (v2dir/v2/go.mod): got %v, want VERIFIED", res.Status)
	}

	// 3. Major-version drift at HEAD (go-github/v66@v66.0.0) -> INCONCLUSIVE (no HR-05B, no unearned MO-03)
	res, _ = v.VerifyWithOptions(ctx, model.EcosystemGo, "github.com/google/go-github/v66", server.URL+"/google/go-github", VerifyOptions{
		Version: "v66.0.0",
	})
	if res.Status != model.VCSStatusInconclusive {
		t.Errorf("go major drift tag fallback: got %v, want INCONCLUSIVE", res.Status)
	}

	// 4. +incompatible tag version stripping -> INCONCLUSIVE
	res, _ = v.VerifyWithOptions(ctx, model.EcosystemGo, "github.com/owner/incompat/v2", server.URL+"/owner/incompat", VerifyOptions{
		Version: "v2.0.0+incompatible",
	})
	if res.Status != model.VCSStatusInconclusive {
		t.Errorf("go +incompatible tag fallback: got %v, want INCONCLUSIVE", res.Status)
	}

	// 5. Sub-module tag fallback preserving '/' in tag ref -> INCONCLUSIVE
	res, _ = v.VerifyWithOptions(ctx, model.EcosystemGo, "github.com/owner/tagsub/sub/v2", server.URL+"/owner/tagsub", VerifyOptions{
		Version: "v2.1.0",
	})
	if res.Status != model.VCSStatusInconclusive {
		t.Errorf("go sub-module tag fallback: got %v, want INCONCLUSIVE", res.Status)
	}

	// 6. Adversarial: spoofed Go module pointing at another repo -> MISMATCH
	res, _ = v.VerifyWithOptions(ctx, model.EcosystemGo, "github.com/evil/spoof", server.URL+"/owner/modrepo", VerifyOptions{
		Version: "v1.0.0",
	})
	if res.Status != model.VCSStatusMismatch {
		t.Errorf("spoofed go module: got %v, want MISMATCH", res.Status)
	}

	// 7. Adversarial: non-publishable subpath (examples/evil) -> MISMATCH
	res, _ = v.VerifyWithOptions(ctx, model.EcosystemGo, "github.com/owner/modrepo/examples/evil", server.URL+"/owner/modrepo", VerifyOptions{
		Version: "v1.0.0",
	})
	if res.Status != model.VCSStatusMismatch {
		t.Errorf("non-publishable go subpath: got %v, want MISMATCH", res.Status)
	}

	// 8. Adversarial: path traversal in pkgName or opts.Version -> MISMATCH
	for _, tc := range []struct {
		name    string
		repo    string
		pkg     string
		version string
	}{
		{"pkg_traversal", "/owner/modrepo", "github.com/owner/modrepo/../secret", "v1.0.0"},
		{"ver_traversal", "/owner/tagsub", "github.com/owner/tagsub/sub/v2", "../HEAD"},
		{"ver_slash", "/owner/tagsub", "github.com/owner/tagsub/sub/v2", "sub/v2.1.0"},
	} {
		res, _ = v.VerifyWithOptions(ctx, model.EcosystemGo, tc.pkg, server.URL+tc.repo, VerifyOptions{
			Version: tc.version,
		})
		if res.Status != model.VCSStatusMismatch {
			t.Errorf("%s: got %v, want MISMATCH", tc.name, res.Status)
		}
	}

	// 9. Adversarial: sub-module tag probe with mismatched go.mod -> MISMATCH
	res, _ = v.VerifyWithOptions(ctx, model.EcosystemGo, "github.com/owner/modrepo/badsub/v2", server.URL+"/owner/modrepo", VerifyOptions{
		Version: "v2.0.0",
	})
	if res.Status != model.VCSStatusMismatch {
		t.Errorf("mismatched sub-module tag probe: got %v, want MISMATCH", res.Status)
	}

	// 10. Helper edge cases: goModuleBaseAndMajor & sanitizeGoTagVersion
	if b, m := goModuleBaseAndMajor("github.com/owner/repo/v0"); b != "github.com/owner/repo/v0" || m != "" {
		t.Errorf("v0 should not split: (%q, %q)", b, m)
	}
	if b, m := goModuleBaseAndMajor("github.com/owner/repo/v1"); b != "github.com/owner/repo/v1" || m != "" {
		t.Errorf("v1 should not split: (%q, %q)", b, m)
	}
	if b, m := goModuleBaseAndMajor("github.com/owner/repo/v02"); b != "github.com/owner/repo/v02" || m != "" {
		t.Errorf("leading-zero v02 should not split: (%q, %q)", b, m)
	}
	if b, m := goModuleBaseAndMajor("github.com/google/go-github/v66"); b != "github.com/google/go-github" || m != "v66" {
		t.Errorf("v66 split mismatch: (%q, %q)", b, m)
	}
	if got, ok := sanitizeGoTagVersion("v2.0.0+incompatible"); !ok || got != "v2.0.0" {
		t.Errorf("sanitizeGoTagVersion(+incompatible) = (%q, %v), want (v2.0.0, true)", got, ok)
	}
	if _, ok := sanitizeGoTagVersion("vv1.0.0"); ok {
		t.Errorf("sanitizeGoTagVersion must reject double v prefix")
	}
	if _, ok := sanitizeGoTagVersion("vV1.0.0"); ok {
		t.Errorf("sanitizeGoTagVersion must reject mixed vV prefix")
	}
	if _, ok := sanitizeGoTagVersion("v2.0.0/../../etc"); ok {
		t.Errorf("sanitizeGoTagVersion must reject path traversal")
	}
	if !isNonPublishableDir("testdata/sub") {
		t.Errorf("isNonPublishableDir must reject testdata")
	}
	// Regression: Unicode Kelvin sign (U+212A) shrinks 3 bytes -> 1 byte under ToLower; must NOT panic.
	res, _ = v.VerifyWithOptions(ctx, model.EcosystemGo, "github.com/a/k/x", server.URL+"/owner/modrepo", VerifyOptions{})
	if res.Status != model.VCSStatusMismatch {
		t.Errorf("unicode case-fold path: got %v, want MISMATCH", res.Status)
	}
	// Directly invoke verifyGoManifests with U+212A rootBase to prove no slice-bounds panic.
	func() {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("PANIC in verifyGoManifests on Kelvin sign rootBase: %v", r)
			}
		}()
		dummyRes := &VCSResult{Status: model.VCSStatusNone}
		v.verifyGoManifests(ctx, "github.com/a/k/x", "github.com/a/\u212a", VerifyOptions{}, dummyRes, "", func(ref, relPath string) string {
			return server.URL + "/none/" + ref + "/" + relPath
		})
		if dummyRes.Status != model.VCSStatusMismatch {
			t.Errorf("expected MISMATCH for U+212A rootBase, got %v", dummyRes.Status)
		}
	}()
	// Case-sensitive Go module match
	if matched, _, found := matchManifestBody(model.EcosystemGo, "github.com/Owner/Repo", []byte("module github.com/owner/repo\n")); !found || matched {
		t.Errorf("Go module matching must be case-sensitive: got matched=%v found=%v", matched, found)
	}
}

func TestEscapeRelPathPreservesSlashForGoTags(t *testing.T) {
	got := escapeRelPath("uds/v0.1.0")
	if got != "uds/v0.1.0" {
		t.Fatalf("escapeRelPath(uds/v0.1.0) = %q, want uds/v0.1.0", got)
	}
	got2 := escapeRelPath("sub dir/v0.1.0+meta")
	if strings.Contains(got2, " ") || !strings.Contains(got2, "/") {
		t.Fatalf("escapeRelPath should preserve '/' and escape segments, got %q", got2)
	}
}
