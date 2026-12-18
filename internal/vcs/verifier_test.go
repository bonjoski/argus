package vcs

import (
	"context"
	"net/http"
	"net/http/httptest"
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
