package registry

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestParseRepoInfo(t *testing.T) {
	u, d := parseRepoInfo("https://github.com/org/repo.git")
	if u != "https://github.com/org/repo.git" || d != "" {
		t.Fatalf("string form: got (%q, %q)", u, d)
	}

	u, d = parseRepoInfo(map[string]any{
		"type":      "git",
		"url":       "git+https://github.com/typescript-eslint/typescript-eslint.git",
		"directory": "packages/typescript-estree",
	})
	if u != "git+https://github.com/typescript-eslint/typescript-eslint.git" || d != "packages/typescript-estree" {
		t.Fatalf("map form: got (%q, %q)", u, d)
	}

	u, d = parseRepoInfo(nil)
	if u != "" || d != "" {
		t.Fatalf("nil form: got (%q, %q)", u, d)
	}
}

func TestNPMAdapter_RepositoryDirectoryPrecedence(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.RawPath {
		case "/@scope%2Fpkg":
			_, _ = w.Write([]byte(`{
				"name": "@scope/pkg",
				"dist-tags": {"latest": "2.0.0"},
				"repository": {
					"type": "git",
					"url": "https://github.com/org/monorepo.git",
					"directory": "packages/old"
				},
				"versions": {
					"1.0.0": {
						"name": "@scope/pkg",
						"version": "1.0.0"
					},
					"1.5.0": {
						"name": "@scope/pkg",
						"version": "1.5.0",
						"repository": {
							"type": "git",
							"url": "https://github.com/org/other-repo.git"
						}
					},
					"1.7.0": {
						"name": "@scope/pkg",
						"version": "1.7.0",
						"repository": {
							"type": "git",
							"directory": "packages/ver-only-dir"
						}
					},
					"2.0.0": {
						"name": "@scope/pkg",
						"version": "2.0.0",
						"repository": {
							"type": "git",
							"url": "git+https://github.com/org/monorepo.git"
						}
					}
				}
			}`))
		default:
			_, _ = w.Write([]byte(`{"downloads": 42}`))
		}
	}))
	defer srv.Close()

	adapter := NewNPMAdapter(srv.Client())
	adapter.SetRegistryURL(srv.URL)
	adapter.SetDownloadURL(srv.URL + "/downloads")

	// Version-level normalized equivalent URL inherits packument-level directory.
	prov2, _, err := adapter.FetchProvenance(context.Background(), "@scope/pkg", "2.0.0")
	if err != nil {
		t.Fatalf("FetchProvenance(2.0.0): %v", err)
	}
	if prov2.RepositoryURL != "git+https://github.com/org/monorepo.git" || prov2.RepositoryDirectory != "packages/old" {
		t.Fatalf("2.0.0 got (%q, %q), want git+ monorepo + packages/old", prov2.RepositoryURL, prov2.RepositoryDirectory)
	}

	// Missing version-level repository.url with version-only directory must NOT mix verDir with docURL.
	prov17, _, err := adapter.FetchProvenance(context.Background(), "@scope/pkg", "1.7.0")
	if err != nil {
		t.Fatalf("FetchProvenance(1.7.0): %v", err)
	}
	if prov17.RepositoryURL != "https://github.com/org/monorepo.git" || prov17.RepositoryDirectory != "packages/old" {
		t.Fatalf("1.7.0 got (%q, %q), want monorepo + packages/old (not ver-only-dir)", prov17.RepositoryURL, prov17.RepositoryDirectory)
	}

	// Missing version-level repository falls back to packument-level url + directory.
	prov1, _, err := adapter.FetchProvenance(context.Background(), "@scope/pkg", "1.0.0")
	if err != nil {
		t.Fatalf("FetchProvenance(1.0.0): %v", err)
	}
	if prov1.RepositoryURL != "https://github.com/org/monorepo.git" || prov1.RepositoryDirectory != "packages/old" {
		t.Fatalf("1.0.0 got (%q, %q), want monorepo + packages/old", prov1.RepositoryURL, prov1.RepositoryDirectory)
	}

	// Different version-level repository URL must NOT inherit packument-level directory.
	prov15, _, err := adapter.FetchProvenance(context.Background(), "@scope/pkg", "1.5.0")
	if err != nil {
		t.Fatalf("FetchProvenance(1.5.0): %v", err)
	}
	if prov15.RepositoryURL != "https://github.com/org/other-repo.git" || prov15.RepositoryDirectory != "" {
		t.Fatalf("1.5.0 got (%q, %q), want other-repo + empty dir", prov15.RepositoryURL, prov15.RepositoryDirectory)
	}
}
