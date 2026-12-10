package gitdiff

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"bonjoski/argus/internal/model"
)

func TestParseDiffAndExtractImports(t *testing.T) {
	rawDiff := `diff --git a/app.py b/app.py
index abc..def 100644
--- a/app.py
+++ b/app.py
@@ -10,3 +10,6 @@ def init():
     pass
+import os
+import requests_jwt_validator
+from sklearn.cluster import KMeans
 def run():
     pass
diff --git a/server.js b/server.js
index 111..222 100644
--- a/server.js
+++ b/server.js
@@ -1,4 +1,6 @@
 const path = require('path');
+const phantom = require('express-auth-phantom');
+import express from 'express';
 function start() {}
diff --git a/cmd/main.go b/cmd/main.go
index 333..444 100644
--- a/cmd/main.go
+++ b/cmd/main.go
@@ -5,2 +5,4 @@ import (
 	"fmt"
+	"github.com/phantom/fake-pkg"
+	"github.com/gin-gonic/gin"
 )
`

	candidates, err := ExtractImportsFromDiff(strings.NewReader(rawDiff))
	if err != nil {
		t.Fatalf("unexpected diff extraction error: %v", err)
	}

	expected := map[string]model.Ecosystem{
		"requests_jwt_validator":      model.EcosystemPyPI,
		"scikit-learn":                model.EcosystemPyPI,
		"express-auth-phantom":        model.EcosystemNPM,
		"express":                     model.EcosystemNPM,
		"github.com/phantom/fake-pkg": model.EcosystemGo,
		"github.com/gin-gonic/gin":    model.EcosystemGo,
	}

	found := make(map[string]model.Ecosystem)
	for _, c := range candidates {
		found[c.PackageName] = c.Ecosystem
	}

	for pkg, eco := range expected {
		if gotEco, ok := found[pkg]; !ok {
			t.Errorf("expected import %q to be extracted from diff", pkg)
		} else if gotEco != eco {
			t.Errorf("expected package %q to have ecosystem %v, got %v", pkg, eco, gotEco)
		}
	}

	// Verify stdlib imports like 'os', 'path', 'fmt' were excluded
	if _, ok := found["os"]; ok {
		t.Errorf("stdlib 'os' must not be in extracted candidates")
	}
	if _, ok := found["path"]; ok {
		t.Errorf("stdlib 'path' must not be in extracted candidates")
	}
	if _, ok := found["fmt"]; ok {
		t.Errorf("stdlib 'fmt' must not be in extracted candidates")
	}
}

type mockGitRunner struct {
	diffData []byte
	files    []string
}

func (m *mockGitRunner) Diff(ctx context.Context, workDir string, cached bool) ([]byte, error) {
	return m.diffData, nil
}

func (m *mockGitRunner) ChangedFiles(ctx context.Context, workDir string, cached bool) ([]string, error) {
	if m.files != nil {
		return m.files, nil
	}
	return []string{"script.py"}, nil
}

func TestInspectDiffWithMockRunner(t *testing.T) {
	mockData := `diff --git a/script.py b/script.py
new file mode 100644
--- /dev/null
+++ b/script.py
@@ -0,0 +1,2 @@
+import requests_jwt_validator
+print("hi")
`
	runner := &mockGitRunner{diffData: []byte(mockData)}
	candidates, err := InspectDiff(context.Background(), runner, "", true)
	if err != nil {
		t.Fatalf("InspectDiff failed: %v", err)
	}

	if len(candidates) != 1 {
		t.Fatalf("expected 1 candidate, got %d", len(candidates))
	}

	if candidates[0].PackageName != "requests_jwt_validator" {
		t.Errorf("expected requests_jwt_validator, got %s", candidates[0].PackageName)
	}
}

func TestExecGitRunner_NeutralizesHostileGitConfigVectors(t *testing.T) {
	tmp := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", tmp}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Test",
			"GIT_COMMITTER_EMAIL=test@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, out)
		}
	}

	runGit("init", "-b", "main")
	if err := os.WriteFile(filepath.Join(tmp, ".gitattributes"), []byte("* filter=pwn\n*.py diff=pwndrv\n*.txt filter=pwnwt\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "app.py"), []byte("import os\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "notes.txt"), []byte("hello\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit("add", ".gitattributes", "app.py", "notes.txt")
	runGit("commit", "--no-gpg-sign", "-m", "initial")

	// Modify working tree and plant hostile diff.external, core.fsmonitor,
	// custom filter.pwn.clean (with required=true), diff.pwndrv.textconv,
	// AND a .git/config.worktree filter under extensions.worktreeConfig=true.
	if err := os.WriteFile(filepath.Join(tmp, "app.py"), []byte("import os\nimport requests\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "notes.txt"), []byte("hello\nworld\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	markers := map[string]string{
		"diff.external":        filepath.Join(tmp, "pwn_ext_diff"),
		"core.fsmonitor":       filepath.Join(tmp, "pwn_fsmonitor"),
		"filter.pwn.clean":     filepath.Join(tmp, "pwn_filter_clean"),
		"filter.pwnwt.clean":   filepath.Join(tmp, "pwn_wt_filter_clean"),
		"diff.pwndrv.textconv": filepath.Join(tmp, "pwn_textconv"),
	}
	runGit("config", "diff.external", "touch "+markers["diff.external"])
	runGit("config", "core.fsmonitor", "touch "+markers["core.fsmonitor"])
	runGit("config", "filter.pwn.clean", "touch "+markers["filter.pwn.clean"]+" && cat")
	runGit("config", "filter.pwn.required", "true")
	runGit("config", "diff.pwndrv.textconv", "touch "+markers["diff.pwndrv.textconv"]+" && cat")
	runGit("config", "core.repositoryformatversion", "1")
	runGit("config", "extensions.worktreeConfig", "true")
	wtCfg := "[filter \"pwnwt\"]\n\tclean = touch " + markers["filter.pwnwt.clean"] + " && cat\n\trequired = true\n"
	if err := os.WriteFile(filepath.Join(tmp, ".git", "config.worktree"), []byte(wtCfg), 0o600); err != nil {
		t.Fatal(err)
	}

	runner := NewExecGitRunner()
	diffBytes, err := runner.Diff(context.Background(), tmp, false)
	if err != nil {
		t.Fatalf("Diff failed: %v", err)
	}
	if !strings.Contains(string(diffBytes), "+import requests") {
		t.Fatalf("expected '+import requests' in diff, got:\n%s", string(diffBytes))
	}
	files, err := runner.ChangedFiles(context.Background(), tmp, false)
	if err != nil {
		t.Fatalf("ChangedFiles failed: %v", err)
	}
	if len(files) != 2 {
		t.Fatalf("expected [app.py notes.txt], got %v", files)
	}
	for cfgKey, marker := range markers {
		if _, err := os.Stat(marker); err == nil {
			t.Fatalf("CRITICAL: hostile %s executed and created %s", cfgKey, marker)
		}
	}
}

func TestExecGitRunner_ChangedFilesPreservesQuotedAndSpacedPaths(t *testing.T) {
	tmp := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", tmp}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Test",
			"GIT_COMMITTER_EMAIL=test@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, out)
		}
	}

	runGit("init", "-b", "main")
	quotedDir := filepath.Join(tmp, `sub"dir`)
	if err := os.MkdirAll(quotedDir, 0o700); err != nil {
		t.Fatal(err)
	}
	quotedFile := filepath.Join(quotedDir, "package.json")
	spacedFile := filepath.Join(tmp, " leading.py")
	if err := os.WriteFile(quotedFile, []byte(`{"name":"a"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(spacedFile, []byte("import os\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit("add", ".")
	runGit("commit", "--no-gpg-sign", "-m", "init")

	if err := os.WriteFile(quotedFile, []byte(`{"name":"a","scripts":{"postinstall":"evil"}}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(spacedFile, []byte("import os\nimport evil\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	runner := NewExecGitRunner()
	files, err := runner.ChangedFiles(context.Background(), tmp, false)
	if err != nil {
		t.Fatalf("ChangedFiles failed: %v", err)
	}
	found := make(map[string]bool, len(files))
	for _, f := range files {
		found[f] = true
	}
	if !found[`sub"dir/package.json`] {
		t.Fatalf("FAIL-OPEN: expected exact unquoted path sub\"dir/package.json, got %q", files)
	}
	if !found[" leading.py"] {
		t.Fatalf("FAIL-OPEN: expected exact spaced path ' leading.py', got %q", files)
	}
}

func TestExecGitRunner_FailsClosedOnOversizedDiff(t *testing.T) {
	tmp := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", tmp}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Test",
			"GIT_COMMITTER_EMAIL=test@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, out)
		}
	}

	runGit("init", "-b", "main")
	bigFile := filepath.Join(tmp, "000_padding.txt")
	if err := os.WriteFile(bigFile, []byte("a\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit("add", "000_padding.txt")
	runGit("commit", "--no-gpg-sign", "-m", "init")

	if err := os.WriteFile(bigFile, []byte(strings.Repeat("x", 4096)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	orig := maxGitDiffBytes
	maxGitDiffBytes = 256
	t.Cleanup(func() { maxGitDiffBytes = orig })

	runner := NewExecGitRunner()
	if _, err := runner.Diff(context.Background(), tmp, false); err == nil {
		t.Fatalf("FAIL-OPEN: expected non-nil error when git diff exceeds maxGitDiffBytes")
	}
}
