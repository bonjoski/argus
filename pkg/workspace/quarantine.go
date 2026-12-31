package workspace

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"
)

func isQuarantinableRule(ruleID string) bool {
	switch ruleID {
	case "POLIN_VSCODE_FOLDER_OPEN",
		"POLIN_VSCODE_SETTINGS_HIJACK",
		"POLIN_CURSOR_HOOKS",
		"POLIN_UNTRUSTED_MCP_CMD",
		"POLIN_VSCODE_PARSE_ERROR",
		"POLIN_POLYGLOT_ASSET",
		"SKILL_INSTALL_EXEC",
		"SKILL_ENCODED_PAYLOAD",
		"SKILL_COMMIT_FLIP",
		"SKILL_PARSE_ERROR":
		return true
	default:
		return false
	}
}

func sanitizeQuarantineRelPath(rel string) string {
	var b strings.Builder
	b.Grow(len(rel))
	for _, r := range rel {
		if unicode.Is(unicode.Cf, r) || unicode.IsControl(r) {
			b.WriteByte('_')
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// quarantineFindings atomically moves flagged workspace files into .argus-quarantine/<ts>-<nonce>/
// strictly inside the confined os.Root with 0700 directory permissions, bounded copy size,
// and O_CREAT|O_EXCL to prevent same-second collisions or symlink overwrites (HIGH-5).
func quarantineFindings(root *os.Root, findings []Finding, maxCopyBytes int64) ([]string, error) {
	if maxCopyBytes <= 0 {
		maxCopyBytes = DefaultMaxAssetScanBytes
	}
	seen := make(map[string]struct{})
	var targets []string
	for _, f := range findings {
		if !isQuarantinableRule(f.RuleID) {
			continue
		}
		rawRel := f.rawRelPath
		if rawRel == "" {
			rawRel = f.RelPath
		}
		rel := filepath.ToSlash(strings.TrimPrefix(strings.TrimSpace(rawRel), "./"))
		if rel == "" || rel == "." || !fs.ValidPath(rel) || strings.HasPrefix(rel, ".argus-quarantine/") {
			continue
		}
		if _, ok := seen[rel]; !ok {
			seen[rel] = struct{}{}
			targets = append(targets, rel)
		}
	}
	if len(targets) == 0 {
		return nil, nil
	}

	var nonce [4]byte
	_, _ = rand.Read(nonce[:])
	now := time.Now().UTC()
	ts := fmt.Sprintf("%s-%d-%s", now.Format("20060102T150405Z"), now.Nanosecond(), hex.EncodeToString(nonce[:]))
	baseDir := ".argus-quarantine"
	runDir := baseDir + "/" + ts

	if err := ensureRootDir(root, baseDir, 0700); err != nil {
		return nil, err
	}
	if err := ensureRootDir(root, runDir, 0700); err != nil {
		return nil, err
	}

	var moved []string
	for _, rel := range targets {
		dst, ok, err := quarantineSingleFile(root, runDir, rel, maxCopyBytes)
		if err != nil {
			return moved, err
		}
		if ok {
			moved = append(moved, dst)
		}
	}

	return moved, nil
}

func quarantineSingleFile(root *os.Root, runDir, rel string, maxCopyBytes int64) (string, bool, error) {
	fi, err := root.Lstat(rel)
	if err != nil {
		if os.IsNotExist(err) {
			return "", false, nil
		}
		return "", false, fmt.Errorf("lstat %s for quarantine: %w", sanitizeQuarantineRelPath(rel), err)
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return "", false, nil
	}

	safeDstRel := sanitizeQuarantineRelPath(rel)
	if safeDstRel == "" || safeDstRel == "." || !fs.ValidPath(safeDstRel) {
		return "", false, fmt.Errorf("invalid sanitized quarantine destination for %q", safeDstRel)
	}
	dst := runDir + "/" + safeDstRel
	dstParent := filepath.ToSlash(filepath.Dir(dst))
	if dirErr := ensureRootDir(root, dstParent, 0700); dirErr != nil {
		return "", false, fmt.Errorf("create quarantine subdir %s: %w", dstParent, dirErr)
	}

	srcFile, err := root.Open(rel)
	if err != nil {
		return "", false, fmt.Errorf("open %s for quarantine: %w", rel, err)
	}
	if openFi, stErr := srcFile.Stat(); stErr != nil || !openFi.Mode().IsRegular() {
		_ = srcFile.Close()
		return "", false, nil
	}
	dstFile, err := root.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		_ = srcFile.Close()
		return "", false, fmt.Errorf("create quarantine file %s: %w", dst, err)
	}

	n, copyErr := io.Copy(dstFile, io.LimitReader(srcFile, maxCopyBytes+1))
	closeDstErr := dstFile.Close()
	_ = srcFile.Close()
	if copyErr != nil || closeDstErr != nil || n > maxCopyBytes {
		_ = root.Remove(dst)
		if copyErr != nil {
			return "", false, fmt.Errorf("copy %s to quarantine: %w", rel, copyErr)
		}
		if n > maxCopyBytes {
			return "", false, fmt.Errorf("quarantine file %s exceeded %d byte bound", rel, maxCopyBytes)
		}
		return "", false, fmt.Errorf("close quarantine file %s: %w", dst, closeDstErr)
	}

	if err := root.Remove(rel); err != nil {
		return "", false, fmt.Errorf("remove original poisoned file %s after quarantine copy: %w", rel, err)
	}
	return dst, true, nil
}

func ensureRootDir(root *os.Root, relDir string, perm os.FileMode) error {
	parts := strings.Split(filepath.ToSlash(relDir), "/")
	cur := ""
	for _, p := range parts {
		if p == "" || p == "." {
			continue
		}
		if cur == "" {
			cur = p
		} else {
			cur = cur + "/" + p
		}
		if err := root.Mkdir(cur, perm); err != nil {
			if !os.IsExist(err) {
				return err
			}
		}
		// Always verify via Lstat after Mkdir/EEXIST so pre-existing symlinks or non-dirs fail closed
		fi, err := root.Lstat(cur)
		if err != nil {
			return err
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("quarantine directory component %q is a symlink (fail-closed)", cur)
		}
		if !fi.IsDir() {
			return fmt.Errorf("quarantine directory component %q is not a directory", cur)
		}
	}
	return nil
}
