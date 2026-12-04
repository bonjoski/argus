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
)

func isQuarantinableRule(ruleID string) bool {
	switch ruleID {
	case "POLIN_VSCODE_FOLDER_OPEN",
		"POLIN_VSCODE_SETTINGS_HIJACK",
		"POLIN_CURSOR_HOOKS",
		"POLIN_UNTRUSTED_MCP_CMD",
		"POLIN_VSCODE_PARSE_ERROR",
		"POLIN_POLYGLOT_ASSET":
		return true
	default:
		return false
	}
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
		rel := filepath.ToSlash(strings.TrimPrefix(strings.TrimSpace(f.RelPath), "./"))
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
		fi, err := root.Lstat(rel)
		if err != nil {
			continue
		}
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			continue
		}

		dst := runDir + "/" + rel
		dstParent := filepath.ToSlash(filepath.Dir(dst))
		if err := ensureRootDir(root, dstParent, 0700); err != nil {
			return moved, fmt.Errorf("create quarantine subdir %s: %w", dstParent, err)
		}

		srcFile, err := root.Open(rel)
		if err != nil {
			return moved, fmt.Errorf("open %s for quarantine: %w", rel, err)
		}
		if openFi, stErr := srcFile.Stat(); stErr != nil || !openFi.Mode().IsRegular() {
			srcFile.Close()
			continue
		}
		dstFile, err := root.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			srcFile.Close()
			return moved, fmt.Errorf("create quarantine file %s: %w", dst, err)
		}

		// Bound copy size to prevent DoS/disk exhaustion during quarantine
		n, copyErr := io.Copy(dstFile, io.LimitReader(srcFile, maxCopyBytes+1))
		closeDstErr := dstFile.Close()
		srcFile.Close()
		if copyErr != nil || closeDstErr != nil || n > maxCopyBytes {
			_ = root.Remove(dst)
			if copyErr != nil {
				return moved, fmt.Errorf("copy %s to quarantine: %w", rel, copyErr)
			}
			if n > maxCopyBytes {
				return moved, fmt.Errorf("quarantine file %s exceeded %d byte bound", rel, maxCopyBytes)
			}
			return moved, fmt.Errorf("close quarantine file %s: %w", dst, closeDstErr)
		}

		if err := root.Remove(rel); err != nil {
			return moved, fmt.Errorf("remove original poisoned file %s after quarantine copy: %w", rel, err)
		}
		moved = append(moved, dst)
	}

	return moved, nil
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
