package mcp

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"bonjoski/argus/internal/procident"
	kitfsconfine "github.com/bonjoski/kit/fsconfine"
	kitintegrity "github.com/bonjoski/kit/integrity"
)

func ensureSafeReceiptDir(receiptDir string) error {
	clean := filepath.Clean(receiptDir)
	if clean == "" || clean == "." || clean == string(filepath.Separator) {
		return errors.New("refusing invalid receipt directory path")
	}
	if strings.ContainsRune(clean, 0) {
		return errors.New("refusing NUL byte in receipt directory path")
	}
	if _, err := kitfsconfine.EnsureConfinedDir0700(clean, procident.IsOwnedByCurrentUser); err != nil {
		return fmt.Errorf("ensure confined receipt directory %s: %w", clean, err)
	}
	return verifyDirNotSymlinkAndOwned(clean)
}

func verifyDirNotSymlinkAndOwned(dir string) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("lstat receipt directory %s: %w", dir, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing symlinked receipt directory: %s", dir)
	}
	if !fi.IsDir() {
		return fmt.Errorf("receipt path is not a directory: %s", dir)
	}
	if err := procident.VerifyFileOwnerAndNotSymlink(dir); err != nil {
		return fmt.Errorf("unsafe receipt directory %s: %w", dir, err)
	}
	return nil
}

// detectWorktreeHeadSHA reads .git/HEAD inside workspace via os.OpenRoot (zero subprocess hop tax).
// Falls back to 40 zero hex characters (valid against ^[a-f0-9]{7,64}$) outside a git worktree.
func detectWorktreeHeadSHA(workspace string) string {
	const fallbackSHA = "0000000000000000000000000000000000000000"
	if strings.TrimSpace(workspace) == "" {
		return fallbackSHA
	}
	root, err := os.OpenRoot(workspace)
	if err != nil {
		return fallbackSHA
	}
	defer func() { _ = root.Close() }()

	headBytes, err := root.ReadFile(".git/HEAD")
	if err != nil {
		return fallbackSHA
	}
	headStr := strings.TrimSpace(string(headBytes))
	if gitSHARe.MatchString(headStr) {
		return headStr
	}
	if strings.HasPrefix(headStr, "ref:") {
		refPath := strings.TrimSpace(strings.TrimPrefix(headStr, "ref:"))
		if refPath == "" || strings.Contains(refPath, "..") || strings.HasPrefix(refPath, "/") {
			return fallbackSHA
		}
		refBytes, err := root.ReadFile(filepath.Join(".git", filepath.FromSlash(refPath)))
		if err == nil {
			sha := strings.TrimSpace(string(refBytes))
			if gitSHARe.MatchString(sha) {
				return sha
			}
		}
	}
	return fallbackSHA
}

func generatePrefixedID(prefix string) string {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%s%x", prefix, time.Now().UTC().UnixNano())
	}
	return prefix + strings.ToUpper(hex.EncodeToString(b[:]))
}

func sha512Hex(data []byte) string {
	return kitintegrity.HashBytes(data).SHA512
}
