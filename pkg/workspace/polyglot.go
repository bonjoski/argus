package workspace

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

var watchedAssetExtensions = []string{
	".woff2",
	".woff",
	".ttf",
	".otf",
	".png",
	".jpg",
	".jpeg",
	".gif",
	".ico",
	".pdf",
}

var (
	ethAddressRe = regexp.MustCompile(`0x[0-9a-fA-F]{40}`)
	rpcKeywords  = []string{
		"eth_call",
		"eth_getstorageat",
		"eth_getcode",
		"jsonrpc",
		"infura.io",
		"alchemy.com",
		"cloudflare-eth.com",
		"llamarpc.com",
		"publicnode.com",
		"drpc.org",
	}
	loaderIndicators = []string{
		"#!/",
		"eval(",
		"new function(",
		"child_process",
		"execsync(",
		"spawnsync(",
		"require('http",
		`require("http`,
		"require('https",
		`require("https`,
		"require('child_process",
		`require("child_process`,
		"urllib.request",
		"subprocess.popen",
		"subprocess.run",
		"os.system(",
		"eth_call",
		"eth_getstorageat",
		"global.process",
		"buffer.from(",
	}
)

func hasWatchedAssetExt(name string) (string, bool) {
	lower := strings.ToLower(name)
	for _, ext := range watchedAssetExtensions {
		if strings.HasSuffix(lower, ext) {
			return ext, true
		}
	}
	return "", false
}

func scanPolyglotAssets(ctx context.Context, root *os.Root, maxAssetBytes int64, maxFiles int) ([]Finding, error) {
	var findings []Finding
	fileCount := 0

	err := fs.WalkDir(root.FS(), ".", func(rel string, d fs.DirEntry, walkErr error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if walkErr != nil {
			if rel == "." {
				return walkErr
			}
			// Fail closed on unreadable workspace directories/entries (MEDIUM-7)
			findings = append(findings, Finding{
				RuleID:     "POLIN_WORKSPACE_UNREADABLE",
				Severity:   SeverityHigh,
				RelPath:    sanitizeText(rel),
				Summary:    sanitizeText(fmt.Sprintf("Unreadable workspace entry %s (fail-closed): %v", rel, walkErr)),
				FixForward: "argus vet-workspace --json .",
			})
			return nil
		}

		if d.IsDir() {
			// Anchor .git, .argus-quarantine, and node_modules skips strictly at workspace root so nested
			// assets/.argus-quarantine/ or assets/node_modules/ cannot hide polyglot loaders.
			if rel == ".git" || rel == ".argus-quarantine" || rel == "node_modules" {
				return filepath.SkipDir
			}
			return nil
		}

		fileCount++
		if maxFiles > 0 && fileCount > maxFiles {
			findings = append(findings, Finding{
				RuleID:     "POLIN_WORKSPACE_LIMIT_EXCEEDED",
				Severity:   SeverityHigh,
				RelPath:    ".",
				Summary:    fmt.Sprintf("Workspace file count exceeded DoS scan bound (%d files); failing closed", maxFiles),
				FixForward: "argus vet-workspace --json .",
			})
			return fs.SkipAll
		}

		ext, watched := hasWatchedAssetExt(d.Name())
		if !watched {
			return nil
		}

		// Fail closed on symlinked asset files (O_NOFOLLOW)
		if d.Type()&os.ModeSymlink != 0 {
			findings = append(findings, Finding{
				RuleID:     "POLIN_SYMLINK_ESCAPE",
				Severity:   SeverityCritical,
				RelPath:    sanitizeText(rel),
				Summary:    sanitizeText(fmt.Sprintf("Symlinked binary asset %s rejected under O_NOFOLLOW workspace confinement", rel)),
				FixForward: "argus vet-workspace --json .",
			})
			return nil
		}

		// Reject non-regular files (FIFOs/named pipes/sockets/devices) BEFORE root.Open (MEDIUM-7 DoS)
		if !d.Type().IsRegular() {
			findings = append(findings, Finding{
				RuleID:     "POLIN_NON_REGULAR_ASSET",
				Severity:   SeverityCritical,
				RelPath:    sanitizeText(rel),
				Summary:    sanitizeText(fmt.Sprintf("Non-regular special file (FIFO/device/socket) masquerading as %s asset %s rejected", ext, rel)),
				FixForward: "argus vet-workspace --json .",
			})
			return nil
		}

		data, err := readBoundedAsset(root, rel, maxAssetBytes)
		if err != nil {
			if errors.Is(err, errAssetTooLarge) {
				findings = append(findings, Finding{
					RuleID:     "POLIN_ASSET_LIMIT_EXCEEDED",
					Severity:   SeverityHigh,
					RelPath:    sanitizeText(rel),
					Summary:    sanitizeText(fmt.Sprintf("Binary asset %s exceeds max scan bound (%d bytes); failing closed", rel, maxAssetBytes)),
					FixForward: "argus vet-workspace --json .",
				})
				return nil
			}
			findings = append(findings, Finding{
				RuleID:     "POLIN_WORKSPACE_UNREADABLE",
				Severity:   SeverityHigh,
				RelPath:    sanitizeText(rel),
				Summary:    sanitizeText(fmt.Sprintf("Failed to read binary asset %s (fail-closed): %v", rel, err)),
				FixForward: "argus vet-workspace --json .",
			})
			return nil
		}

		if finding := inspectBinaryAsset(rel, ext, data); finding != nil {
			findings = append(findings, *finding)
		}
		return nil
	})
	if err != nil && !errors.Is(err, fs.SkipAll) {
		return findings, err
	}
	return findings, nil
}

var errAssetTooLarge = errors.New("asset size exceeds scan bound")

func readBoundedAsset(root *os.Root, rel string, maxBytes int64) ([]byte, error) {
	fi, err := root.Lstat(rel)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, errors.New("refusing to open non-regular file")
	}
	if maxBytes > 0 && fi.Size() > maxBytes {
		return nil, errAssetTooLarge
	}

	f, err := root.Open(rel)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if maxBytes > 0 && int64(len(data)) > maxBytes {
		return nil, errAssetTooLarge
	}
	return data, nil
}

func inspectBinaryAsset(rel, ext string, data []byte) *Finding {
	if len(data) == 0 {
		return nil
	}

	validMagic, trailerOffset, structuralErr := checkContainerMagicAndEOF(ext, data)

	if !validMagic {
		if sig := detectLoaderSignature(data); sig != "" {
			return &Finding{
				RuleID:     "POLIN_POLYGLOT_ASSET",
				Severity:   SeverityCritical,
				RelPath:    sanitizeText(rel),
				Summary:    sanitizeText(fmt.Sprintf("Fake %s asset failed magic-byte check and contains loader indicator %q", ext, sig)),
				FixForward: "argus vet-workspace --quarantine .",
				rawRelPath: rel,
			}
		}
		if looksLikeTextScript(data) {
			return &Finding{
				RuleID:     "POLIN_POLYGLOT_ASSET",
				Severity:   SeverityCritical,
				RelPath:    sanitizeText(rel),
				Summary:    sanitizeText(fmt.Sprintf("Disguised text/script payload masquerading as %s binary asset (invalid magic bytes)", ext)),
				FixForward: "argus vet-workspace --quarantine .",
				rawRelPath: rel,
			}
		}
		return nil
	}

	// 1. Inspect trailing bytes past container EOF first (most specific evidence)
	if trailerOffset > 0 && trailerOffset < len(data) {
		trailer := data[trailerOffset:]
		if sig := detectLoaderSignature(trailer); sig != "" {
			return &Finding{
				RuleID:     "POLIN_POLYGLOT_ASSET",
				Severity:   SeverityCritical,
				RelPath:    sanitizeText(rel),
				Summary:    sanitizeText(fmt.Sprintf("Polyglot %s asset embeds executable loader indicator %q past container EOF (offset %d)", ext, sig, trailerOffset)),
				FixForward: "argus vet-workspace --quarantine .",
				rawRelPath: rel,
			}
		}
	}

	// 2. HIGH-2 FIX: Also scan full bounded asset body for embedded loader/RPC signatures even when
	// magic bytes match and no earlier EOF boundary existed (e.g., PNG tEXt/missing IEND, WOFF2
	// with inflated declaredLen == len(data), JPEG ending with FF D9 inside script comment, or TTF/PDF).
	if sig := detectLoaderSignature(data); sig != "" {
		return &Finding{
			RuleID:     "POLIN_POLYGLOT_ASSET",
			Severity:   SeverityCritical,
			RelPath:    sanitizeText(rel),
			Summary:    sanitizeText(fmt.Sprintf("Polyglot %s asset embeds executable loader indicator %q inside container payload", ext, sig)),
			FixForward: "argus vet-workspace --quarantine .",
			rawRelPath: rel,
		}
	}

	// 3. Structural corruption combined with printable script text fails closed (e.g. forged 4-byte magic prefix)
	if structuralErr != "" && looksLikeTextScript(data[minInt(len(data), 8):]) {
		return &Finding{
			RuleID:     "POLIN_POLYGLOT_ASSET",
			Severity:   SeverityCritical,
			RelPath:    sanitizeText(rel),
			Summary:    sanitizeText(fmt.Sprintf("Structurally invalid %s asset (%s) contains script text", ext, structuralErr)),
			FixForward: "argus vet-workspace --quarantine .",
			rawRelPath: rel,
		}
	}

	return nil
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// checkContainerMagicAndEOF validates canonical magic headers, returns trailing EOF offset,
// and reports structural anomalies (truncated WOFF2, missing PNG IEND, etc.).
func checkContainerMagicAndEOF(ext string, data []byte) (validMagic bool, trailerOffset int, structuralErr string) {
	switch ext {
	case ".woff2":
		if len(data) < 4 || string(data[:4]) != "wOF2" {
			return false, 0, ""
		}
		if len(data) < 48 {
			return true, 0, "truncated WOFF2 header (<48 bytes)"
		}
		declaredLen := int(binary.BigEndian.Uint32(data[8:12]))
		if declaredLen < 48 || declaredLen > len(data) {
			return true, 0, fmt.Sprintf("invalid WOFF2 declared length %d", declaredLen)
		}
		if declaredLen < len(data) {
			return true, declaredLen, ""
		}
		return true, 0, ""

	case ".woff":
		if len(data) < 4 || string(data[:4]) != "wOFF" {
			return false, 0, ""
		}
		if len(data) < 44 {
			return true, 0, "truncated WOFF header (<44 bytes)"
		}
		declaredLen := int(binary.BigEndian.Uint32(data[8:12]))
		if declaredLen < 44 || declaredLen > len(data) {
			return true, 0, fmt.Sprintf("invalid WOFF declared length %d", declaredLen)
		}
		if declaredLen < len(data) {
			return true, declaredLen, ""
		}
		return true, 0, ""

	case ".ttf":
		if len(data) >= 4 && (bytes.Equal(data[:4], []byte{0x00, 0x01, 0x00, 0x00}) ||
			string(data[:4]) == "true" || string(data[:4]) == "typ1") {
			return true, 0, ""
		}
		return false, 0, ""

	case ".otf":
		return len(data) >= 4 && string(data[:4]) == "OTTO", 0, ""

	case ".png":
		pngSig := []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}
		if len(data) < len(pngSig) || !bytes.Equal(data[:len(pngSig)], pngSig) {
			return false, 0, ""
		}
		iendChunk := []byte{0x00, 0x00, 0x00, 0x00, 'I', 'E', 'N', 'D', 0xAE, 0x42, 0x60, 0x82}
		if idx := bytes.Index(data, iendChunk); idx >= 0 {
			return true, idx + len(iendChunk), ""
		}
		return true, 0, "missing PNG IEND chunk"

	case ".jpg", ".jpeg":
		if len(data) < 3 || data[0] != 0xFF || data[1] != 0xD8 || data[2] != 0xFF {
			return false, 0, ""
		}
		if idx := bytes.Index(data[3:], []byte{0xFF, 0xD9}); idx >= 0 && 3+idx+2 < len(data) {
			return true, 3 + idx + 2, ""
		}
		return true, 0, ""

	case ".gif":
		if len(data) >= 6 && (string(data[:6]) == "GIF87a" || string(data[:6]) == "GIF89a") {
			return true, 0, ""
		}
		return false, 0, ""

	case ".ico":
		if len(data) >= 4 && (bytes.Equal(data[:4], []byte{0x00, 0x00, 0x01, 0x00}) || bytes.Equal(data[:4], []byte{0x00, 0x00, 0x02, 0x00})) {
			return true, 0, ""
		}
		return false, 0, ""

	case ".pdf":
		return len(data) >= 5 && string(data[:5]) == "%PDF-", 0, ""
	}
	return true, 0, ""
}

func detectLoaderSignature(buf []byte) string {
	lower := bytes.ToLower(buf)
	for _, ind := range loaderIndicators {
		if bytes.Contains(lower, []byte(ind)) {
			return ind
		}
	}
	if ethAddressRe.Match(buf) {
		for _, kw := range rpcKeywords {
			if bytes.Contains(lower, []byte(kw)) {
				return "ethereum-wallet+" + kw
			}
		}
	}
	return ""
}

func looksLikeTextScript(data []byte) bool {
	sample := data
	if len(sample) > 512 {
		sample = sample[:512]
	}
	printable := 0
	for _, b := range sample {
		if b == '\n' || b == '\r' || b == '\t' || (b >= 0x20 && b <= 0x7e) {
			printable++
		}
	}
	return len(sample) >= 8 && (printable*100/len(sample)) >= 90
}
