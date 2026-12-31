package sanitizer

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"

	"bonjoski/argus/internal/inspector"
)

const (
	// MaxRawArchiveBytes caps the compressed archive file read from disk by NeutralizeFile (64 MiB).
	MaxRawArchiveBytes int64 = 64 * 1024 * 1024
	// MaxArchiveEntryBytes caps any single decompressed or neutralized tar/zip entry (32 MiB).
	MaxArchiveEntryBytes int64 = 32 * 1024 * 1024
	// MaxScriptInspectBytes caps lifecycle script size inspected/neutralized (1 MiB) to avoid regex CPU DoS and comment-prefix expansion.
	MaxScriptInspectBytes int64 = 1 * 1024 * 1024
	// MaxArchiveTotalBytes caps cumulative decompressed or neutralized file bytes across an archive (128 MiB).
	MaxArchiveTotalBytes int64 = 128 * 1024 * 1024
	// MaxArchiveEntries caps the total number of entries processed in a tar/zip archive.
	MaxArchiveEntries = 10000
	// maxTarStreamOverhead caps non-payload tar framing and PAX/GNU metadata overhead (16 MiB).
	maxTarStreamOverhead int64 = 16 * 1024 * 1024
)

// ErrArchiveSizeExceeded is returned when archive extraction exceeds per-entry or cumulative limits.
var ErrArchiveSizeExceeded = errors.New("archive payload exceeds maximum allowed size")

type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

func readEntryBounded(r io.Reader, limit int64, name string) ([]byte, error) {
	content, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(content)) > limit {
		return nil, fmt.Errorf("%w: entry %s exceeds %d bytes", ErrArchiveSizeExceeded, name, limit)
	}
	return content, nil
}

// DefaultLifecycleHooks lists the NPM lifecycle script hooks that are stripped during neutralization.
var DefaultLifecycleHooks = []string{
	"preinstall",
	"install",
	"postinstall",
	"preuninstall",
	"postuninstall",
}

// StrippedHook represents a lifecycle script hook that was removed.
type StrippedHook struct {
	File    string `json:"file"`
	Hook    string `json:"hook"`
	Command string `json:"command"`
}

// NeutralizeResult encapsulates the results of archive neutralization.
type NeutralizeResult struct {
	StrippedHooks    []StrippedHook `json:"stripped_hooks"`
	RemovedFiles     []string       `json:"removed_files"`
	NeutralizedFiles []string       `json:"neutralized_files"`
	OriginalSize     int64          `json:"original_size"`
	NeutralizedSize  int64          `json:"neutralized_size"`
	OriginalSHA512   string         `json:"original_sha512"`
	CleanSHA512      string         `json:"clean_sha512"`
	OriginalSHA256   string         `json:"original_sha256,omitempty"`
	CleanSHA256      string         `json:"clean_sha256,omitempty"`
	Data             []byte         `json:"-"`
}

// Options configures the archive neutralization process.
type Options struct {
	LifecycleHooks []string
	StripBinaries  bool
	InspectAST     bool
}

// Option is a functional option for configuring neutralization.
type Option func(*Options)

// WithLifecycleHooks customizes the list of lifecycle script hooks to strip.
func WithLifecycleHooks(hooks []string) Option {
	return func(o *Options) {
		o.LifecycleHooks = hooks
	}
}

// WithStripBinaries configures whether binary wrappers/executables should be removed or stubbed.
func WithStripBinaries(strip bool) Option {
	return func(o *Options) {
		o.StripBinaries = strip
	}
}

// WithInspectAST configures whether static AST pattern inspection should be applied to script files.
func WithInspectAST(inspect bool) Option {
	return func(o *Options) {
		o.InspectAST = inspect
	}
}

func defaultOptions() *Options {
	return &Options{
		LifecycleHooks: DefaultLifecycleHooks,
		StripBinaries:  true,
		InspectAST:     true,
	}
}

// NeutralizeBytes takes raw archive bytes (tar.gz, tgz, zip, whl) and neutralizes install scripts.
func NeutralizeBytes(data []byte, filename string, opts ...Option) (*NeutralizeResult, error) {
	if len(data) == 0 {
		return nil, fmt.Errorf("archive data is empty")
	}

	opt := defaultOptions()
	for _, fn := range opts {
		fn(opt)
	}

	hasher := sha512.New()
	hasher.Write(data)
	origSHA := hex.EncodeToString(hasher.Sum(nil))

	var res *NeutralizeResult
	var err error

	// Check if zip archive (Magic bytes PK\x03\x04 or .zip/.whl extension)
	if bytes.HasPrefix(data, []byte("PK\x03\x04")) || strings.HasSuffix(strings.ToLower(filename), ".zip") || strings.HasSuffix(strings.ToLower(filename), ".whl") {
		res, err = neutralizeZip(data, opt)
	} else {
		res, err = neutralizeTarGz(data, opt)
	}

	if err != nil {
		return nil, fmt.Errorf("failed to neutralize archive: %w", err)
	}

	res.OriginalSize = int64(len(data))
	res.NeutralizedSize = int64(len(res.Data))
	res.OriginalSHA512 = origSHA

	cleanHasher := sha512.New()
	cleanHasher.Write(res.Data)
	res.CleanSHA512 = hex.EncodeToString(cleanHasher.Sum(nil))

	return res, nil
}

// ReadRawArchiveBounded opens srcPath without following symlinks or blocking on FIFOs,
// verifies it is a regular file within MaxRawArchiveBytes, and reads its bounded contents.
func ReadRawArchiveBounded(srcPath string) ([]byte, error) {
	f, err := openRegularFileNoFollow(srcPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read source archive %s: %w", srcPath, err)
	}
	defer func() { _ = f.Close() }()

	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("failed to stat source archive %s: %w", srcPath, err)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: source archive %s is not a regular file", ErrArchiveSizeExceeded, srcPath)
	}
	if fi.Size() > MaxRawArchiveBytes {
		return nil, fmt.Errorf("%w: source archive %s exceeds %d bytes", ErrArchiveSizeExceeded, srcPath, MaxRawArchiveBytes)
	}
	data, err := readEntryBounded(f, MaxRawArchiveBytes, srcPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read source archive %s: %w", srcPath, err)
	}
	return data, nil
}

// NeutralizeFile reads an archive file from srcPath, neutralizes it, and writes the clean archive to dstPath.
func NeutralizeFile(srcPath, dstPath string, opts ...Option) (*NeutralizeResult, error) {
	data, err := ReadRawArchiveBounded(srcPath)
	if err != nil {
		return nil, err
	}

	res, err := NeutralizeBytes(data, srcPath, opts...)
	if err != nil {
		return nil, err
	}

	if dstPath != "" {
		if err := os.MkdirAll(filepath.Dir(dstPath), 0755); err != nil {
			return nil, fmt.Errorf("failed to create destination directory: %w", err)
		}
		if err := os.WriteFile(dstPath, res.Data, 0644); err != nil {
			return nil, fmt.Errorf("failed to write neutralized archive to %s: %w", dstPath, err)
		}
	}

	return res, nil
}

func neutralizeTarGz(data []byte, opt *Options) (*NeutralizeResult, error) {
	gzr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		// Try uncompressed tar fallback
		return neutralizeTarReader(bytes.NewReader(data), opt, false)
	}
	defer gzr.Close()

	return neutralizeTarReader(gzr, opt, true)
}

func neutralizeTarReader(r io.Reader, opt *Options, compressGzip bool) (*NeutralizeResult, error) {
	result := &NeutralizeResult{
		StrippedHooks:    make([]StrippedHook, 0),
		RemovedFiles:     make([]string, 0),
		NeutralizedFiles: make([]string, 0),
	}

	const maxStreamBytes = MaxArchiveTotalBytes + maxTarStreamOverhead
	cr := &countingReader{r: r}
	tr := tar.NewReader(io.LimitReader(cr, maxStreamBytes+1))

	var buf bytes.Buffer
	var tw *tar.Writer
	var gw *gzip.Writer
	var totalBytes int64
	var physicalPayloadBytes int64
	var outputBytes int64
	var entryCount int

	if compressGzip {
		gw = gzip.NewWriter(&buf)
		tw = tar.NewWriter(gw)
	} else {
		tw = tar.NewWriter(&buf)
	}

	for {
		header, err := tr.Next()
		if cr.n > maxStreamBytes || cr.n-physicalPayloadBytes > maxTarStreamOverhead {
			return nil, fmt.Errorf("%w: decompressed tar stream metadata/size exceeds allowed bounds", ErrArchiveSizeExceeded)
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("error reading tar archive: %w", err)
		}
		entryCount++
		if entryCount > MaxArchiveEntries {
			return nil, fmt.Errorf("%w: tar archive exceeds %d entries", ErrArchiveSizeExceeded, MaxArchiveEntries)
		}

		cleanPath := strings.ToLower(strings.ReplaceAll(header.Name, "\\", "/"))
		baseName := path.Base(cleanPath)

		// Check if regular file
		if header.Typeflag == tar.TypeReg || header.Typeflag == tar.TypeRegA {
			remaining := MaxArchiveTotalBytes - totalBytes
			entryLimit := MaxArchiveEntryBytes
			if remaining < entryLimit {
				entryLimit = remaining
			}
			if header.Size < 0 || header.Size > entryLimit {
				return nil, fmt.Errorf("%w: tar entry %s declares %d bytes (limit %d)", ErrArchiveSizeExceeded, header.Name, header.Size, entryLimit)
			}
			prePayload := cr.n
			content, err := readEntryBounded(tr, entryLimit, header.Name)
			physicalPayloadBytes += cr.n - prePayload
			if cr.n > maxStreamBytes || cr.n-physicalPayloadBytes > maxTarStreamOverhead {
				return nil, fmt.Errorf("%w: decompressed tar stream exceeds %d bytes", ErrArchiveSizeExceeded, maxStreamBytes)
			}
			if err != nil {
				return nil, fmt.Errorf("failed to read tar entry %s: %w", header.Name, err)
			}
			totalBytes += int64(len(content))

			// 1. Process package.json
			if baseName == "package.json" {
				neutralizedJSON, hooks := neutralizePackageJSON(content, header.Name, opt.LifecycleHooks)
				if len(hooks) > 0 {
					result.StrippedHooks = append(result.StrippedHooks, hooks...)
					content = neutralizedJSON
					header.Size = int64(len(content))
				}
			} else if isSuspiciousBinary(baseName, content) && opt.StripBinaries {
				// Strip malicious binary wrapper
				result.RemovedFiles = append(result.RemovedFiles, header.Name)
				continue
			} else if isLifecycleScriptFile(baseName) || isPythonSetupScript(baseName) {
				// Script files (setup.py, install.js, postinstall.js, *.sh)
				if opt.InspectAST {
					neutralizedContent, modified, nErr := neutralizeScriptContent(content, header.Name, MaxScriptInspectBytes)
					if nErr != nil {
						return nil, nErr
					}
					if modified {
						result.NeutralizedFiles = append(result.NeutralizedFiles, header.Name)
						content = neutralizedContent
						header.Size = int64(len(content))
					}
				}
			}

			if int64(len(content)) > MaxArchiveEntryBytes || outputBytes+int64(len(content)) > MaxArchiveTotalBytes {
				return nil, fmt.Errorf("%w: neutralized tar entry %s exceeds output size limits", ErrArchiveSizeExceeded, header.Name)
			}
			outputBytes += int64(len(content))

			if err := tw.WriteHeader(header); err != nil {
				return nil, fmt.Errorf("failed to write tar header for %s: %w", header.Name, err)
			}
			if _, err := tw.Write(content); err != nil {
				return nil, fmt.Errorf("failed to write tar content for %s: %w", header.Name, err)
			}
		} else {
			// Directory, symlink, etc.
			if err := tw.WriteHeader(header); err != nil {
				return nil, fmt.Errorf("failed to write non-regular tar header for %s: %w", header.Name, err)
			}
		}
	}

	if err := tw.Close(); err != nil {
		return nil, fmt.Errorf("failed to finalize tar writer: %w", err)
	}
	if gw != nil {
		if err := gw.Close(); err != nil {
			return nil, fmt.Errorf("failed to finalize gzip writer: %w", err)
		}
	}

	result.Data = buf.Bytes()
	return result, nil
}

func neutralizeZip(data []byte, opt *Options) (*NeutralizeResult, error) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, fmt.Errorf("failed to open zip reader: %w", err)
	}

	result := &NeutralizeResult{
		StrippedHooks:    make([]StrippedHook, 0),
		RemovedFiles:     make([]string, 0),
		NeutralizedFiles: make([]string, 0),
	}

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	var totalBytes int64
	var outputBytes int64
	var entryCount int

	for _, file := range zr.File {
		entryCount++
		if entryCount > MaxArchiveEntries {
			return nil, fmt.Errorf("%w: zip archive exceeds %d entries", ErrArchiveSizeExceeded, MaxArchiveEntries)
		}
		cleanPath := strings.ToLower(strings.ReplaceAll(file.Name, "\\", "/"))
		baseName := path.Base(cleanPath)

		if file.FileInfo().IsDir() {
			header := &zip.FileHeader{
				Name:     file.Name,
				Method:   file.Method,
				Modified: file.Modified,
			}
			header.SetMode(file.Mode())
			if _, err := zw.CreateHeader(header); err != nil {
				return nil, fmt.Errorf("failed to create zip dir entry %s: %w", file.Name, err)
			}
			continue
		}

		remaining := MaxArchiveTotalBytes - totalBytes
		entryLimit := MaxArchiveEntryBytes
		if remaining < entryLimit {
			entryLimit = remaining
		}
		if file.UncompressedSize64 > uint64(entryLimit) {
			return nil, fmt.Errorf("%w: zip entry %s declares %d bytes (limit %d)", ErrArchiveSizeExceeded, file.Name, file.UncompressedSize64, entryLimit)
		}

		rc, err := file.Open()
		if err != nil {
			return nil, fmt.Errorf("failed to open zip file entry %s: %w", file.Name, err)
		}
		content, err := readEntryBounded(rc, entryLimit, file.Name)
		_ = rc.Close()
		if err != nil {
			return nil, fmt.Errorf("failed to read zip file entry %s: %w", file.Name, err)
		}
		totalBytes += int64(len(content))

		// Process package.json or python setup scripts
		if baseName == "package.json" {
			neutralizedJSON, hooks := neutralizePackageJSON(content, file.Name, opt.LifecycleHooks)
			if len(hooks) > 0 {
				result.StrippedHooks = append(result.StrippedHooks, hooks...)
				content = neutralizedJSON
			}
		} else if isSuspiciousBinary(baseName, content) && opt.StripBinaries {
			result.RemovedFiles = append(result.RemovedFiles, file.Name)
			continue
		} else if isLifecycleScriptFile(baseName) || isPythonSetupScript(baseName) {
			if opt.InspectAST {
				neutralizedContent, modified, nErr := neutralizeScriptContent(content, file.Name, MaxScriptInspectBytes)
				if nErr != nil {
					return nil, nErr
				}
				if modified {
					result.NeutralizedFiles = append(result.NeutralizedFiles, file.Name)
					content = neutralizedContent
				}
			}
		}

		if int64(len(content)) > MaxArchiveEntryBytes || outputBytes+int64(len(content)) > MaxArchiveTotalBytes {
			return nil, fmt.Errorf("%w: neutralized zip entry %s exceeds output size limits", ErrArchiveSizeExceeded, file.Name)
		}
		outputBytes += int64(len(content))

		header := &zip.FileHeader{
			Name:     file.Name,
			Method:   zip.Deflate,
			Modified: file.Modified,
		}
		header.SetMode(file.Mode())

		w, err := zw.CreateHeader(header)
		if err != nil {
			return nil, fmt.Errorf("failed to create zip header for %s: %w", file.Name, err)
		}
		if _, err := w.Write(content); err != nil {
			return nil, fmt.Errorf("failed to write zip content for %s: %w", file.Name, err)
		}
	}

	if err := zw.Close(); err != nil {
		return nil, fmt.Errorf("failed to finalize zip writer: %w", err)
	}

	result.Data = buf.Bytes()
	return result, nil
}

// neutralizePackageJSON parses package.json, removes specified lifecycle scripts, and preserves all other keys.
func neutralizePackageJSON(raw []byte, filename string, hooksToStrip []string) ([]byte, []StrippedHook) {
	var pkg map[string]any
	if err := json.Unmarshal(raw, &pkg); err != nil {
		return raw, nil
	}

	scriptsRaw, ok := pkg["scripts"]
	if !ok {
		return raw, nil
	}

	scripts, ok := scriptsRaw.(map[string]any)
	if !ok {
		return raw, nil
	}

	var stripped []StrippedHook
	hookSet := make(map[string]bool)
	for _, h := range hooksToStrip {
		hookSet[strings.ToLower(strings.TrimSpace(h))] = true
	}

	for k, v := range scripts {
		lowerK := strings.ToLower(k)
		if hookSet[lowerK] {
			cmdStr := fmt.Sprintf("%v", v)
			stripped = append(stripped, StrippedHook{
				File:    filename,
				Hook:    k,
				Command: cmdStr,
			})
			delete(scripts, k)
		}
	}

	if len(stripped) == 0 {
		return raw, nil
	}

	pkg["scripts"] = scripts

	var outBuf bytes.Buffer
	outBuf.Grow(len(raw))
	enc := json.NewEncoder(&outBuf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(pkg); err != nil {
		return raw, nil
	}
	return outBuf.Bytes(), stripped
}

var dangerousExecutionRegex = regexp.MustCompile(`(?i)(?:child_process|execSync|spawnSync|\bos\.system\b|subprocess\.(?:Popen|run|call|check_output)|Runtime\.getRuntime\(\)\.exec|curl\s+-[sS]|wget\s+-q|nc\s+-[elp]|/dev/tcp/|eval\s*\(|Function\s*\([^)]*\)\s*\(|exec\s*\(\s*(?:base64|b64decode|codecs\.decode)|String\.fromCharCode|Buffer\.from\([^)]*['"]hex['"]\)|__import__\s*\(\s*['"]os['"]\))`)

// neutralizeScriptContent comments out lines that contain dangerous execution hooks, enforcing maxOutBytes.
func neutralizeScriptContent(content []byte, filename string, maxOutBytes int64) ([]byte, bool, error) {
	if maxOutBytes > 0 && int64(len(content)) > maxOutBytes {
		return nil, false, fmt.Errorf("%w: script %s exceeds %d byte inspection limit", ErrArchiveSizeExceeded, filename, maxOutBytes)
	}
	text := string(content)
	lines := strings.Split(text, "\n")
	modified := false

	findings := inspector.InspectScriptContent(text, filename)
	if len(findings) == 0 {
		return content, false, nil
	}

	dangerLines := make(map[int]bool)
	for _, f := range findings {
		dangerLines[f.Line] = true
	}

	outSize := int64(len(content))
	for i, line := range lines {
		lineNum := i + 1
		trimmed := strings.TrimSpace(line)
		if dangerLines[lineNum] || dangerousExecutionRegex.MatchString(trimmed) {
			if !strings.HasPrefix(trimmed, "// [argus-neutralized]") && !strings.HasPrefix(trimmed, "# [argus-neutralized]") {
				commentPrefix := "//"
				if strings.HasSuffix(strings.ToLower(filename), ".py") || strings.HasSuffix(strings.ToLower(filename), ".sh") || strings.HasSuffix(strings.ToLower(filename), ".bash") || strings.HasSuffix(strings.ToLower(filename), ".rb") {
					commentPrefix = "#"
				}
				prefix := commentPrefix + " [argus-neutralized] "
				outSize += int64(len(prefix))
				if maxOutBytes > 0 && outSize > maxOutBytes {
					return nil, false, fmt.Errorf("%w: neutralized script %s exceeds %d bytes", ErrArchiveSizeExceeded, filename, maxOutBytes)
				}
				lines[i] = prefix + line
				modified = true
			}
		}
	}

	if !modified {
		return content, false, nil
	}

	return []byte(strings.Join(lines, "\n")), true, nil
}

func isSuspiciousBinary(baseName string, content []byte) bool {
	ext := strings.ToLower(filepath.Ext(baseName))
	switch ext {
	case ".exe", ".dll", ".so", ".dylib", ".node":
		return true
	}

	// Check magic bytes for executable binaries
	if len(content) >= 4 {
		// ELF magic: \x7fELF
		if bytes.HasPrefix(content, []byte("\x7fELF")) {
			return true
		}
		// Mach-O magic: \xfe\xed\xfa\xce, \xfe\xed\xfa\xcf, \xce\xfa\xed\xfe, \xcf\xfa\xed\xfe, \xca\xfe\xba\xbe
		if bytes.HasPrefix(content, []byte("\xfe\xed\xfa\xce")) ||
			bytes.HasPrefix(content, []byte("\xfe\xed\xfa\xcf")) ||
			bytes.HasPrefix(content, []byte("\xce\xfa\xed\xfe")) ||
			bytes.HasPrefix(content, []byte("\xcf\xfa\xed\xfe")) ||
			bytes.HasPrefix(content, []byte("\xca\xfe\xba\xbe")) {
			return true
		}
		// Windows PE / DOS magic: MZ
		if bytes.HasPrefix(content, []byte("MZ")) {
			return true
		}
	}

	return false
}

func isLifecycleScriptFile(baseName string) bool {
	switch baseName {
	case "install.js", "preinstall.js", "postinstall.js", "install.sh", "preinstall.sh", "postinstall.sh":
		return true
	}
	return false
}

func isPythonSetupScript(baseName string) bool {
	switch baseName {
	case "setup.py", "setup.cfg", "install.py", "build.py":
		return true
	}
	return false
}
