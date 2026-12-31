package sanitizer

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"
)

func neutralizeTarGz(data []byte, opt *Options) (*NeutralizeResult, error) {
	gzr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		// Try uncompressed tar fallback
		return neutralizeTarReader(bytes.NewReader(data), opt, false)
	}
	defer func() { _ = gzr.Close() }()

	return neutralizeTarReader(gzr, opt, true)
}

func neutralizeEntryContent(entryName string, content []byte, opt *Options, result *NeutralizeResult) ([]byte, bool, error) {
	cleanPath := strings.ToLower(strings.ReplaceAll(entryName, "\\", "/"))
	baseName := path.Base(cleanPath)

	if baseName == "package.json" {
		neutralizedJSON, hooks := neutralizePackageJSON(content, entryName, opt.LifecycleHooks)
		if len(hooks) > 0 {
			result.StrippedHooks = append(result.StrippedHooks, hooks...)
			return neutralizedJSON, false, nil
		}
		return content, false, nil
	}
	if isSuspiciousBinary(baseName, content) && opt.StripBinaries {
		result.RemovedFiles = append(result.RemovedFiles, entryName)
		return nil, true, nil
	}
	if (isLifecycleScriptFile(baseName) || isPythonSetupScript(baseName)) && opt.InspectAST {
		neutralizedContent, modified, err := neutralizeScriptContent(content, entryName, MaxScriptInspectBytes)
		if err != nil {
			return nil, false, err
		}
		if modified {
			result.NeutralizedFiles = append(result.NeutralizedFiles, entryName)
			return neutralizedContent, false, nil
		}
	}
	return content, false, nil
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
	var totalBytes, physicalPayloadBytes, outputBytes int64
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
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("error reading tar archive: %w", err)
		}
		entryCount++
		if entryCount > MaxArchiveEntries {
			return nil, fmt.Errorf("%w: tar archive exceeds %d entries", ErrArchiveSizeExceeded, MaxArchiveEntries)
		}

		if header.Typeflag != tar.TypeReg && header.Typeflag != tar.TypeRegA { //nolint:staticcheck // SA1019: preserve legacy tar TypeRegA regular-file support
			if wErr := tw.WriteHeader(header); wErr != nil {
				return nil, fmt.Errorf("failed to write non-regular tar header for %s: %w", header.Name, wErr)
			}
			continue
		}

		entryLimit := min(MaxArchiveEntryBytes, MaxArchiveTotalBytes-totalBytes)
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

		neutralized, remove, err := neutralizeEntryContent(header.Name, content, opt, result)
		if err != nil {
			return nil, err
		}
		if remove {
			continue
		}
		header.Size = int64(len(neutralized))
		if int64(len(neutralized)) > MaxArchiveEntryBytes || outputBytes+int64(len(neutralized)) > MaxArchiveTotalBytes {
			return nil, fmt.Errorf("%w: neutralized tar entry %s exceeds output size limits", ErrArchiveSizeExceeded, header.Name)
		}
		outputBytes += int64(len(neutralized))

		if err := tw.WriteHeader(header); err != nil {
			return nil, fmt.Errorf("failed to write tar header for %s: %w", header.Name, err)
		}
		if _, err := tw.Write(neutralized); err != nil {
			return nil, fmt.Errorf("failed to write tar content for %s: %w", header.Name, err)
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
	var totalBytes, outputBytes int64
	var entryCount int

	for _, file := range zr.File {
		entryCount++
		if entryCount > MaxArchiveEntries {
			return nil, fmt.Errorf("%w: zip archive exceeds %d entries", ErrArchiveSizeExceeded, MaxArchiveEntries)
		}
		if file.FileInfo().IsDir() {
			header := &zip.FileHeader{Name: file.Name, Method: file.Method, Modified: file.Modified}
			header.SetMode(file.Mode())
			if _, err := zw.CreateHeader(header); err != nil {
				return nil, fmt.Errorf("failed to create zip dir entry %s: %w", file.Name, err)
			}
			continue
		}

		entryLimit := min(MaxArchiveEntryBytes, MaxArchiveTotalBytes-totalBytes)
		if file.UncompressedSize64 > uint64(entryLimit) {
			return nil, fmt.Errorf("%w: zip entry %s declares %d bytes (limit %d)", ErrArchiveSizeExceeded, file.Name, file.UncompressedSize64, entryLimit)
		}
		content, err := readZipEntryBounded(file, entryLimit)
		if err != nil {
			return nil, err
		}
		totalBytes += int64(len(content))

		neutralized, remove, err := neutralizeEntryContent(file.Name, content, opt, result)
		if err != nil {
			return nil, err
		}
		if remove {
			continue
		}
		if int64(len(neutralized)) > MaxArchiveEntryBytes || outputBytes+int64(len(neutralized)) > MaxArchiveTotalBytes {
			return nil, fmt.Errorf("%w: neutralized zip entry %s exceeds output size limits", ErrArchiveSizeExceeded, file.Name)
		}
		outputBytes += int64(len(neutralized))

		header := &zip.FileHeader{Name: file.Name, Method: zip.Deflate, Modified: file.Modified}
		header.SetMode(file.Mode())
		w, err := zw.CreateHeader(header)
		if err != nil {
			return nil, fmt.Errorf("failed to create zip header for %s: %w", file.Name, err)
		}
		if _, err := w.Write(neutralized); err != nil {
			return nil, fmt.Errorf("failed to write zip content for %s: %w", file.Name, err)
		}
	}

	if err := zw.Close(); err != nil {
		return nil, fmt.Errorf("failed to finalize zip writer: %w", err)
	}

	result.Data = buf.Bytes()
	return result, nil
}

func readZipEntryBounded(file *zip.File, limit int64) ([]byte, error) {
	rc, err := file.Open()
	if err != nil {
		return nil, fmt.Errorf("failed to open zip file entry %s: %w", file.Name, err)
	}
	content, err := readEntryBounded(rc, limit, file.Name)
	_ = rc.Close()
	if err != nil {
		return nil, fmt.Errorf("failed to read zip file entry %s: %w", file.Name, err)
	}
	return content, nil
}

// neutralizePackageJSON parses package.json, removes specified lifecycle scripts, and preserves all other keys.
