package registry

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"

	"bonjoski/argus/internal/model"
)

const (
	defaultRegistryMaxBytes int64 = 10 * 1024 * 1024
	npmRegistryMaxBytes     int64 = 64 * 1024 * 1024
)

// ErrResponseTooLarge is returned when a registry HTTP response exceeds the configured byte cap.
var ErrResponseTooLarge = errors.New("registry response body exceeds size limit")

// readBoundedResponse reads up to maxBytes from r, failing with ErrResponseTooLarge if truncated.
func readBoundedResponse(r io.Reader, maxBytes int64) ([]byte, error) {
	if maxBytes <= 0 {
		return nil, fmt.Errorf("%w: invalid limit %d", ErrResponseTooLarge, maxBytes)
	}
	if maxBytes == math.MaxInt64 {
		maxBytes = math.MaxInt64 - 1
	}
	body, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > maxBytes {
		return nil, fmt.Errorf("%w (limit %d bytes)", ErrResponseTooLarge, maxBytes)
	}
	return body, nil
}

// Adapter standardizes querying authoritative package registries.
type Adapter interface {
	Ecosystem() model.Ecosystem
	FetchProvenance(ctx context.Context, pkgName, version string) (*model.PackageProvenance, string, error)
}

// DefaultAdapters initializes and returns all supported ecosystem registry adapters.
func DefaultAdapters() []Adapter {
	return []Adapter{
		NewNPMAdapter(nil),
		NewPyPIAdapter(nil),
		NewCratesAdapter(nil),
		NewGoModAdapter(nil),
		NewRubyGemsAdapter(nil),
		NewMavenAdapter(nil),
		NewPackagistAdapter(nil),
		NewNuGetAdapter(nil),
		NewPubAdapter(nil),
		NewHexAdapter(nil),
		NewSwiftAdapter(nil),
	}
}
