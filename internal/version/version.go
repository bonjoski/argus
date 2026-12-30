package version

import (
	"fmt"

	kitbuildinfo "github.com/bonjoski/kit/buildinfo"
)

var (
	// Version is the single source of truth for the Argus release version.
	Version = "v0.13.1"

	// GitCommit is injected at build time via -ldflags.
	GitCommit = "none"

	// BuildDate is injected at build time via -ldflags.
	BuildDate = "unknown"
)

// Resolve returns single-source build metadata via github.com/bonjoski/kit/buildinfo.
func Resolve() kitbuildinfo.Info {
	c := GitCommit
	if c == "unknown" || c == "none" {
		c = ""
	}
	d := BuildDate
	if d == "unknown" {
		d = ""
	}
	return kitbuildinfo.Resolve("argus", Version, c, d)
}

// Formatted returns the human-readable version string including commit and build timestamp.
func Formatted() string {
	info := Resolve()
	return fmt.Sprintf("%s (commit: %s, built: %s)", info.Version, info.Commit, info.Date)
}
