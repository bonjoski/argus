package lockfile

import (
	"bufio"
	"fmt"
	"io"
	"strings"

	"bonjoski/argus/internal/model"
)

// GoSumParser parses go.sum cryptographic record entries.
type GoSumParser struct{}

// Parse reads go.sum and extracts unique modules and version tags.
func (p *GoSumParser) Parse(r io.Reader) ([]LockedDependency, error) {
	scanner := bufio.NewScanner(io.LimitReader(r, 20*1024*1024))

	depsMap := make(map[string]*LockedDependency)
	var order []string

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "//") {
			continue
		}

		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}

		module := fields[0]
		verTag := fields[1]
		hash := fields[2]
		if !strings.HasPrefix(hash, "h1:") {
			return nil, fmt.Errorf("invalid go.sum hash algorithm for %s %s: expected h1: prefix", module, verTag)
		}

		isGoMod := strings.HasSuffix(verTag, "/go.mod")
		cleanVer := strings.TrimSuffix(verTag, "/go.mod")

		key := module + "@" + cleanVer
		existing, ok := depsMap[key]
		if !ok {
			dep := &LockedDependency{
				Name:         module,
				Version:      cleanVer,
				Ecosystem:    model.EcosystemGo,
				GoModOnly:    isGoMod,
				IsTransitive: true,
			}
			if isGoMod {
				dep.GoModHash = hash
			} else {
				dep.IntegrityHash = hash
			}
			depsMap[key] = dep
			order = append(order, key)
			continue
		}

		if isGoMod {
			if existing.GoModHash != "" && existing.GoModHash != hash {
				return nil, fmt.Errorf("conflicting go.sum /go.mod hash for %s@%s", module, cleanVer)
			}
			existing.GoModHash = hash
		} else {
			if existing.IntegrityHash != "" && existing.IntegrityHash != hash {
				return nil, fmt.Errorf("conflicting go.sum hash for %s@%s", module, cleanVer)
			}
			existing.IntegrityHash = hash
			existing.GoModOnly = false
		}
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("error reading go.sum: %w", err)
	}

	deps := make([]LockedDependency, 0, len(order))
	for _, key := range order {
		deps = append(deps, *depsMap[key])
	}

	return deps, nil
}
