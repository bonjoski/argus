package shim

import "strings"

func parseNPXEphemeralArgs(args []string) []string {
	var pkgFlags []string
	var firstPositional string
	skipNext := false
	valueFlags := map[string]bool{
		"--registry":   true,
		"--cache":      true,
		"--userconfig": true,
		"--prefix":     true,
		"-c":           true,
		"--call":       true,
		"--shell":      true,
	}

	for i := 0; i < len(args); i++ {
		a := args[i]
		if skipNext {
			skipNext = false
			continue
		}
		if a == "--" {
			if len(pkgFlags) == 0 && firstPositional == "" && i+1 < len(args) {
				cand := strings.TrimSpace(args[i+1])
				if cand != "" && !strings.HasPrefix(cand, "-") {
					firstPositional = cand
				}
			}
			break
		}
		if a == "-h" || a == "--help" || a == "-v" || a == "--version" {
			if len(pkgFlags) == 0 && firstPositional == "" {
				return nil
			}
			continue
		}
		if a == "-p" || a == "--package" {
			if i+1 < len(args) {
				pkgFlags = append(pkgFlags, strings.TrimSpace(args[i+1]))
				skipNext = true
			}
			continue
		}
		if strings.HasPrefix(a, "--package=") {
			pkgFlags = append(pkgFlags, strings.TrimSpace(strings.TrimPrefix(a, "--package=")))
			continue
		}
		if strings.HasPrefix(a, "-p=") {
			pkgFlags = append(pkgFlags, strings.TrimSpace(strings.TrimPrefix(a, "-p=")))
			continue
		}
		if strings.HasPrefix(a, "-") {
			if valueFlags[strings.ToLower(a)] {
				skipNext = true
			}
			continue
		}
		if firstPositional == "" {
			firstPositional = strings.TrimSpace(a)
			// Positional args after the package name are arguments to the executed package itself.
			if len(pkgFlags) == 0 {
				break
			}
		}
	}

	if len(pkgFlags) > 0 {
		return pkgFlags
	}
	if firstPositional != "" {
		return []string{firstPositional}
	}
	return nil
}

func parseUVXArgs(args []string) []string {
	var fromPkg string
	var withPkgs []string
	var firstPositional string
	skipNext := false
	valueFlags := map[string]bool{
		"--python":          true,
		"-p":                true,
		"--index":           true,
		"--index-url":       true,
		"-i":                true,
		"--default-index":   true,
		"--extra-index-url": true,
		"--find-links":      true,
		"-f":                true,
	}

	for i := 0; i < len(args); i++ {
		a := args[i]
		if skipNext {
			skipNext = false
			continue
		}
		if a == "--" {
			if fromPkg == "" && firstPositional == "" && i+1 < len(args) {
				firstPositional = strings.TrimSpace(args[i+1])
			}
			break
		}
		if a == "-h" || a == "--help" || a == "-V" || a == "--version" {
			if fromPkg == "" && firstPositional == "" && len(withPkgs) == 0 {
				return nil
			}
			continue
		}
		if a == "--from" && i+1 < len(args) {
			fromPkg = strings.TrimSpace(args[i+1])
			skipNext = true
			continue
		}
		if strings.HasPrefix(a, "--from=") {
			fromPkg = strings.TrimSpace(strings.TrimPrefix(a, "--from="))
			continue
		}
		if (a == "--with" || a == "-w") && i+1 < len(args) {
			withPkgs = append(withPkgs, strings.Split(args[i+1], ",")...)
			skipNext = true
			continue
		}
		if strings.HasPrefix(a, "--with=") {
			withPkgs = append(withPkgs, strings.Split(strings.TrimPrefix(a, "--with="), ",")...)
			continue
		}
		if strings.HasPrefix(a, "-") {
			if valueFlags[strings.ToLower(a)] {
				skipNext = true
			}
			continue
		}
		if firstPositional == "" {
			firstPositional = strings.TrimSpace(a)
			break
		}
	}

	var out []string
	if fromPkg != "" {
		out = append(out, fromPkg)
	} else if firstPositional != "" {
		out = append(out, firstPositional)
	}
	for _, w := range withPkgs {
		if trimmed := strings.TrimSpace(w); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func parseUVRunWithOnly(args []string) []string {
	var withPkgs []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			break
		}
		if (a == "--with" || a == "-w") && i+1 < len(args) {
			for _, w := range strings.Split(args[i+1], ",") {
				if trimmed := strings.TrimSpace(w); trimmed != "" {
					withPkgs = append(withPkgs, trimmed)
				}
			}
			i++
			continue
		}
		if strings.HasPrefix(a, "--with=") {
			for _, w := range strings.Split(strings.TrimPrefix(a, "--with="), ",") {
				if trimmed := strings.TrimSpace(w); trimmed != "" {
					withPkgs = append(withPkgs, trimmed)
				}
			}
		}
	}
	return withPkgs
}

func parsePipxArgs(args []string) []string {
	var specPkg string
	var firstPositional string
	skipNext := false
	valueFlags := map[string]bool{
		"--python":     true,
		"--index-url":  true,
		"-i":           true,
		"--pip-args":   true,
		"--suffix":     true,
		"--executable": true,
	}

	for i := 0; i < len(args); i++ {
		a := args[i]
		if skipNext {
			skipNext = false
			continue
		}
		if a == "--" {
			break
		}
		if a == "-h" || a == "--help" || a == "--version" {
			return nil
		}
		if a == "--spec" && i+1 < len(args) {
			specPkg = strings.TrimSpace(args[i+1])
			skipNext = true
			continue
		}
		if strings.HasPrefix(a, "--spec=") {
			specPkg = strings.TrimSpace(strings.TrimPrefix(a, "--spec="))
			continue
		}
		if strings.HasPrefix(a, "-") {
			if valueFlags[strings.ToLower(a)] {
				skipNext = true
			}
			continue
		}
		if firstPositional == "" {
			firstPositional = strings.TrimSpace(a)
			break
		}
	}
	if specPkg != "" {
		return []string{specPkg}
	}
	if firstPositional != "" {
		return []string{firstPositional}
	}
	return nil
}

func parseGoRunOrInstallArgs(args []string) []string {
	skipNext := false
	valueFlags := map[string]bool{
		"-c":         true,
		"-mod":       true,
		"-modfile":   true,
		"-tags":      true,
		"-ldflags":   true,
		"-gcflags":   true,
		"-asmflags":  true,
		"-buildmode": true,
		"-exec":      true,
		"-overlay":   true,
		"-p":         true,
		"-pkgdir":    true,
	}

	for _, a := range args {
		if skipNext {
			skipNext = false
			continue
		}
		if a == "--" {
			break
		}
		if strings.HasPrefix(a, "-") {
			if !strings.Contains(a, "=") && valueFlags[strings.ToLower(a)] {
				skipNext = true
			}
			continue
		}
		cand := strings.TrimSpace(a)
		if cand == "" {
			continue
		}
		// Local source files / relative package patterns are not external module fetches
		if cand == "." || cand == "..." || strings.HasPrefix(cand, "./") || strings.HasPrefix(cand, "../") ||
			strings.HasPrefix(cand, "/") || strings.HasSuffix(cand, ".go") {
			return nil
		}
		firstSeg := cand
		if slashIdx := strings.IndexByte(cand, '/'); slashIdx != -1 {
			firstSeg = cand[:slashIdx]
		}
		if strings.Contains(cand, "@") || strings.Contains(firstSeg, ".") {
			return []string{cand}
		}
		return nil
	}
	return nil
}

func parseCargoInstallArgs(args []string) []string {
	var targets []string
	skipNext := false
	valueFlags := map[string]bool{
		"-f":         true,
		"--features": true,
		"--version":  true,
		"--branch":   true,
		"--tag":      true,
		"--rev":      true,
		"--target":   true,
		"--root":     true,
		"--bin":      true,
		"--example":  true,
		"--index":    true,
		"--registry": true,
	}

	for i := 0; i < len(args); i++ {
		a := args[i]
		if skipNext {
			skipNext = false
			continue
		}
		// Capture --git and --path targets so ParseAndValidatePackageSpec rejects unverified VCS/local sources!
		if (a == "--git" || a == "--path") && i+1 < len(args) {
			val := strings.TrimSpace(args[i+1])
			if a == "--git" && !strings.Contains(val, "://") {
				val = "git+" + val
			} else if a == "--path" && !strings.HasPrefix(val, "/") && !strings.HasPrefix(val, "./") && !strings.HasPrefix(val, "../") {
				val = "./" + val
			}
			targets = append(targets, val)
			skipNext = true
			continue
		}
		if strings.HasPrefix(a, "--git=") {
			targets = append(targets, strings.TrimSpace(strings.TrimPrefix(a, "--git=")))
			continue
		}
		if strings.HasPrefix(a, "--path=") {
			val := strings.TrimSpace(strings.TrimPrefix(a, "--path="))
			if !strings.HasPrefix(val, "/") && !strings.HasPrefix(val, "./") && !strings.HasPrefix(val, "../") {
				val = "./" + val
			}
			targets = append(targets, val)
			continue
		}
		if strings.HasPrefix(a, "-") {
			if !strings.Contains(a, "=") && valueFlags[strings.ToLower(a)] {
				skipNext = true
			}
			continue
		}
		if clean := strings.TrimSpace(a); clean != "" {
			targets = append(targets, clean)
		}
	}
	return targets
}

func parseInstallArgs(args []string) []string {
	var targets []string
	skipNext := false

	flagsWithValues := map[string]bool{
		"-r":                true,
		"--requirement":     true,
		"-c":                true,
		"--constraint":      true,
		"-f":                true,
		"--find-links":      true,
		"-F":                true,
		"--features":        true,
		"--version":         true,
		"--git":             true,
		"--branch":          true,
		"--tag":             true,
		"--rev":             true,
		"--path":            true,
		"--target":          true,
		"-t":                true,
		"--prefix":          true,
		"-i":                true,
		"--index":           true,
		"--index-url":       true,
		"--default-index":   true,
		"--extra-index-url": true,
		"--trusted-host":    true,
		"--registry":        true,
		"-s":                true,
		"-source":           true,
		"--source":          true,
		"--exact":           true,
		"--from":            true,
	}

	for _, a := range args {
		if skipNext {
			skipNext = false
			continue
		}

		if strings.HasPrefix(a, "-") {
			if !strings.Contains(a, "=") && flagsWithValues[strings.ToLower(a)] {
				skipNext = true
			}
			continue
		}

		clean := strings.TrimSpace(a)
		if clean != "" {
			targets = append(targets, clean)
		}
	}

	return targets
}

// FindRealBinary searches $PATH for the underlying real binary, skipping shimDir.
