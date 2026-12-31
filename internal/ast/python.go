package ast

import (
	"strings"

	"bonjoski/argus/internal/model"
)

// ParsePythonImports parses Python source code or diff chunks and extracts third-party package dependencies.
func ParsePythonImports(filePath, content string) ([]ImportCandidate, error) {
	var candidates []ImportCandidate
	seen := make(map[string]bool)

	lines := strings.Split(content, "\n")
	inTripleQuote := false
	tripleQuoteChar := ""
	inParenImport := false
	var parenModule string
	var parenLine int

	for lineIdx, rawLine := range lines {
		lineNum := lineIdx + 1
		line, skip := stripPythonTripleQuotes(rawLine, &inTripleQuote, &tripleQuoteChar)
		if skip {
			continue
		}
		trimmed := strings.TrimSpace(stripPythonComment(line))
		if trimmed == "" {
			continue
		}
		if inParenImport {
			if strings.Contains(trimmed, ")") {
				inParenImport = false
				parenModule = ""
			}
			continue
		}
		if mod, openParen := parsePythonFromImport(filePath, trimmed, lineNum, seen, &candidates); mod != "" {
			if openParen {
				inParenImport = true
				parenModule = mod
				parenLine = lineNum
			}
			continue
		}
		parsePythonDirectImport(filePath, trimmed, lineNum, seen, &candidates)
	}

	if inParenImport && parenModule != "" {
		addPythonCandidate(filePath, parenModule, "from "+parenModule+" import (...) ", parenLine, seen, &candidates)
	}
	return candidates, nil
}

func stripPythonTripleQuotes(rawLine string, inTripleQuote *bool, tripleQuoteChar *string) (string, bool) {
	line := rawLine
	if *inTripleQuote {
		idx := strings.Index(line, *tripleQuoteChar)
		if idx == -1 {
			return "", true
		}
		*inTripleQuote = false
		line = line[idx+3:]
		*tripleQuoteChar = ""
	}
	for _, tq := range []string{`"""`, `'''`} {
		if count := strings.Count(line, tq); count > 0 && count%2 == 1 {
			*inTripleQuote = true
			*tripleQuoteChar = tq
			line = line[:strings.Index(line, tq)]
			break
		}
	}
	return line, false
}

func parsePythonFromImport(filePath, trimmed string, lineNum int, seen map[string]bool, candidates *[]ImportCandidate) (string, bool) {
	if !strings.HasPrefix(trimmed, "from ") {
		return "", false
	}
	afterFrom := strings.TrimSpace(trimmed[len("from "):])
	importIdx := strings.Index(afterFrom, " import ")
	if importIdx == -1 {
		importIdx = strings.Index(afterFrom, " import(")
	}
	if importIdx == -1 {
		return "", false
	}
	modSpec := strings.TrimSpace(afterFrom[:importIdx])
	if strings.HasPrefix(modSpec, ".") {
		return ".", false
	}
	afterImport := strings.TrimSpace(afterFrom[importIdx+len(" import"):])
	openParen := strings.HasPrefix(afterImport, "(") && !strings.Contains(afterImport, ")")
	addPythonCandidate(filePath, modSpec, trimmed, lineNum, seen, candidates)
	return modSpec, openParen
}

func parsePythonDirectImport(filePath, trimmed string, lineNum int, seen map[string]bool, candidates *[]ImportCandidate) {
	if !strings.HasPrefix(trimmed, "import ") {
		return
	}
	afterImport := strings.TrimSpace(trimmed[len("import "):])
	for _, part := range strings.Split(afterImport, ",") {
		item := strings.TrimSpace(part)
		if asIdx := strings.Index(item, " as "); asIdx != -1 {
			item = strings.TrimSpace(item[:asIdx])
		}
		if item != "" && !strings.HasPrefix(item, ".") {
			addPythonCandidate(filePath, item, trimmed, lineNum, seen, candidates)
		}
	}
}

func addPythonCandidate(filePath, modSpec, rawLine string, lineNum int, seen map[string]bool, out *[]ImportCandidate) {
	pkg := NormalizeImport(model.EcosystemPyPI, modSpec)
	if pkg == "" || seen[pkg] {
		return
	}
	seen[pkg] = true
	*out = append(*out, ImportCandidate{
		Ecosystem:   model.EcosystemPyPI,
		PackageName: pkg,
		RawImport:   modSpec,
		FilePath:    filePath,
		LineNumber:  lineNum,
	})
}

// stripPythonComment removes comment text starting with '#' outside string literals.
func stripPythonComment(line string) string {
	inSingle := false
	inDouble := false
	escaped := false

	for i, r := range line {
		if escaped {
			escaped = false
			continue
		}
		if r == '\\' {
			escaped = true
			continue
		}
		if r == '\'' && !inDouble {
			inSingle = !inSingle
			continue
		}
		if r == '"' && !inSingle {
			inDouble = !inDouble
			continue
		}
		if r == '#' && !inSingle && !inDouble {
			return line[:i]
		}
	}
	return line
}
