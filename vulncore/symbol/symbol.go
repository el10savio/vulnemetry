package symbol

// THE contract. Both halves must name the same function with the same string, and
// a mismatch yields an empty table with no error.
//
// The OSV side is already canonical, so all the work is inverting the compiler's
// mangling
//
// Splitting a name scans outside brackets, because a monomorphized type argument
// can contain both slashes and dots; package-path dots arrive percent-escaped, so
// splitting first and unescaping after is exact.

import "strings"

func FromOSV(pkgPath, symbol string) string {
	return pkgPath + "." + symbol
}

func Canonical(pkgPath, pprofSymbol string) (string, bool) {
	if pkgPath == "" || isSyntheticName(pkgPath) {
		return "", false
	}
	sym, ok := Normalize(pprofSymbol)
	if !ok {
		return "", false
	}
	return pkgPath + "." + sym, true
}

func Normalize(sym string) (string, bool) {
	sym = stripBrackets(sym)

	parts := strings.Split(sym, ".")

	for len(parts) > 0 {
		last := parts[len(parts)-1]
		if isSyntheticSuffix(last) {
			parts = parts[:len(parts)-1]
			continue
		}
		break
	}
	if len(parts) == 0 {
		return "", false
	}

	parts[len(parts)-1] = strings.TrimSuffix(parts[len(parts)-1], "-fm")

	parts[len(parts)-1] = trimRangeSuffix(parts[len(parts)-1])

	parts[0] = unwrapReceiver(parts[0])

	for _, p := range parts {
		if p == "" || isSyntheticName(p) {
			return "", false
		}
	}
	return strings.Join(parts, "."), true
}

func stripBrackets(s string) string {
	if !strings.ContainsRune(s, '[') {
		return s
	}
	var b strings.Builder
	depth := 0
	for _, r := range s {
		switch r {
		case '[':
			depth++
		case ']':
			if depth > 0 {
				depth--
			}
		default:
			if depth == 0 {
				b.WriteRune(r)
			}
		}
	}
	return b.String()
}

func unwrapReceiver(s string) string {
	if !strings.HasPrefix(s, "(") || !strings.HasSuffix(s, ")") {
		return s
	}
	return strings.TrimPrefix(s[1:len(s)-1], "*")
}

func trimRangeSuffix(s string) string {
	i := strings.LastIndex(s, "-range")
	if i < 0 || !allDigits(s[i+len("-range"):]) {
		return s
	}
	return s[:i]
}

func isSyntheticSuffix(s string) bool {
	switch {
	case allDigits(s):
		return s != ""
	case strings.HasPrefix(s, "func") && allDigits(s[len("func"):]):
		return true
	case strings.HasPrefix(s, "deferwrap") && allDigits(s[len("deferwrap"):]):
		return true
	case strings.HasPrefix(s, "gowrap") && allDigits(s[len("gowrap"):]):
		return true
	}
	return false
}

func isSyntheticName(s string) bool {
	switch s {
	case "glob", "init", "type:", "gcWriteBarrier":
		return true
	}
	return strings.HasPrefix(s, "type:")
}

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func Split(name string, longestModulePrefix func(string) (string, bool)) (pkgPath, symbol string, ok bool) {
	if mod, found := longestModulePrefix(name); found {
		rest := name[len(mod):]
		switch {
		case strings.HasPrefix(rest, "."):
			return mod, rest[1:], len(rest) > 1
		case strings.HasPrefix(rest, "/"):
			slash := strings.LastIndex(rest, "/")
			dot := strings.Index(rest[slash:], ".")
			if dot < 0 {
				return "", "", false
			}
			cut := slash + dot
			return mod + unescapePath(rest[:cut]), rest[cut+1:], cut+1 < len(rest)
		}
	}

	slash := lastSlashOutsideBrackets(name)
	dot := firstDotOutsideBrackets(name, slash+1)
	if dot < 0 {
		return "", "", false
	}
	return unescapePath(name[:dot]), name[dot+1:], dot+1 < len(name)
}

func lastSlashOutsideBrackets(s string) int {
	depth, last := 0, -1
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '[':
			depth++
		case ']':
			if depth > 0 {
				depth--
			}
		case '/':
			if depth == 0 {
				last = i
			}
		}
	}
	return last
}

func firstDotOutsideBrackets(s string, from int) int {
	if from < 0 {
		from = 0
	}
	depth := 0
	for i := from; i < len(s); i++ {
		switch s[i] {
		case '[':
			depth++
		case ']':
			if depth > 0 {
				depth--
			}
		case '.':
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func unescapePath(s string) string {
	if !strings.ContainsRune(s, '%') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			hi, ok1 := unhex(s[i+1])
			lo, ok2 := unhex(s[i+2])
			if ok1 && ok2 {
				b.WriteByte(hi<<4 | lo)
				i += 2
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func unhex(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}
