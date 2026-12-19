package scanner

import (
	"path"
	"strings"
)

// IsTestPath reports whether a slash-separated path looks like test code,
// fixtures or examples.
func IsTestPath(p string) bool {
	dir, file := path.Split(strings.ToLower(p))
	for _, part := range strings.Split(dir, "/") {
		switch part {
		case "test", "tests", "testdata", "__tests__", "fixtures", "examples":
			return true
		}
	}
	return strings.HasSuffix(file, "_test.go") || strings.Contains(file, ".spec.") || strings.Contains(file, ".test.")
}
