package scanner

import "testing"

func TestIsTestPath(t *testing.T) {
	for p, want := range map[string]bool{
		"pkg/a_test.go": true, "src/a.spec.ts": true, "src/a.test.js": true,
		"tests/key.pem": true, "a/testdata/b/key.pem": true, "Examples/x.go": true,
		"main.go": false, "latest/key.pem": false, "a/test": false, "contest/a.go": false,
	} {
		if got := IsTestPath(p); got != want {
			t.Errorf("IsTestPath(%q) = %v, want %v", p, got, want)
		}
	}
}
