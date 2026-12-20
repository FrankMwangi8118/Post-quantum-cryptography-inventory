package scanner

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestWalkSkipsBuildOutput(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{
		"maven/pom.xml", "maven/src/A.java", "maven/target/A.java",
		"gradle/build.gradle.kts", "gradle/build/B.java",
		"plain/target/C.java", "plain/build/D.java", // no build file: somebody's own folder
		"plain/vendor/E.java",
	} {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	walk := func(target string) (got []string) {
		if err := Walk(t.Context(), target, 100, func(f File) error {
			got = append(got, filepath.Base(f.Path))
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		return got
	}
	if got, want := walk(root), []string{"build.gradle.kts", "pom.xml", "A.java", "D.java", "C.java"}; !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	if got := walk(filepath.Join(root, "maven", "target")); !slices.Equal(got, []string{"A.java"}) {
		t.Errorf("a build folder named as the target gave %v", got)
	}
}
