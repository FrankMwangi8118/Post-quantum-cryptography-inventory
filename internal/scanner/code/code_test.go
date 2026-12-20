package code

import (
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/FrankMwangi8118/pqc-inventory/internal/model"
	"github.com/FrankMwangi8118/pqc-inventory/internal/ruleset"
	"github.com/FrankMwangi8118/pqc-inventory/rules"
)

const repo = "../../../testdata/repo"

func builtin(t *testing.T) *ruleset.Set {
	t.Helper()
	rs, err := ruleset.Load(rules.FS)
	if err != nil {
		t.Fatal(err)
	}
	return rs
}

// wanted reads the "want:" comments: "file:line rule=found".
func wanted(t *testing.T) []string {
	t.Helper()
	var want []string
	err := filepath.WalkDir(repo, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || d.Name() == "README.md" {
			return err
		}
		data, err := os.ReadFile(p) // #nosec G122 -- our own fixtures
		if err != nil {
			return err
		}
		n := 0
		for line := range strings.Lines(string(data)) {
			n++
			if _, list, ok := strings.Cut(line, "want: "); ok {
				for w := range strings.SplitSeq(strings.TrimSpace(list), "; ") {
					want = append(want, filepath.Base(p)+":"+strconv.Itoa(n)+" "+w)
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(want)
	return want
}

// The sample project must give exactly the findings its comments ask for, and
// every built-in rule must have an example in it.
func TestSampleProject(t *testing.T) {
	rs := builtin(t)
	found, err := Scanner{Rules: rs}.Scan(t.Context(), model.Target{Value: repo})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	used := map[string]bool{}
	for _, f := range found {
		what := f.Algorithm.String()
		if f.Protocol != nil {
			what = f.Protocol.Name + " " + f.Protocol.Version
		}
		got = append(got, filepath.Base(f.Location.Asset)+":"+strconv.Itoa(f.Location.Line)+" "+f.Rule+"="+what)
		used[f.Rule] = true
		if !f.TestContext || f.Detail == "" {
			t.Errorf("incomplete finding %+v", f)
		}
	}
	slices.Sort(got)

	want := wanted(t)
	for _, g := range got {
		if !slices.Contains(want, g) {
			t.Errorf("unexpected: %s", g)
		}
	}
	for _, w := range want {
		// Two rules saying the same thing about a line give one finding.
		if !slices.Contains(got, w) && !sameFinding(got, w) {
			t.Errorf("missing: %s", w)
		}
		_, rule, _ := strings.Cut(w, " ")
		rule, _, _ = strings.Cut(rule, "=")
		used[rule] = true
	}
	for _, r := range rs.Rules {
		if !used[r.ID] {
			t.Errorf("rule %s has no example in %s", r.ID, repo)
		}
	}
}

func sameFinding(got []string, want string) bool {
	place, rest, _ := strings.Cut(want, " ")
	_, what, _ := strings.Cut(rest, "=")
	return slices.ContainsFunc(got, func(g string) bool {
		return strings.HasPrefix(g, place+" ") && strings.HasSuffix(g, "="+what)
	})
}

func TestInComment(t *testing.T) {
	marks := []string{"//", "#", "/*", "* "}
	for line, want := range map[string]bool{
		"X": false, "  // X": true, "a() // X": true, "/* X */": true, " * X": true,
		`"https://a/" + X`: false, "*p = X": false, "a#X": false, "a #X": true,
	} {
		data := []byte("before // x\n" + line + "\nafter")
		if got := inComment(data, strings.Index(string(data), "X"), marks); got != want {
			t.Errorf("%q: got %v, want %v", line, got, want)
		}
	}
}

func TestLinesFrom(t *testing.T) {
	data := []byte("a\nbX\nc\nd\n")
	if got := string(linesFrom(data, 3, 1)); got != "X\nc\n" {
		t.Errorf("got %q", got)
	}
	if got := string(linesFrom(data, 3, 9)); got != "X\nc\nd\n" {
		t.Errorf("got %q", got)
	}
}
