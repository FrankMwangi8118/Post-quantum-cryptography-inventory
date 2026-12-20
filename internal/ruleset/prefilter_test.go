package ruleset

import (
	"slices"
	"testing"

	"github.com/FrankMwangi8118/pqc-inventory/rules"
)

func TestRequired(t *testing.T) {
	for pattern, want := range map[string][]string{
		`\brsa\.GenerateKey\(`: {"rsa.generatekey("},
		`(?:foo|barbaz)x*`:     {"foo", "barbaz"},
		`(?i)Hello`:            {"hello"},
		`a?b*`:                 nil,
		`(?:foo|\d)`:           nil,
		`\d+`:                  nil,
		`(x{2,3})`:             {"x"},
	} {
		if got := required(pattern); !slices.Equal(got, want) {
			t.Errorf("%s: got %q, want %q", pattern, got, want)
		}
	}
}

func TestEveryBuiltInRuleHasAPrefilter(t *testing.T) {
	rs, err := Load(rules.FS)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rs.Rules {
		if len(r.needs) == 0 {
			t.Errorf("%s runs on every file", r.ID)
		}
	}
}
