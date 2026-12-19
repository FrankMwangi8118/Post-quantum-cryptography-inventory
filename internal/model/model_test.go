package model

import (
	"encoding/json"
	"slices"
	"testing"
)

func TestRiskOrderAndText(t *testing.T) {
	levels := []Risk{RiskUnscored, RiskInfo, RiskLow, RiskMedium, RiskHigh, RiskCritical}
	if !slices.IsSorted(levels) {
		t.Fatal("risk levels are not in increasing order")
	}
	for _, want := range levels {
		b, err := json.Marshal(want)
		if err != nil {
			t.Fatal(err)
		}
		var got Risk
		if err := json.Unmarshal(b, &got); err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Errorf("round trip of %v gave %v", want, got)
		}
	}
	if _, err := Risk(99).MarshalText(); err == nil {
		t.Error("marshalling an invalid risk should fail")
	}
}

func TestParseThreshold(t *testing.T) {
	tests := []struct {
		in      string
		want    Risk
		wantErr bool
	}{
		{"critical", RiskCritical, false},
		{"HIGH", RiskHigh, false},
		{"medium", RiskMedium, false},
		{"low", RiskLow, false},
		{"info", RiskUnscored, true},
		{"unscored", RiskUnscored, true},
		{"", RiskUnscored, true},
		{"severe", RiskUnscored, true},
	}
	for _, tt := range tests {
		got, err := ParseThreshold(tt.in)
		if got != tt.want || (err != nil) != tt.wantErr {
			t.Errorf("ParseThreshold(%q) = %v, %v", tt.in, got, err)
		}
	}
}

func TestAlgorithmString(t *testing.T) {
	for want, a := range map[string]Algorithm{
		"RSA-2048":                 {Name: "RSA", ParameterSet: "2048"},
		"ECDSA P-256 with SHA-256": {Name: "ECDSA", Curve: "P-256", Digest: "SHA-256"},
		"HMAC-SHA-1":               {Name: "HMAC", ParameterSet: "SHA-1", Digest: "SHA-1"},
	} {
		if got := a.String(); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

func TestStableID(t *testing.T) {
	base := Finding{
		Source:    SourceFiles,
		Algorithm: Algorithm{Name: "RSA", ParameterSet: "2048"},
		Location:  Location{Asset: "a.pem"},
	}

	scored := base
	scored.Quantum, scored.Risk, scored.Score, scored.Owner = QuantumVulnerable, RiskHigh, 100, "team"
	if scored.StableID() != base.StableID() {
		t.Error("scoring changed the ID")
	}

	moved := base
	moved.Location.Line = 4
	if moved.StableID() == base.StableID() {
		t.Error("a different location kept the same ID")
	}

	// Text moving across a field boundary must not collide.
	a, b := base, base
	a.Algorithm.Name, a.Algorithm.Curve = "AB", "C"
	b.Algorithm.Name, b.Algorithm.Curve = "A", "BC"
	if a.StableID() == b.StableID() {
		t.Error("IDs collide across field boundaries")
	}
}

func TestSortFindings(t *testing.T) {
	fs := []Finding{
		{ID: "4", Location: Location{Asset: "b"}},
		{ID: "3", Location: Location{Asset: "a", Line: 10}},
		{ID: "2", Location: Location{Asset: "a", Line: 2}},
		{ID: "1", Location: Location{Asset: "a", Line: 2}},
	}
	SortFindings(fs)
	for i, want := range []string{"1", "2", "3", "4"} {
		if fs[i].ID != want {
			t.Errorf("position %d: got %s, want %s", i, fs[i].ID, want)
		}
	}
}
