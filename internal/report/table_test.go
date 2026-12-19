package report

import (
	"strings"
	"testing"

	"github.com/FrankMwangi8118/pqc-inventory/internal/model"
)

func TestTable(t *testing.T) {
	fs := []model.Finding{
		{Risk: model.RiskInfo, Detail: "hidden", Algorithm: model.Algorithm{Name: "AES"}},
		{Risk: model.RiskMedium, Score: 56, Detail: "public key", Algorithm: model.Algorithm{Name: "RSA", ParameterSet: "2048"}, Location: model.Location{Asset: "a.pem", Line: 3}},
		{Risk: model.RiskCritical, Score: 100, Detail: "evil\x1b[2J\nname", Recommendation: "replace it", Location: model.Location{Asset: "b"}},
		{Risk: model.RiskCritical, Score: 100, Recommendation: "replace it", Location: model.Location{Asset: "c"}},
		{Risk: model.RiskLow, PublicRoots: 80, Detail: "trusted root certificates"},
	}
	var b strings.Builder
	if err := Table(&b, fs); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{"RSA-2048", "a.pem:3", "evil?[2J?name", "(2) replace it", "80 trusted root certificates"} {
		if !strings.Contains(out, want) {
			t.Errorf("table lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "hidden") || strings.Contains(out, "\x1b") {
		t.Errorf("table shows something it shouldn't:\n%q", out)
	}
	if strings.Index(out, "critical") > strings.Index(out, "medium") {
		t.Error("worst finding isn't first")
	}
	if fs[0].Detail != "hidden" {
		t.Error("the caller's slice was changed")
	}
}

func TestTableLimitsRows(t *testing.T) {
	fs := make([]model.Finding, maxRows+7)
	for i := range fs {
		fs[i].Risk = model.RiskLow
	}
	var b strings.Builder
	if err := Table(&b, fs); err != nil || !strings.Contains(b.String(), "... and 7 more") {
		t.Errorf("got %v\n%s", err, b.String())
	}
}

func TestEmptyTable(t *testing.T) {
	var b strings.Builder
	if err := Table(&b, nil); err != nil || b.Len() != 0 {
		t.Errorf("got %q, %v", b.String(), err)
	}
}
