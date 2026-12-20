package report

import (
	"cmp"
	"crypto/sha256"
	_ "embed" // for the template
	"encoding/base64"
	"html/template"
	"io"
	"maps"
	"slices"

	"github.com/FrankMwangi8118/pqc-inventory/internal/model"
)

var (
	//go:embed report.html.tmpl
	pageSource string
	//go:embed report.css
	pageStyle string
	//go:embed report.js
	pageScript string

	page = template.Must(template.New("report").Parse(pageSource))
)

type pageData struct {
	Scan
	Style      template.CSS
	Script     template.JS
	ScriptHash string

	Vulnerable int
	Assumed    int
	Levels     []levelCount
	Fixes      []fix
	Owners     []owner
	Rows       []row
}

type levelCount struct {
	Level string
	Count int
}

type fix struct {
	Level string
	Text  string
	Count int
}

type owner struct {
	Name   string
	Levels []int // in the order of pageData.Levels
	Total  int
}

type row struct {
	model.Finding
	Level, Subject, What, Where, Quantum string
}

// HTML writes a single page that needs nothing else: no other files, and no
// requests to anywhere.
func HTML(w io.Writer, s Scan) error {
	hash := sha256.Sum256([]byte(pageScript))
	d := pageData{
		Scan:       s,
		Style:      template.CSS(pageStyle), // #nosec G203 -- embedded
		Script:     template.JS(pageScript), // #nosec G203 -- embedded
		ScriptHash: base64.StdEncoding.EncodeToString(hash[:]),
	}

	levels := []model.Risk{model.RiskCritical, model.RiskHigh, model.RiskMedium, model.RiskLow, model.RiskInfo}
	counts := map[model.Risk]int{}
	fixes := map[string]*fix{}
	owners := map[string]*owner{}
	for _, f := range worstFirst(s.Findings) {
		d.Rows = append(d.Rows, row{f, f.Risk.String(), printable(subject(f)), printable(what(f)), printable(where(f.Location)), quantumText(f.Quantum)})
		counts[f.Risk]++
		if f.Quantum == model.QuantumVulnerable {
			d.Vulnerable++
		}
		if len(f.Assumed) > 0 {
			d.Assumed++
		}
		if f.Risk >= model.RiskMedium && f.Recommendation != "" {
			if fixes[f.Recommendation] == nil {
				// Worst first, so this is the highest level the fix applies to.
				fixes[f.Recommendation] = &fix{Level: f.Risk.String(), Text: f.Recommendation}
				d.Fixes = append(d.Fixes, fix{Text: f.Recommendation})
			}
			fixes[f.Recommendation].Count++
		}
		o := owners[f.Owner]
		if o == nil {
			o = &owner{Name: f.Owner, Levels: make([]int, len(levels))}
			owners[f.Owner] = o
		}
		o.Total++
		if i := slices.Index(levels, f.Risk); i >= 0 {
			o.Levels[i]++
		}
	}
	for _, r := range levels {
		d.Levels = append(d.Levels, levelCount{r.String(), counts[r]})
	}
	for i := range d.Fixes {
		d.Fixes[i] = *fixes[d.Fixes[i].Text]
	}
	// Without a context file nobody owns anything, and the table says nothing.
	if len(owners) > 1 || owners[""] == nil {
		for _, name := range slices.Sorted(maps.Keys(owners)) {
			d.Owners = append(d.Owners, *owners[name])
		}
		slices.SortStableFunc(d.Owners, func(a, b owner) int { return slices.Compare(b.Levels, a.Levels) })
	}
	return page.Execute(w, d)
}

// worstFirst is the order every report uses.
func worstFirst(findings []model.Finding) []model.Finding {
	out := slices.Clone(findings)
	slices.SortStableFunc(out, func(a, b model.Finding) int {
		return cmp.Or(cmp.Compare(b.Risk, a.Risk), cmp.Compare(b.Score, a.Score))
	})
	return out
}
