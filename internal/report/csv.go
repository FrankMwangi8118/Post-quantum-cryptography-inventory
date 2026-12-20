package report

import (
	"encoding/csv"
	"io"
	"strconv"
	"strings"

	"github.com/FrankMwangi8118/pqc-inventory/internal/model"
)

var csvHeader = []string{
	"id", "level", "score", "found", "what", "asset", "line", "source", "type", "usage", "quantum",
	"owner", "reason", "fix", "classical_problems", "test_code", "assumed", "expires", "public_key_sha256",
}

// CSV writes one row per finding, worst first.
func CSV(w io.Writer, s Scan) error {
	out := csv.NewWriter(w)
	_ = out.Write(csvHeader) // errors are kept until Error
	for _, f := range worstFirst(s.Findings) {
		line, expires := "", ""
		if f.Location.Line > 0 {
			line = strconv.Itoa(f.Location.Line)
		}
		if f.Certificate != nil {
			expires = f.Certificate.NotAfter.UTC().Format("2006-01-02")
		}
		row := []string{
			f.ID, f.Risk.String(), strconv.Itoa(f.Score), subject(f), what(f), f.Location.Asset, line,
			string(f.Source), string(f.AssetType), string(f.Usage), string(f.Quantum),
			f.Owner, f.RiskReason, f.Recommendation, strings.Join(f.ClassicalFlags, "; "),
			strconv.FormatBool(f.TestContext), strings.Join(f.Assumed, "; "), expires, f.PublicKeySHA256,
		}
		for i := range row {
			row[i] = cell(row[i])
		}
		_ = out.Write(row)
	}
	out.Flush()
	return out.Error()
}

// cell stops a spreadsheet from running text as a formula. File names and
// certificate subjects come from whoever made them.
func cell(s string) string {
	s = printable(s)
	if s != "" && strings.ContainsRune("=+-@", rune(s[0])) {
		return "'" + s
	}
	return s
}

// quantumText says what a status means, for people.
func quantumText(q model.Quantum) string {
	switch q {
	case model.QuantumVulnerable:
		return "Broken by a quantum computer"
	case model.QuantumWeakened:
		return "Weakened by a quantum computer"
	case model.QuantumResistant:
		return "Strong enough as it is"
	case model.QuantumSafe:
		return "Post-quantum"
	case model.QuantumNotApplicable:
		return "Doesn't apply"
	}
	return "Unknown"
}
