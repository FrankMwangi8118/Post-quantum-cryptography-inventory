// Package report writes findings for people and other tools to read.
package report

import (
	"cmp"
	"fmt"
	"io"
	"slices"
	"strings"
	"text/tabwriter"
	"unicode"

	"github.com/FrankMwangi8118/pqc-inventory/internal/model"
)

// maxRows keeps the terminal readable. Info findings are only counted.
const maxRows = 50

// Table writes the findings as a terminal table, worst first, followed by what
// to do about the critical and high ones.
func Table(w io.Writer, findings []model.Finding) error {
	rows := slices.Clone(findings)
	rows = slices.DeleteFunc(rows, func(f model.Finding) bool { return f.Risk <= model.RiskInfo })
	if len(rows) == 0 {
		return nil
	}
	slices.SortStableFunc(rows, func(a, b model.Finding) int {
		return cmp.Or(cmp.Compare(b.Risk, a.Risk), cmp.Compare(b.Score, a.Score))
	})

	var out strings.Builder
	tw := tabwriter.NewWriter(&out, 0, 0, 2, ' ', 0)
	// Writes to a strings.Builder can't fail.
	_, _ = fmt.Fprintln(tw, "LEVEL\tSCORE\tFOUND\tWHAT\tWHERE")
	for _, f := range rows[:min(len(rows), maxRows)] {
		_, _ = fmt.Fprintf(tw, "%s\t%d\t%s\t%s\t%s\n",
			f.Risk, f.Score, printable(subject(f)), printable(what(f)), printable(where(f.Location)))
	}
	_ = tw.Flush()
	if hidden := len(rows) - maxRows; hidden > 0 {
		fmt.Fprintf(&out, "... and %d more\n", hidden)
	}

	var advice []string
	count := map[string]int{}
	for _, f := range rows {
		if f.Risk < model.RiskHigh || f.Recommendation == "" {
			continue
		}
		if count[f.Recommendation] == 0 {
			advice = append(advice, f.Recommendation)
		}
		count[f.Recommendation]++
	}
	if len(advice) > 0 {
		out.WriteString("\nWhat to do about the critical and high ones:\n")
		for _, a := range advice {
			fmt.Fprintf(&out, "  - (%d) %s\n", count[a], a)
		}
	}
	out.WriteByte('\n')
	_, err := io.WriteString(w, out.String())
	return err
}

// subject is what the finding is about.
func subject(f model.Finding) string {
	switch {
	case f.Library != nil:
		return strings.TrimSpace(f.Library.Name + " " + f.Library.Version)
	case f.Protocol != nil:
		return f.Protocol.Name + " " + f.Protocol.Version
	}
	return f.Algorithm.String()
}

func what(f model.Finding) string {
	if f.PublicRoots > 0 {
		return fmt.Sprintf("%d %s", f.PublicRoots, f.Detail)
	}
	return f.Detail
}

func where(l model.Location) string {
	if l.Line > 0 {
		return fmt.Sprintf("%s:%d", l.Asset, l.Line)
	}
	return l.Asset
}

// printable replaces control and formatting characters. File names and
// certificate subjects come from whoever made them, and could otherwise move
// the cursor or rewrite the table.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return '?'
		}
		return r
	}, s)
}
