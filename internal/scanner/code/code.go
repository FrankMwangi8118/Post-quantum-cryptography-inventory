// Package code finds cryptography in source code and config using YAML rules.
package code

import (
	"bytes"
	"context"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/FrankMwangi8118/pqc-inventory/internal/classify"
	"github.com/FrankMwangi8118/pqc-inventory/internal/model"
	"github.com/FrankMwangi8118/pqc-inventory/internal/ruleset"
	"github.com/FrankMwangi8118/pqc-inventory/internal/scanner"
)

// maxFileSize skips generated files; hand-written source is far smaller.
const maxFileSize = 2 << 20

// nearby is how many lines below a match key_size_from and curve_from look.
const nearby = 5

// Scanner implements scanner.Scanner.
type Scanner struct{ Rules *ruleset.Set }

// Name implements scanner.Scanner.
func (Scanner) Name() string { return "code" }

// Scan implements scanner.Scanner.
func (s Scanner) Scan(ctx context.Context, target model.Target) ([]model.Finding, error) {
	var found []model.Finding
	byLanguage := map[string][]*ruleset.Rule{}
	err := scanner.Walk(ctx, target.Value, maxFileSize, func(f scanner.File) error {
		name := filepath.Base(f.Path)
		language := s.Rules.LanguageOf(name)
		if language == "" || strings.Contains(name, ".min.") {
			return nil
		}
		rules, ok := byLanguage[language]
		if !ok {
			rules = s.Rules.RulesFor(language)
			byLanguage[language] = rules
		}
		data, err := f.Read()
		if err != nil {
			return err
		}
		for _, hit := range match(data, rules, s.Rules.Languages[language].Comments) {
			hit.Source = model.SourceCode
			hit.Location.Asset = f.Asset
			hit.TestContext = f.Test
			found = append(found, hit)
		}
		return nil
	})
	return found, err
}

// match applies rules to one file. If several say the same thing about a
// line, the first is kept.
func match(data []byte, rules []*ruleset.Rule, comments []string) []model.Finding {
	type key struct {
		line      int
		what      string
		usage     model.Usage
		isVersion bool
	}
	seen := map[key]bool{}
	var found []model.Finding
	lower := bytes.ToLower(data)
	for _, r := range rules {
		if !r.CanMatch(lower) {
			continue
		}
		for _, m := range r.Match.FindAllSubmatchIndex(data, -1) {
			if inComment(data, m[0], comments) {
				continue
			}
			f := finding(data, r, m)
			k := key{f.Location.Line, f.Algorithm.String(), f.Usage, false}
			if f.Protocol != nil {
				k.what, k.isVersion = f.Protocol.Name+f.Protocol.Version, true
			}
			if !seen[k] {
				seen[k] = true
				found = append(found, f)
			}
		}
	}
	return found
}

func finding(data []byte, r *ruleset.Rule, m []int) model.Finding {
	group := func(n int) string {
		if n == 0 || m[2*n] < 0 {
			return ""
		}
		return string(data[m[2*n]:m[2*n+1]])
	}
	start := m[0]
	// A pattern may begin with the line break before the interesting part.
	for start < m[1] && (data[start] == '\n' || data[start] == '\r') {
		start++
	}
	f := model.Finding{
		AssetType: model.AssetAlgorithm, Usage: r.Usage, Rule: r.ID, Detail: r.What,
		Location: model.Location{Line: scanner.LineAt(data, start)},
	}
	if r.Protocol != nil {
		p := *r.Protocol
		f.AssetType, f.Protocol = model.AssetProtocol, &p
		return f
	}

	ref := classify.Ref{Name: r.Algorithm, Digest: group(r.DigestGroup)}
	if r.AlgorithmGroup > 0 {
		ref.Name = group(r.AlgorithmGroup)
	}
	if p := group(r.ParameterGroup); p != "" {
		if n, err := strconv.Atoi(p); err == nil {
			ref.Size = n
		} else {
			ref.Curve = p
		}
	}
	window := linesFrom(data, m[0], nearby)
	if r.KeySize != nil && ref.Size == 0 {
		if v := r.KeySize.FindSubmatch(window); v != nil {
			ref.Size, _ = strconv.Atoi(string(v[1]))
		}
	}
	if r.Curve != nil && ref.Curve == "" {
		if v := r.Curve.FindSubmatch(window); v != nil {
			ref.Curve = string(v[1])
		}
	}
	f.Algorithm, _ = classify.Identify(ref)
	return f
}

// linesFrom returns data from offset to the end of the nth line below it.
func linesFrom(data []byte, offset, n int) []byte {
	end := offset
	for range n + 1 {
		i := bytes.IndexByte(data[end:], '\n')
		if i < 0 {
			return data[offset:]
		}
		end += i + 1
	}
	return data[offset:end]
}

// inComment reports whether offset is on a comment line or after a trailing
// comment. Strings aren't understood, so it looks for a space before the mark:
// that's enough to tell " // note" from "https://".
func inComment(data []byte, offset int, marks []string) bool {
	start := bytes.LastIndexByte(data[:offset], '\n') + 1
	end := len(data)
	if i := bytes.IndexByte(data[offset:], '\n'); i >= 0 {
		end = offset + i
	}
	line := bytes.TrimLeft(data[start:end], " \t")
	before := data[start:offset]
	for _, mark := range marks {
		if bytes.HasPrefix(line, []byte(mark)) {
			return true
		}
		if (mark == "//" || mark == "#") && bytes.Contains(before, []byte(" "+mark)) {
			return true
		}
	}
	return false
}
