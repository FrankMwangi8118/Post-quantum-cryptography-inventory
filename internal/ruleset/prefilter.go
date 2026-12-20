package ruleset

import (
	"bytes"
	"regexp/syntax"
	"strings"
)

// required returns lower-case strings of which at least one is in any text the
// pattern matches, or nil if it can't tell. Looking for them first is far
// cheaper than running every pattern over every file.
func required(pattern string) []string {
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return nil
	}
	return literals(re.Simplify())
}

func literals(re *syntax.Regexp) []string {
	switch re.Op {
	case syntax.OpLiteral:
		return []string{strings.ToLower(string(re.Rune))}
	case syntax.OpCapture, syntax.OpPlus:
		return literals(re.Sub[0])
	case syntax.OpRepeat:
		if re.Min > 0 {
			return literals(re.Sub[0])
		}
	case syntax.OpAlternate:
		var all []string
		for _, sub := range re.Sub {
			ls := literals(sub)
			if ls == nil {
				return nil
			}
			all = append(all, ls...)
		}
		return all
	case syntax.OpConcat:
		// Every part is needed, so the most selective one will do.
		var best []string
		for _, sub := range re.Sub {
			if ls := literals(sub); shortest(ls) > shortest(best) {
				best = ls
			}
		}
		return best
	}
	return nil
}

func shortest(ls []string) int {
	if len(ls) == 0 {
		return 0
	}
	n := len(ls[0])
	for _, l := range ls {
		n = min(n, len(l))
	}
	return n
}

// CanMatch reports whether the rule could match a file, given its contents in
// lower case. False is certain; true means the pattern has to be run.
func (r *Rule) CanMatch(lower []byte) bool {
	if len(r.needs) == 0 {
		return true
	}
	for _, n := range r.needs {
		if bytes.Contains(lower, n) {
			return true
		}
	}
	return false
}
