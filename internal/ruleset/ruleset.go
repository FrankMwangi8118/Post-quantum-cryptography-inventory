// Package ruleset loads code rules. Everything the code and dependency
// scanners know about languages and libraries is data, so it can be extended
// with --rules instead of a new release.
package ruleset

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/FrankMwangi8118/pqc-inventory/internal/model"
)

// AnyLanguage in a rule means every language that's defined.
const AnyLanguage = "any"

// Language says which files are written in a language.
type Language struct {
	Extensions []string `yaml:"extensions"` // with the dot
	Names      []string `yaml:"names"`      // whole file names, e.g. Dockerfile
	Comments   []string `yaml:"comments"`   // what a comment line starts with
}

// Rule finds one kind of cryptography in source code. The *_group fields name
// a capture group of Pattern. The *_from fields are patterns of their own,
// searched from the match to a few lines below it, with the value in group 1.
type Rule struct {
	ID        string   `yaml:"id"`
	Languages []string `yaml:"languages"`
	Pattern   string   `yaml:"pattern"`
	What      string   `yaml:"what"` // a few words for reports

	// One of these three says what was found.
	Algorithm      string          `yaml:"algorithm"`
	AlgorithmGroup int             `yaml:"algorithm_group"`
	Protocol       *model.Protocol `yaml:"protocol"`

	Usage          model.Usage `yaml:"usage"`           // when the algorithm doesn't settle it
	ParameterGroup int         `yaml:"parameter_group"` // a key size or a curve
	DigestGroup    int         `yaml:"digest_group"`
	KeySizeFrom    string      `yaml:"key_size_from"`
	CurveFrom      string      `yaml:"curve_from"`

	Disabled bool `yaml:"disabled"` // switches off a built-in rule with the same ID

	Match, KeySize, Curve *regexp.Regexp `yaml:"-"`
	needs                 [][]byte
}

// Library is a dependency worth recording.
type Library struct {
	Ecosystem string `yaml:"ecosystem"` // go, maven, npm or pypi
	Name      string `yaml:"name"`      // a trailing * matches any ending
	What      string `yaml:"what"`
	MLKEM     string `yaml:"ml_kem_since"` // first version with ML-KEM, if known
}

// Set is everything loaded.
type Set struct {
	Languages map[string]Language
	Rules     []Rule
	Libraries []Library
}

type file struct {
	Languages map[string]Language `yaml:"languages"`
	Rules     []Rule              `yaml:"rules"`
	Libraries []Library           `yaml:"libraries"`
}

// Load reads the YAML files at the top of each source in turn. Later sources
// replace rules, languages and libraries that have the same ID or name.
func Load(sources ...fs.FS) (*Set, error) {
	set := &Set{Languages: map[string]Language{}}
	for _, source := range sources {
		names, err := yamlFiles(source)
		if err != nil {
			return nil, err
		}
		seen := map[string]string{}
		for _, name := range names {
			data, err := fs.ReadFile(source, name)
			if err != nil {
				return nil, err
			}
			var f file
			dec := yaml.NewDecoder(bytes.NewReader(data))
			dec.KnownFields(true)
			if err := dec.Decode(&f); err != nil && !errors.Is(err, io.EOF) {
				return nil, fmt.Errorf("%s: %w", name, err)
			}
			for _, r := range f.Rules {
				if other, dup := seen[r.ID]; dup {
					return nil, fmt.Errorf("%s: rule %q is already in %s", name, r.ID, other)
				}
				seen[r.ID] = name
			}
			set.merge(f)
		}
	}
	for i := range set.Rules {
		if err := set.prepare(&set.Rules[i]); err != nil {
			return nil, fmt.Errorf("rule %q: %w", set.Rules[i].ID, err)
		}
	}
	for _, l := range set.Libraries {
		if l.Name == "" || !slices.Contains([]string{"go", "maven", "npm", "pypi"}, l.Ecosystem) {
			return nil, fmt.Errorf("library %q: needs a name and an ecosystem of go, maven, npm or pypi", l.Name)
		}
	}
	return set, nil
}

func yamlFiles(source fs.FS) ([]string, error) {
	entries, err := fs.ReadDir(source, ".")
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if ext := path.Ext(e.Name()); !e.IsDir() && (ext == ".yaml" || ext == ".yml") {
			names = append(names, e.Name())
		}
	}
	if len(names) == 0 {
		return nil, errors.New("no .yaml files")
	}
	return names, nil
}

func (s *Set) merge(f file) {
	maps.Copy(s.Languages, f.Languages)
	for _, r := range f.Rules {
		s.Rules = slices.DeleteFunc(s.Rules, func(old Rule) bool { return old.ID == r.ID })
		if !r.Disabled {
			s.Rules = append(s.Rules, r)
		}
	}
	for _, l := range f.Libraries {
		s.Libraries = slices.DeleteFunc(s.Libraries, func(old Library) bool {
			return old.Ecosystem == l.Ecosystem && old.Name == l.Name
		})
		s.Libraries = append(s.Libraries, l)
	}
}

func (s *Set) prepare(r *Rule) error {
	if r.ID == "" {
		return errors.New("needs an id")
	}
	if len(r.Languages) == 0 {
		return errors.New("needs at least one language")
	}
	for _, l := range r.Languages {
		if _, ok := s.Languages[l]; !ok && l != AnyLanguage {
			return fmt.Errorf("unknown language %q", l)
		}
	}
	kinds := 0
	for _, set := range []bool{r.Algorithm != "", r.AlgorithmGroup != 0, r.Protocol != nil} {
		if set {
			kinds++
		}
	}
	if kinds != 1 {
		return errors.New("needs exactly one of algorithm, algorithm_group and protocol")
	}
	switch r.Usage {
	case "", model.UsageEncryption, model.UsageIntegrity, model.UsageKeyExchange, model.UsageSignature:
	default:
		return fmt.Errorf("unknown usage %q", r.Usage)
	}

	if r.Pattern == "" {
		return errors.New("needs a pattern")
	}
	var err error
	if r.Match, err = regexp.Compile(r.Pattern); err != nil {
		return err
	}
	r.needs = nil
	for _, l := range required(r.Pattern) {
		r.needs = append(r.needs, []byte(l))
	}
	if r.Match.MatchString("") {
		return errors.New("pattern matches empty text")
	}
	for _, g := range []int{r.AlgorithmGroup, r.ParameterGroup, r.DigestGroup} {
		if g < 0 || g > r.Match.NumSubexp() {
			return fmt.Errorf("pattern has no group %d", g)
		}
	}
	for text, re := range map[string]**regexp.Regexp{r.KeySizeFrom: &r.KeySize, r.CurveFrom: &r.Curve} {
		if text == "" {
			continue
		}
		if *re, err = regexp.Compile(text); err != nil {
			return err
		}
		if (*re).NumSubexp() != 1 {
			return errors.New("key_size_from and curve_from need exactly one group")
		}
	}
	return nil
}

// LanguageOf returns the language of a file, or "" if it isn't known.
func (s *Set) LanguageOf(fileName string) string {
	lower := strings.ToLower(fileName)
	ext := path.Ext(lower)
	// Sorted, so an extension claimed twice always gives the same answer.
	names := slices.Sorted(maps.Keys(s.Languages))
	for _, name := range names {
		for _, n := range s.Languages[name].Names {
			// Dockerfile.prod is a Dockerfile too.
			if n = strings.ToLower(n); lower == n || strings.HasPrefix(lower, n+".") && !strings.HasPrefix(n, ".") {
				return name
			}
		}
	}
	for _, name := range names {
		if ext != "" && slices.Contains(s.Languages[name].Extensions, ext) {
			return name
		}
	}
	return ""
}

// RulesFor returns the rules that apply to a language.
func (s *Set) RulesFor(language string) []*Rule {
	var rs []*Rule
	for i := range s.Rules {
		if slices.Contains(s.Rules[i].Languages, language) || slices.Contains(s.Rules[i].Languages, AnyLanguage) {
			rs = append(rs, &s.Rules[i])
		}
	}
	return rs
}

// Library finds a dependency in the list. Exact names win over wildcards.
func (s *Set) Library(ecosystem, name string) (Library, bool) {
	var wild *Library
	for i := range s.Libraries {
		l := &s.Libraries[i]
		if l.Ecosystem != ecosystem {
			continue
		}
		if l.Name == name {
			return *l, true
		}
		if prefix, ok := strings.CutSuffix(l.Name, "*"); ok && strings.HasPrefix(name, prefix) {
			wild = l
		}
	}
	if wild != nil {
		return *wild, true
	}
	return Library{}, false
}
