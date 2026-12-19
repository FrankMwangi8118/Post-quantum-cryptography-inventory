// Package score ranks findings by how long what they protect must stay safe
// (ADR 0004), using a context file for what scanners can't see.
package score

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/FrankMwangi8118/pqc-inventory/internal/model"
)

// Built-in values, used when the context file doesn't say. A system nobody
// described comes out as medium: worth asking about, not worth panicking over
// (ADR 0008).
const (
	defaultMigrationYears = 3
	defaultYearsToCRQC    = 10
	defaultShelfLife      = 5
	defaultTrustLifetime  = 5
	defaultExposure       = "partner"
)

var exposureWeight = map[string]float64{"internet": 1.0, "partner": 0.7, "internal": 0.4}

// Setting names, as written in context.yaml.
const (
	keyMigration = "migration_years"
	keyCRQC      = "years_to_crqc"
	keyShelfLife = "data_shelf_life_years"
	keyTrust     = "trust_lifetime_years"
	keyExposure  = "exposure"
)

// Context is a parsed context file.
type Context struct {
	systems  []system
	defaults defaults
}

// profile is what can be set both per system and as a default. Nil and ""
// mean "not set".
type profile struct {
	ShelfLife     *float64 `yaml:"data_shelf_life_years"`
	TrustLifetime *float64 `yaml:"trust_lifetime_years"`
	Exposure      string   `yaml:"exposure"`
}

type defaults struct {
	profile        `yaml:",inline"`
	MigrationYears *float64 `yaml:"migration_years"`
	YearsToCRQC    *float64 `yaml:"years_to_crqc"`
}

type system struct {
	Match struct {
		Host string `yaml:"host"`
		Path string `yaml:"path"`
	} `yaml:"match"`
	Owner        string `yaml:"owner"`
	profile      `yaml:",inline"`
	MinimumLevel string `yaml:"minimum_level"`

	host, path *regexp.Regexp
	minimum    model.Risk
}

// Default is the context used when no file is given.
func Default() *Context { return &Context{} }

// Load reads a context file.
func Load(file string) (*Context, error) {
	data, err := os.ReadFile(file) // #nosec G304 -- the user names this file
	if err != nil {
		return nil, fmt.Errorf("read context: %w", err)
	}
	c, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("context %s: %w", file, err)
	}
	return c, nil
}

// Parse reads context YAML. Unknown keys are errors, because a misspelt one
// would otherwise change scores silently.
func Parse(data []byte) (*Context, error) {
	var doc struct {
		Systems  []system `yaml:"systems"`
		Defaults defaults `yaml:"defaults"`
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&doc); err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}

	d := doc.Defaults
	if err := d.validate(); err != nil {
		return nil, fmt.Errorf("defaults: %w", err)
	}
	if err := checkYears(keyMigration, d.MigrationYears); err != nil {
		return nil, fmt.Errorf("defaults: %w", err)
	}
	if err := checkYears(keyCRQC, d.YearsToCRQC); err != nil {
		return nil, fmt.Errorf("defaults: %w", err)
	}
	if d.YearsToCRQC != nil && *d.YearsToCRQC == 0 {
		return nil, fmt.Errorf("defaults: %s must be greater than zero", keyCRQC)
	}
	for i := range doc.Systems {
		if err := doc.Systems[i].prepare(); err != nil {
			return nil, fmt.Errorf("%s: %w", doc.Systems[i].label(i), err)
		}
	}
	return &Context{systems: doc.Systems, defaults: d}, nil
}

func (p profile) validate() error {
	if err := checkYears(keyShelfLife, p.ShelfLife); err != nil {
		return err
	}
	if err := checkYears(keyTrust, p.TrustLifetime); err != nil {
		return err
	}
	if _, ok := exposureWeight[p.Exposure]; p.Exposure != "" && !ok {
		return fmt.Errorf("unknown exposure %q: want internet, partner or internal", p.Exposure)
	}
	return nil
}

func checkYears(name string, v *float64) error {
	if v != nil && (math.IsNaN(*v) || math.IsInf(*v, 0) || *v < 0) {
		return fmt.Errorf("%s must be zero or more", name)
	}
	return nil
}

func (s *system) prepare() error {
	if s.Match.Host == "" && s.Match.Path == "" {
		return errors.New("match needs a host or a path")
	}
	if err := s.validate(); err != nil {
		return err
	}
	if s.MinimumLevel != "" {
		level, err := model.ParseThreshold(s.MinimumLevel)
		// critical is reserved for things broken today.
		if err != nil || level > model.RiskHigh {
			return fmt.Errorf("invalid minimum_level %q: want high, medium or low", s.MinimumLevel)
		}
		s.minimum = level
	}
	var err error
	if s.Match.Host != "" {
		if s.host, err = compileHost(s.Match.Host); err != nil {
			return err
		}
	}
	if s.Match.Path != "" {
		if s.path, err = compilePath(s.Match.Path); err != nil {
			return err
		}
	}
	return nil
}

func (s *system) label(i int) string {
	var match []string
	if s.Match.Host != "" {
		match = append(match, "host "+s.Match.Host)
	}
	if s.Match.Path != "" {
		match = append(match, "path "+s.Match.Path)
	}
	return strings.TrimSpace(fmt.Sprintf("system %d %s", i+1, strings.Join(match, ", ")))
}

// compileHost turns a host glob into a regexp. "*" matches anything, dots
// included.
func compileHost(glob string) (*regexp.Regexp, error) {
	return regexp.Compile("(?i)^" + strings.ReplaceAll(regexp.QuoteMeta(glob), `\*`, `.*`) + "$")
}

// compilePath turns a path glob into a regexp. "*" stays within one directory,
// "**" crosses them, and "dir/**" includes dir itself.
func compilePath(glob string) (*regexp.Regexp, error) {
	p := regexp.QuoteMeta(path.Clean(filepath.ToSlash(glob)))
	p = strings.NewReplacer(
		`/\*\*/`, `/(?:.*/)?`,
		`/\*\*`, `(?:/.*)?`,
		`\*\*/`, `(?:.*/)?`,
		`\*\*`, `.*`,
		`\*`, `[^/]*`,
	).Replace(p)
	return regexp.Compile("^" + p + "$")
}

func (s *system) matches(f model.Finding) bool {
	asset := f.Location.Asset
	if f.Source == model.SourceTLS || f.Source == model.SourceSSH {
		if s.host == nil {
			return false
		}
		// A pattern may name the port, but doesn't have to.
		if s.host.MatchString(asset) {
			return true
		}
		host, _, err := net.SplitHostPort(asset)
		return err == nil && s.host.MatchString(host)
	}
	return s.path != nil && s.path.MatchString(path.Clean(filepath.ToSlash(asset)))
}

// Setting is one value behind the scores, for reports to print.
type Setting struct {
	Name    string
	Value   string
	Assumed bool // built in, because nobody supplied it
}

// Settings lists the values that apply when a system doesn't set its own.
func (c *Context) Settings() []Setting {
	d := c.defaults
	years := func(name string, v *float64, builtin float64) Setting {
		n, assumed := orDefault(v, builtin)
		return Setting{name, formatYears(n), assumed}
	}
	exposure, assumed := d.Exposure, false
	if exposure == "" {
		exposure, assumed = defaultExposure, true
	}
	return []Setting{
		years(keyCRQC, d.YearsToCRQC, defaultYearsToCRQC),
		years(keyMigration, d.MigrationYears, defaultMigrationYears),
		years(keyShelfLife, d.ShelfLife, defaultShelfLife),
		years(keyTrust, d.TrustLifetime, defaultTrustLifetime),
		{keyExposure, exposure, assumed},
	}
}

func orDefault(v *float64, builtin float64) (value float64, assumed bool) {
	if v == nil {
		return builtin, true
	}
	return *v, false
}

func formatYears(v float64) string { return strconv.FormatFloat(v, 'f', -1, 64) }
