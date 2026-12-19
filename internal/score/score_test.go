package score

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/FrankMwangi8118/pqc-inventory/internal/classify"
	"github.com/FrankMwangi8118/pqc-inventory/internal/model"
)

// The context file from the design, unchanged.
const designContext = `
systems:
  - match: { host: "payments-api.*" }
    owner: team-payments
    data_shelf_life_years: 7      # transaction and KYC records
    exposure: internet
  - match: { path: "services/internal-metrics/**" }
    owner: team-platform
    data_shelf_life_years: 1
    exposure: internal
defaults:
  migration_years: 3              # how long a fix takes here
  years_to_crqc: 10               # planning assumption, not a prediction
`

var testNow = time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)

func parse(t *testing.T, yaml string) *Context {
	t.Helper()
	c, err := Parse([]byte(yaml))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func finding(t *testing.T, name string, source model.Source, asset string) model.Finding {
	t.Helper()
	a, ok := classify.Identify(classify.Ref{Name: name})
	if !ok {
		t.Fatalf("%s not recognised", name)
	}
	return classify.Classify(model.Finding{Source: source, Algorithm: a, Location: model.Location{Asset: asset}})
}

func apply(c *Context, f model.Finding) model.Finding {
	scored, _ := c.Apply([]model.Finding{f}, testNow)
	return scored[0]
}

func TestWorkedExamplesFromDesign(t *testing.T) {
	c := parse(t, designContext)

	payments := apply(c, finding(t, "X25519", model.SourceTLS, "payments-api.example.com:443"))
	if payments.Score != 100 || payments.Risk != model.RiskHigh || payments.Owner != "team-payments" {
		t.Errorf("payments API: %d %v %q, want 100 high", payments.Score, payments.Risk, payments.Owner)
	}
	metrics := apply(c, finding(t, "ECDHE", model.SourceCode, "./services/internal-metrics/server.go"))
	if metrics.Score != 16 || metrics.Risk != model.RiskLow || metrics.Owner != "team-platform" {
		t.Errorf("internal metrics: %d %v %q, want 16 low", metrics.Score, metrics.Risk, metrics.Owner)
	}
	if len(payments.Assumed)+len(metrics.Assumed) != 0 {
		t.Errorf("nothing was assumed, but got %v and %v", payments.Assumed, metrics.Assumed)
	}
}

func TestScoring(t *testing.T) {
	// Secret for 2 years, trusted for 20.
	const ctx = `
systems:
  - match: { path: "app/**" }
    data_shelf_life_years: 2
    trust_lifetime_years: 20
    exposure: internet
  - match: { path: "ca/**" }
    trust_lifetime_years: 20
    exposure: internal
    minimum_level: high
`
	test := func(f model.Finding) model.Finding { f.TestContext = true; return f }
	code := func(name, path string) model.Finding { return finding(t, name, model.SourceCode, path) }
	encryptedKey := classify.Classify(model.Finding{
		Source: model.SourceFiles, Algorithm: model.Algorithm{Name: "unknown", Primitive: model.PrimitiveUnknown},
		Location: model.Location{Asset: "app/key.pem"}, PrivateKey: &model.PrivateKey{Encrypted: true},
	})
	mystery := classify.Classify(model.Finding{Algorithm: model.Algorithm{Name: "GOST"}, Location: model.Location{Asset: "app/x"}})
	tls12 := classify.Classify(model.Finding{Source: model.SourceTLS, Protocol: &model.Protocol{Name: "TLS", Version: "1.2"}})

	tests := map[string]struct {
		f     model.Finding
		score int
		risk  model.Risk
	}{
		"key exchange uses shelf life":        {code("ECDH", "app/a.go"), 50, model.RiskMedium},
		"signature uses trust lifetime":       {code("ES256", "app/a.go"), 100, model.RiskHigh},
		"either use takes the longer clock":   {code("RSA", "app/a.go"), 100, model.RiskHigh},
		"weakened is capped at low":           {code("SHA-1", "app/a.go"), 30, model.RiskLow},
		"AES with no size counts as 128":      {code("AES", "app/a.go"), 15, model.RiskLow},
		"resistant is info":                   {code("AES-256", "app/a.go"), 0, model.RiskInfo},
		"pq-safe is info":                     {code("ML-KEM-768", "app/a.go"), 0, model.RiskInfo},
		"protocol version is info":            {tls12, 0, model.RiskInfo},
		"broken today skips the formula":      {code("RC4", "ca/a.go"), 100, model.RiskCritical},
		"internal CA raised by minimum":       {code("RS256", "ca/a.go"), 40, model.RiskHigh},
		"minimum ignores weakened":            {code("AES-128", "ca/a.go"), 10, model.RiskLow},
		"minimum ignores pq-safe":             {code("ML-DSA-65", "ca/a.go"), 0, model.RiskInfo},
		"unknown private key is vulnerable":   {encryptedKey, 100, model.RiskHigh},
		"unknown algorithm stays visible":     {mystery, 0, model.RiskLow},
		"test code drops a level":             {test(code("ECDH", "app/a_test.go")), 50, model.RiskLow},
		"broken test code drops to high":      {test(code("RC4", "app/a_test.go")), 100, model.RiskHigh},
		"test code can't go below info":       {test(code("AES-256", "app/a_test.go")), 0, model.RiskInfo},
		"undescribed system comes out medium": {code("ECDH", "elsewhere/a.go"), 56, model.RiskMedium},
	}
	c := parse(t, ctx)
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			got := apply(c, tt.f)
			if got.Score != tt.score || got.Risk != tt.risk {
				t.Errorf("got %d %v, want %d %v (%s)", got.Score, got.Risk, tt.score, tt.risk, got.RiskReason)
			}
			if got.Risk > model.RiskInfo && got.RiskReason == "" {
				t.Error("no reason given")
			}
		})
	}
}

func TestCertificateValidityIsTheTrustLifetime(t *testing.T) {
	cert := finding(t, "ES256", model.SourceFiles, "a.pem")
	cert.Certificate = &model.Certificate{NotAfter: testNow.AddDate(2, 0, 0)}
	if got := apply(Default(), cert); got.Score != 35 || slices.Contains(got.Assumed, keyTrust) {
		t.Errorf("2 years left: score %d, assumed %v, want 35 = (2+3)/10 x 0.7", got.Score, got.Assumed)
	}
	// The context file wins over the certificate.
	c := parse(t, "systems: [{ match: { path: a.pem }, trust_lifetime_years: 20 }]")
	if got := apply(c, cert); got.Score != 70 {
		t.Errorf("with a 20-year override: score %d, want 70", got.Score)
	}
	cert.Certificate.NotAfter = testNow.AddDate(-5, 0, 0)
	if got := apply(Default(), cert); got.Score != 21 {
		t.Errorf("expired: score %d, want 21", got.Score)
	}
}

func TestPublicRootsAreCapped(t *testing.T) {
	roots := finding(t, "RSA-4096", model.SourceFiles, "ca.pem")
	roots.PublicRoots = 80
	c := parse(t, "defaults: { trust_lifetime_years: 20 }")
	if got := apply(c, roots); got.Risk != model.RiskLow || got.Score != 70 {
		t.Errorf("got %v %d", got.Risk, got.Score)
	}
}

func TestLevelBoundaries(t *testing.T) {
	for score, want := range map[int]model.Risk{
		0: model.RiskLow, 29: model.RiskLow, 30: model.RiskMedium, 59: model.RiskMedium, 60: model.RiskHigh, 100: model.RiskHigh,
	} {
		if got := level(score); got != want {
			t.Errorf("level(%d) = %v, want %v", score, got, want)
		}
	}
}

func TestAssumptionsAreRecorded(t *testing.T) {
	f := finding(t, "X25519", model.SourceTLS, "host:443")

	got := apply(Default(), f)
	if want := []string{keyCRQC, keyMigration, keyShelfLife, keyExposure}; !slices.Equal(got.Assumed, want) {
		t.Errorf("assumed %v, want %v", got.Assumed, want)
	}
	for _, s := range Default().Settings() {
		if !s.Assumed || s.Value == "" {
			t.Errorf("setting %+v should be a built-in value", s)
		}
	}

	c := parse(t, "defaults: { years_to_crqc: 8, data_shelf_life_years: 0 }")
	if got := apply(c, f); slices.Contains(got.Assumed, keyCRQC) || slices.Contains(got.Assumed, keyShelfLife) {
		t.Errorf("supplied values, zero included, were reported as assumed: %v", got.Assumed)
	}
	if s := c.Settings()[0]; s.Name != keyCRQC || s.Value != "8" || s.Assumed {
		t.Errorf("got %+v", s)
	}
}

func TestMatching(t *testing.T) {
	tests := []struct {
		key, glob string
		source    model.Source
		asset     string
		want      bool
	}{
		{"host", "payments-api.*", model.SourceTLS, "payments-api.example.com:443", true},
		{"host", "payments-api.*", model.SourceSSH, "PAYMENTS-API.example.com:22", true},
		{"host", "payments-api.*", model.SourceTLS, "payments-apixexample.com:443", false},
		{"host", "payments-api.*", model.SourceTLS, "old.payments-api.example.com:443", false},
		{"host", "db:5432", model.SourceTLS, "db:5432", true},
		{"host", "db:5432", model.SourceTLS, "db:443", false},
		{"host", "::1", model.SourceTLS, "[::1]:443", true},
		{"host", "*", model.SourceCode, "a.go", false},
		{"path", "**", model.SourceTLS, "host:443", false},
		{"path", "services/api/**", model.SourceCode, "services/api/a/b.go", true},
		{"path", "services/api/**", model.SourceCode, "services/api", true},
		{"path", "services/api/**", model.SourceCode, "services/api-old/b.go", false},
		{"path", "./services/api/**", model.SourceDeps, "services/api/go.mod", true},
		{"path", "services/*/go.mod", model.SourceDeps, "services/api/go.mod", true},
		{"path", "services/*/go.mod", model.SourceDeps, "services/a/b/go.mod", false},
		{"path", "**/api/**", model.SourceFiles, "/srv/x/api/key.pem", true},
		{"path", "a/**/b", model.SourceCode, "a/b", true},
		{"path", "a.c", model.SourceCode, "abc", false},
	}
	for _, tt := range tests {
		c := parse(t, "systems: [{ owner: x, match: { "+tt.key+": '"+tt.glob+"' } }]")
		f := model.Finding{Source: tt.source, Location: model.Location{Asset: tt.asset}}
		if got := apply(c, f).Owner == "x"; got != tt.want {
			t.Errorf("%s %q on %q: got %v, want %v", tt.key, tt.glob, tt.asset, got, tt.want)
		}
	}
}

func TestFirstMatchWinsAndUnmatchedIsReported(t *testing.T) {
	c := parse(t, `
systems:
  - { owner: first, match: { path: "a/**" } }
  - { owner: second, match: { path: "a/b/**" } }
  - { owner: third, match: { host: "nowhere" } }
`)
	got, unmatched := c.Apply([]model.Finding{{Source: model.SourceCode, Location: model.Location{Asset: "a/b/c"}}}, testNow)
	if got[0].Owner != "first" {
		t.Errorf("owner %q", got[0].Owner)
	}
	if len(unmatched) != 2 || unmatched[0] != "system 2 path a/b/**" || unmatched[1] != "system 3 host nowhere" {
		t.Errorf("unmatched %q", unmatched)
	}
}

func TestParseRejectsMistakes(t *testing.T) {
	for yaml, want := range map[string]string{
		"defaults: { years_to_crcq: 10 }":                              "years_to_crcq",
		"defaults: { years_to_crqc: 0 }":                               "greater than zero",
		"defaults: { years_to_crqc: -1 }":                              "zero or more",
		"defaults: { migration_years: .nan }":                          "zero or more",
		"defaults: { data_shelf_life_years: .inf }":                    "zero or more",
		"defaults: { exposure: public }":                               "unknown exposure",
		"systems: [{ owner: x }]":                                      "needs a host or a path",
		"systems: [{ match: { host: a }, trust_lifetime_years: -2 }]":  "system 1 host a",
		"systems: [{ match: { host: a }, minimum_level: critical }]":   "minimum_level",
		"systems: [{ match: { host: a }, minimum_level: urgent }]":     "minimum_level",
		"systems: [{ match: { host: a }, data_shelf_life_years: ten}]": "ten",
		"systems: {": "yaml",
	} {
		if _, err := Parse([]byte(yaml)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got error %v, want one containing %q", yaml, err, want)
		}
	}
	if _, err := Parse(nil); err != nil {
		t.Errorf("an empty file should mean defaults, got %v", err)
	}
}

func TestLoad(t *testing.T) {
	file := filepath.Join(t.TempDir(), "context.yaml")
	if _, err := Load(file); err == nil {
		t.Error("a missing file should be an error")
	}
	if err := os.WriteFile(file, []byte(designContext), 0o600); err != nil {
		t.Fatal(err)
	}
	if c, err := Load(file); err != nil || len(c.systems) != 2 {
		t.Errorf("got %+v, %v", c, err)
	}
}
