package model

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strconv"
)

// Algorithm identifies an algorithm and its parameters.
type Algorithm struct {
	Name         string    `json:"name"`
	Primitive    Primitive `json:"primitive"`
	ParameterSet string    `json:"parameterSet,omitempty"` // key size or parameter set, e.g. "2048"
	Curve        string    `json:"curve,omitempty"`
	OID          string    `json:"oid,omitempty"`
}

// Location is one place something was seen.
type Location struct {
	// Asset is what the finding belongs to: a file path or a host:port.
	// Reports group by it (ADR 0006).
	Asset string `json:"asset"`
	Line  int    `json:"line,omitempty"`
}

// Finding is one cryptographic fact at one location. A TLS endpoint produces
// several: its key exchange, its certificate, each cipher suite (ADR 0006).
//
// There is deliberately no field that could hold key material. Keys are
// identified by PublicKeySHA256 only (ADR 0003).
type Finding struct {
	ID        string    `json:"id"`
	Source    Source    `json:"source"`
	AssetType AssetType `json:"assetType"`
	Usage     Usage     `json:"usage"`
	Algorithm Algorithm `json:"algorithm"`
	Location  Location  `json:"location"`

	// Detail says what was seen, e.g. a rule ID or a certificate subject.
	// Never put file contents here.
	Detail string `json:"detail,omitempty"`
	// PublicKeySHA256 is the hex SHA-256 of the SubjectPublicKeyInfo. It joins
	// sightings of the same key across collectors.
	PublicKeySHA256 string `json:"publicKeySha256,omitempty"`
	// TestContext marks findings in test code or fixtures.
	TestContext bool `json:"testContext,omitempty"`

	// Filled in by the classifier.
	Quantum        Quantum  `json:"quantum"`
	ClassicalFlags []string `json:"classicalFlags,omitempty"`
	Recommendation string   `json:"recommendation,omitempty"`

	// Filled in by scoring.
	Risk  Risk   `json:"risk"`
	Score int    `json:"score"`
	Owner string `json:"owner,omitempty"`
}

// StableID derives an ID from what was found and where. Classification and
// scoring don't affect it, so an ID survives a change of context.yaml.
func (f Finding) StableID() string {
	h := sha256.New()
	for _, s := range []string{
		string(f.Source), string(f.AssetType), string(f.Usage),
		f.Algorithm.Name, string(f.Algorithm.Primitive), f.Algorithm.ParameterSet,
		f.Algorithm.Curve, f.Algorithm.OID,
		f.Location.Asset, strconv.Itoa(f.Location.Line),
		f.Detail, f.PublicKeySHA256,
	} {
		// Quoting keeps field boundaries unambiguous.
		h.Write([]byte(strconv.Quote(s)))
	}
	return hex.EncodeToString(h.Sum(nil)[:8])
}

// SortFindings puts findings in a deterministic order: by location, then by
// what was found. Reports that rank by score sort again.
func SortFindings(fs []Finding) {
	slices.SortStableFunc(fs, func(a, b Finding) int {
		return cmp.Or(
			cmp.Compare(a.Location.Asset, b.Location.Asset),
			cmp.Compare(a.Location.Line, b.Location.Line),
			cmp.Compare(a.Source, b.Source),
			cmp.Compare(a.Algorithm.Name, b.Algorithm.Name),
			cmp.Compare(a.ID, b.ID),
		)
	})
}
