package model

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strconv"
	"time"
)

// Algorithm identifies an algorithm and its parameters.
type Algorithm struct {
	Name         string    `json:"name"`
	Primitive    Primitive `json:"primitive"`
	ParameterSet string    `json:"parameterSet,omitempty"` // key size or parameter set, e.g. "2048"
	Curve        string    `json:"curve,omitempty"`
	Digest       string    `json:"digest,omitempty"` // hash inside a signature or MAC, e.g. "SHA-256"
	OID          string    `json:"oid,omitempty"`

	// ClassicalBits is the security strength against ordinary computers, 0 if
	// unknown. NISTLevel is the NIST post-quantum category from 1 to 5, or 0
	// for none.
	ClassicalBits int `json:"classicalBits,omitempty"`
	NISTLevel     int `json:"nistLevel"`
}

// String names the algorithm the way people write it, e.g. "RSA-2048",
// "ECDSA P-256 with SHA-256".
func (a Algorithm) String() string {
	s := a.Name
	if a.ParameterSet != "" {
		s += "-" + a.ParameterSet
	}
	if a.Curve != "" {
		s += " " + a.Curve
	}
	if a.Digest != "" && a.Digest != a.ParameterSet {
		s += " with " + a.Digest
	}
	return s
}

// Certificate is what a certificate says about itself.
type Certificate struct {
	Subject            string    `json:"subject"`
	Issuer             string    `json:"issuer"`
	NotBefore          time.Time `json:"notBefore"`
	NotAfter           time.Time `json:"notAfter"`
	SignatureAlgorithm string    `json:"signatureAlgorithm"`
	SelfSigned         bool      `json:"selfSigned"`
	CA                 bool      `json:"ca"`
}

// Library is a dependency that does cryptography.
type Library struct {
	Ecosystem string `json:"ecosystem"` // go, maven, npm or pypi
	Name      string `json:"name"`
	Version   string `json:"version,omitempty"` // as written, so it may be a range
	// NeedsUpgrade is the first version with ML-KEM, if this one is older.
	NeedsUpgrade string `json:"needsUpgrade,omitempty"`
}

// Protocol is a protocol version a server accepts, e.g. TLS 1.0.
type Protocol struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// PrivateKey describes how a private key is stored. It never holds the key.
type PrivateKey struct {
	Encrypted     bool `json:"encrypted"`
	InRepository  bool `json:"inRepository"`
	WorldReadable bool `json:"worldReadable"`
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

	// Protocol is set on findings about a protocol version, which have no
	// algorithm of their own.
	Protocol *Protocol `json:"protocol,omitempty"`
	// PrivateKey is set when the finding is a private key.
	PrivateKey *PrivateKey `json:"privateKey,omitempty"`

	// Library is set when the finding is a dependency.
	Library *Library `json:"library,omitempty"`
	// Certificate is set when the finding is about a certificate.
	Certificate *Certificate `json:"certificate,omitempty"`
	// PublicRoots is set when the finding stands for a trust store's root
	// certificates, and says how many (ADR 0007).
	PublicRoots int `json:"publicRoots,omitempty"`

	// Rule is the ID of the code rule that matched.
	Rule string `json:"rule,omitempty"`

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
	// RiskReason explains the level in a few words, so nobody has to redo the
	// sum to argue with it.
	RiskReason string `json:"riskReason,omitempty"`
	// Assumed names the context values nobody supplied, where a built-in
	// default was used instead.
	Assumed []string `json:"assumed,omitempty"`
}

// StableID derives an ID from what was found and where. Classification and
// scoring don't affect it, so an ID survives a change of context.yaml.
func (f Finding) StableID() string {
	var lib Library
	if f.Library != nil {
		lib = *f.Library
	}
	var proto Protocol
	if f.Protocol != nil {
		proto = *f.Protocol
	}
	h := sha256.New()
	for _, s := range []string{
		string(f.Source), string(f.AssetType), string(f.Usage),
		f.Algorithm.Name, string(f.Algorithm.Primitive), f.Algorithm.ParameterSet,
		f.Algorithm.Curve, f.Algorithm.Digest, f.Algorithm.OID,
		proto.Name, proto.Version, lib.Ecosystem, lib.Name, lib.Version, f.Rule,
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
