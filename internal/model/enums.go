// Package model holds the types every other package shares. They mirror
// CycloneDX 1.6 closely so writing the CBOM is a mapping, not a conversion
// (ADR 0002).
package model

import (
	"fmt"
	"strings"
)

// Source is the collector that produced a finding.
type Source string

// Sources.
const (
	SourceCode  Source = "code"
	SourceDeps  Source = "deps"
	SourceFiles Source = "files"
	SourceTLS   Source = "tls"
	SourceSSH   Source = "ssh"
)

// AssetType is a CycloneDX 1.6 cryptoProperties.assetType.
type AssetType string

// Asset types, spelled as CycloneDX spells them.
const (
	AssetAlgorithm   AssetType = "algorithm"
	AssetCertificate AssetType = "certificate"
	AssetProtocol    AssetType = "protocol"
	AssetKeyMaterial AssetType = "related-crypto-material"

	// AssetLibrary is a software dependency: a CycloneDX component of type
	// library, not a cryptographic asset.
	AssetLibrary AssetType = "library"
)

// Primitive is a CycloneDX 1.6 algorithmProperties.primitive.
type Primitive string

// Primitives, spelled as CycloneDX spells them.
const (
	PrimitiveDRBG         Primitive = "drbg"
	PrimitiveMAC          Primitive = "mac"
	PrimitiveBlockCipher  Primitive = "block-cipher"
	PrimitiveStreamCipher Primitive = "stream-cipher"
	PrimitiveSignature    Primitive = "signature"
	PrimitiveHash         Primitive = "hash"
	PrimitivePKE          Primitive = "pke"
	PrimitiveXOF          Primitive = "xof"
	PrimitiveKDF          Primitive = "kdf"
	PrimitiveKeyAgree     Primitive = "key-agree"
	PrimitiveKEM          Primitive = "kem"
	PrimitiveAE           Primitive = "ae"
	PrimitiveCombiner     Primitive = "combiner"
	PrimitiveOther        Primitive = "other"
	PrimitiveUnknown      Primitive = "unknown"
)

// Usage is what the cryptography is for at this location. RSA can encrypt or
// sign, and the two are scored against different clocks (ADR 0004), so the
// primitive alone isn't enough.
type Usage string

// Usages.
const (
	UsageKeyExchange Usage = "key-exchange"
	UsageEncryption  Usage = "encryption"
	UsageSignature   Usage = "signature"
	UsageIntegrity   Usage = "integrity"
	UsageUnknown     Usage = "unknown"
)

// Quantum is what a quantum computer does to an algorithm.
type Quantum string

// Quantum statuses. QuantumUnknown covers things that can't be identified,
// such as an encrypted key whose header doesn't name its type.
// QuantumNotApplicable is for protocol versions: their key exchange, ciphers
// and certificates are findings of their own.
const (
	QuantumVulnerable Quantum = "vulnerable"
	QuantumWeakened   Quantum = "weakened"
	QuantumResistant  Quantum = "resistant"
	QuantumSafe       Quantum = "pq-safe"
	QuantumUnknown    Quantum = "unknown"

	QuantumNotApplicable Quantum = "not-applicable"
)

// Risk is a finding's level. The zero value means "not scored yet", which is
// deliberately different from RiskInfo.
type Risk int

// Risk levels, in increasing order so they can be compared directly.
const (
	RiskUnscored Risk = iota
	RiskInfo
	RiskLow
	RiskMedium
	RiskHigh
	RiskCritical
)

var riskNames = [...]string{"unscored", "info", "low", "medium", "high", "critical"}

func (r Risk) String() string {
	if r < 0 || int(r) >= len(riskNames) {
		return fmt.Sprintf("risk(%d)", int(r))
	}
	return riskNames[r]
}

// MarshalText writes the level by name.
func (r Risk) MarshalText() ([]byte, error) {
	if r < 0 || int(r) >= len(riskNames) {
		return nil, fmt.Errorf("invalid risk level %d", int(r))
	}
	return []byte(r.String()), nil
}

// UnmarshalText reads a level by name.
func (r *Risk) UnmarshalText(text []byte) error {
	for i, name := range riskNames {
		if name == string(text) {
			*r = Risk(i)
			return nil
		}
	}
	return fmt.Errorf("unknown risk level %q", text)
}

// ParseThreshold reads a --fail-on value. Only levels worth failing a build
// for are accepted.
func ParseThreshold(s string) (Risk, error) {
	var r Risk
	if err := r.UnmarshalText([]byte(strings.ToLower(s))); err != nil || r < RiskLow {
		return RiskUnscored, fmt.Errorf("invalid level %q: want critical, high, medium or low", s)
	}
	return r, nil
}
