package classify

import (
	"strings"

	"github.com/FrankMwangi8118/pqc-inventory/internal/model"
)

// flagAdvice is what to do about each classical problem.
var flagAdvice = map[string]string{
	FlagPlaintextKey:  "Treat this key as leaked: replace it, then keep the new one out of the repository and readable only by its service.",
	FlagOldProtocol:   "Turn off old protocol versions. Allow TLS 1.2 and 1.3 only, or SSH 2 only.",
	FlagMD5:           "Replace MD5 with SHA-256. Reissue anything signed with it.",
	FlagSHA1Signature: "Stop signing with SHA-1. Reissue with SHA-256 or better; on SSH, use rsa-sha2-256 or ssh-ed25519.",
	FlagDES:           "Replace DES with AES-256-GCM and re-encrypt stored data.",
	Flag3DES:          "Replace 3DES with AES-256-GCM and re-encrypt stored data.",
	FlagRC4:           "Replace RC4 with AES-256-GCM or ChaCha20-Poly1305.",
	FlagSmallKey:      "Replace this key now with at least 3072 bits, or an elliptic curve. Plan the post-quantum move separately.",
}

// recommend returns what to do about a classified finding, or "" if nothing
// needs doing. Problems that exist today come before quantum ones.
func recommend(f model.Finding) string {
	if len(f.ClassicalFlags) > 0 {
		advice := make([]string, 0, len(f.ClassicalFlags))
		for _, flag := range f.ClassicalFlags {
			advice = append(advice, flagAdvice[flag])
		}
		return strings.Join(advice, " ")
	}

	if f.Library != nil {
		if f.Library.NeedsUpgrade != "" {
			return "Upgrade to " + f.Library.NeedsUpgrade + " or later, the first version with ML-KEM."
		}
		return ""
	}

	switch f.Quantum {
	case model.QuantumVulnerable:
		return recommendVulnerable(f)
	case model.QuantumWeakened:
		switch f.Algorithm.Primitive {
		case model.PrimitiveHash:
			return "Use SHA-256 or better, and check for code that assumes the old hash length."
		case model.PrimitiveMAC:
			return "Move to HMAC-SHA-256 at the next key rotation."
		}
		if !strings.HasPrefix(f.Algorithm.Name, nameAES) {
			return "Replace this cipher with AES-256-GCM or ChaCha20-Poly1305."
		}
		return "Prefer AES-256 for new work. AES-128 is still approved, so this isn't urgent."
	case model.QuantumSafe:
		if f.Algorithm.Name == nameSNTRUP {
			return "Post-quantum, but NIST didn't standardise NTRU Prime. If you need a NIST algorithm, OpenSSH 10 prefers ML-KEM."
		}
		if f.Algorithm.Name == nameFNDSA || f.Algorithm.Name == nameHQC {
			return "Check that the NIST standard for this algorithm is final and that the library follows it."
		}
	case model.QuantumUnknown:
		if strings.HasPrefix(f.Algorithm.Name, nameAES) {
			return "Check the key size. AES-256 needs no change."
		}
		return "Ask the owner which algorithm this is."
	}
	return ""
}

func recommendVulnerable(f model.Finding) string {
	const (
		confidentiality = "Use ML-KEM-768 in a hybrid with X25519, starting with data that must stay secret for years."
		authenticity    = "Plan a move to ML-DSA, or SLH-DSA for long-lived roots and firmware. Make the algorithm configurable first."
	)
	switch f.Usage {
	case model.UsageKeyExchange:
		switch f.Source {
		case model.SourceTLS:
			if f.Algorithm.Name == nameRSA || f.Algorithm.Name == nameDH {
				return "Turn off the TLS_RSA and TLS_DHE cipher suites, and enable TLS 1.3 with X25519MLKEM768."
			}
			return "Upgrade the TLS stack (OpenSSL 3.5+ or Go 1.24+) and enable X25519MLKEM768."
		case model.SourceSSH:
			return "Upgrade to OpenSSH 10 or later, which prefers mlkem768x25519-sha256."
		}
		return confidentiality
	case model.UsageEncryption:
		return "Wrap data keys with ML-KEM-768, in a hybrid with the current algorithm, and re-wrap long-lived data."
	case model.UsageSignature:
		return authenticity
	}
	return "If this key protects secrets: " + confidentiality + " If it signs: " + authenticity
}
