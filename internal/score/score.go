package score

import (
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/FrankMwangi8118/pqc-inventory/internal/model"
)

const (
	weightVulnerable = 1.0
	weightWeakened   = 0.3

	hoursPerYear = 365.25 * 24
)

// Apply scores classified findings and returns them in the same order, along
// with a label for every system in the context file that matched nothing. The
// first matching system wins. now decides how long certificates have left.
func (c *Context) Apply(findings []model.Finding, now time.Time) (scored []model.Finding, unmatched []string) {
	used := make([]bool, len(c.systems))
	scored = make([]model.Finding, len(findings))
	for i, f := range findings {
		var sys system
		for j := range c.systems {
			if c.systems[j].matches(f) {
				sys, used[j] = c.systems[j], true
				break
			}
		}
		scored[i] = c.score(f, sys, now)
	}
	for j := range c.systems {
		if !used[j] {
			unmatched = append(unmatched, c.systems[j].label(j))
		}
	}
	return scored, unmatched
}

func (c *Context) score(f model.Finding, sys system, now time.Time) model.Finding {
	f.Owner = sys.Owner
	var reasons []string

	switch weight := quantumWeight(f); {
	case len(f.ClassicalFlags) > 0:
		// Broken today, so the formula doesn't apply.
		f.Risk, f.Score = model.RiskCritical, 100
		reasons = append(reasons, "broken today: "+strings.Join(f.ClassicalFlags, ", "))
	case weight > 0:
		var sum string
		profile := sys.profile
		if profile.TrustLifetime == nil && f.Certificate != nil {
			// A certificate says itself how long it will be trusted.
			left := max(0, f.Certificate.NotAfter.Sub(now).Hours()/hoursPerYear)
			left = math.Round(left*10) / 10
			profile.TrustLifetime = &left
		}
		f.Score, sum, f.Assumed = c.formula(f.Usage, profile, weight)
		f.Risk = level(f.Score)
		reasons = append(reasons, sum)
		if weight == weightWeakened && f.Risk > model.RiskLow {
			f.Risk = model.RiskLow
			reasons = append(reasons, "weakened is capped at low")
		}
		if f.PublicRoots > 0 && f.Risk > model.RiskLow {
			f.Risk = model.RiskLow
			reasons = append(reasons, "public roots are capped at low: system updates replace them")
		}
		if weight == weightVulnerable && f.Risk < sys.minimum {
			f.Risk = sys.minimum
			reasons = append(reasons, "raised to "+sys.minimum.String()+" by minimum_level in the context file")
		}
	case f.Quantum == model.QuantumUnknown:
		f.Risk = model.RiskLow
		reasons = append(reasons, "algorithm unknown, ask the owner")
	case f.Library != nil && f.Library.NeedsUpgrade != "":
		f.Risk = model.RiskLow
		reasons = append(reasons, "too old for ML-KEM")
	default:
		f.Risk = model.RiskInfo
	}

	if f.TestContext && f.Risk > model.RiskInfo {
		f.Risk--
		reasons = append(reasons, "lowered one level: test code")
	}
	f.RiskReason = strings.Join(reasons, "; ")
	return f
}

// quantumWeight returns 0 for findings the formula doesn't cover.
func quantumWeight(f model.Finding) float64 {
	switch f.Quantum {
	case model.QuantumVulnerable:
		return weightVulnerable
	case model.QuantumWeakened:
		return weightWeakened
	case model.QuantumUnknown:
		// A private key of unknown type is almost certainly RSA or elliptic
		// curve, and a cipher of unknown size is AES-128 at worst.
		if f.PrivateKey != nil {
			return weightVulnerable
		}
		if p := f.Algorithm.Primitive; p == model.PrimitiveBlockCipher || p == model.PrimitiveAE {
			return weightWeakened
		}
	}
	return 0
}

// formula is ADR 0004. It returns the score, the sum in words, and which
// inputs were built-in values.
func (c *Context) formula(usage model.Usage, sys profile, weight float64) (score int, sum string, assumed []string) {
	years := func(name string, builtin float64, values ...*float64) float64 {
		for _, v := range values {
			if v != nil {
				return *v
			}
		}
		assumed = append(assumed, name)
		return builtin
	}
	d := c.defaults
	crqc := years(keyCRQC, defaultYearsToCRQC, d.YearsToCRQC)
	migration := years(keyMigration, defaultMigrationYears, d.MigrationYears)

	// Encryption is judged by how long data stays secret, signatures by how
	// long they're trusted. When a key could do either, take the longer.
	var clock float64
	what := "trusted"
	if usage != model.UsageSignature && usage != model.UsageIntegrity {
		clock, what = years(keyShelfLife, defaultShelfLife, sys.ShelfLife, d.ShelfLife), "secret"
	}
	if usage != model.UsageKeyExchange && usage != model.UsageEncryption {
		if trust := years(keyTrust, defaultTrustLifetime, sys.TrustLifetime, d.TrustLifetime); trust > clock || what == "trusted" {
			clock, what = trust, "trusted"
		}
	}

	exposure := sys.Exposure
	if exposure == "" {
		exposure = d.Exposure
	}
	if exposure == "" {
		exposure = defaultExposure
		assumed = append(assumed, keyExposure)
	}

	urgency := math.Min(1, (clock+migration)/crqc)
	score = int(math.Round(100 * weight * urgency * exposureWeight[exposure]))
	sum = fmt.Sprintf("%s for %s years + %s to migrate, against %s to a quantum computer; %s",
		what, formatYears(clock), formatYears(migration), formatYears(crqc), exposure)
	return score, sum, assumed
}

func level(score int) model.Risk {
	switch {
	case score >= 60:
		return model.RiskHigh
	case score >= 30:
		return model.RiskMedium
	}
	return model.RiskLow
}
