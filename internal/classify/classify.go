// Package classify says what an algorithm is, what a quantum computer does to
// it, whether it's already broken, and what to do about it.
//
// Collectors call Identify on whatever name or OID they saw to get a canonical
// algorithm. Classify then judges the finished finding.
package classify

import (
	"slices"
	"strconv"
	"strings"

	"github.com/FrankMwangi8118/pqc-inventory/internal/model"
)

// Ref is what a collector saw. Any field may be empty.
type Ref struct {
	Name   string
	OID    string // wins over Name when known
	Size   int    // key size in bits
	Curve  string // name or OID
	Digest string // when the algorithm doesn't imply it
}

// Identify returns the canonical algorithm for ref. If it isn't known it
// returns false and an algorithm that keeps the original name and OID, so the
// finding is still reported.
func Identify(ref Ref) (model.Algorithm, bool) {
	r := idx.byOID[ref.OID]
	if r == nil {
		r = idx.byName[normalise(ref.Name)]
	}
	if r == nil {
		if split, ok := splitName(ref); ok {
			return Identify(split)
		}
	}
	if r == nil {
		name := ref.Name
		if name == "" {
			name = "unknown"
		}
		return model.Algorithm{Name: name, Primitive: model.PrimitiveUnknown, Curve: ref.Curve, OID: ref.OID}, false
	}
	// "AES" with a size of 256 is the AES-256 row.
	if r.param == "" && ref.Size > 0 {
		if sized := idx.byParam[paramKey{r.name, strconv.Itoa(ref.Size)}]; sized != nil && sized.primitive == r.primitive {
			r = sized
		}
	}

	digest := ""
	if ref.Digest != "" {
		digest = ref.Digest
		if d, ok := Identify(Ref{Name: ref.Digest}); ok {
			digest = d.Name
		}
		// HMAC variants are told apart by their hash.
		if v := idx.byParam[paramKey{r.name, digest}]; r.param == "" && v != nil {
			r = v
		}
	}

	a := model.Algorithm{
		Name: r.name, Primitive: r.primitive, ParameterSet: r.param, Digest: r.digest,
		ClassicalBits: r.bits, NISTLevel: r.level, OID: ref.OID,
	}
	if a.OID == "" && len(r.oids) > 0 {
		a.OID = r.oids[0]
	}
	if a.Digest == "" {
		a.Digest = digest
	}

	switch r.name {
	case nameRSA, nameRSAPSS, nameDSA, nameDH:
		size := ref.Size
		if size == 0 {
			size, _ = strconv.Atoi(r.param)
		}
		if size > 0 {
			a.ParameterSet = strconv.Itoa(size)
			a.ClassicalBits = modulusStrength(size)
		}
	case nameEC, "ECDSA", "ECDH":
		a.Curve = ref.Curve
		c := idx.curves[ref.Curve]
		if c == nil {
			c = idx.curves[normalise(ref.Curve)]
		}
		if c != nil {
			a.Curve, a.ClassicalBits = c.name, c.bits
		}
	}
	return a, true
}

// splitName takes apart names that carry more than an algorithm: Java's
// "AES/CBC/PKCS5Padding", sizes as in "RSA-2048", and curves as in
// "ECDSA-P256" or a bare "P-256". What it returns always has a name from the
// table, so Identify can't loop.
func splitName(ref Ref) (Ref, bool) {
	name := ref.Name

	if parts := strings.Split(name, "/"); len(parts) == 3 { // algorithm/mode/padding
		name = parts[0]
		switch {
		case strings.EqualFold(parts[1], "GCM"):
			name += "-GCM"
		case strings.HasPrefix(strings.ToUpper(parts[2]), "OAEP"):
			name += "-OAEP"
		}
		if idx.byName[normalise(name)] != nil {
			ref.Name = name
			return ref, true
		}
	}

	n := normalise(name)
	if c := idx.curves[n]; c != nil {
		ref.Name, ref.Curve = nameEC, c.name
		return ref, true
	}
	for _, prefix := range []string{"ecdsa", "ecdhe", "ecdh", "ec"} {
		rest, ok := strings.CutPrefix(n, prefix)
		if c := idx.curves[rest]; ok && c != nil {
			ref.Name, ref.Curve = prefix, c.name
			return ref, true
		}
	}

	// Other AES modes, such as "aes-256-ctr" or "AES-128-CCM": the size is
	// what matters.
	for _, size := range []int{128, 192, 256} {
		if strings.HasPrefix(n, "aes"+strconv.Itoa(size)) {
			ref.Name, ref.Size = nameAES, size
			return ref, true
		}
	}

	base := strings.TrimRight(n, "0123456789")
	size, err := strconv.Atoi(n[len(base):])
	if r := idx.byName[base]; err == nil && r != nil && size >= 512 {
		switch r.name {
		case nameRSA, nameRSAPSS, nameDSA, nameDH:
			ref.Name = base
			if ref.Size == 0 {
				ref.Size = size
			}
			return ref, true
		}
	}
	return Ref{}, false
}

// modulusStrength is NIST SP 800-57 part 1, table 2, rounded down between rows.
func modulusStrength(size int) int {
	switch {
	case size >= 15360:
		return 256
	case size >= 7680:
		return 192
	case size >= 3072:
		return 128
	case size >= 2048:
		return 112
	case size >= 1024:
		return 80
	}
	return 0
}

// Classical flags: problems exploitable today, without a quantum computer.
// Any of them makes a finding critical.
const (
	FlagMD5           = "md5"
	FlagSHA1Signature = "sha1-signature"
	FlagDES           = "des"
	Flag3DES          = "3des"
	FlagRC4           = "rc4"
	FlagSmallKey      = "key-under-2048"
	FlagOldProtocol   = "obsolete-protocol"
	FlagPlaintextKey  = "plaintext-private-key"
)

// Classify returns f with its quantum status, classical flags and
// recommendation filled in. Flagged findings are critical straight away; the
// rest are left for scoring.
func Classify(f model.Finding) model.Finding {
	if f.Usage == "" || f.Usage == model.UsageUnknown {
		f.Usage = defaultUsage(f.Algorithm.Primitive)
	}
	f.Quantum = quantumStatus(f)
	f.ClassicalFlags = classicalFlags(f)
	if len(f.ClassicalFlags) > 0 {
		f.Risk = model.RiskCritical
	}
	f.Recommendation = recommend(f)
	return f
}

func defaultUsage(p model.Primitive) model.Usage {
	switch p {
	case model.PrimitiveKeyAgree, model.PrimitiveKEM, model.PrimitiveCombiner:
		return model.UsageKeyExchange
	case model.PrimitiveSignature:
		return model.UsageSignature
	case model.PrimitiveBlockCipher, model.PrimitiveStreamCipher, model.PrimitiveAE:
		return model.UsageEncryption
	case model.PrimitiveHash, model.PrimitiveMAC, model.PrimitiveXOF:
		return model.UsageIntegrity
	}
	return model.UsageUnknown // RSA and bare EC keys can do either
}

func quantumStatus(f model.Finding) model.Quantum {
	if f.Protocol != nil || f.Library != nil {
		return model.QuantumNotApplicable
	}
	a := f.Algorithm
	if r := idx.byParam[paramKey{a.Name, a.ParameterSet}]; r != nil {
		return r.quantum
	}
	if r := idx.byParam[paramKey{a.Name, ""}]; r != nil {
		return r.quantum
	}
	return model.QuantumUnknown
}

func classicalFlags(f model.Finding) []string {
	var flags []string
	a := f.Algorithm
	// A MAC doesn't depend on collision resistance, so its hash isn't flagged.
	isMAC := a.Primitive == model.PrimitiveMAC

	if a.Name == nameMD5 || (a.Digest == nameMD5 && !isMAC) {
		flags = append(flags, FlagMD5)
	}
	if !isMAC && (a.Digest == nameSHA1 || (a.Name == nameSHA1 && f.Usage == model.UsageSignature)) {
		flags = append(flags, FlagSHA1Signature)
	}
	switch a.Name {
	case nameDES:
		flags = append(flags, FlagDES)
	case name3DES:
		flags = append(flags, Flag3DES)
	case nameRC4:
		flags = append(flags, FlagRC4)
	case nameRSA, nameRSAPSS, nameDSA, nameDH:
		if size, err := strconv.Atoi(a.ParameterSet); err == nil && size < 2048 {
			flags = append(flags, FlagSmallKey)
		}
	}
	if f.Protocol != nil && obsolete(*f.Protocol) {
		flags = append(flags, FlagOldProtocol)
	}
	if k := f.PrivateKey; k != nil && !k.Encrypted && (k.InRepository || k.WorldReadable) && !underTestdata(f.Location.Asset) {
		flags = append(flags, FlagPlaintextKey)
	}
	return flags
}

func obsolete(p model.Protocol) bool {
	switch strings.ToUpper(p.Name) {
	case "SSL":
		return true
	case "TLS":
		return p.Version == "1.0" || p.Version == "1.1"
	case "SSH":
		return strings.HasPrefix(p.Version, "1.") && p.Version != "1.99" // 1.99 means "2.0, and 1.x too"
	}
	return false
}

// underTestdata reports whether path is inside a testdata directory, where the
// keys are meant to be throwaway.
func underTestdata(path string) bool {
	parts := strings.FieldsFunc(path, func(r rune) bool { return r == '/' || r == '\\' })
	return len(parts) > 1 && slices.Contains(parts[:len(parts)-1], "testdata")
}
