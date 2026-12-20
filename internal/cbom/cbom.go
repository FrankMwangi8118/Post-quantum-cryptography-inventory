// Package cbom writes findings as a CycloneDX 1.6 cryptography bill of
// materials.
package cbom

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"

	"github.com/FrankMwangi8118/pqc-inventory/internal/model"
	"github.com/FrankMwangi8118/pqc-inventory/internal/report"
)

const prefix = "pqc-inventory:"

// Write writes the CBOM. Each algorithm, certificate, key, protocol version and
// library is one component, however often it was seen; every place it was seen
// is an occurrence. The same key found in two places is joined by its
// fingerprint.
func Write(w io.Writer, s report.Scan) error {
	b := builder{byRef: map[string]*asset{}}
	for _, f := range s.Findings {
		b.add(f)
	}

	components := make([]cdx.Component, 0, len(b.byRef))
	for _, a := range b.byRef {
		components = append(components, a.component())
	}
	slices.SortFunc(components, func(x, y cdx.Component) int { return cmp.Compare(x.BOMRef, y.BOMRef) })

	// EncodeVersion would set these, but cyclonedx-go 0.12 also turns every
	// cryptographic-asset into an application when it converts to 1.6.
	bom := cdx.NewBOM()
	bom.SpecVersion, bom.JSONSchema = cdx.SpecVersion1_6, "http://cyclonedx.org/schema/bom-1.6.schema.json"
	bom.Metadata = &cdx.Metadata{
		Timestamp:  s.Time.UTC().Format(time.RFC3339),
		Tools:      &cdx.ToolsChoice{Components: &[]cdx.Component{{Type: cdx.ComponentTypeApplication, Name: "pqc-inventory", Version: s.Version}}},
		Properties: metadata(s),
	}
	bom.Components = &components
	bom.SerialNumber = serial(s)

	enc := cdx.NewBOMEncoder(w, cdx.BOMFileFormatJSON)
	enc.SetPretty(true)
	enc.SetEscapeHTML(false)
	return enc.Encode(bom)
}

func metadata(s report.Scan) *[]cdx.Property {
	complete := "true"
	if s.Problem != "" {
		complete = "false"
	}
	props := []cdx.Property{{Name: prefix + "complete", Value: complete}}
	for _, setting := range s.Settings {
		value := setting.Value
		if setting.Assumed {
			value += " (assumed)"
		}
		props = append(props, cdx.Property{Name: prefix + setting.Name, Value: value})
	}
	return &props
}

// serial is a UUID made from the scan's time and findings, so the same scan
// always gives the same file.
func serial(s report.Scan) string {
	h := sha256.New()
	_, _ = fmt.Fprintln(h, s.Time.UTC().Format(time.RFC3339Nano), s.Version)
	for _, f := range s.Findings {
		_, _ = fmt.Fprintln(h, f.ID, f.Risk, f.Score)
	}
	u := h.Sum(nil)[:16]
	u[6] = u[6]&0x0f | 0x80 // version 8: custom
	u[8] = u[8]&0x3f | 0x80
	return fmt.Sprintf("urn:uuid:%x-%x-%x-%x-%x", u[:4], u[4:6], u[6:8], u[8:10], u[10:])
}

// asset is one component being put together.
type asset struct {
	cdx.Component
	seen    []cdx.EvidenceOccurrence
	owners  []string
	flags   []string
	risk    model.Risk
	score   int
	quantum model.Quantum
	extra   []cdx.Property
}

type builder struct{ byRef map[string]*asset }

// add records f on every component it is evidence for.
func (b *builder) add(f model.Finding) {
	switch {
	case f.Library != nil:
		b.library(f)
		return // its algorithm is the library's, not something seen here
	case f.Protocol != nil:
		b.protocol(f)
		return
	}

	algorithm := b.algorithm(f)
	key := ""
	if f.PublicKeySHA256 != "" {
		key = "key/" + f.PublicKeySHA256
		b.key(f, key, algorithm, cdx.RelatedCryptoMaterialTypePublicKey, f.PublicKeySHA256)
	}
	switch {
	case f.PrivateKey != nil:
		id := cmp.Or(f.PublicKeySHA256, f.ID)
		b.key(f, "private-key/"+id, algorithm, cdx.RelatedCryptoMaterialTypePrivateKey, f.PublicKeySHA256)
	case f.AssetType == model.AssetKeyMaterial && key == "":
		b.key(f, "key/"+f.ID, algorithm, cdx.RelatedCryptoMaterialTypeUnknown, "")
	}
	if f.Certificate != nil {
		b.certificate(f, algorithm, key)
	}
}

// get returns the component for ref, creating it if it's new, and counts f
// towards it.
func (b *builder) get(ref, name string, f model.Finding) *asset {
	a := b.byRef[ref]
	if a == nil {
		a = &asset{Component: cdx.Component{BOMRef: ref, Type: cdx.ComponentTypeCryptographicAsset, Name: name}, quantum: f.Quantum}
		b.byRef[ref] = a
	}
	o := cdx.EvidenceOccurrence{Location: f.Location.Asset, AdditionalContext: f.Detail}
	if f.Location.Line > 0 {
		o.Line = &f.Location.Line
	}
	if !slices.ContainsFunc(a.seen, func(p cdx.EvidenceOccurrence) bool {
		return p.Location == o.Location && p.AdditionalContext == o.AdditionalContext && line(p) == line(o)
	}) {
		a.seen = append(a.seen, o)
	}
	a.risk, a.score = max(a.risk, f.Risk), max(a.score, f.Score)
	if f.Owner != "" && !slices.Contains(a.owners, f.Owner) {
		a.owners = append(a.owners, f.Owner)
	}
	for _, flag := range f.ClassicalFlags {
		if !slices.Contains(a.flags, flag) {
			a.flags = append(a.flags, flag)
		}
	}
	return a
}

func line(o cdx.EvidenceOccurrence) int {
	if o.Line == nil {
		return 0
	}
	return *o.Line
}

// functions is what each usage means in CycloneDX terms.
var functions = map[model.Usage][]cdx.CryptoFunction{
	model.UsageEncryption: {cdx.CryptoFunctionEncrypt, cdx.CryptoFunctionDecrypt},
	model.UsageSignature:  {cdx.CryptoFunctionSign, cdx.CryptoFunctionVerify},
	model.UsageIntegrity:  {cdx.CryptoFunctionTag},
}

func (b *builder) algorithm(f model.Finding) string {
	alg := f.Algorithm
	ref := "algo/" + slug(alg.String())
	if alg.Primitive == model.PrimitiveUnknown {
		ref += "-unidentified"
	}
	a := b.get(ref, alg.String(), f)
	if a.CryptoProperties == nil {
		p := &cdx.CryptoAlgorithmProperties{
			Primitive:              cdx.CryptoPrimitive(alg.Primitive),
			ParameterSetIdentifier: alg.ParameterSet,
			Curve:                  alg.Curve,
		}
		if alg.Primitive != model.PrimitiveUnknown {
			p.NistQuantumSecurityLevel = &alg.NISTLevel
		}
		if alg.ClassicalBits > 0 {
			p.ClassicalSecurityLevel = &alg.ClassicalBits
		}
		a.CryptoProperties = &cdx.CryptoProperties{AssetType: cdx.CryptoAssetTypeAlgorithm, AlgorithmProperties: p, OID: oid(alg.OID)}
	}
	p := a.CryptoProperties.AlgorithmProperties
	for _, fn := range functions[f.Usage] {
		if p.CryptoFunctions == nil {
			p.CryptoFunctions = &[]cdx.CryptoFunction{}
		}
		if !slices.Contains(*p.CryptoFunctions, fn) {
			*p.CryptoFunctions = append(*p.CryptoFunctions, fn)
			slices.Sort(*p.CryptoFunctions)
		}
	}
	return ref
}

// key adds a key by its fingerprint. The key itself is never known here
// (ADR 0003).
func (b *builder) key(f model.Finding, ref, algorithm string, kind cdx.RelatedCryptoMaterialType, sum string) {
	a := b.get(ref, f.Algorithm.String()+" "+strings.ReplaceAll(string(kind), "-", " "), f)
	if a.CryptoProperties == nil {
		p := &cdx.RelatedCryptoMaterialProperties{Type: kind, AlgorithmRef: cdx.BOMReference(algorithm)}
		if kind == cdx.RelatedCryptoMaterialTypeUnknown {
			a.Name = f.Algorithm.String() + " key material"
		}
		if sum != "" {
			p.ID = "sha256:" + sum
		}
		if n, err := strconv.Atoi(f.Algorithm.ParameterSet); err == nil {
			p.Size = &n
		}
		a.CryptoProperties = &cdx.CryptoProperties{AssetType: cdx.CryptoAssetTypeRelatedCryptoMaterial, RelatedCryptoMaterialProperties: p}
	}
	if f.PrivateKey != nil && kind == cdx.RelatedCryptoMaterialTypePrivateKey {
		a.property("encrypted", strconv.FormatBool(f.PrivateKey.Encrypted))
	}
}

func (b *builder) certificate(f model.Finding, algorithm, key string) {
	c := f.Certificate
	id := sha256.Sum256([]byte(strings.Join([]string{c.Subject, c.Issuer, c.NotBefore.UTC().String(), c.NotAfter.UTC().String()}, "\x00")))
	ref := "certificate/" + hex.EncodeToString(id[:8])
	a := b.get(ref, cmp.Or(c.Subject, "certificate with an empty subject"), f)
	if a.CryptoProperties == nil {
		a.CryptoProperties = &cdx.CryptoProperties{AssetType: cdx.CryptoAssetTypeCertificate, CertificateProperties: &cdx.CertificateProperties{
			SubjectName: c.Subject, IssuerName: c.Issuer,
			NotValidBefore:    c.NotBefore.UTC().Format(time.RFC3339),
			NotValidAfter:     c.NotAfter.UTC().Format(time.RFC3339),
			CertificateFormat: "X.509",
		}}
		a.property("signature-algorithm", c.SignatureAlgorithm)
		if f.PublicRoots > 0 {
			a.property("public-roots", strconv.Itoa(f.PublicRoots))
		}
	}
	p := a.CryptoProperties.CertificateProperties
	if key != "" {
		p.SubjectPublicKeyRef = cdx.BOMReference(key)
	} else if f.AssetType == model.AssetAlgorithm {
		p.SignatureAlgorithmRef = cdx.BOMReference(algorithm)
	}
}

func (b *builder) protocol(f model.Finding) {
	a := b.get("protocol/"+slug(f.Protocol.Name+" "+f.Protocol.Version), f.Protocol.Name+" "+f.Protocol.Version, f)
	kind := cdx.CryptoProtocolTypeTLS
	if f.Protocol.Name == "SSH" {
		kind = cdx.CryptoProtocolTypeSSH
	}
	a.CryptoProperties = &cdx.CryptoProperties{AssetType: cdx.CryptoAssetTypeProtocol, ProtocolProperties: &cdx.CryptoProtocolProperties{Type: kind, Version: f.Protocol.Version}}
}

func (b *builder) library(f model.Finding) {
	l := f.Library
	a := b.get("library/"+slug(l.Ecosystem+" "+l.Name+" "+l.Version), l.Name, f)
	a.Type, a.Version = cdx.ComponentTypeLibrary, l.Version
	a.property("ecosystem", l.Ecosystem)
	if l.NeedsUpgrade != "" {
		a.property("needs-upgrade", l.NeedsUpgrade)
	}
}

// property sets a property once.
func (a *asset) property(name, value string) {
	p := cdx.Property{Name: prefix + name, Value: value}
	if value != "" && !slices.Contains(a.extra, p) {
		a.extra = append(a.extra, p)
	}
}

func (a *asset) component() cdx.Component {
	props := []cdx.Property{
		{Name: prefix + "quantum", Value: string(a.quantum)},
		{Name: prefix + "risk", Value: a.risk.String()},
		{Name: prefix + "score", Value: strconv.Itoa(a.score)},
	}
	slices.Sort(a.owners)
	for _, o := range a.owners {
		props = append(props, cdx.Property{Name: prefix + "owner", Value: o})
	}
	slices.Sort(a.flags)
	for _, flag := range a.flags {
		props = append(props, cdx.Property{Name: prefix + "weak-today", Value: flag})
	}
	props = append(props, a.extra...)
	c := a.Component
	c.Properties = &props
	c.Evidence = &cdx.Evidence{Occurrences: &a.seen}
	return c
}

var notSlug = regexp.MustCompile(`[^a-z0-9.@]+`)

// slug makes a readable reference. Names that lose characters on the way get a
// hash, so two of them can't end up the same.
func slug(s string) string {
	lower := strings.ToLower(s)
	out := strings.Trim(notSlug.ReplaceAllString(lower, "-"), "-")
	if strings.ReplaceAll(lower, " ", "-") != out {
		sum := sha256.Sum256([]byte(s))
		out += "-" + hex.EncodeToString(sum[:3])
	}
	return out
}

var dotted = regexp.MustCompile(`^\d+(\.\d+)+$`)

func oid(s string) string {
	if dotted.MatchString(s) {
		return s
	}
	return ""
}
