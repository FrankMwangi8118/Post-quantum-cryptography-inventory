package cbom

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	cdx "github.com/CycloneDX/cyclonedx-go"

	"github.com/FrankMwangi8118/pqc-inventory/internal/model"
	"github.com/FrankMwangi8118/pqc-inventory/internal/report"
	"github.com/FrankMwangi8118/pqc-inventory/internal/report/reporttest"
)

func write(t *testing.T, s report.Scan) []byte {
	t.Helper()
	var out bytes.Buffer
	if err := Write(&out, s); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func problems(t *testing.T, data []byte) []string {
	t.Helper()
	var v any
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	s := loadSchemas(t)
	return s.check("bom-1.6.schema.json", s["bom-1.6.schema.json"], v, "")
}

func TestMatchesTheOfficialSchema(t *testing.T) {
	data := write(t, reporttest.Scan(t))
	reporttest.Golden(t, "cbom.json", data)
	for _, p := range problems(t, data) {
		t.Error(p)
	}
	for _, p := range problems(t, write(t, report.Scan{})) {
		t.Errorf("empty scan: %s", p)
	}

	// The validator has to notice mistakes, or passing means nothing.
	for _, change := range [][2]string{
		{`"assetType": "algorithm"`, `"assetType": "algorithms"`},
		{`"primitive": "pke"`, `"primitive": "rsa"`},
		{`"nistQuantumSecurityLevel": 0`, `"nistQuantumSecurityLevel": 7`},
		{`"nistQuantumSecurityLevel": 0`, `"nistQuantumSecurityLevel": "0"`},
		{`"bomFormat"`, `"bomFormats"`},
		{`urn:uuid:`, `uuid:`},
	} {
		broken := strings.Replace(string(data), change[0], change[1], 1)
		if broken == string(data) {
			t.Fatalf("%s isn't in the CBOM", change[0])
		}
		if len(problems(t, []byte(broken))) == 0 {
			t.Errorf("the validator accepted %s", change[1])
		}
	}
}

func TestComponents(t *testing.T) {
	var bom cdx.BOM
	if err := cdx.NewBOMDecoder(bytes.NewReader(write(t, reporttest.Scan(t))), cdx.BOMFileFormatJSON).Decode(&bom); err != nil {
		t.Fatal(err)
	}
	byRef := map[string]cdx.Component{}
	for _, c := range *bom.Components {
		if _, twice := byRef[c.BOMRef]; twice {
			t.Errorf("%s is there twice", c.BOMRef)
		}
		byRef[c.BOMRef] = c
		if (c.Type == cdx.ComponentTypeCryptographicAsset) != (c.CryptoProperties != nil) ||
			(c.Type == cdx.ComponentTypeLibrary) != strings.HasPrefix(c.BOMRef, "library/") {
			t.Errorf("%s has type %s", c.BOMRef, c.Type)
		}
	}
	const sum = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"

	// The same key on the server and on disk is one component seen twice.
	if n := len(*byRef["key/"+sum].Evidence.Occurrences); n != 2 {
		t.Errorf("the key has %d occurrences, want 2", n)
	}
	if n := len(*byRef["algo/3des"].Evidence.Occurrences); n != 2 {
		t.Errorf("3DES has %d occurrences, want 2", n)
	}
	if byRef["private-key/"+sum].BOMRef == "" {
		t.Error("the private key is missing")
	}

	for _, c := range byRef {
		if c.CryptoProperties == nil {
			continue
		}
		var refs []cdx.BOMReference
		if p := c.CryptoProperties.CertificateProperties; p != nil {
			refs = append(refs, p.SignatureAlgorithmRef, p.SubjectPublicKeyRef)
		}
		if p := c.CryptoProperties.RelatedCryptoMaterialProperties; p != nil {
			refs = append(refs, p.AlgorithmRef)
			if p.Value != "" {
				t.Errorf("%s has a value", c.BOMRef)
			}
		}
		for _, ref := range refs {
			if _, ok := byRef[string(ref)]; !ok {
				t.Errorf("%s points at %q, which isn't there", c.BOMRef, ref)
			}
		}
	}
}

func TestEveryPrimitiveIsValid(t *testing.T) {
	var s report.Scan
	for _, p := range []model.Primitive{
		model.PrimitiveDRBG, model.PrimitiveMAC, model.PrimitiveBlockCipher, model.PrimitiveStreamCipher,
		model.PrimitiveSignature, model.PrimitiveHash, model.PrimitivePKE, model.PrimitiveXOF, model.PrimitiveKDF,
		model.PrimitiveKeyAgree, model.PrimitiveKEM, model.PrimitiveAE, model.PrimitiveCombiner, model.PrimitiveOther, model.PrimitiveUnknown,
	} {
		for _, u := range []model.Usage{model.UsageEncryption, model.UsageSignature, model.UsageIntegrity, model.UsageKeyExchange} {
			s.Findings = append(s.Findings, model.Finding{Algorithm: model.Algorithm{Name: string(p), Primitive: p}, Usage: u, Location: model.Location{Asset: "a"}})
		}
	}
	for _, p := range problems(t, write(t, s)) {
		t.Error(p)
	}
}

func TestSlugsStayDistinct(t *testing.T) {
	seen := map[string]string{}
	for _, name := range []string{"RSA-2048", "ECDSA P-256", "npm @a/b", "npm @a-b", "npm @a_b", "é", "è"} {
		if other, taken := seen[slug(name)]; taken {
			t.Errorf("%q and %q both give %q", name, other, slug(name))
		}
		seen[slug(name)] = name
	}
	if slug("RSA-2048") != "rsa-2048" || slug("TLS 1.3") != "tls-1.3" {
		t.Errorf("got %q and %q", slug("RSA-2048"), slug("TLS 1.3"))
	}
}
