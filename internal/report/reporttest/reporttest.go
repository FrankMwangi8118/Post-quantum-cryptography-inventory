// Package reporttest holds the sample scan and golden-file check that the tests
// of every output share.
package reporttest

import (
	"bytes"
	"flag"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/FrankMwangi8118/pqc-inventory/internal/classify"
	"github.com/FrankMwangi8118/pqc-inventory/internal/model"
	"github.com/FrankMwangi8118/pqc-inventory/internal/report"
	"github.com/FrankMwangi8118/pqc-inventory/internal/score"
)

var update = flag.Bool("update", false, "rewrite the golden files")

// Scan is a small scan with one of everything, and text that tries to break out
// of each format.
func Scan(t *testing.T) report.Scan {
	t.Helper()
	const fingerprint = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
	now := time.Date(2026, 12, 20, 9, 30, 0, 0, time.UTC)
	sc, err := score.Parse([]byte(`
systems: [{ owner: payments, match: { host: "pay.*" }, data_shelf_life_years: 7, exposure: internet }]
defaults: { years_to_crqc: 10 }`))
	if err != nil {
		t.Fatal(err)
	}
	alg := func(ref classify.Ref) model.Algorithm {
		a, _ := classify.Identify(ref)
		return a
	}
	rsa := alg(classify.Ref{Name: "RSA", Size: 2048})
	cert := &model.Certificate{
		Subject: "CN=pay.example.com", Issuer: "CN=Example CA", SignatureAlgorithm: "RSA with SHA-256",
		NotBefore: now.AddDate(-1, 0, 0), NotAfter: now.AddDate(1, 0, 0),
	}
	pay := model.Location{Asset: "pay.example.com:443"}

	findings := []model.Finding{
		{Source: model.SourceTLS, AssetType: model.AssetProtocol, Protocol: &model.Protocol{Name: "TLS", Version: "1.3"}, Location: pay, Detail: "protocol version accepted"},
		{Source: model.SourceTLS, AssetType: model.AssetAlgorithm, Usage: model.UsageKeyExchange, Algorithm: alg(classify.Ref{Name: "X25519"}), Location: pay, Detail: "key exchange a modern client gets"},
		{Source: model.SourceTLS, AssetType: model.AssetCertificate, Usage: model.UsageSignature, Algorithm: rsa, Location: pay, Certificate: cert, PublicKeySHA256: fingerprint, Detail: "certificate for pay.example.com"},
		{Source: model.SourceTLS, AssetType: model.AssetAlgorithm, Usage: model.UsageSignature, Algorithm: alg(classify.Ref{Name: "RSA", Digest: "SHA-256"}), Location: pay, Certificate: cert, Detail: "signature on the certificate for pay.example.com"},
		{Source: model.SourceFiles, AssetType: model.AssetKeyMaterial, Algorithm: rsa, Location: model.Location{Asset: "deploy/pay.key", Line: 1}, PrivateKey: &model.PrivateKey{InRepository: true}, PublicKeySHA256: fingerprint, Detail: "private key, not encrypted"},
		{Source: model.SourceFiles, AssetType: model.AssetKeyMaterial, Algorithm: alg(classify.Ref{}), Location: model.Location{Asset: "=HYPERLINK(\"x\")</script><script>alert(1)</script>.p12"}, Detail: "encrypted \x1b[31mkeystore"},
		{Source: model.SourceCode, AssetType: model.AssetAlgorithm, Usage: model.UsageEncryption, Algorithm: alg(classify.Ref{Name: "3DES"}), Location: model.Location{Asset: "src/Legacy.java", Line: 12}, Rule: "java-3des", Detail: "encryption"},
		{Source: model.SourceCode, AssetType: model.AssetAlgorithm, Usage: model.UsageEncryption, Algorithm: alg(classify.Ref{Name: "3DES"}), Location: model.Location{Asset: "src/Legacy.java", Line: 40}, Rule: "java-3des", Detail: "encryption"},
		{Source: model.SourceDeps, AssetType: model.AssetLibrary, Algorithm: rsa, Library: &model.Library{Ecosystem: "npm", Name: "node-forge", Version: "^1.3.0"}, Location: model.Location{Asset: "web/package.json", Line: 9}, Detail: "crypto library"},
	}
	for i := range findings {
		findings[i] = classify.Classify(findings[i])
		findings[i].ID = findings[i].StableID()
	}
	model.SortFindings(findings)
	findings, _ = sc.Apply(findings, now)
	return report.Scan{
		Findings: findings, Settings: sc.Settings(), Time: now, Version: "1.2.3",
		Targets: []string{"--code .", "--tls pay.example.com"},
	}
}

// Golden compares got with testdata/name. Run the test with -update to accept a
// change, then read the diff.
func Golden(t *testing.T, name string, got []byte) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if *update {
		if err := os.MkdirAll("testdata", 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, got, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path) // #nosec G304 -- a test's own file
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("%s has changed. If that is intended, run this test again with -update", path)
	}
}
