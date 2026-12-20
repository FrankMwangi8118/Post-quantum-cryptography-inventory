package files

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/FrankMwangi8118/pqc-inventory/internal/classify"
	"github.com/FrankMwangi8118/pqc-inventory/internal/material"
	"github.com/FrankMwangi8118/pqc-inventory/internal/model"
	"github.com/FrankMwangi8118/pqc-inventory/internal/report"
)

const fixtures = "../../../testdata/certs"

func scan(t *testing.T, target string) []model.Finding {
	t.Helper()
	fs, err := Scanner{}.Scan(t.Context(), model.Target{Value: target})
	if err != nil {
		t.Fatal(err)
	}
	return fs
}

func write(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestFixtures(t *testing.T) {
	want := map[string][]string{
		"authorized_keys":                        {"2 RSA-2048: authorized SSH key", "3 EC P-256: authorized SSH key"},
		"chain.pem":                              {"1 EC P-256: certificate for leaf.test", "1 RSA with SHA-256: signature on the certificate for leaf.test", "20 RSA-4096: certificate for TEST ONLY Root CA"},
		"ed25519-pkcs8.TEST_ONLY.key":            {"1 Ed25519: private key, not encrypted"},
		"id_ed25519.TEST_ONLY":                   {"1 Ed25519: SSH private key, not encrypted"},
		"id_ed25519.pub":                         {"1 Ed25519: SSH public key"},
		"id_rsa_encrypted.TEST_ONLY":             {"1 RSA-2048: SSH private key, encrypted"},
		"keystore.jks":                           {"0 unknown: Java keystore (JKS), contents not inspected"},
		"known_hosts":                            {"1 EC P-384: SSH host key", "2 Ed25519: SSH host key"},
		"mldsa65.pem":                            {"1 ML-DSA-65: certificate for mldsa.test"},
		"nopassword.TEST_ONLY.p12":               {"0 EC P-256: certificate for leaf.test", "0 RSA with SHA-256: signature on the certificate for leaf.test", "0 RSA-4096: certificate for TEST ONLY Root CA", "0 EC P-256: private key in PKCS#12 with no password"},
		"p256-pkcs8.TEST_ONLY.der":               {"0 EC P-256: private key, not encrypted"},
		"p384-sec1.TEST_ONLY.key":                {"1 EC P-384: private key, not encrypted"},
		"password.TEST_ONLY.p12":                 {"0 unknown: PKCS#12 keystore, password-protected, contents not inspected"},
		"request.csr":                            {"1 EC P-384: certificate request for csr.test"},
		"root.der":                               {"0 RSA-4096: certificate for TEST ONLY Root CA"},
		"rsa1024-pkcs1.TEST_ONLY.key":            {"1 RSA-1024: private key, not encrypted"},
		"rsa2048-legacy-encrypted.TEST_ONLY.key": {"1 RSA: private key, encrypted"},
		"rsa2048-pkcs8.TEST_ONLY.key":            {"1 RSA-2048: private key, not encrypted"},
		"rsa2048.pub.pem":                        {"1 RSA-2048: public key"},
		"sha1-signed.pem":                        {"1 RSA-2048: certificate for sha1.test", "1 RSA with SHA-1: signature on the certificate for sha1.test"},
	}
	got := map[string][]string{}
	for _, f := range scan(t, fixtures) {
		name := filepath.Base(f.Location.Asset)
		got[name] = append(got[name], fmt.Sprintf("%d %s: %s", f.Location.Line, f.Algorithm, f.Detail))
		if !f.TestContext {
			t.Errorf("%s isn't marked as test data", name)
		}
		if strings.Contains(f.Detail, "private key") != (f.PrivateKey != nil) {
			t.Errorf("%s: %q has PrivateKey %v", name, f.Detail, f.PrivateKey)
		}
		if f.PrivateKey != nil && f.PrivateKey.Encrypted == strings.Contains(f.Detail, "no") {
			t.Errorf("%s: %q has Encrypted=%v", name, f.Detail, f.PrivateKey.Encrypted)
		}
	}
	for name, w := range want {
		if !slices.Equal(got[name], w) {
			t.Errorf("%s:\n got %q\nwant %q", name, got[name], w)
		}
	}
	if len(got) != len(want) {
		t.Errorf("findings in %d files, want %d", len(got), len(want))
	}
}

func TestSameKeySameFingerprint(t *testing.T) {
	prints := map[string][]string{}
	for _, f := range scan(t, fixtures) {
		if f.PublicKeySHA256 != "" {
			prints[f.PublicKeySHA256] = append(prints[f.PublicKeySHA256], filepath.Base(f.Location.Asset))
		}
	}
	for _, want := range [][]string{
		{"authorized_keys", "chain.pem", "nopassword.TEST_ONLY.p12", "nopassword.TEST_ONLY.p12", "p256-pkcs8.TEST_ONLY.der"},
		{"authorized_keys", "id_rsa_encrypted.TEST_ONLY", "rsa2048-pkcs8.TEST_ONLY.key", "rsa2048.pub.pem"},
		{"ed25519-pkcs8.TEST_ONLY.key", "id_ed25519.TEST_ONLY", "id_ed25519.pub", "known_hosts"},
	} {
		if !slices.ContainsFunc(slices.Collect(mapValues(prints)), func(got []string) bool { return slices.Equal(got, want) }) {
			t.Errorf("no fingerprint joins %v; got %v", want, prints)
		}
	}
}

func mapValues(m map[string][]string) func(func([]string) bool) {
	return func(yield func([]string) bool) {
		for _, v := range m {
			slices.Sort(v)
			if !yield(v) {
				return
			}
		}
	}
}

// secrets returns the private numbers of every fixture key.
func secrets(t *testing.T) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	add := func(name string, key any) {
		switch k := key.(type) {
		case *rsa.PrivateKey:
			out[name+" d"] = k.D.Bytes()
			for i, p := range k.Primes {
				out[fmt.Sprintf("%s prime %d", name, i)] = p.Bytes()
			}
		case *ecdsa.PrivateKey:
			b, err := k.Bytes()
			if err != nil {
				t.Fatal(err)
			}
			out[name] = b
		case ed25519.PrivateKey:
			out[name] = k.Seed()
		case *ed25519.PrivateKey:
			out[name] = k.Seed()
		default:
			t.Fatalf("%s: unexpected key type %T", name, key)
		}
	}
	paths, err := filepath.Glob(fixtures + "/*TEST_ONLY*")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range paths {
		data, name := read(t, p), filepath.Base(p)
		switch {
		case strings.HasSuffix(p, ".p12"): // the same P-256 key as the .der file
		case strings.HasSuffix(p, ".der"):
			key, err := x509.ParsePKCS8PrivateKey(data)
			if err != nil {
				t.Fatal(err)
			}
			add(name, key)
		case strings.Contains(name, "encrypted"):
			key, err := ssh.ParseRawPrivateKeyWithPassphrase(data, []byte("test"))
			if err != nil {
				t.Fatal(err)
			}
			add(name, key)
		default:
			key, err := ssh.ParseRawPrivateKey(data)
			if err != nil {
				t.Fatal(err)
			}
			add(name, key)
		}
	}
	if len(out) < 10 {
		t.Fatalf("only %d secrets collected", len(out))
	}
	return out
}

func TestNoPrivateKeyBytesInOutput(t *testing.T) {
	found := scan(t, fixtures)
	for i := range found {
		found[i] = classify.Classify(found[i])
		found[i].Risk = model.RiskHigh // so the table shows every row
	}
	var out bytes.Buffer
	if err := json.NewEncoder(&out).Encode(found); err != nil {
		t.Fatal(err)
	}
	if err := report.Table(&out, found); err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(&out, "%+v %#v", found, found)
	text := strings.ToLower(out.String())

	for name, secret := range secrets(t) {
		// Any 8-byte piece counts as a leak, not only the whole key.
		for i := 0; i+8 <= len(secret); i++ {
			piece := secret[i : i+8]
			if bytes.Contains(out.Bytes(), piece) || strings.Contains(text, hex.EncodeToString(piece)) {
				t.Fatalf("%s leaked", name)
			}
		}
		for shift := range 3 {
			b64 := strings.ToLower(base64.RawStdEncoding.EncodeToString(secret[shift : shift+24]))
			if strings.Contains(text, b64) {
				t.Fatalf("%s leaked as base64", name)
			}
		}
		if strings.Contains(text, new(big.Int).SetBytes(secret).String()) {
			t.Fatalf("%s leaked as decimal", name)
		}
	}
}

func TestKeysEmbeddedInOtherFiles(t *testing.T) {
	dir := t.TempDir()
	key := string(read(t, fixtures+"/rsa2048-pkcs8.TEST_ONLY.key"))
	js, err := json.Marshal(map[string]string{"type": "service_account", "private_key": key})
	if err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(dir, "account.json"), js)
	write(t, filepath.Join(dir, "secret.yaml"), []byte("data:\n  key: |\n    "+strings.ReplaceAll(key, "\n", "\n    ")))
	write(t, filepath.Join(dir, "windows.pem"), []byte(strings.ReplaceAll(key, "\n", "\r\n")))
	// None of these are keys.
	write(t, filepath.Join(dir, "docs.md"), []byte("-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----\n-----BEGIN "))
	write(t, filepath.Join(dir, "code.go"), []byte(`if strings.HasPrefix(s, "-----BEGIN RSA PRIVATE KEY-----") {}`))

	lines := map[string]int{}
	for _, f := range scan(t, dir) {
		if f.Algorithm.String() != "RSA-2048" || f.PrivateKey == nil || f.PublicKeySHA256 == "" {
			t.Errorf("got %+v", f)
		}
		lines[filepath.Base(f.Location.Asset)] = f.Location.Line
	}
	if len(lines) != 3 || lines["account.json"] != 1 || lines["secret.yaml"] != 3 || lines["windows.pem"] != 1 {
		t.Errorf("got %v", lines)
	}
}

// Unreadable private keys of a known kind must still show up.
func TestDamagedKeyIsStillReported(t *testing.T) {
	for label, want := range map[string]string{"RSA PRIVATE KEY": "RSA", "EC PRIVATE KEY": "EC", "PRIVATE KEY": "unknown", "OPENSSH PRIVATE KEY": "unknown"} {
		got := parse(pem.EncodeToMemory(&pem.Block{Type: label, Bytes: []byte("not a key")}), "k")
		if len(got) != 1 || got[0].Algorithm.Name != want || got[0].PrivateKey == nil {
			t.Errorf("%s: got %+v", label, got)
		}
	}
}

func TestExposedPrivateKeys(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no POSIX permissions")
	}
	// t.TempDir is private, so nothing in it can be world-readable.
	base, err := os.MkdirTemp("/tmp", "pqc-inventory-test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })

	key := read(t, fixtures+"/ed25519-pkcs8.TEST_ONLY.key")
	for _, p := range []string{"open/key", "closed/key", "private/key", "repo/sub/key"} {
		write(t, filepath.Join(base, p), key)
	}
	for p, mode := range map[string]fs.FileMode{
		".": 0o755, "open": 0o755, "open/key": 0o644, "closed": 0o700, "closed/key": 0o644, "private": 0o755,
	} {
		if err := os.Chmod(filepath.Join(base, p), mode); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(base, "repo/.git"), 0o700); err != nil {
		t.Fatal(err)
	}

	for p, want := range map[string]model.PrivateKey{
		"open":     {WorldReadable: true},
		"closed":   {}, // the file is readable, but nobody else can reach it
		"private":  {},
		"repo/sub": {InRepository: true},
	} {
		got := scan(t, filepath.Join(base, p))
		if len(got) != 1 || *got[0].PrivateKey != want {
			t.Errorf("%s: got %+v, want %+v", p, got, want)
		}
	}
}

func TestWalk(t *testing.T) {
	dir := t.TempDir()
	pub := read(t, fixtures+"/id_ed25519.pub")
	outside := filepath.Join(t.TempDir(), "outside.pub")
	write(t, outside, pub)
	for _, p := range []string{"a.pub", ".git/b.pub", "node_modules/x/c.pub", "vendor/d.pub", "sub/e.pub"} {
		write(t, filepath.Join(dir, p), pub)
	}
	write(t, filepath.Join(dir, "empty"), nil)
	write(t, filepath.Join(dir, "huge.pub"), append(bytes.Repeat([]byte("\n"), maxFileSize), pub...))
	for link, to := range map[string]string{"inside": filepath.Join(dir, "a.pub"), "outside": outside, "dangling": "nowhere", "loop": "."} {
		if err := os.Symlink(to, filepath.Join(dir, link)); err != nil {
			t.Skip("symlinks unavailable:", err)
		}
	}

	names := func(target string) []string {
		var ns []string
		for _, f := range scan(t, target) {
			ns = append(ns, strings.TrimPrefix(f.Location.Asset, filepath.ToSlash(target)))
		}
		slices.Sort(ns)
		return ns
	}
	if got, want := names(dir), []string{"/a.pub", "/outside", "/sub/e.pub"}; !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	// Naming a skipped folder or a single file scans it.
	if got := names(filepath.Join(dir, "vendor")); !slices.Equal(got, []string{"/d.pub"}) {
		t.Errorf("explicit vendor: %v", got)
	}
	if got := names(filepath.Join(dir, "a.pub")); len(got) != 1 {
		t.Errorf("single file: %v", got)
	}
	// A target that is itself a link keeps the name the user typed.
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(filepath.Join(dir, "sub"), link); err != nil {
		t.Fatal(err)
	}
	if got := names(link); !slices.Equal(got, []string{"/e.pub"}) {
		t.Errorf("linked target: %v", got)
	}
}

func TestUnreadableFilesAreErrorsButDontStopTheScan(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("permissions don't apply")
	}
	dir := t.TempDir()
	pub := read(t, fixtures+"/id_ed25519.pub")
	write(t, filepath.Join(dir, "z.pub"), pub)
	for i := range 13 { // ten are listed
		p := filepath.Join(dir, fmt.Sprintf("locked%02d", i))
		write(t, p, pub)
		if err := os.Chmod(p, 0); err != nil {
			t.Fatal(err)
		}
	}
	got, err := Scanner{}.Scan(t.Context(), model.Target{Value: dir})
	if len(got) != 1 {
		t.Errorf("got %d findings, want 1", len(got))
	}
	if !errors.Is(err, fs.ErrPermission) || !strings.Contains(err.Error(), "and 3 more") {
		t.Errorf("got %v", err)
	}
	if _, err := (Scanner{}).Scan(t.Context(), model.Target{Value: filepath.Join(dir, "missing")}); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("missing target: %v", err)
	}
}

func TestScanStopsWhenCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := (Scanner{}).Scan(ctx, model.Target{Value: fixtures}); !errors.Is(err, context.Canceled) {
		t.Errorf("got %v", err)
	}
}

func TestTrustStoreIsGrouped(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var bundle []byte
	for i := range bundleSize {
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(int64(i + 1)), Subject: pkix.Name{CommonName: fmt.Sprint("root ", i)},
			NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
		if err != nil {
			t.Fatal(err)
		}
		bundle = append(bundle, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	bundle = append(bundle, read(t, fixtures+"/sha1-signed.pem")...) // not a CA, so it's listed
	file := filepath.Join(t.TempDir(), "ca.pem")
	write(t, file, bundle)

	got := scan(t, file)
	if len(got) != 3 {
		t.Fatalf("got %d findings, want the group and two for the server certificate", len(got))
	}
	i := slices.IndexFunc(got, func(f model.Finding) bool { return f.PublicRoots > 0 })
	if i < 0 || got[i].PublicRoots != bundleSize || got[i].Algorithm.String() != "EC P-256" {
		t.Errorf("got %+v", got)
	}
	if s := trustStore("/etc/ssl/certs/x.pem", nil); s != "/etc/ssl/certs" {
		t.Errorf("system folder gave %q", s)
	}
	if s := trustStore("/etc/ssl/certs-old/x.pem", nil); s != "" {
		t.Errorf("similar folder gave %q", s)
	}
}

func FuzzParse(f *testing.F) {
	paths, _ := filepath.Glob(fixtures + "/*")
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	// Hostile input must neither panic nor hang the scan.
	f.Fuzz(func(t *testing.T, data []byte) {
		start := time.Now()
		_ = parse(data, "x")
		if took := time.Since(start); took > 3*time.Second {
			t.Errorf("took %v", took)
		}
	})
}

// crypto/x509 rejects negative serial numbers, but some public roots have one.
func TestCertificateGoRejects(t *testing.T) {
	der := slices.Clone(read(t, fixtures+"/root.der"))
	i := bytes.Index(der, []byte{0x02, 0x01, 0x01}) // serial number 1
	if i < 0 {
		t.Fatal("serial number not found")
	}
	der[i+2] = 0xff // -1
	if _, err := x509.ParseCertificate(der); err == nil {
		t.Fatal("Go now accepts this certificate, so the test proves nothing")
	}
	got := material.Certificate(der)
	if len(got) != 1 || got[0].Algorithm.String() != "RSA-4096" || !got[0].Certificate.CA ||
		got[0].Certificate.Subject != "CN=TEST ONLY Root CA" || got[0].Certificate.NotAfter.Year() != 2046 {
		t.Errorf("got %+v", got)
	}
}
