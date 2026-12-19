// Command genfixtures writes the test keys and certificates in testdata/certs.
// Every key is throwaway. It needs OpenSSL 3.5 or later for the ML-DSA
// certificate and the SHA-1 signature, which Go won't make.
package main

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"log"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"golang.org/x/crypto/ssh"
	"software.sslmate.com/src/go-pkcs12"
)

func main() {
	if len(os.Args) != 2 {
		log.Fatal("usage: genfixtures <dir>")
	}
	if err := generate(os.Args[1]); err != nil {
		log.Fatal(err)
	}
}

func generate(dir string) error {
	g := &gen{dir: dir}

	rsa1024 := must(g, func() (*rsa.PrivateKey, error) { return rsa.GenerateKey(rand.Reader, 1024) }) // #nosec G403 -- weak on purpose
	rsa2048 := must(g, func() (*rsa.PrivateKey, error) { return rsa.GenerateKey(rand.Reader, 2048) })
	rsa4096 := must(g, func() (*rsa.PrivateKey, error) { return rsa.GenerateKey(rand.Reader, 4096) })
	p256 := must(g, func() (*ecdsa.PrivateKey, error) { return ecdsa.GenerateKey(elliptic.P256(), rand.Reader) })
	p384 := must(g, func() (*ecdsa.PrivateKey, error) { return ecdsa.GenerateKey(elliptic.P384(), rand.Reader) })
	ed := must(g, func() (ed25519.PrivateKey, error) {
		_, k, err := ed25519.GenerateKey(rand.Reader)
		return k, err
	})
	if g.err != nil {
		return g.err
	}

	g.pem("rsa1024-pkcs1.TEST_ONLY.key", "RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(rsa1024))
	g.pem("rsa2048-pkcs8.TEST_ONLY.key", "PRIVATE KEY", g.pkcs8(rsa2048))
	g.pem("p384-sec1.TEST_ONLY.key", "EC PRIVATE KEY", must(g, func() ([]byte, error) { return x509.MarshalECPrivateKey(p384) }))
	g.pem("ed25519-pkcs8.TEST_ONLY.key", "PRIVATE KEY", g.pkcs8(ed))
	g.write("p256-pkcs8.TEST_ONLY.der", g.pkcs8(p256))
	//nolint:staticcheck // the insecure old format is the point of this fixture
	legacy := must(g, func() (*pem.Block, error) {
		return x509.EncryptPEMBlock(rand.Reader, "RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(rsa2048), []byte("test"), x509.PEMCipherAES256)
	})
	g.write("rsa2048-legacy-encrypted.TEST_ONLY.key", pem.EncodeToMemory(legacy))

	// A chain: an RSA-4096 root signs a P-256 server certificate.
	rootTmpl := template("TEST ONLY Root CA", 20)
	rootTmpl.IsCA, rootTmpl.BasicConstraintsValid, rootTmpl.KeyUsage = true, true, x509.KeyUsageCertSign
	root := g.cert(rootTmpl, rootTmpl, rsa4096.Public(), rsa4096)
	if g.err != nil {
		return g.err
	}
	leaf := g.cert(template("leaf.test", 2), root, p256.Public(), rsa4096)
	if g.err != nil {
		return g.err
	}
	g.write("chain.pem", append(pemBytes("CERTIFICATE", leaf.Raw), pemBytes("CERTIFICATE", root.Raw)...))
	g.write("root.der", root.Raw)

	csr := must(g, func() ([]byte, error) {
		return x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "csr.test"}}, p384)
	})
	g.pem("request.csr", "CERTIFICATE REQUEST", csr)
	g.pem("rsa2048.pub.pem", "PUBLIC KEY", must(g, func() ([]byte, error) { return x509.MarshalPKIXPublicKey(rsa2048.Public()) }))

	g.write("nopassword.TEST_ONLY.p12", must(g, func() ([]byte, error) {
		return pkcs12.Passwordless.Encode(p256, leaf, []*x509.Certificate{root}, "")
	}))
	g.write("password.TEST_ONLY.p12", must(g, func() ([]byte, error) { return pkcs12.Modern.Encode(p256, leaf, nil, "test") }))
	// Only the magic number and version: nothing looks further.
	g.write("keystore.jks", []byte{0xFE, 0xED, 0xFE, 0xED, 0, 0, 0, 2, 0, 0, 0, 0})

	// SSH
	g.write("id_ed25519.TEST_ONLY", pem.EncodeToMemory(must(g, func() (*pem.Block, error) { return ssh.MarshalPrivateKey(ed, "") })))
	g.write("id_rsa_encrypted.TEST_ONLY", pem.EncodeToMemory(must(g, func() (*pem.Block, error) {
		return ssh.MarshalPrivateKeyWithPassphrase(rsa2048, "", []byte("test"))
	})))
	line := func(pub crypto.PublicKey) string {
		k := must(g, func() (ssh.PublicKey, error) { return ssh.NewPublicKey(pub) })
		if g.err != nil {
			return ""
		}
		return string(ssh.MarshalAuthorizedKey(k))
	}
	g.write("id_ed25519.pub", []byte(line(ed.Public())))
	g.write("authorized_keys", []byte("# a comment\nfrom=\"10.0.0.0/8\",no-pty "+line(rsa2048.Public())+line(p256.Public())))
	g.write("known_hosts", []byte("host.test,192.0.2.1 "+line(p384.Public())+"|1|aGFzaA==|aGFzaA== "+line(ed.Public())))
	if g.err != nil {
		return g.err
	}

	g.openssl("req", "-x509", "-newkey", "ML-DSA-65", "-nodes", "-keyout", os.DevNull,
		"-out", filepath.Join(dir, "mldsa65.pem"), "-subj", "/CN=mldsa.test", "-days", "7300")
	g.sha1Leaf(root, rsa4096)
	return g.err
}

// gen remembers the first error, so the list of fixtures stays readable.
type gen struct {
	dir string
	err error
}

func must[T any](g *gen, f func() (T, error)) T {
	var zero T
	if g.err != nil {
		return zero
	}
	v, err := f()
	if err != nil {
		g.err = err
		return zero
	}
	return v
}

func (g *gen) write(name string, data []byte) {
	if g.err == nil {
		g.err = os.WriteFile(filepath.Join(g.dir, name), data, 0o600)
	}
}

func pemBytes(label string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: label, Bytes: der})
}

func (g *gen) pem(name, label string, der []byte) { g.write(name, pemBytes(label, der)) }

func (g *gen) pkcs8(key any) []byte {
	return must(g, func() ([]byte, error) { return x509.MarshalPKCS8PrivateKey(key) })
}

func template(cn string, years int) *x509.Certificate {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	return &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn},
		NotBefore: start, NotAfter: start.AddDate(years, 0, 0),
	}
}

func (g *gen) cert(tmpl, parent *x509.Certificate, pub crypto.PublicKey, signer crypto.Signer) *x509.Certificate {
	return must(g, func() (*x509.Certificate, error) {
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
		if err != nil {
			return nil, err
		}
		return x509.ParseCertificate(der)
	})
}

func (g *gen) openssl(args ...string) {
	if g.err != nil {
		return
	}
	if out, err := exec.CommandContext(context.Background(), "openssl", args...).CombinedOutput(); err != nil { // #nosec G204 G702 -- fixed arguments
		g.err = fmt.Errorf("openssl: %w: %s", err, out)
	}
}

// sha1Leaf signs a certificate with SHA-1.
func (g *gen) sha1Leaf(root *x509.Certificate, rootKey *rsa.PrivateKey) {
	tmp := must(g, func() (string, error) { return os.MkdirTemp("", "genfixtures") })
	if g.err != nil {
		return
	}
	defer func() { _ = os.RemoveAll(tmp) }()
	t := &gen{dir: tmp}
	t.pem("ca.pem", "CERTIFICATE", root.Raw)
	t.pem("ca.key", "RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(rootKey))
	in := func(name string) string { return filepath.Join(tmp, name) }
	t.openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", in("k"), "-out", in("csr"), "-subj", "/CN=sha1.test")
	t.openssl("x509", "-req", "-sha1", "-in", in("csr"), "-CA", in("ca.pem"), "-CAkey", in("ca.key"),
		"-days", "7300", "-out", filepath.Join(g.dir, "sha1-signed.pem"))
	g.err = t.err
}
