package classify

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"strings"
	"testing"
	"time"
)

func mustMarshal(t *testing.T, v any) []byte {
	t.Helper()
	der, err := asn1.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func algID(oid ...int) pkix.AlgorithmIdentifier {
	return pkix.AlgorithmIdentifier{Algorithm: oid}
}

// Post-quantum structures are built by hand, so the test doesn't depend on
// which of them this Go version can parse.
func TestPostQuantumDER(t *testing.T) {
	type spki struct {
		Algorithm pkix.AlgorithmIdentifier
		Key       asn1.BitString
	}
	type cert struct {
		TBS       struct{ Serial int }
		Algorithm pkix.AlgorithmIdentifier
		Signature asn1.BitString
	}
	type pkcs8 struct {
		Version   int
		Algorithm pkix.AlgorithmIdentifier
		Key       []byte
	}
	bits := asn1.BitString{Bytes: []byte{1, 2, 3}, BitLength: 24}

	for _, tt := range []struct {
		id          pkix.AlgorithmIdentifier
		name, param string
	}{
		{algID(2, 16, 840, 1, 101, 3, 4, 3, 18), "ML-DSA", "65"},
		{algID(2, 16, 840, 1, 101, 3, 4, 3, 20), "SLH-DSA", "SHA2-128s"},
		{algID(2, 16, 840, 1, 101, 3, 4, 4, 2), "ML-KEM", "768"},
	} {
		for kind, read := range map[string]func() (Ref, error){
			"public key":  func() (Ref, error) { return SPKIRef(mustMarshal(t, spki{tt.id, bits})) },
			"private key": func() (Ref, error) { return PKCS8Ref(mustMarshal(t, pkcs8{0, tt.id, []byte("x")})) },
			"certificate": func() (Ref, error) {
				return CertificateSignatureRef(mustMarshal(t, cert{Algorithm: tt.id, Signature: bits}))
			},
		} {
			ref, err := read()
			if err != nil {
				t.Errorf("%s %s: %v", tt.name, kind, err)
				continue
			}
			if a, ok := Identify(ref); !ok || a.Name != tt.name || a.ParameterSet != tt.param {
				t.Errorf("%s %s identified as %+v", tt.name, kind, a)
			}
		}
	}
}

func TestClassicalDER(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	der, err := x509.MarshalPKIXPublicKey(&rsaKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	ref, err := SPKIRef(der)
	if a, _ := Identify(ref); err != nil || a.Name != "RSA" || a.ParameterSet != "2048" || a.ClassicalBits != 112 {
		t.Errorf("RSA key: %+v, %v", a, err)
	}

	der, err = x509.MarshalPKIXPublicKey(&ecKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	ref, err = SPKIRef(der)
	if a, _ := Identify(ref); err != nil || a.Name != "EC" || a.Curve != "P-384" {
		t.Errorf("EC key: %+v, %v", a, err)
	}

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour),
		SignatureAlgorithm: x509.SHA384WithRSAPSS,
	}
	der, err = x509.CreateCertificate(rand.Reader, tmpl, tmpl, &rsaKey.PublicKey, rsaKey)
	if err != nil {
		t.Fatal(err)
	}
	ref, err = CertificateSignatureRef(der)
	if a, _ := Identify(ref); err != nil || a.Name != "RSASSA-PSS" || a.Digest != "SHA-384" {
		t.Errorf("PSS certificate: %+v, %v", a, err)
	}
}

// RFC 4055: an empty PSS parameter block means SHA-1.
func TestPSSDefaultsToSHA1(t *testing.T) {
	got, err := pssDigest([]byte{0x30, 0x00})
	if err != nil || got != "SHA-1" {
		t.Errorf("got %q, %v", got, err)
	}
}

func TestMalformedDER(t *testing.T) {
	for name, read := range map[string]func([]byte) (Ref, error){
		"SPKIRef": SPKIRef, "PKCS8Ref": PKCS8Ref, "CertificateSignatureRef": CertificateSignatureRef,
	} {
		for _, der := range [][]byte{nil, {}, {0x30}, {0x30, 0x84, 0xff, 0xff, 0xff, 0xff}, []byte("not DER")} {
			if _, err := read(der); err == nil {
				t.Errorf("%s accepted %x", name, der)
			}
		}
	}
}

func TestPKCS8ErrorsCarryNoInput(t *testing.T) {
	secret := []byte("SECRETSECRET")
	_, err := PKCS8Ref(append([]byte{0x30, 0x0c}, secret...))
	if err == nil || strings.Contains(err.Error(), "SECRET") || bytes.Contains([]byte(err.Error()), secret) {
		t.Errorf("got %v", err)
	}
}

func FuzzDER(f *testing.F) {
	f.Add([]byte{0x30, 0x00})
	f.Fuzz(func(_ *testing.T, der []byte) {
		// Only checks that hostile input can't panic.
		_, _ = SPKIRef(der)
		_, _ = PKCS8Ref(der)
		_, _ = CertificateSignatureRef(der)
		_, _ = pssDigest(der)
	})
}
