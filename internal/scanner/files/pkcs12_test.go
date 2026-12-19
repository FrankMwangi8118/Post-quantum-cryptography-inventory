package files

import (
	"bytes"
	"crypto/x509"
	"strings"
	"testing"
	"time"

	"software.sslmate.com/src/go-pkcs12"
)

// A hostile keystore can ask for billions of hashing rounds and hang a scan.
func TestPKCS12WithAbsurdIterations(t *testing.T) {
	key, err := x509.ParsePKCS8PrivateKey(read(t, fixtures+"/p256-pkcs8.TEST_ONLY.der"))
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(read(t, fixtures+"/root.der"))
	if err != nil {
		t.Fatal(err)
	}
	p12, err := pkcs12.LegacyDES.WithIterations(0x11170).Encode(key, root, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if got := parse(p12, "ok.p12"); len(got) != 2 {
		t.Fatalf("an empty-password keystore should be readable, got %+v", got)
	}

	// Same length, so the file stays valid: 70,000 rounds become 8.3 million.
	hostile := bytes.ReplaceAll(p12, []byte{2, 3, 0x01, 0x11, 0x70}, []byte{2, 3, 0x7f, 0xff, 0xff})
	if bytes.Equal(hostile, p12) {
		t.Fatal("iteration count not found")
	}
	start := time.Now()
	got := parse(hostile, "bad.p12")
	if len(got) != 1 || !strings.Contains(got[0].Detail, "not inspected") {
		t.Errorf("got %+v", got)
	}
	if took := time.Since(start); took > 500*time.Millisecond {
		t.Errorf("took %v", took)
	}
}
