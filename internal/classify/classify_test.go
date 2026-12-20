package classify

import (
	"slices"
	"strings"
	"testing"

	"github.com/FrankMwangi8118/pqc-inventory/internal/model"
)

// One row per algorithm the plan asks for, written out independently of the
// table so a typo there shows up here.
func TestAlgorithms(t *testing.T) {
	tests := []struct {
		ref       Ref
		name      string
		primitive model.Primitive
		quantum   model.Quantum
		bits      int
		level     int
	}{
		{Ref{Name: "RSA", Size: 2048}, "RSA", "pke", "vulnerable", 112, 0},
		{Ref{Name: "rsa", Size: 4096}, "RSA", "pke", "vulnerable", 128, 0},
		{Ref{Name: "sha256WithRSAEncryption"}, "RSA", "signature", "vulnerable", 0, 0},
		{Ref{Name: "PS256"}, "RSASSA-PSS", "signature", "vulnerable", 0, 0},
		{Ref{Name: "DSA", Size: 2048}, "DSA", "signature", "vulnerable", 112, 0},
		{Ref{Name: "Diffie-Hellman", Size: 3072}, "DH", "key-agree", "vulnerable", 128, 0},
		{Ref{Name: "ES256", Curve: "prime256v1"}, "ECDSA", "signature", "vulnerable", 128, 0},
		{Ref{Name: "ECDSA", Curve: "nistp384"}, "ECDSA", "signature", "vulnerable", 192, 0},
		{Ref{Name: "ECDHE", Curve: "1.3.132.0.35"}, "ECDH", "key-agree", "vulnerable", 256, 0},
		{Ref{Name: "Ed25519"}, "Ed25519", "signature", "vulnerable", 128, 0},
		{Ref{Name: "Ed448"}, "Ed448", "signature", "vulnerable", 224, 0},
		{Ref{Name: "X25519"}, "X25519", "key-agree", "vulnerable", 128, 0},
		{Ref{Name: "X448"}, "X448", "key-agree", "vulnerable", 224, 0},

		{Ref{Name: "AES"}, "AES", "block-cipher", "unknown", 0, 0},
		{Ref{Name: "AES", Size: 128}, "AES", "block-cipher", "weakened", 128, 1},
		{Ref{Name: "aes-192-cbc"}, "AES", "block-cipher", "resistant", 192, 3},
		{Ref{Name: "AES_256"}, "AES", "block-cipher", "resistant", 256, 5},
		{Ref{Name: "aes-128-gcm"}, "AES-GCM", "ae", "weakened", 128, 1},
		{Ref{Name: "AES-GCM", Size: 256}, "AES-GCM", "ae", "resistant", 256, 5},
		{Ref{Name: "ChaCha20"}, "ChaCha20", "stream-cipher", "resistant", 256, 5},
		{Ref{Name: "ChaCha20-Poly1305"}, "ChaCha20-Poly1305", "ae", "resistant", 256, 5},
		{Ref{Name: "DESede"}, "3DES", "block-cipher", "weakened", 112, 0},
		{Ref{Name: "DES"}, "DES", "block-cipher", "weakened", 56, 0},
		{Ref{Name: "RC4"}, "RC4", "stream-cipher", "weakened", 0, 0},

		{Ref{Name: "MD5"}, "MD5", "hash", "weakened", 0, 0},
		{Ref{Name: "sha1"}, "SHA-1", "hash", "weakened", 0, 0},
		{Ref{Name: "SHA-224"}, "SHA-224", "hash", "weakened", 112, 0},
		{Ref{Name: "sha256"}, "SHA-256", "hash", "resistant", 128, 2},
		{Ref{Name: "SHA-384"}, "SHA-384", "hash", "resistant", 192, 4},
		{Ref{Name: "SHA512"}, "SHA-512", "hash", "resistant", 256, 5},
		{Ref{Name: "SHA-512/256"}, "SHA-512/256", "hash", "resistant", 128, 2},
		{Ref{Name: "SHA3-256"}, "SHA3-256", "hash", "resistant", 128, 2},
		{Ref{Name: "SHA3-512"}, "SHA3-512", "hash", "resistant", 256, 5},
		{Ref{Name: "HMAC"}, "HMAC", "mac", "resistant", 0, 0},
		{Ref{Name: "HS256"}, "HMAC", "mac", "resistant", 256, 0},
		{Ref{Name: "HMAC", Digest: "sha1"}, "HMAC", "mac", "weakened", 0, 0},

		{Ref{Name: "ML-KEM-512"}, "ML-KEM", "kem", "pq-safe", 128, 1},
		{Ref{Name: "MLKEM768"}, "ML-KEM", "kem", "pq-safe", 192, 3},
		{Ref{Name: "ML-KEM", Size: 1024}, "ML-KEM", "kem", "pq-safe", 256, 5},
		{Ref{Name: "ML-DSA-44"}, "ML-DSA", "signature", "pq-safe", 128, 2},
		{Ref{Name: "mldsa65"}, "ML-DSA", "signature", "pq-safe", 192, 3},
		{Ref{Name: "ML-DSA-87"}, "ML-DSA", "signature", "pq-safe", 256, 5},
		{Ref{Name: "SLH-DSA-SHA2-128s"}, "SLH-DSA", "signature", "pq-safe", 128, 1},
		{Ref{Name: "SLH-DSA-SHAKE-256f"}, "SLH-DSA", "signature", "pq-safe", 256, 5},
		{Ref{Name: "Falcon"}, "FN-DSA", "signature", "pq-safe", 0, 0},
		{Ref{Name: "LMS"}, "LMS", "signature", "pq-safe", 0, 0},
		{Ref{Name: "XMSS"}, "XMSS", "signature", "pq-safe", 0, 0},
		{Ref{Name: "HQC"}, "HQC", "kem", "pq-safe", 0, 0},

		{Ref{Name: "mlkem768x25519-sha256"}, "mlkem768x25519-sha256", "combiner", "pq-safe", 192, 3},
		{Ref{Name: "sntrup761x25519-sha512@openssh.com"}, "sntrup761x25519-sha512", "combiner", "pq-safe", 0, 0},
		{Ref{Name: "blowfish-cbc"}, "Blowfish", "block-cipher", "weakened", 0, 0},
		{Ref{Name: "X25519MLKEM768"}, "X25519MLKEM768", "combiner", "pq-safe", 192, 3},
		{Ref{Name: "0x11eb"}, "SecP256r1MLKEM768", "combiner", "pq-safe", 192, 3},
		{Ref{Name: "SecP384r1MLKEM1024"}, "SecP384r1MLKEM1024", "combiner", "pq-safe", 256, 5},
	}
	for _, tt := range tests {
		a, ok := Identify(tt.ref)
		if !ok {
			t.Errorf("%+v not recognised", tt.ref)
			continue
		}
		if a.Name != tt.name || a.Primitive != tt.primitive || a.ClassicalBits != tt.bits || a.NISTLevel != tt.level {
			t.Errorf("%+v identified as %+v", tt.ref, a)
		}
		if f := Classify(model.Finding{Algorithm: a}); f.Quantum != tt.quantum {
			t.Errorf("%+v: quantum %s, want %s", tt.ref, f.Quantum, tt.quantum)
		}
	}
}

func TestCompoundNames(t *testing.T) {
	tests := []struct{ in, name, param, curve string }{
		{"AES/CBC/PKCS5Padding", "AES", "", ""},
		{"AES/GCM/NoPadding", "AES-GCM", "", ""},
		{"AES_256/GCM/NoPadding", "AES-GCM", "256", ""},
		{"DESede/CBC/PKCS5Padding", "3DES", "", ""},
		{"RSA/ECB/PKCS1Padding", "RSA", "", ""},
		{"RSA/ECB/OAEPWithSHA-256AndMGF1Padding", "RSA", "OAEP", ""},
		{"RSA-2048", "RSA", "2048", ""},
		{"rsa4096", "RSA", "4096", ""},
		{"ffdhe3072", "DH", "3072", ""},
		{"aes_256_xts", "AES", "256", ""},
		{"AES-128-CCM", "AES", "128", ""},
		{"ECDSA-P256", "ECDSA", "", "P-256"},
		{"ECDH_P-384", "ECDH", "", "P-384"},
		{"secp256r1", "EC", "", "P-256"},
		{"SHA-512/256", "SHA-512/256", "", ""}, // two parts, not a Java transformation
	}
	for _, tt := range tests {
		a, ok := Identify(Ref{Name: tt.in})
		if !ok || a.Name != tt.name || a.ParameterSet != tt.param || a.Curve != tt.curve {
			t.Errorf("%q identified as %+v, %v", tt.in, a, ok)
		}
	}
	for _, in := range []string{"", "/", "//", "a/b/c", "2048", "RSA-7", "RSA99999999999999999999", "Foo-2048"} {
		if a, ok := Identify(Ref{Name: in}); ok {
			t.Errorf("%q should be unknown, got %+v", in, a)
		}
	}
	// A small size in the name must still be flagged.
	a, _ := Identify(Ref{Name: "RSA-1024"})
	if f := Classify(model.Finding{Algorithm: a}); f.Risk != model.RiskCritical {
		t.Errorf("RSA-1024 gave %+v", f)
	}
}

func TestIdentifyByOID(t *testing.T) {
	a, ok := Identify(Ref{OID: "1.2.840.113549.1.1.5", Name: "ignored"})
	if !ok || a.Name != "RSA" || a.Digest != "SHA-1" {
		t.Errorf("got %+v, %v", a, ok)
	}
	// A secondary OID is kept as seen, not swapped for the primary one.
	if a, _ := Identify(Ref{OID: "1.2.840.10046.2.1"}); a.Name != "DH" || a.OID != "1.2.840.10046.2.1" {
		t.Errorf("got %+v", a)
	}
}

func TestUnknownAlgorithmIsKept(t *testing.T) {
	a, ok := Identify(Ref{Name: "GOST R 34.10", OID: "1.2.643.2.2.19"})
	if ok || a.Name != "GOST R 34.10" || a.OID != "1.2.643.2.2.19" {
		t.Errorf("got %+v, %v", a, ok)
	}
	f := Classify(model.Finding{Algorithm: a})
	if f.Quantum != model.QuantumUnknown || f.Recommendation == "" || f.Risk != model.RiskUnscored {
		t.Errorf("got %+v", f)
	}
	if a, ok := Identify(Ref{}); ok || a.Name != "unknown" {
		t.Errorf("empty ref gave %+v, %v", a, ok)
	}
}

// Two rows claiming one name or OID would make the answer depend on order.
func TestTableIsConsistent(t *testing.T) {
	names, oids := map[string]string{}, map[string]string{}
	status := map[paramKey]model.Quantum{}
	for _, r := range table {
		label := r.name + "/" + r.param + "/" + r.digest
		if len(r.lookupNames()) == 0 && len(r.oids) == 0 {
			t.Errorf("%s can never be found", label)
		}
		for _, n := range r.lookupNames() {
			if other, dup := names[normalise(n)]; dup {
				t.Errorf("name %q is in both %s and %s", n, other, label)
			}
			names[normalise(n)] = label
		}
		for _, oid := range r.oids {
			if other, dup := oids[oid]; dup {
				t.Errorf("OID %s is in both %s and %s", oid, other, label)
			}
			oids[oid] = label
		}
		k := paramKey{r.name, r.param}
		if q, seen := status[k]; seen && q != r.quantum {
			t.Errorf("%s has two quantum statuses", label)
		}
		status[k] = r.quantum
	}
}

func TestClassicalFlags(t *testing.T) {
	alg := func(ref Ref) model.Finding {
		a, ok := Identify(ref)
		if !ok {
			t.Fatalf("%+v not recognised", ref)
		}
		return model.Finding{Algorithm: a}
	}
	proto := func(name, version string) model.Finding {
		return model.Finding{Protocol: &model.Protocol{Name: name, Version: version}}
	}
	key := func(path string, k model.PrivateKey) model.Finding {
		f := alg(Ref{Name: "Ed25519"})
		f.Location.Asset, f.PrivateKey = path, &k
		return f
	}
	sha1Signing := alg(Ref{Name: "SHA-1"})
	sha1Signing.Usage = model.UsageSignature

	tests := map[string]struct {
		f    model.Finding
		want []string
	}{
		"MD5":                  {alg(Ref{Name: "MD5"}), []string{FlagMD5}},
		"MD5 signature":        {alg(Ref{Name: "md5WithRSAEncryption"}), []string{FlagMD5}},
		"HMAC-MD5":             {alg(Ref{Name: "HMAC-MD5"}), nil},
		"SHA-1 RSA signature":  {alg(Ref{Name: "SHA1withRSA"}), []string{FlagSHA1Signature}},
		"SHA-1 ECDSA":          {alg(Ref{Name: "ecdsa-with-SHA1"}), []string{FlagSHA1Signature}},
		"SHA-1 for signing":    {sha1Signing, []string{FlagSHA1Signature}},
		"SHA-1 hash":           {alg(Ref{Name: "SHA-1"}), nil},
		"HMAC-SHA-1":           {alg(Ref{Name: "HMAC-SHA1"}), nil},
		"ssh-rsa":              {alg(Ref{Name: "ssh-rsa"}), []string{FlagSHA1Signature}},
		"rsa-sha2-256":         {alg(Ref{Name: "rsa-sha2-256"}), nil},
		"group1":               {alg(Ref{Name: "diffie-hellman-group1-sha1"}), []string{FlagSmallKey}},
		"DES":                  {alg(Ref{Name: "DES"}), []string{FlagDES}},
		"3DES":                 {alg(Ref{Name: "3DES"}), []string{Flag3DES}},
		"RC4":                  {alg(Ref{Name: "RC4"}), []string{FlagRC4}},
		"RSA-1024":             {alg(Ref{Name: "RSA", Size: 1024}), []string{FlagSmallKey}},
		"RSA-2047":             {alg(Ref{Name: "RSA", Size: 2047}), []string{FlagSmallKey}},
		"RSA-2048":             {alg(Ref{Name: "RSA", Size: 2048}), nil},
		"RSA of unknown size":  {alg(Ref{Name: "RSA"}), nil},
		"RSA-1024 with SHA-1":  {alg(Ref{Name: "ssh-rsa", Size: 1024}), []string{FlagSHA1Signature, FlagSmallKey}},
		"AES-128":              {alg(Ref{Name: "AES", Size: 128}), nil},
		"TLS 1.0":              {proto("TLS", "1.0"), []string{FlagOldProtocol}},
		"TLS 1.1":              {proto("TLS", "1.1"), []string{FlagOldProtocol}},
		"TLS 1.2":              {proto("TLS", "1.2"), nil},
		"TLS 1.3":              {proto("TLS", "1.3"), nil},
		"SSL 3.0":              {proto("SSL", "3.0"), []string{FlagOldProtocol}},
		"SSH 1.5":              {proto("SSH", "1.5"), []string{FlagOldProtocol}},
		"SSH 2.0":              {proto("SSH", "2.0"), nil},
		"key in repo":          {key("app/key.pem", model.PrivateKey{InRepository: true}), []string{FlagPlaintextKey}},
		"world-readable key":   {key("/etc/ssl/key.pem", model.PrivateKey{WorldReadable: true}), []string{FlagPlaintextKey}},
		"normal server key":    {key("/etc/ssl/private/key.pem", model.PrivateKey{}), nil},
		"encrypted key":        {key("app/key.pem", model.PrivateKey{Encrypted: true, InRepository: true}), nil},
		"key under testdata":   {key("pkg/testdata/certs/key.pem", model.PrivateKey{InRepository: true}), nil},
		"Windows testdata":     {key(`pkg\testdata\key.pem`, model.PrivateKey{InRepository: true}), nil},
		"file named testdata":  {key("app/testdata", model.PrivateKey{InRepository: true}), []string{FlagPlaintextKey}},
		"testdata-like folder": {key("my-testdata/key.pem", model.PrivateKey{InRepository: true}), []string{FlagPlaintextKey}},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			got := Classify(tt.f)
			if !slices.Equal(got.ClassicalFlags, tt.want) {
				t.Errorf("flags %v, want %v", got.ClassicalFlags, tt.want)
			}
			if critical := got.Risk == model.RiskCritical; critical != (len(tt.want) > 0) {
				t.Errorf("risk is %v with flags %v", got.Risk, got.ClassicalFlags)
			}
			for _, flag := range got.ClassicalFlags {
				if flagAdvice[flag] == "" || !strings.Contains(got.Recommendation, flagAdvice[flag]) {
					t.Errorf("no advice for %s in %q", flag, got.Recommendation)
				}
			}
		})
	}
}

func TestRecommendations(t *testing.T) {
	tests := map[string]struct {
		ref    Ref
		source model.Source
		usage  model.Usage
		want   string // "" means no advice at all
	}{
		"TLS key exchange":   {Ref{Name: "X25519"}, model.SourceTLS, "", "X25519MLKEM768"},
		"old TLS exchange":   {Ref{Name: "RSA"}, model.SourceTLS, model.UsageKeyExchange, "Turn off"},
		"SSH key exchange":   {Ref{Name: "X25519"}, model.SourceSSH, "", "mlkem768x25519-sha256"},
		"code key exchange":  {Ref{Name: "ECDH"}, model.SourceCode, "", "ML-KEM-768"},
		"RSA encryption":     {Ref{Name: "RSA"}, model.SourceCode, model.UsageEncryption, "re-wrap"},
		"RSA signing":        {Ref{Name: "RS256"}, model.SourceCode, "", "ML-DSA"},
		"RSA, usage unknown": {Ref{Name: "RSA"}, model.SourceFiles, "", "If it signs"},
		"AES-128":            {Ref{Name: "AES", Size: 128}, model.SourceCode, "", "AES-256"},
		"AES, size unknown":  {Ref{Name: "AES"}, model.SourceCode, "", "Check the key size"},
		"SHA-1 hash":         {Ref{Name: "SHA-1"}, model.SourceCode, "", "hash length"},
		"HMAC-SHA-1":         {Ref{Name: "HMAC-SHA1"}, model.SourceCode, "", "HMAC-SHA-256"},
		"draft standard":     {Ref{Name: "FN-DSA"}, model.SourceCode, "", "final"},
		"NTRU Prime":         {Ref{Name: "sntrup761x25519-sha512"}, model.SourceSSH, "", "NIST"},
		"Blowfish":           {Ref{Name: "Blowfish"}, model.SourceSSH, "", "Replace this cipher"},
		"AES-256":            {Ref{Name: "AES", Size: 256}, model.SourceCode, "", ""},
		"ML-KEM":             {Ref{Name: "ML-KEM-768"}, model.SourceCode, "", ""},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			a, _ := Identify(tt.ref)
			got := Classify(model.Finding{Source: tt.source, Usage: tt.usage, Algorithm: a}).Recommendation
			if (tt.want == "") != (got == "") || !strings.Contains(got, tt.want) {
				t.Errorf("got %q, want it to contain %q", got, tt.want)
			}
		})
	}
}
