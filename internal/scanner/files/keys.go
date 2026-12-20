package files

import (
	"crypto"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math"
	"math/big"
	"strings"

	"software.sslmate.com/src/go-pkcs12"

	"github.com/FrankMwangi8118/pqc-inventory/internal/classify"
	"github.com/FrankMwangi8118/pqc-inventory/internal/material"
	"github.com/FrankMwangi8118/pqc-inventory/internal/model"
)

// maxKeySize is the largest private key given to crypto/x509, which does
// arithmetic on it. An RSA-16384 key is about 9 KB.
const maxKeySize = 16 << 10

func keystore(detail string) model.Finding { return material.Unreadable(detail) }

func privateKey(f model.Finding, encrypted bool) model.Finding {
	f.PrivateKey = &model.PrivateKey{Encrypted: encrypted}
	return f
}

func publicFinding(pub crypto.PublicKey, detail string) (model.Finding, bool) {
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return model.Finding{}, false
	}
	return material.PublicKey(spki, detail), true
}

func rsaFinding(n, e *big.Int, detail string) model.Finding {
	if e.IsInt64() && e.Int64() > 0 && e.Int64() < 1<<31 {
		if f, ok := publicFinding(&rsa.PublicKey{N: n, E: int(e.Int64())}, detail); ok {
			return f
		}
	}
	return material.Key(classify.Ref{Name: "RSA", Size: n.BitLen()}, detail)
}

// rsaPublicNumbers reads the modulus and exponent of a PKCS#1 key. In a
// private key they come first, and encoding/asn1 ignores what follows, so the
// secret numbers are never decoded.
func rsaPublicNumbers(der []byte, private bool) (n, e *big.Int, ok bool) {
	if private {
		var key struct {
			Version int
			N, E    *big.Int
		}
		if _, err := asn1.Unmarshal(der, &key); err != nil {
			return nil, nil, false
		}
		n, e = key.N, key.E
	} else {
		var key struct{ N, E *big.Int }
		if _, err := asn1.Unmarshal(der, &key); err != nil {
			return nil, nil, false
		}
		n, e = key.N, key.E
	}
	return n, e, n.Sign() > 0 && e.Sign() > 0
}

// plainPrivateKey describes an unencrypted key by its public half. kind is the
// word before "PRIVATE KEY" in the PEM label, empty for PKCS#8. Parser errors
// are dropped on purpose, so they can't carry key bytes out.
func plainPrivateKey(kind string, der []byte) model.Finding {
	const detail = "private key, not encrypted"
	switch kind {
	case "RSA":
		if n, e, ok := rsaPublicNumbers(der, true); ok {
			return rsaFinding(n, e, detail)
		}
	case "EC":
		if len(der) > maxKeySize {
			break
		}
		if key, err := x509.ParseECPrivateKey(der); err == nil {
			if f, ok := publicFinding(&key.PublicKey, detail); ok {
				return f
			}
		}
	case "DSA":
		var key struct {
			Version int
			P       *big.Int
		}
		if _, err := asn1.Unmarshal(der, &key); err == nil {
			return material.Key(classify.Ref{Name: "DSA", Size: key.P.BitLen()}, detail)
		}
	case "":
		return pkcs8(der, detail)
	}
	return material.Named(kind, detail)
}

func pkcs8(der []byte, detail string) model.Finding {
	ref, err := classify.PKCS8Ref(der)
	if err != nil {
		return material.Unreadable(detail)
	}
	if alg, _ := classify.Identify(ref); alg.Name == "RSA" {
		var key struct {
			Version   int
			Algorithm pkix.AlgorithmIdentifier
			Key       []byte
		}
		if _, err := asn1.Unmarshal(der, &key); err == nil {
			if n, e, ok := rsaPublicNumbers(key.Key, true); ok {
				return rsaFinding(n, e, detail)
			}
		}
		return material.Key(ref, detail)
	}
	if len(der) > maxKeySize {
		return material.Key(ref, detail)
	}
	if key, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		if k, ok := key.(interface{ Public() crypto.PublicKey }); ok {
			if f, ok := publicFinding(k.Public(), detail); ok {
				return f
			}
		}
	}
	// Go can't derive this one's public key, but the header names its type.
	return material.Key(ref, detail)
}

// derKey recognises a bare DER key. Unlike PEM there's no label, so it only
// accepts structures with a known algorithm.
func derKey(der []byte) (model.Finding, bool) {
	if ref, err := classify.SPKIRef(der); err == nil {
		if _, known := classify.Identify(ref); known {
			return material.PublicKey(der, "public key"), true
		}
	}
	if ref, err := classify.PKCS8Ref(der); err == nil {
		if _, known := classify.Identify(ref); known {
			return privateKey(pkcs8(der, "private key, not encrypted"), false), true
		}
	}
	if len(der) <= maxKeySize {
		if _, err := x509.ParsePKCS1PrivateKey(der); err == nil {
			return privateKey(plainPrivateKey("RSA", der), false), true
		}
		if _, err := x509.ParseECPrivateKey(der); err == nil {
			return privateKey(plainPrivateKey("EC", der), false), true
		}
	}
	var encrypted struct {
		Algorithm pkix.AlgorithmIdentifier
		Data      []byte
	}
	const pkcs5 = "1.2.840.113549.1.5." // password-based encryption schemes
	if rest, err := asn1.Unmarshal(der, &encrypted); err == nil && len(rest) == 0 &&
		strings.HasPrefix(encrypted.Algorithm.Algorithm.String(), pkcs5) {
		return privateKey(material.Unreadable("private key, encrypted"), true), true
	}
	return model.Finding{}, false
}

func dhParameters(der []byte) []model.Finding {
	var params struct{ P, G *big.Int }
	if _, err := asn1.Unmarshal(der, &params); err != nil {
		return []model.Finding{material.Unreadable("Diffie-Hellman parameters")}
	}
	return []model.Finding{material.Key(classify.Ref{Name: "DH", Size: params.P.BitLen()}, "Diffie-Hellman parameters")}
}

func isPKCS12(der []byte) bool {
	var pfx struct {
		Version  int
		AuthSafe struct{ Type asn1.ObjectIdentifier }
	}
	_, err := asn1.Unmarshal(der, &pfx)
	return err == nil && pfx.Version == 3 && strings.HasPrefix(pfx.AuthSafe.Type.String(), "1.2.840.113549.1.7.")
}

// iterationLimit is the most password-hashing rounds worth running. Current
// advice is under a million; a hostile file can ask for billions.
const iterationLimit = 2_000_000

// maxIterations finds the largest iteration count in a PKCS#12 file, which is
// always an INTEGER straight after the salt's OCTET STRING.
func maxIterations(der []byte, depth int) int64 {
	if depth > 32 {
		return 0
	}
	var most int64
	afterSalt := false
	for len(der) > 0 {
		var v asn1.RawValue
		rest, err := asn1.Unmarshal(der, &v)
		if err != nil {
			return most
		}
		der = rest
		isOctets := v.Class == asn1.ClassUniversal && v.Tag == asn1.TagOctetString
		if afterSalt && v.Class == asn1.ClassUniversal && v.Tag == asn1.TagInteger {
			n := new(big.Int).SetBytes(v.Bytes)
			if !n.IsInt64() {
				return math.MaxInt64
			}
			most = max(most, n.Int64())
		}
		afterSalt = isOctets
		if v.IsCompound || isOctets { // octet strings wrap more DER
			most = max(most, maxIterations(v.Bytes, depth+1))
		}
	}
	return most
}

// pkcs12Contents looks inside a PKCS#12 file only if it has no password.
// Guessing passwords isn't this tool's job.
func pkcs12Contents(der []byte) []model.Finding {
	if maxIterations(der, 0) > iterationLimit {
		return []model.Finding{keystore("PKCS#12 keystore with an extreme iteration count, contents not inspected")}
	}
	key, cert, chain, err := pkcs12.DecodeChain(der, "")
	if err == nil {
		found := material.Certificate(cert.Raw)
		for _, c := range chain {
			found = append(found, material.Certificate(c.Raw)...)
		}
		f := material.Unreadable("private key in PKCS#12 with no password")
		if k, ok := key.(interface{ Public() crypto.PublicKey }); ok {
			if pf, ok := publicFinding(k.Public(), f.Detail); ok {
				f = pf
			}
		}
		return append(found, privateKey(f, false))
	}
	if errors.Is(err, pkcs12.ErrIncorrectPassword) {
		return []model.Finding{keystore("PKCS#12 keystore, password-protected, contents not inspected")}
	}
	if certs, err := pkcs12.DecodeTrustStore(der, ""); err == nil {
		var found []model.Finding
		for _, c := range certs {
			found = append(found, material.Certificate(c.Raw)...)
		}
		return found
	}
	return []model.Finding{keystore("PKCS#12 keystore that couldn't be read")}
}
