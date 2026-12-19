package files

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"math"
	"math/big"
	"strings"
	"time"

	"software.sslmate.com/src/go-pkcs12"

	"github.com/FrankMwangi8118/pqc-inventory/internal/classify"
	"github.com/FrankMwangi8118/pqc-inventory/internal/model"
)

// maxKeySize is the largest private key given to crypto/x509, which does
// arithmetic on it. An RSA-16384 key is about 9 KB.
const maxKeySize = 16 << 10

func keyFinding(ref classify.Ref, detail string) model.Finding {
	alg, _ := classify.Identify(ref)
	return model.Finding{AssetType: model.AssetKeyMaterial, Algorithm: alg, Detail: detail}
}

func named(kind, detail string) model.Finding {
	return keyFinding(classify.Ref{Name: kind}, detail)
}

// unreadable is for things that are clearly cryptographic but can't be
// identified. They're reported rather than dropped.
func unreadable(detail string) model.Finding { return named("", detail) }

func keystore(detail string) model.Finding { return unreadable(detail) }

func privateKey(f model.Finding, encrypted bool) model.Finding {
	f.PrivateKey = &model.PrivateKey{Encrypted: encrypted}
	return f
}

func fingerprint(spki []byte) string {
	sum := sha256.Sum256(spki)
	return hex.EncodeToString(sum[:])
}

// spkiFinding describes a DER SubjectPublicKeyInfo.
func spkiFinding(spki []byte, detail string) model.Finding {
	ref, err := classify.SPKIRef(spki)
	if err != nil {
		return unreadable(detail)
	}
	f := keyFinding(ref, detail)
	f.PublicKeySHA256 = fingerprint(spki)
	return f
}

func publicFinding(pub crypto.PublicKey, detail string) (model.Finding, bool) {
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return model.Finding{}, false
	}
	return spkiFinding(spki, detail), true
}

func rsaFinding(n, e *big.Int, detail string) model.Finding {
	if e.IsInt64() && e.Int64() > 0 && e.Int64() < 1<<31 {
		if f, ok := publicFinding(&rsa.PublicKey{N: n, E: int(e.Int64())}, detail); ok {
			return f
		}
	}
	return keyFinding(classify.Ref{Name: "RSA", Size: n.BitLen()}, detail)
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
			return keyFinding(classify.Ref{Name: "DSA", Size: key.P.BitLen()}, detail)
		}
	case "":
		return pkcs8(der, detail)
	}
	return named(kind, detail)
}

func pkcs8(der []byte, detail string) model.Finding {
	ref, err := classify.PKCS8Ref(der)
	if err != nil {
		return unreadable(detail)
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
		return keyFinding(ref, detail)
	}
	if len(der) > maxKeySize {
		return keyFinding(ref, detail)
	}
	if key, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		if k, ok := key.(interface{ Public() crypto.PublicKey }); ok {
			if f, ok := publicFinding(k.Public(), detail); ok {
				return f
			}
		}
	}
	// Go can't derive this one's public key, but the header names its type.
	return keyFinding(ref, detail)
}

// derKey recognises a bare DER key. Unlike PEM there's no label, so it only
// accepts structures with a known algorithm.
func derKey(der []byte) (model.Finding, bool) {
	if ref, err := classify.SPKIRef(der); err == nil {
		if _, known := classify.Identify(ref); known {
			return spkiFinding(der, "public key"), true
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
		return privateKey(unreadable("private key, encrypted"), true), true
	}
	return model.Finding{}, false
}

func dhParameters(der []byte) []model.Finding {
	var params struct{ P, G *big.Int }
	if _, err := asn1.Unmarshal(der, &params); err != nil {
		return []model.Finding{unreadable("Diffie-Hellman parameters")}
	}
	return []model.Finding{keyFinding(classify.Ref{Name: "DH", Size: params.P.BitLen()}, "Diffie-Hellman parameters")}
}

// certificate returns a finding for the key in a certificate and, unless it
// signed itself, one for the signature on it. Nothing relies on a
// certificate's signature over itself (ADR 0007).
func certificate(der []byte) []model.Finding {
	sigRef, sigErr := classify.CertificateSignatureRef(der)
	signature, _ := classify.Identify(sigRef)

	cert, err := x509.ParseCertificate(der)
	if err != nil {
		cert, err = lenientCertificate(der)
	}
	if err != nil {
		f := unreadable("certificate that couldn't be read")
		f.AssetType = model.AssetCertificate
		if sigErr == nil {
			f.Algorithm, f.Usage = signature, model.UsageSignature
			f.Detail = "signature on a certificate that couldn't be read"
		}
		return []model.Finding{f}
	}

	name := subject(cert.Subject)
	info := &model.Certificate{
		Subject: cert.Subject.String(), Issuer: cert.Issuer.String(),
		NotBefore: cert.NotBefore.UTC(), NotAfter: cert.NotAfter.UTC(),
		SignatureAlgorithm: signature.String(),
		SelfSigned:         selfSigned(cert),
		CA:                 cert.IsCA || (cert.Version < 3 && selfSigned(cert)), // old roots predate the CA flag
	}
	key := spkiFinding(cert.RawSubjectPublicKeyInfo, "certificate for "+name)
	key.AssetType, key.Certificate = model.AssetCertificate, info
	if p := key.Algorithm.Primitive; p != model.PrimitiveKEM && p != model.PrimitiveKeyAgree {
		key.Usage = model.UsageSignature
	}
	if info.SelfSigned {
		return []model.Finding{key}
	}
	return []model.Finding{key, {
		AssetType: model.AssetAlgorithm, Usage: model.UsageSignature, Algorithm: signature,
		Certificate: info, Detail: "signature on the certificate for " + name,
	}}
}

// lenientCertificate reads the main fields of a certificate crypto/x509
// rejects. Some old roots still in trust stores break today's rules, with a
// negative serial number for example. Extensions aren't read.
func lenientCertificate(der []byte) (*x509.Certificate, error) {
	var outer struct {
		TBS struct {
			Version   int `asn1:"optional,explicit,default:0,tag:0"`
			Serial    *big.Int
			Signature pkix.AlgorithmIdentifier
			Issuer    asn1.RawValue
			Validity  struct{ NotBefore, NotAfter time.Time }
			Subject   asn1.RawValue
			PublicKey asn1.RawValue
		}
	}
	if _, err := asn1.Unmarshal(der, &outer); err != nil {
		return nil, err
	}
	tbs := outer.TBS
	c := &x509.Certificate{
		Raw: der, Version: tbs.Version + 1,
		RawIssuer: tbs.Issuer.FullBytes, RawSubject: tbs.Subject.FullBytes,
		RawSubjectPublicKeyInfo: tbs.PublicKey.FullBytes,
		NotBefore:               tbs.Validity.NotBefore, NotAfter: tbs.Validity.NotAfter,
	}
	for raw, name := range map[*asn1.RawValue]*pkix.Name{&tbs.Issuer: &c.Issuer, &tbs.Subject: &c.Subject} {
		var rdn pkix.RDNSequence
		if _, err := asn1.Unmarshal(raw.FullBytes, &rdn); err != nil {
			return nil, err
		}
		name.FillFromRDNSequence(&rdn)
	}
	// Without extensions, a self-signed certificate is taken for a root.
	c.IsCA = selfSigned(c)
	return c, nil
}

func selfSigned(c *x509.Certificate) bool {
	return string(c.RawSubject) == string(c.RawIssuer) &&
		(len(c.AuthorityKeyId) == 0 || string(c.AuthorityKeyId) == string(c.SubjectKeyId))
}

// subject is a short name for people: the common name if there is one.
func subject(n pkix.Name) string {
	if n.CommonName != "" {
		return n.CommonName
	}
	if s := n.String(); s != "" {
		return s
	}
	return "an empty subject"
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
		found := certificate(cert.Raw)
		for _, c := range chain {
			found = append(found, certificate(c.Raw)...)
		}
		f := unreadable("private key in PKCS#12 with no password")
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
			found = append(found, certificate(c.Raw)...)
		}
		return found
	}
	return []model.Finding{keystore("PKCS#12 keystore that couldn't be read")}
}
