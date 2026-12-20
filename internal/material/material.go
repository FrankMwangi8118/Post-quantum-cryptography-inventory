// Package material describes keys and certificates as findings. The file and TLS
// scanners share it, so a certificate looks the same wherever it was seen.
package material

import (
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"math/big"
	"time"

	"github.com/FrankMwangi8118/pqc-inventory/internal/classify"
	"github.com/FrankMwangi8118/pqc-inventory/internal/model"
)

// Key describes a key or algorithm. Names the classifier doesn't know are kept.
func Key(ref classify.Ref, detail string) model.Finding {
	alg, _ := classify.Identify(ref)
	return model.Finding{AssetType: model.AssetKeyMaterial, Algorithm: alg, Detail: detail}
}

// Named is Key for something known only by name.
func Named(kind, detail string) model.Finding {
	return Key(classify.Ref{Name: kind}, detail)
}

// Unreadable is for things that are clearly cryptographic but can't be
// identified. They're reported rather than dropped.
func Unreadable(detail string) model.Finding { return Named("", detail) }

func fingerprint(spki []byte) string {
	sum := sha256.Sum256(spki)
	return hex.EncodeToString(sum[:])
}

// PublicKey describes a DER SubjectPublicKeyInfo.
func PublicKey(spki []byte, detail string) model.Finding {
	ref, err := classify.SPKIRef(spki)
	if err != nil {
		return Unreadable(detail)
	}
	f := Key(ref, detail)
	f.PublicKeySHA256 = fingerprint(spki)
	return f
}

// Certificate returns a finding for the key in a certificate and, unless it
// signed itself, one for the signature on it. Nothing relies on a
// certificate's signature over itself (ADR 0007).
func Certificate(der []byte) []model.Finding {
	sigRef, sigErr := classify.CertificateSignatureRef(der)
	signature, _ := classify.Identify(sigRef)

	cert, err := x509.ParseCertificate(der)
	if err != nil {
		cert, err = lenient(der)
	}
	if err != nil {
		f := Unreadable("certificate that couldn't be read")
		f.AssetType = model.AssetCertificate
		if sigErr == nil {
			f.Algorithm, f.Usage = signature, model.UsageSignature
			f.Detail = "signature on a certificate that couldn't be read"
		}
		return []model.Finding{f}
	}

	name := SubjectName(cert.Subject)
	info := &model.Certificate{
		Subject: cert.Subject.String(), Issuer: cert.Issuer.String(),
		NotBefore: cert.NotBefore.UTC(), NotAfter: cert.NotAfter.UTC(),
		SignatureAlgorithm: signature.String(),
		SelfSigned:         selfSigned(cert),
		CA:                 cert.IsCA || (cert.Version < 3 && selfSigned(cert)), // old roots predate the CA flag
	}
	key := PublicKey(cert.RawSubjectPublicKeyInfo, "certificate for "+name)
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

// lenient reads the main fields of a certificate crypto/x509
// rejects. Some old roots still in trust stores break today's rules, with a
// negative serial number for example. Extensions aren't read.
func lenient(der []byte) (*x509.Certificate, error) {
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

// SubjectName is a short name for people: the common name if there is one.
func SubjectName(n pkix.Name) string {
	if n.CommonName != "" {
		return n.CommonName
	}
	if s := n.String(); s != "" {
		return s
	}
	return "an empty subject"
}
