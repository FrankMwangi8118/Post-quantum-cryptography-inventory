package classify

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
)

// These functions read only the algorithm identifiers from DER, so they work
// for keys and certificates that crypto/x509 can't parse, such as ML-DSA.

var errTrailing = errors.New("trailing data")

// SPKIRef identifies the key in a SubjectPublicKeyInfo.
func SPKIRef(der []byte) (Ref, error) {
	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	if err := unmarshal(der, &spki); err != nil {
		return Ref{}, fmt.Errorf("parse public key info: %w", err)
	}
	ref := algorithmRef(spki.Algorithm)

	if r := idx.byOID[ref.OID]; r != nil && (r.name == nameRSA || r.name == nameRSAPSS) {
		var key struct{ N, E *big.Int }
		if err := unmarshal(spki.PublicKey.Bytes, &key); err != nil {
			return Ref{}, fmt.Errorf("parse RSA public key: %w", err)
		}
		ref.Size = key.N.BitLen()
	}
	return ref, nil
}

// PKCS8Ref identifies the algorithm of an unencrypted PKCS#8 private key. It
// decodes the header only and never touches the key itself. The size isn't in
// the header, so it's left empty.
func PKCS8Ref(der []byte) (Ref, error) {
	// encoding/asn1 ignores elements after the ones named here, which is where
	// the private key is.
	var header struct {
		Version   int
		Algorithm pkix.AlgorithmIdentifier
	}
	if err := unmarshal(der, &header); err != nil {
		// Don't wrap: an error must never carry bytes from a private key.
		return Ref{}, errors.New("parse PKCS#8 header: malformed")
	}
	return algorithmRef(header.Algorithm), nil
}

// CertificateSignatureRef identifies the algorithm a certificate was signed
// with. Use SPKIRef on RawSubjectPublicKeyInfo for the key inside it.
func CertificateSignatureRef(der []byte) (Ref, error) {
	var cert struct {
		TBS       asn1.RawValue
		Algorithm pkix.AlgorithmIdentifier
		Signature asn1.BitString
	}
	if err := unmarshal(der, &cert); err != nil {
		return Ref{}, fmt.Errorf("parse certificate: %w", err)
	}
	ref := algorithmRef(cert.Algorithm)

	if r := idx.byOID[ref.OID]; r != nil && r.name == nameRSAPSS {
		digest, err := pssDigest(cert.Algorithm.Parameters.FullBytes)
		if err != nil {
			return Ref{}, err
		}
		ref.Digest = digest
	}
	return ref, nil
}

// pssDigest reads the hash from RSASSA-PSS parameters. RFC 4055 makes SHA-1
// the default when it's left out.
func pssDigest(der []byte) (string, error) {
	var params struct {
		Hash pkix.AlgorithmIdentifier `asn1:"explicit,tag:0,optional"`
	}
	if err := unmarshal(der, &params); err != nil {
		return "", fmt.Errorf("parse RSASSA-PSS parameters: %w", err)
	}
	if len(params.Hash.Algorithm) == 0 {
		return nameSHA1, nil
	}
	oid := params.Hash.Algorithm.String()
	if a, ok := Identify(Ref{OID: oid}); ok {
		return a.Name, nil
	}
	return oid, nil
}

// algorithmRef reads the OID, plus the curve if the parameters name one.
func algorithmRef(id pkix.AlgorithmIdentifier) Ref {
	ref := Ref{OID: id.Algorithm.String()}
	var curveOID asn1.ObjectIdentifier
	if unmarshal(id.Parameters.FullBytes, &curveOID) == nil {
		ref.Curve = curveOID.String()
	}
	return ref
}

func unmarshal(der []byte, v any) error {
	rest, err := asn1.Unmarshal(der, v)
	if err != nil {
		return err
	}
	if len(rest) > 0 {
		return errTrailing
	}
	return nil
}
