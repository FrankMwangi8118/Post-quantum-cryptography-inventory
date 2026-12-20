package files

import (
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"encoding/pem"
	"strings"

	"github.com/FrankMwangi8118/pqc-inventory/internal/material"
	"github.com/FrankMwangi8118/pqc-inventory/internal/model"
)

// parse finds everything cryptographic in a file by looking at its content,
// since keys turn up under any name.
func parse(data []byte, name string) []model.Finding {
	found := parsePEM(data)
	found = append(found, parseSSHPublicKeys(data, name)...)
	if len(found) > 0 {
		return found
	}
	if len(data) < 4 {
		return nil
	}
	switch binary.BigEndian.Uint32(data) {
	case 0xFEEDFEED:
		return []model.Finding{keystore("Java keystore (JKS), contents not inspected")}
	case 0xCECECECE:
		return []model.Finding{keystore("Java keystore (JCEKS), contents not inspected")}
	}
	if data[0] == 0x30 { // every DER file starts with a SEQUENCE
		return parseDER(data)
	}
	return nil
}

var (
	pemBegin  = []byte("-----BEGIN ")
	pemDashes = []byte("-----")
)

// parsePEM reads PEM blocks wherever they are in the file: indented in YAML,
// or on one line with \n escapes in JSON, as well as in ordinary PEM files.
func parsePEM(data []byte) []model.Finding {
	var found []model.Finding
	line, counted := 1, 0
	for pos := 0; ; {
		i := bytes.Index(data[pos:], pemBegin)
		if i < 0 {
			return found
		}
		start := pos + i
		pos = start + len(pemBegin)

		n := bytes.Index(data[pos:], pemDashes)
		if n < 0 {
			return found
		}
		if n > 64 {
			continue
		}
		label := string(data[pos : pos+n])
		end := []byte("-----END " + label + "-----")
		rest := data[pos:]
		if next := bytes.Index(rest, pemBegin); next >= 0 {
			rest = rest[:next]
		}
		n = bytes.Index(rest, end)
		if n < 0 {
			continue
		}
		stop := pos + n + len(end)

		// Placeholders and code that only mentions PEM don't decode.
		block, _ := pem.Decode(unwrap(data[start:stop]))
		pos = stop
		if block == nil || len(block.Bytes) == 0 {
			continue
		}
		line += bytes.Count(data[counted:start], []byte("\n"))
		counted = start
		for _, f := range parseBlock(block) {
			f.Location.Line = line
			found = append(found, f)
		}
	}
}

// unwrap undoes JSON-style escapes and indentation around a PEM block.
func unwrap(b []byte) []byte {
	b = bytes.ReplaceAll(b, []byte(`\r`), nil)
	b = bytes.ReplaceAll(b, []byte(`\n`), []byte("\n"))
	lines := bytes.Split(b, []byte("\n"))
	for i := range lines {
		lines[i] = bytes.TrimSpace(lines[i])
	}
	return append(bytes.Join(lines, []byte("\n")), '\n')
}

func parseBlock(block *pem.Block) []model.Finding {
	der := block.Bytes
	switch block.Type {
	case "CERTIFICATE", "X509 CERTIFICATE":
		return material.Certificate(der)
	case "TRUSTED CERTIFICATE": // OpenSSL appends trust settings
		var first asn1.RawValue
		if _, err := asn1.Unmarshal(der, &first); err == nil {
			der = first.FullBytes
		}
		return material.Certificate(der)
	case "CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST":
		if csr, err := x509.ParseCertificateRequest(der); err == nil {
			f := material.PublicKey(csr.RawSubjectPublicKeyInfo, "certificate request for "+material.SubjectName(csr.Subject))
			f.Usage = model.UsageSignature
			return []model.Finding{f}
		}
		return []model.Finding{material.Unreadable("certificate request")}
	case "PUBLIC KEY":
		return []model.Finding{material.PublicKey(der, "public key")}
	case "RSA PUBLIC KEY":
		if n, e, ok := rsaPublicNumbers(der, false); ok {
			return []model.Finding{rsaFinding(n, e, "public key")}
		}
		return []model.Finding{material.Unreadable("public key")}
	case "DH PARAMETERS", "X9.42 DH PARAMETERS":
		return dhParameters(der)
	case "ENCRYPTED PRIVATE KEY":
		return []model.Finding{privateKey(material.Unreadable("private key, encrypted"), true)}
	case "OPENSSH PRIVATE KEY":
		return []model.Finding{openSSHPrivateKey(der)}
	case "PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", "DSA PRIVATE KEY":
		kind := strings.TrimSpace(strings.TrimSuffix(block.Type, "PRIVATE KEY"))
		if strings.Contains(block.Headers["Proc-Type"], "ENCRYPTED") {
			f := material.Named(kind, "private key, encrypted")
			return []model.Finding{privateKey(f, true)}
		}
		return []model.Finding{privateKey(plainPrivateKey(kind, der), false)}
	}
	return nil
}

func parseDER(der []byte) []model.Finding {
	if _, err := x509.ParseCertificate(der); err == nil {
		return material.Certificate(der)
	}
	if isPKCS12(der) {
		return pkcs12Contents(der)
	}
	if f, ok := derKey(der); ok {
		return []model.Finding{f}
	}
	return nil
}
