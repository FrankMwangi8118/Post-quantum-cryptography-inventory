package classify

import (
	"strings"

	"github.com/FrankMwangi8118/pqc-inventory/internal/model"
)

// Canonical names used in code as well as in the table.
const (
	nameRSA    = "RSA"
	nameRSAPSS = "RSASSA-PSS"
	nameDSA    = "DSA"
	nameDH     = "DH"
	nameEC     = "EC"
	nameAES    = "AES"
	nameDES    = "DES"
	name3DES   = "3DES"
	nameRC4    = "RC4"
	nameMD5    = "MD5"
	nameSHA1   = "SHA-1"
	nameFNDSA  = "FN-DSA"
	nameHQC    = "HQC"
	nameSNTRUP = "sntrup761x25519-sha512"
)

// row is one algorithm, or one variant of it. The first OID is the one
// reported when the algorithm was identified by name.
type row struct {
	name, param, digest string
	primitive           model.Primitive
	quantum             model.Quantum
	bits                int // classical security strength
	level               int // NIST post-quantum category
	oids                []string
	aliases             []string
}

const (
	vulnerable = model.QuantumVulnerable
	weakened   = model.QuantumWeakened
	resistant  = model.QuantumResistant
	pqSafe     = model.QuantumSafe
)

// table is the whole classifier's knowledge of algorithms. Names and aliases
// are matched without case or punctuation, so "sha256WithRSAEncryption" and
// "SHA256-with-RSA-encryption" are the same.
//
// Strengths follow NIST SP 800-57 part 1; for hashes they are collision
// resistance. RSA, DSA, DH and curve strengths depend on the key, so they're
// computed in Identify.
var table = []row{
	// RSA
	{name: nameRSA, primitive: model.PrimitivePKE, quantum: vulnerable, oids: []string{"1.2.840.113549.1.1.1"}, aliases: []string{"rsaEncryption", "RSASSA-PKCS1-v1_5"}},
	{name: nameRSA, param: "OAEP", primitive: model.PrimitivePKE, quantum: vulnerable, oids: []string{"1.2.840.113549.1.1.7"}, aliases: []string{"RSA-OAEP", "RSAES-OAEP"}},
	{name: nameRSA, digest: nameMD5, primitive: model.PrimitiveSignature, quantum: vulnerable, oids: []string{"1.2.840.113549.1.1.4"}, aliases: []string{"md5WithRSAEncryption", "MD5withRSA", "MD5-RSA", "RSA-MD5"}},
	// ssh-rsa as a signature algorithm means SHA-1. As a key type in a .pub
	// file it doesn't, so file collectors must identify those keys as "RSA".
	{name: nameRSA, digest: nameSHA1, primitive: model.PrimitiveSignature, quantum: vulnerable, oids: []string{"1.2.840.113549.1.1.5", "1.3.14.3.2.29"}, aliases: []string{"sha1WithRSAEncryption", "SHA1withRSA", "SHA1-RSA", "RSA-SHA1", "ssh-rsa"}},
	{name: nameRSA, digest: "SHA-224", primitive: model.PrimitiveSignature, quantum: vulnerable, oids: []string{"1.2.840.113549.1.1.14"}, aliases: []string{"sha224WithRSAEncryption", "SHA224withRSA"}},
	{name: nameRSA, digest: "SHA-256", primitive: model.PrimitiveSignature, quantum: vulnerable, oids: []string{"1.2.840.113549.1.1.11"}, aliases: []string{"sha256WithRSAEncryption", "SHA256withRSA", "SHA256-RSA", "RSA-SHA256", "RS256", "rsa-sha2-256"}},
	{name: nameRSA, digest: "SHA-384", primitive: model.PrimitiveSignature, quantum: vulnerable, oids: []string{"1.2.840.113549.1.1.12"}, aliases: []string{"sha384WithRSAEncryption", "SHA384withRSA", "SHA384-RSA", "RSA-SHA384", "RS384"}},
	{name: nameRSA, digest: "SHA-512", primitive: model.PrimitiveSignature, quantum: vulnerable, oids: []string{"1.2.840.113549.1.1.13"}, aliases: []string{"sha512WithRSAEncryption", "SHA512withRSA", "SHA512-RSA", "RSA-SHA512", "RS512", "rsa-sha2-512"}},
	{name: nameRSAPSS, primitive: model.PrimitiveSignature, quantum: vulnerable, oids: []string{"1.2.840.113549.1.1.10"}, aliases: []string{"RSA-PSS"}},
	{name: nameRSAPSS, digest: "SHA-256", primitive: model.PrimitiveSignature, quantum: vulnerable, aliases: []string{"PS256", "SHA256-RSAPSS"}},
	{name: nameRSAPSS, digest: "SHA-384", primitive: model.PrimitiveSignature, quantum: vulnerable, aliases: []string{"PS384", "SHA384-RSAPSS"}},
	{name: nameRSAPSS, digest: "SHA-512", primitive: model.PrimitiveSignature, quantum: vulnerable, aliases: []string{"PS512", "SHA512-RSAPSS"}},

	// Finite-field DSA and Diffie-Hellman
	{name: nameDSA, primitive: model.PrimitiveSignature, quantum: vulnerable, oids: []string{"1.2.840.10040.4.1"}, aliases: []string{"dsaEncryption"}},
	{name: nameDSA, digest: nameSHA1, primitive: model.PrimitiveSignature, quantum: vulnerable, oids: []string{"1.2.840.10040.4.3"}, aliases: []string{"dsa-with-SHA1", "SHA1withDSA", "DSA-SHA1", "ssh-dss"}},
	{name: nameDSA, digest: "SHA-224", primitive: model.PrimitiveSignature, quantum: vulnerable, oids: []string{"2.16.840.1.101.3.4.3.1"}, aliases: []string{"dsa-with-SHA224", "SHA224withDSA"}},
	{name: nameDSA, digest: "SHA-256", primitive: model.PrimitiveSignature, quantum: vulnerable, oids: []string{"2.16.840.1.101.3.4.3.2"}, aliases: []string{"dsa-with-SHA256", "SHA256withDSA", "DSA-SHA256"}},
	{name: nameDH, primitive: model.PrimitiveKeyAgree, quantum: vulnerable, oids: []string{"1.2.840.113549.1.3.1", "1.2.840.10046.2.1"}, aliases: []string{"Diffie-Hellman", "DHE", "dhKeyAgreement", "FFDHE"}},
	{name: nameDH, param: "1024", primitive: model.PrimitiveKeyAgree, quantum: vulnerable, aliases: []string{"diffie-hellman-group1-sha1"}},

	// Elliptic curves. EC is a bare key, which can sign or agree keys.
	{name: nameEC, primitive: model.PrimitiveOther, quantum: vulnerable, oids: []string{"1.2.840.10045.2.1"}, aliases: []string{"id-ecPublicKey", "ECC"}},
	{name: "ECDSA", primitive: model.PrimitiveSignature, quantum: vulnerable},
	{name: "ECDSA", digest: nameSHA1, primitive: model.PrimitiveSignature, quantum: vulnerable, oids: []string{"1.2.840.10045.4.1"}, aliases: []string{"ecdsa-with-SHA1", "SHA1withECDSA", "ECDSA-SHA1"}},
	{name: "ECDSA", digest: "SHA-224", primitive: model.PrimitiveSignature, quantum: vulnerable, oids: []string{"1.2.840.10045.4.3.1"}, aliases: []string{"ecdsa-with-SHA224", "SHA224withECDSA"}},
	{name: "ECDSA", digest: "SHA-256", primitive: model.PrimitiveSignature, quantum: vulnerable, oids: []string{"1.2.840.10045.4.3.2"}, aliases: []string{"ecdsa-with-SHA256", "SHA256withECDSA", "ECDSA-SHA256", "ES256"}},
	{name: "ECDSA", digest: "SHA-384", primitive: model.PrimitiveSignature, quantum: vulnerable, oids: []string{"1.2.840.10045.4.3.3"}, aliases: []string{"ecdsa-with-SHA384", "SHA384withECDSA", "ECDSA-SHA384", "ES384"}},
	{name: "ECDSA", digest: "SHA-512", primitive: model.PrimitiveSignature, quantum: vulnerable, oids: []string{"1.2.840.10045.4.3.4"}, aliases: []string{"ecdsa-with-SHA512", "SHA512withECDSA", "ECDSA-SHA512", "ES512"}},
	{name: "ECDH", primitive: model.PrimitiveKeyAgree, quantum: vulnerable, oids: []string{"1.3.132.1.12"}, aliases: []string{"ECDHE", "id-ecDH", "XDH", "ECDiffieHellman"}},
	{name: "EdDSA", primitive: model.PrimitiveSignature, quantum: vulnerable},
	{name: "Ed25519", primitive: model.PrimitiveSignature, quantum: vulnerable, bits: 128, oids: []string{"1.3.101.112"}, aliases: []string{"ssh-ed25519"}},
	{name: "Ed448", primitive: model.PrimitiveSignature, quantum: vulnerable, bits: 224, oids: []string{"1.3.101.113"}},
	{name: "X25519", primitive: model.PrimitiveKeyAgree, quantum: vulnerable, bits: 128, oids: []string{"1.3.101.110"}, aliases: []string{"Curve25519"}},
	{name: "X448", primitive: model.PrimitiveKeyAgree, quantum: vulnerable, bits: 224, oids: []string{"1.3.101.111"}, aliases: []string{"Curve448"}},

	// Symmetric ciphers. Without a key size AES can't be judged.
	{name: nameAES, primitive: model.PrimitiveBlockCipher, quantum: model.QuantumUnknown},
	{name: nameAES, param: "128", primitive: model.PrimitiveBlockCipher, quantum: weakened, bits: 128, level: 1, oids: []string{"2.16.840.1.101.3.4.1.2", "2.16.840.1.101.3.4.1.1"}, aliases: []string{"AES-128", "AES-128-CBC", "AES-128-ECB", "AES-128-CTR"}},
	{name: nameAES, param: "192", primitive: model.PrimitiveBlockCipher, quantum: resistant, bits: 192, level: 3, oids: []string{"2.16.840.1.101.3.4.1.22", "2.16.840.1.101.3.4.1.21"}, aliases: []string{"AES-192", "AES-192-CBC", "AES-192-ECB", "AES-192-CTR"}},
	{name: nameAES, param: "256", primitive: model.PrimitiveBlockCipher, quantum: resistant, bits: 256, level: 5, oids: []string{"2.16.840.1.101.3.4.1.42", "2.16.840.1.101.3.4.1.41"}, aliases: []string{"AES-256", "AES-256-CBC", "AES-256-ECB", "AES-256-CTR"}},
	{name: "AES-GCM", primitive: model.PrimitiveAE, quantum: model.QuantumUnknown},
	{name: "AES-GCM", param: "128", primitive: model.PrimitiveAE, quantum: weakened, bits: 128, level: 1, oids: []string{"2.16.840.1.101.3.4.1.6"}, aliases: []string{"AES-128-GCM", "A128GCM"}},
	{name: "AES-GCM", param: "192", primitive: model.PrimitiveAE, quantum: resistant, bits: 192, level: 3, oids: []string{"2.16.840.1.101.3.4.1.26"}, aliases: []string{"AES-192-GCM", "A192GCM"}},
	{name: "AES-GCM", param: "256", primitive: model.PrimitiveAE, quantum: resistant, bits: 256, level: 5, oids: []string{"2.16.840.1.101.3.4.1.46"}, aliases: []string{"AES-256-GCM", "A256GCM"}},
	{name: "ChaCha20", primitive: model.PrimitiveStreamCipher, quantum: resistant, bits: 256, level: 5},
	{name: "ChaCha20-Poly1305", primitive: model.PrimitiveAE, quantum: resistant, bits: 256, level: 5, oids: []string{"1.2.840.113549.1.9.16.3.18"}},
	{name: name3DES, primitive: model.PrimitiveBlockCipher, quantum: weakened, bits: 112, oids: []string{"1.2.840.113549.3.7"}, aliases: []string{"TripleDES", "DESede", "DES-EDE3", "DES-EDE3-CBC", "DES3", "TDEA"}},
	{name: nameDES, primitive: model.PrimitiveBlockCipher, quantum: weakened, bits: 56, oids: []string{"1.3.14.3.2.7"}, aliases: []string{"DES-CBC"}},
	{name: nameRC4, primitive: model.PrimitiveStreamCipher, quantum: weakened, oids: []string{"1.2.840.113549.3.4"}, aliases: []string{"ARC4", "ARCFOUR"}},

	{name: "Blowfish", primitive: model.PrimitiveBlockCipher, quantum: weakened, aliases: []string{"blowfish-cbc"}},
	{name: "CAST-128", primitive: model.PrimitiveBlockCipher, quantum: weakened, bits: 128, aliases: []string{"cast128-cbc", "CAST5"}},

	// Hashes. MD5 and SHA-1 have practical collisions, so they have no
	// collision strength to report.
	{name: nameMD5, primitive: model.PrimitiveHash, quantum: weakened, oids: []string{"1.2.840.113549.2.5"}},
	{name: nameSHA1, primitive: model.PrimitiveHash, quantum: weakened, oids: []string{"1.3.14.3.2.26"}, aliases: []string{"SHA"}},
	{name: "SHA-224", primitive: model.PrimitiveHash, quantum: weakened, bits: 112, oids: []string{"2.16.840.1.101.3.4.2.4"}},
	{name: "SHA-256", primitive: model.PrimitiveHash, quantum: resistant, bits: 128, level: 2, oids: []string{"2.16.840.1.101.3.4.2.1"}},
	{name: "SHA-384", primitive: model.PrimitiveHash, quantum: resistant, bits: 192, level: 4, oids: []string{"2.16.840.1.101.3.4.2.2"}},
	{name: "SHA-512", primitive: model.PrimitiveHash, quantum: resistant, bits: 256, level: 5, oids: []string{"2.16.840.1.101.3.4.2.3"}},
	{name: "SHA-512/224", primitive: model.PrimitiveHash, quantum: weakened, bits: 112, oids: []string{"2.16.840.1.101.3.4.2.5"}},
	{name: "SHA-512/256", primitive: model.PrimitiveHash, quantum: resistant, bits: 128, level: 2, oids: []string{"2.16.840.1.101.3.4.2.6"}},
	{name: "SHA3-224", primitive: model.PrimitiveHash, quantum: weakened, bits: 112, oids: []string{"2.16.840.1.101.3.4.2.7"}},
	{name: "SHA3-256", primitive: model.PrimitiveHash, quantum: resistant, bits: 128, level: 2, oids: []string{"2.16.840.1.101.3.4.2.8"}},
	{name: "SHA3-384", primitive: model.PrimitiveHash, quantum: resistant, bits: 192, level: 4, oids: []string{"2.16.840.1.101.3.4.2.9"}},
	{name: "SHA3-512", primitive: model.PrimitiveHash, quantum: resistant, bits: 256, level: 5, oids: []string{"2.16.840.1.101.3.4.2.10"}},

	{name: "BLAKE2b", primitive: model.PrimitiveHash, quantum: resistant, bits: 256, aliases: []string{"BLAKE2b512"}},
	{name: "BLAKE2s", primitive: model.PrimitiveHash, quantum: resistant, bits: 128, aliases: []string{"BLAKE2s256"}},
	{name: "BLAKE3", primitive: model.PrimitiveHash, quantum: resistant, bits: 128},

	// HMAC doesn't rely on collision resistance, so MD5 and SHA-1 inside it are
	// outdated rather than broken.
	{name: "HMAC", primitive: model.PrimitiveMAC, quantum: resistant},
	{name: "HMAC", param: "MD5", digest: nameMD5, primitive: model.PrimitiveMAC, quantum: weakened, oids: []string{"1.2.840.113549.2.6", "1.3.6.1.5.5.8.1.1"}, aliases: []string{"HMAC-MD5", "hmacWithMD5"}},
	{name: "HMAC", param: "SHA-1", digest: nameSHA1, primitive: model.PrimitiveMAC, quantum: weakened, oids: []string{"1.2.840.113549.2.7", "1.3.6.1.5.5.8.1.2"}, aliases: []string{"HMAC-SHA1", "hmacWithSHA1"}},
	{name: "HMAC", param: "SHA-224", digest: "SHA-224", primitive: model.PrimitiveMAC, quantum: resistant, oids: []string{"1.2.840.113549.2.8"}, aliases: []string{"HMAC-SHA224", "hmacWithSHA224"}},
	{name: "HMAC", param: "SHA-256", digest: "SHA-256", primitive: model.PrimitiveMAC, quantum: resistant, bits: 256, oids: []string{"1.2.840.113549.2.9"}, aliases: []string{"HMAC-SHA256", "hmacWithSHA256", "HS256"}},
	{name: "HMAC", param: "SHA-384", digest: "SHA-384", primitive: model.PrimitiveMAC, quantum: resistant, bits: 384, oids: []string{"1.2.840.113549.2.10"}, aliases: []string{"HMAC-SHA384", "hmacWithSHA384", "HS384"}},
	{name: "HMAC", param: "SHA-512", digest: "SHA-512", primitive: model.PrimitiveMAC, quantum: resistant, bits: 512, oids: []string{"1.2.840.113549.2.11"}, aliases: []string{"HMAC-SHA512", "hmacWithSHA512", "HS512"}},

	// Post-quantum KEMs
	{name: "ML-KEM", primitive: model.PrimitiveKEM, quantum: pqSafe, aliases: []string{"Kyber"}},
	{name: "ML-KEM", param: "512", primitive: model.PrimitiveKEM, quantum: pqSafe, bits: 128, level: 1, oids: []string{"2.16.840.1.101.3.4.4.1"}, aliases: []string{"ML-KEM-512"}},
	{name: "ML-KEM", param: "768", primitive: model.PrimitiveKEM, quantum: pqSafe, bits: 192, level: 3, oids: []string{"2.16.840.1.101.3.4.4.2"}, aliases: []string{"ML-KEM-768"}},
	{name: "ML-KEM", param: "1024", primitive: model.PrimitiveKEM, quantum: pqSafe, bits: 256, level: 5, oids: []string{"2.16.840.1.101.3.4.4.3"}, aliases: []string{"ML-KEM-1024"}},
	{name: nameHQC, primitive: model.PrimitiveKEM, quantum: pqSafe},

	// Hybrid TLS groups, also by code point
	{name: "X25519MLKEM768", primitive: model.PrimitiveCombiner, quantum: pqSafe, bits: 192, level: 3, aliases: []string{"0x11EC"}},
	{name: "SecP256r1MLKEM768", primitive: model.PrimitiveCombiner, quantum: pqSafe, bits: 192, level: 3, aliases: []string{"0x11EB"}},
	{name: "SecP384r1MLKEM1024", primitive: model.PrimitiveCombiner, quantum: pqSafe, bits: 256, level: 5, aliases: []string{"0x11ED"}},

	// Hybrid SSH key exchange
	{name: "mlkem768x25519-sha256", primitive: model.PrimitiveCombiner, quantum: pqSafe, bits: 192, level: 3},
	{name: "mlkem768nistp256-sha256", primitive: model.PrimitiveCombiner, quantum: pqSafe, bits: 192, level: 3},
	{name: "mlkem1024nistp384-sha384", primitive: model.PrimitiveCombiner, quantum: pqSafe, bits: 256, level: 5},
	{name: nameSNTRUP, primitive: model.PrimitiveCombiner, quantum: pqSafe, aliases: []string{"sntrup761x25519-sha512@openssh.com"}},

	// Post-quantum signatures
	{name: "ML-DSA", primitive: model.PrimitiveSignature, quantum: pqSafe, aliases: []string{"Dilithium"}},
	{name: "ML-DSA", param: "44", primitive: model.PrimitiveSignature, quantum: pqSafe, bits: 128, level: 2, oids: []string{"2.16.840.1.101.3.4.3.17", "2.16.840.1.101.3.4.3.32"}, aliases: []string{"ML-DSA-44"}},
	{name: "ML-DSA", param: "65", primitive: model.PrimitiveSignature, quantum: pqSafe, bits: 192, level: 3, oids: []string{"2.16.840.1.101.3.4.3.18", "2.16.840.1.101.3.4.3.33"}, aliases: []string{"ML-DSA-65"}},
	{name: "ML-DSA", param: "87", primitive: model.PrimitiveSignature, quantum: pqSafe, bits: 256, level: 5, oids: []string{"2.16.840.1.101.3.4.3.19", "2.16.840.1.101.3.4.3.34"}, aliases: []string{"ML-DSA-87"}},
	{name: "SLH-DSA", primitive: model.PrimitiveSignature, quantum: pqSafe, aliases: []string{"SPHINCS+"}},
	slhDSA("SHA2-128s", 1, "20", "35"),
	slhDSA("SHA2-128f", 1, "21", "36"),
	slhDSA("SHA2-192s", 3, "22", "37"),
	slhDSA("SHA2-192f", 3, "23", "38"),
	slhDSA("SHA2-256s", 5, "24", "39"),
	slhDSA("SHA2-256f", 5, "25", "40"),
	slhDSA("SHAKE-128s", 1, "26", "41"),
	slhDSA("SHAKE-128f", 1, "27", "42"),
	slhDSA("SHAKE-192s", 3, "28", "43"),
	slhDSA("SHAKE-192f", 3, "29", "44"),
	slhDSA("SHAKE-256s", 5, "30", "45"),
	slhDSA("SHAKE-256f", 5, "31", "46"),
	{name: nameFNDSA, primitive: model.PrimitiveSignature, quantum: pqSafe, aliases: []string{"Falcon"}},
	{name: "LMS", primitive: model.PrimitiveSignature, quantum: pqSafe, oids: []string{"1.2.840.113549.1.9.16.3.17"}, aliases: []string{"HSS", "HSS/LMS"}},
	{name: "XMSS", primitive: model.PrimitiveSignature, quantum: pqSafe, oids: []string{"1.3.6.1.5.5.7.6.34", "1.3.6.1.5.5.7.6.35"}, aliases: []string{"XMSS^MT"}},
}

// slhDSA builds a row for one FIPS 205 parameter set. The second OID is its
// pre-hash variant.
func slhDSA(param string, level int, pure, prehash string) row {
	const arc = "2.16.840.1.101.3.4.3."
	bits := map[int]int{1: 128, 3: 192, 5: 256}[level]
	return row{
		name: "SLH-DSA", param: param, primitive: model.PrimitiveSignature, quantum: pqSafe,
		bits: bits, level: level,
		oids:    []string{arc + pure, arc + prehash},
		aliases: []string{"SLH-DSA-" + param},
	}
}

// curve is a named elliptic curve used with EC, ECDSA or ECDH.
type curve struct {
	name    string
	bits    int
	oid     string
	aliases []string
}

var curves = []curve{
	{"P-224", 112, "1.3.132.0.33", []string{"secp224r1", "nistp224"}},
	{"P-256", 128, "1.2.840.10045.3.1.7", []string{"secp256r1", "prime256v1", "nistp256"}},
	{"P-384", 192, "1.3.132.0.34", []string{"secp384r1", "nistp384"}},
	{"P-521", 256, "1.3.132.0.35", []string{"secp521r1", "nistp521"}},
	{"secp256k1", 128, "1.3.132.0.10", nil},
}

// paramKey finds a row again from an already identified algorithm.
type paramKey struct{ name, param string }

type index struct {
	byName  map[string]*row
	byOID   map[string]*row
	byParam map[paramKey]*row
	curves  map[string]*curve // by normalised name and by OID
}

// idx is built once and only read afterwards.
var idx = buildIndex()

func buildIndex() index {
	ix := index{map[string]*row{}, map[string]*row{}, map[paramKey]*row{}, map[string]*curve{}}
	for i := range table {
		r := &table[i]
		for _, n := range r.lookupNames() {
			ix.byName[normalise(n)] = r
		}
		for _, oid := range r.oids {
			ix.byOID[oid] = r
		}
		k := paramKey{r.name, r.param}
		if _, ok := ix.byParam[k]; !ok {
			ix.byParam[k] = r
		}
	}
	for i := range curves {
		c := &curves[i]
		ix.curves[normalise(c.name)] = c
		ix.curves[c.oid] = c
		for _, a := range c.aliases {
			ix.curves[normalise(a)] = c
		}
	}
	return ix
}

// lookupNames lists the names that identify this row. A variant is only found
// by its aliases: its bare name belongs to the general row.
func (r row) lookupNames() []string {
	if r.param == "" && r.digest == "" {
		return append([]string{r.name}, r.aliases...)
	}
	return r.aliases
}

// normalise drops case and the punctuation people disagree about.
func normalise(s string) string {
	return strings.NewReplacer("-", "", "_", "", " ", "", "/", "", ".", "").Replace(strings.ToLower(s))
}
