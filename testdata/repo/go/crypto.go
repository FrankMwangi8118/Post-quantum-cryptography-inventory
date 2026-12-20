// Package sample is scanned, never compiled.
package sample

func keys() {
	rsa.GenerateKey(rand.Reader, 2048)               // want: go-rsa-keygen=RSA-2048
	rsa.GenerateKey(rand.Reader, bits)               // want: go-rsa-keygen=RSA
	rsa.EncryptOAEP(h, rand.Reader, pub, msg, nil)   // want: go-rsa-encrypt=RSA
	rsa.SignPSS(rand.Reader, key, hash, digest, nil) // want: go-rsa-sign=RSA
	dsa.GenerateKey(key, rand.Reader)                // want: go-dsa=DSA
	ecdsa.GenerateKey(elliptic.P256(), rand.Reader)  // want: go-ecdsa-keygen=ECDSA P-256
	ecdsa.SignASN1(rand.Reader, key, digest)         // want: go-ecdsa-sign=ECDSA
	ed25519.Sign(key, msg)                           // want: go-ed25519=Ed25519
	ecdh.P384().GenerateKey(rand.Reader)             // want: go-ecdh=ECDH P-384
	ecdh.X25519().GenerateKey(rand.Reader)           // want: go-x25519=X25519
	md5.New()                                        // want: go-hash=MD5
	sha256.Sum256(data)                              // want: go-hash=SHA-256
	sha512.New384()                                  // want: go-sha384=SHA-384
	aes.NewCipher(key)                               // want: go-aes=AES
	rc4.NewCipher(key)                               // want: go-des-rc4=RC4
	des.NewTripleDESCipher(key)                      // want: go-3des=3DES
	chacha20poly1305.NewX(key)                       // want: go-chacha=ChaCha20-Poly1305
	mlkem.GenerateKey768()                           // want: go-mlkem=ML-KEM-768
	mldsa65.Verify(pub, msg, nil, sig)               // want: go-mldsa=ML-DSA-65
	cfg.MinVersion = tls.VersionTLS10                // want: go-tls10=TLS 1.0
	cfg.MinVersion = tls.VersionTLS11                // want: go-tls11=TLS 1.1
	cfg.MinVersion = tls.VersionTLS12
	jwt.New(jwt.SigningMethodRS256) // want: jwt-algorithm=RSA with SHA-256
	// rsa.GenerateKey(rand.Reader, 1024) is only mentioned here.
	url := "https://example.com/" + md5.Sum(data) // want: go-hash=MD5
}
