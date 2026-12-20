# hashlib.md5() in a comment
key = rsa.generate_private_key(  # want: py-rsa-keygen=RSA-2048
    public_exponent=65537,
    key_size=2048,
)
RSA.generate(1024)  # want: py-rsa-generate=RSA-1024
ec.generate_private_key(ec.SECP384R1())  # want: py-ec-keygen=EC P-384
key.sign(data, ec.ECDSA(algorithm))  # want: py-ecdsa=ECDSA
key.exchange(ec.ECDH(), peer)  # want: py-ecdh=ECDH
X25519PrivateKey.generate()  # want: py-curve25519=X25519
hashlib.sha1(data)  # want: py-hashlib=SHA-1
hashlib.new("sha3_256")  # want: py-hashlib=SHA3-256
hashes.SHA256()  # want: py-hashes=SHA-256
Cipher(algorithms.TripleDES(key), mode)  # want: py-cipher=3DES
DES3.new(key, DES3.MODE_CBC)  # want: py-cryptodome=3DES
MLKEM768PrivateKey.generate()  # want: py-pq=ML-KEM-768
ctx.minimum_version = ssl.TLSVersion.TLSv1  # want: py-tls10=TLS 1.0
ctx.minimum_version = ssl.TLSVersion.TLSv1_1  # want: py-tls11=TLS 1.1
ctx.minimum_version = ssl.TLSVersion.TLSv1_2
jwt.encode(claims, key, algorithm="PS256")  # want: jwt-algorithm=RSASSA-PSS with SHA-256
if len(commit_sha) == 40:  # want: sha1-length-assumption=SHA-1
    pass
