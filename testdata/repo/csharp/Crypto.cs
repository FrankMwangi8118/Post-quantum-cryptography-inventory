var a = RSA.Create(2048); // want: cs-rsa-create=RSA-2048
var b = new RSACryptoServiceProvider(1024); // want: cs-rsa-new=RSA-1024
var c = ECDsa.Create(ECCurve.NamedCurves.nistP256); // want: cs-ecdsa=ECDSA P-256
var d = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP384); // want: cs-ecdh=ECDH P-384
var e = SHA1.HashData(data); // want: cs-hash=SHA-1
var f = new MD5CryptoServiceProvider(); // want: cs-hash-new=MD5
var g = TripleDES.Create(); // want: cs-cipher=3DES
var h = new AesGcm(key); // want: cs-aesgcm=AES-GCM
var i = SecurityAlgorithms.RsaSha256; // want: cs-jwt=RSA with SHA-256
var j = MLKem.GenerateKey(MLKemAlgorithm.MLKem768); // want: cs-pq=ML-KEM-768
var k = SslProtocols.Tls; // want: cs-tls10=TLS 1.0
var l = SslProtocols.Tls11; // want: cs-tls11=TLS 1.1
var m = SslProtocols.Tls12;
