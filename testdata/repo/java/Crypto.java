class Crypto {
  /* Signature.getInstance("MD5withRSA") in a comment */
  void run() {
    KeyPairGenerator g = KeyPairGenerator.getInstance("RSA"); // want: java-keypair=RSA-3072
    g.initialize(3072);
    KeyPairGenerator e = KeyPairGenerator.getInstance("EC"); // want: java-keypair=EC P-256
    e.initialize(new ECGenParameterSpec("secp256r1"));





    Signature.getInstance("SHA1withRSA"); // want: java-signature=RSA with SHA-1
    Cipher.getInstance("AES/CBC/PKCS5Padding"); // want: java-cipher=AES
    Cipher.getInstance("DESede/CBC/PKCS5Padding"); // want: java-cipher=3DES
    KeyAgreement.getInstance("ECDH"); // want: java-agreement=ECDH
    KeyGenerator k = KeyGenerator.getInstance("AES"); // want: java-secretkey=AES-128
    k.init(128);
    MessageDigest.getInstance("SHA-1"); // want: java-hash=SHA-1
    Mac.getInstance("HmacSHA256"); // want: java-mac=HMAC-SHA-256
    DigestUtils.md5Hex(data); // want: java-digestutils=MD5
    SSLContext.getInstance("TLSv1"); // want: java-tls10=TLS 1.0
    SSLContext.getInstance("TLSv1.1"); // want: java-tls11=TLS 1.1
    SSLContext.getInstance("TLSv1.3");
    KeyPairGenerator.getInstance("ML-DSA-65"); // want: java-keypair=ML-DSA-65; pq-name=ML-DSA-65
  }
}
