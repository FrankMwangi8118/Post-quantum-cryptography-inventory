#include <openssl/evp.h>
void run(void) {
  RSA_generate_key_ex(rsa, 2048, e, NULL); // want: c-rsa-keygen=RSA-2048
  EC_KEY_new_by_curve_name(NID_X9_62_prime256v1); // want: c-ec-nid=EC P-256
  EVP_EC_gen("P-521"); // want: c-ec-gen=EC P-521
  ECDSA_do_sign(digest, len, key); // want: c-ecdsa=ECDSA
  ECDH_compute_key(out, len, pub, key, NULL); // want: c-ecdh=ECDH
  DH_generate_key(dh); // want: c-dh=DH
  *cipher = EVP_aes_128_cbc(); // want: c-evp-cipher=AES-128
  cipher = EVP_des_ede3_cbc(); // want: c-evp-cipher=3DES
  md = EVP_sha1(); // want: c-evp-hash=SHA-1
  MD5_Init(&ctx); // want: c-hash=MD5
  SSL_CTX_set_min_proto_version(ctx, TLS1_VERSION); // want: c-tls10=TLS 1.0
  SSL_CTX_set_min_proto_version(ctx, TLS1_1_VERSION); // want: c-tls11=TLS 1.1
  SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
}
