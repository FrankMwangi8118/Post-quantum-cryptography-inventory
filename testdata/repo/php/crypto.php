<?php
openssl_pkey_new(['private_key_bits' => 2048]); // want: php-rsa-bits=RSA-2048
openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'secp384r1']); // want: php-ec=EC P-384
openssl_sign($data, $sig, $key); // want: php-sign=RSA
openssl_public_encrypt($data, $out, $key); // want: php-encrypt=RSA
openssl_encrypt($data, 'aes-256-cbc', $key); // want: php-cipher=AES-256
$h = md5($data); // want: php-hash=MD5
$h = hash('sha256', $data); // want: php-hash-call=SHA-256
$h = hash_hmac('sha1', $data, $key); // want: php-hmac=HMAC-SHA-1
$h = $this->md5($data);
