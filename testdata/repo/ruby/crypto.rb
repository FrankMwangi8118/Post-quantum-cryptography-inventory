OpenSSL::PKey::RSA.new(2048) # want: rb-rsa=RSA-2048
OpenSSL::PKey::EC.generate("prime256v1") # want: rb-ec=EC P-256
Digest::SHA1.hexdigest(data) # want: rb-digest=SHA-1
OpenSSL::Cipher.new("aes-128-gcm") # want: rb-cipher=AES-GCM-128
