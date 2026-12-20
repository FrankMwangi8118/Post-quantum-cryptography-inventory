ssh-keygen -q -t rsa -b 1024 -f key # want: ssh-keygen=RSA-1024
openssl genrsa -out key.pem 2048 # want: openssl-genrsa=RSA-2048
openssl req -x509 -newkey rsa:4096 -out cert.pem # want: openssl-newkey=RSA-4096
openssl ecparam -genkey -name prime256v1 # want: openssl-ecparam=EC P-256
