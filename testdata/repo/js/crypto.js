crypto.generateKeyPairSync('rsa', { // want: node-keypair=RSA-4096
  modulusLength: 4096,
})
crypto.createECDH('secp256k1') // want: node-ecdh=ECDH secp256k1
crypto.createDiffieHellman(1024) // want: node-dh=DH-1024
crypto.createSign('RSA-SHA256') // want: node-sign=RSA with SHA-256
crypto.createVerify('sha1') // want: node-sign=RSA with SHA-1
crypto.createHash('md5') // want: node-hash=MD5
crypto.createHmac('sha256', key) // want: node-hmac=HMAC-SHA-256
crypto.createCipheriv('aes-256-ctr', key, iv) // want: node-cipher=AES-256
CryptoJS.AES.encrypt(text, key) // want: cryptojs=AES
https.createServer({ minVersion: 'TLSv1' }) // want: node-tls10=TLS 1.0
https.createServer({ minVersion: 'TLSv1.1' }) // want: node-tls11=TLS 1.1
https.createServer({ minVersion: 'TLSv1.2' })
const isCommit = /^[0-9a-f]{40}$/ // want: sha1-length-assumption=SHA-1
