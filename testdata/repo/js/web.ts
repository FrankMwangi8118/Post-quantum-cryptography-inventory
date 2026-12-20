await subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign']) // want: webcrypto=ECDSA P-256
await subtle.generateKey({ name: 'AES-GCM', length: 128 }, true, ['encrypt']) // want: webcrypto=AES-GCM-128
const groups = 'X25519MLKEM768' // want: pq-hybrid=X25519MLKEM768
