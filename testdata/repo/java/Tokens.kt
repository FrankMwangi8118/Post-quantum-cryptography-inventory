val alg = JWSAlgorithm.ES384 // want: jwt-algorithm=ECDSA with SHA-384
val decoder = NimbusJwtDecoder.withJwkSetUri(uri).build() // want: spring-jwt-decoder=RSA with SHA-256
