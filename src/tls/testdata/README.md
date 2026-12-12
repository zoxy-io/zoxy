# TLS test fixtures — NOT secrets

`cert.pem` and `key.pem` are a throwaway self-signed P-256 certificate
and its private key, generated with the openssl CLI solely for the TLS
tests under `src/tls/` (DESIGN.md §4) — `Credentials.load` parses them,
and the engine tests drive a handshake with them. The
private key is committed **on purpose**: it signs nothing but these
in-memory test handshakes, is trusted by nothing, and must never be
reused anywhere. Regenerate freely:

```sh
openssl ecparam -name prime256v1 -genkey -noout -out key.pem
openssl req -new -x509 -key key.pem -subj "/CN=spike.zoxy.test" \
  -addext "subjectAltName=DNS:spike.zoxy.test" -days 3650 -out cert.pem
```

`rsa2048-key.pem` and `rsa2048-cert.pem` are a throwaway RSA-2048 key and
its self-signed certificate (#411), for `DNS:rsa.zoxy.test` and also
`DNS:spike.zoxy.test`, the ECDSA fixture's name, so one name has both key
types behind it. The engine tests, the smoke gate and the simulator use
them to check that ECDSA is chosen wherever a client can verify it, and
that an RSA-PSS handshake completes where it cannot.

`rsa4096-key.pem` and `rsa4096-cert.pem` are the largest RSA key zoxy
admits, for `DNS:rsa4096.zoxy.test`. They exist so `zig build
tls-heap-proof` can price the costliest key against
`libcrypto_heap_bytes_per_certificate`. Same warning as above: committed
on purpose, trusted by nothing.

```sh
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 \
  -out rsa2048-key.pem
openssl req -new -x509 -key rsa2048-key.pem -subj "/CN=rsa.zoxy.test" \
  -addext "subjectAltName=DNS:rsa.zoxy.test,DNS:spike.zoxy.test" \
  -days 3650 -sha256 -out rsa2048-cert.pem
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:4096 \
  -out rsa4096-key.pem
openssl req -new -x509 -key rsa4096-key.pem -subj "/CN=rsa4096.zoxy.test" \
  -addext "subjectAltName=DNS:rsa4096.zoxy.test" -days 3650 -out rsa4096-cert.pem
```

## Pairing fixtures (a key must be its certificate's)

`Credentials.load` refuses a key that is not its leaf's, and these give
its tests every path: matched and mismatched, per key kind and size. Same
warning as above: committed on purpose, trusted by nothing.

- `p384-key.pem` and `p384-cert.pem`: a P-384 pair for
  `DNS:p384.zoxy.test`, the other curve zssl signs on.
- `rsa2048-other-key.pem`: a second RSA-2048 key, the same size as
  `rsa2048-key.pem` but not that certificate's key.
- `rsa3065-key.pem` and `rsa3065-cert.pem`: an RSA pair whose modulus is
  exactly 3065 bits, a width `std.crypto`'s PSS verifier asserts on. Such
  a pair loads unchecked rather than crash or be refused. openssl's
  two-prime keygen lands on 3064 bits when asked for 3065, so this one
  has three primes. Keep the count when regenerating, and check that
  `openssl pkey -text` says 3065.

```sh
openssl ecparam -name secp384r1 -genkey -noout -out p384-key.pem
openssl req -new -x509 -key p384-key.pem -subj "/CN=p384.zoxy.test" \
  -addext "subjectAltName=DNS:p384.zoxy.test" -days 3650 -sha384 -out p384-cert.pem
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 \
  -out rsa2048-other-key.pem
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3065 \
  -pkeyopt rsa_keygen_primes:3 -out rsa3065-key.pem
openssl req -new -x509 -key rsa3065-key.pem -subj "/CN=rsa3065.zoxy.test" \
  -addext "subjectAltName=DNS:rsa3065.zoxy.test" -days 3650 -sha256 -out rsa3065-cert.pem
```

## Wildcard fixtures (#297, certificate selection's second tier)

Two self-signed leaves for `DNS:*.wild.zoxy.test`, one per key type, so
the simulator can ask a wildcard name and check which key type the
listener chooses: `wild-key.pem` and `wild-cert.pem` are a fresh P-256
pair, and `rsa2048-wild-cert.pem` is issued to `rsa2048-other-key.pem`
above, a key no other certificate here carries. Every leaf a listener
chooses among has a public key of its own, which is how a client can
tell which one it was shown. Valid 2019 to 2049, like the origin
fixtures below. Same warning as above: committed on purpose, trusted by
nothing.

```sh
openssl ecparam -name prime256v1 -genkey -noout -out wild-key.pem
openssl req -new -x509 -key wild-key.pem -subj "/CN=*.wild.zoxy.test" \
  -addext "subjectAltName=DNS:*.wild.zoxy.test" \
  -not_before 20190101000000Z -not_after 20490101000000Z -sha256 -out wild-cert.pem
openssl req -new -x509 -key rsa2048-other-key.pem -subj "/CN=*.wild.zoxy.test" \
  -addext "subjectAltName=DNS:*.wild.zoxy.test" \
  -not_before 20190101000000Z -not_after 20490101000000Z -sha256 -out rsa2048-wild-cert.pem
```

## The renewed fixture (#538)

`renewed-key.pem` and `renewed-cert.pem`: what `cert.pem`'s files hold once
it is renewed, for the same `DNS:spike.zoxy.test` under a fresh key, so a
client can tell which of the two it was shown. Valid 2019 to 2049. Same
warning as above: committed on purpose, trusted by nothing.

```sh
openssl ecparam -name prime256v1 -genkey -noout -out renewed-key.pem
openssl req -new -x509 -key renewed-key.pem -subj "/CN=spike.zoxy.test" \
  -addext "subjectAltName=DNS:spike.zoxy.test" \
  -not_before 20190101000000Z -not_after 20490101000000Z -sha256 -out renewed-cert.pem
```

## Origin trust fixtures (§7, TLS to an HTTP/2 origin)

A small PKI for the verifier that checks an origin's chain, valid 2019 to
2049 so the simulator's wall clock (2020 onward) sits inside it:

- `origin-ca.pem`: a P-256 CA (`CA:TRUE`), the trust anchor. Its key was
  deleted once it had signed the leaf; nothing more is ever issued from it.
- `origin-cert.pem` and `origin-key.pem`: the leaf it signed, for
  `DNS:origin.zoxy.test`, `CA:FALSE`, and its key, which a test origin
  serves with.
- `other-ca.pem`: an unrelated CA, to be the anchor a chain does *not*
  reach.
- The same leaf and key are also the second certificate a listener
  chooses by SNI (#297): the engine test and the smoke gate name
  `origin.zoxy.test` and check it is the one presented, which they can
  because `cert.pem` above covers another name.
- `rogue-cert.pem`: a certificate for `DNS:victim.zoxy.test` signed by the
  *leaf's* key. The leaf is not a CA, so a chain through it must be
  refused even though every signature in it verifies.

Same warning as above: throwaway, committed on purpose, trusted by
nothing outside these tests.

```sh
openssl ecparam -name prime256v1 -genkey -noout -out origin-ca-key.pem
openssl req -new -x509 -key origin-ca-key.pem -subj "/CN=zoxy test origin CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -not_before 20190101000000Z -not_after 20490101000000Z -out origin-ca.pem
openssl ecparam -name prime256v1 -genkey -noout -out origin-key.pem
openssl req -new -key origin-key.pem -subj "/CN=origin.zoxy.test" -out leaf.csr
openssl x509 -req -in leaf.csr -CA origin-ca.pem -CAkey origin-ca-key.pem \
  -set_serial 2 -not_before 20190101000000Z -not_after 20490101000000Z \
  -extfile leaf.ext -out origin-cert.pem   # leaf.ext: CA:FALSE, the SAN, serverAuth
```

## Client trust fixtures (#304, mutual TLS on a listener)

The same shape for the other direction, valid 2019 to 2049:

- `client-ca.pem`: a P-256 CA (`CA:TRUE`) a listener's `client_ca` trusts.
  Its key was deleted once it had signed the leaf.
- `client-cert.pem` and `client-key.pem`: the client leaf it signed,
  `CN=client.zoxy.test`, `CA:FALSE`, `extendedKeyUsage=clientAuth`, and
  its key, which a test client presents. Its SHA-256 fingerprint is
  `F1FD192CFF76490BAF1534F777226E96DBB03D9751A657648E0955116D0D4FCB`.

`other-ca.pem` above serves as the anchor a client chain does *not*
reach, and `origin-ca.pem` as a CA certificate presented as a client,
which must be refused for being a CA. Same warning: throwaway, committed
on purpose, trusted by nothing outside these tests.

```sh
openssl ecparam -name prime256v1 -genkey -noout -out client-ca-key.pem
openssl req -new -x509 -key client-ca-key.pem -subj "/CN=zoxy test client CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -not_before 20190101000000Z -not_after 20490101000000Z -out client-ca.pem
openssl ecparam -name prime256v1 -genkey -noout -out client-key.pem
openssl req -new -key client-key.pem -subj "/CN=client.zoxy.test" -out leaf.csr
openssl x509 -req -in leaf.csr -CA client-ca.pem -CAkey client-ca-key.pem \
  -set_serial 2 -not_before 20190101000000Z -not_after 20490101000000Z \
  -extfile leaf.ext -out client-cert.pem   # leaf.ext: CA:FALSE, clientAuth
```

## A peer key std cannot verify (#441)

A chain that verifies, over a key `std.crypto`'s RSA-PSS verifier
asserts on. The engine and origin-client tests present it from each
side and check that the handshake is refused rather than the process
stopped (zoxy-io/zssl#23). Valid 2019 to 2049, like the trust fixtures
above.

- `rsa3065-ca.pem`: a P-256 CA (`CA:TRUE`), the anchor. Its key was
  deleted once it had signed the leaf.
- `rsa3065-issued-cert.pem`: the leaf it signed for `rsa3065-key.pem`
  (the pairing fixture above, 3065 bits), `DNS:rsa3065.zoxy.test`,
  `CA:FALSE`, with both serverAuth and clientAuth, so one leaf can be
  both an origin and a mutual-TLS client.

Same warning: throwaway, committed on purpose, trusted by nothing
outside these tests.

```sh
openssl ecparam -name prime256v1 -genkey -noout -out rsa3065-ca-key.pem
openssl req -new -x509 -key rsa3065-ca-key.pem -subj "/CN=zoxy test RSA-3065 CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -not_before 20190101000000Z -not_after 20490101000000Z -out rsa3065-ca.pem
openssl req -new -key rsa3065-key.pem -subj "/CN=rsa3065.zoxy.test" -out leaf.csr
openssl x509 -req -in leaf.csr -CA rsa3065-ca.pem -CAkey rsa3065-ca-key.pem \
  -set_serial 2 -not_before 20190101000000Z -not_after 20490101000000Z \
  -extfile leaf.ext -out rsa3065-issued-cert.pem
# leaf.ext: CA:FALSE, the SAN, serverAuth and clientAuth
```
