## 0.3.7

 - **FIX**: require crypto_keys 0.3.2. ([128c35cd](https://github.com/appsup-dart/jose/commit/128c35cd0b3762fac0482d122b6f89bc93e54d2e))
 - **FIX**: check claims, key sizes and key set responses. ([a4853699](https://github.com/appsup-dart/jose/commit/a4853699e6c0b3106e31e92b3ec90748fa425724))
 - **FIX**: use a random content encryption key when the encrypted key of a JWE is invalid. ([e7213ef5](https://github.com/appsup-dart/jose/commit/e7213ef577e7c8be5f3f68d08028da7ba4cdb783))
 - **FIX**: apply the `use` parameter of a JWK that has no `alg`. ([796c7663](https://github.com/appsup-dart/jose/commit/796c76633aed1859c5c0ed671aa20190305ad8c1))
 - **FIX**: only accept a JWS in JsonWebToken.decodeAndVerify. ([ef4fbd23](https://github.com/appsup-dart/jose/commit/ef4fbd23c4a0ebc208432e4a1c91a5f48b3cfdf5))
 - **FIX**: reject signatures and recipients with a `crit` header parameter. ([9be489f1](https://github.com/appsup-dart/jose/commit/9be489f1087609bd2dcf1be5c86849ac59748f3a))
 - **FEAT**: add `understoodCriticalParameters` to accept critical header parameters. ([dba85631](https://github.com/appsup-dart/jose/commit/dba856318c5afe91c3efc46e1e44108068368655))

## 0.3.6

 - Bump "jose" to `0.3.6` to avoid false positive dependabot alerts ([#66](https://github.com/appsup-dart/jose/issues/66)).

## 0.3.5+2

 - **FIX**: ArgumentError.value should have both a name and message set. ([e6f71a32](https://github.com/appsup-dart/jose/commit/e6f71a322bddd61df2b6802a81e945682512aba7))
 - **DOCS**: fix ECDSA algorithm descriptions. ([7d65681b](https://github.com/appsup-dart/jose/commit/7d65681b17cca1e265642ef3cd8aa3fe8afab113))

## 0.3.5+1

 - **FIX**: try all keys when kid is absent. ([8fd48600](https://github.com/appsup-dart/jose/commit/8fd486004f267bd728372f2dc549c87ffb27fd19))
 - **FIX**: parse jws from json with multiple signatures ([#57](https://github.com/appsup-dart/jose/issues/57)). ([87215b78](https://github.com/appsup-dart/jose/commit/87215b7868f0402d9868928e8be756c0111b5cfb))
 - **FIX**: key_ops JWK field according to the RFC (pull request [#62](https://github.com/appsup-dart/jose/issues/62) from sgt). ([331df9ff](https://github.com/appsup-dart/jose/commit/331df9fff020e808b9bd902f453554afe82c80c9))
 - **FIX**: improved key resolution in JsonWebKeyStore. ([b07799aa](https://github.com/appsup-dart/jose/commit/b07799aac1f56a9a21483feac026272aab30cc5d))


## 0.3.5

 - **REFACTOR**: support for archive ^4.0.0. ([d6150a5a](https://github.com/appsup-dart/jose/commit/d6150a5aae365127936c821888e0923ac2ba45d3))
 - **FEAT**: support compressed data in jwe. ([4f1dd72d](https://github.com/appsup-dart/jose/commit/4f1dd72d1b764fa174e11546f47efbc68a83f37c))

## 0.3.4

 - **FEAT**: Support latest `package:http` ([#50](https://github.com/appsup-dart/jose/pull/50))


## 0.3.3

 - **FIX**: allow double values when converting to DateTime and Duration (pull request [#33](https://github.com/appsup-dart/jose/issues/33) from PixelToast). ([3b204b10](https://github.com/appsup-dart/jose/commit/3b204b10101c7db7dc275279dcc4090a1494d238))
 - **FIX**: type mismatch error on keyOperations getter (pull request [#37](https://github.com/appsup-dart/jose/issues/37) from samataro). ([8afde0fd](https://github.com/appsup-dart/jose/commit/8afde0fda8f0e5232e115dbeff25d2367b7521cb))
 - **FIX**: add missing keyId when constructing a JWK with EcPublicKey (pull request [#38](https://github.com/appsup-dart/jose/issues/38) from tallinn1960). ([b8d11f32](https://github.com/appsup-dart/jose/commit/b8d11f325914ead348ae97fa7e344eb3dca7ee8f))
 - **FIX**: use 12 byte iv with AESGCM (pull request [#39](https://github.com/appsup-dart/jose/issues/39) from tallinn1960). ([5b7e24da](https://github.com/appsup-dart/jose/commit/5b7e24da01fc3e782203ace5be9752055b54b33d))
 - **FIX**: make unprotected header in JWE optional (pull request [#43](https://github.com/appsup-dart/jose/issues/43) from heacare). ([aefeeb04](https://github.com/appsup-dart/jose/commit/aefeeb043fd5203314a691deaece87fb4fbc54c2))
 - **FEAT**: add support for es256k algorithm. ([a2d046a3](https://github.com/appsup-dart/jose/commit/a2d046a334a9060fc258610ce2e23c4865bfa3b3))


## 0.3.2

- Compatible with version `0.3.0` of `crypto_keys`

## 0.3.1

- JsonWebKey.parsePem handles CERTIFICATE
- `DefaultJsonWebKeySetLoader`: if possible, use HTTP headers to determine cache expiration. 

## 0.3.0

- Migrate null safety

## 0.2.2
- Bump `asn1lib` to 0.8.1.

## 0.2.1+1

- Fix docs

## 0.2.1

- Added JsonWebKey constructors for creating EC and RSA keys
- Added factory constructor for creating a JsonWebKey from crypto keys
- Added factory constructor for creating a JsonWebKey from a pem string
- Support for P-256K curve 

## 0.2.0

- Support RSAES-OAEP
- Allow x509 parameters in JWK
- JsonWebAlgorithm class
- Generating random non-symmetric keys
- cryptoKeyPair getter on JsonWebKey returning a `KeyPair` from `crypto_keys` package
- **Breaking Change**: loading jwk set from `package` or `file` url no longer supported by default. The new class 
`JsonWebKeySetLoader` can be used to override this behavior or manage the way jwk sets are loaded from an url. 

## 0.1.2

- Add `allowedAlgorithms` argument also in JWT

## 0.1.1

- Fix security issue: JWS with algorithm `none` was previously verified, 
now you can specify which algorithms are allowed and by default `none` is 
not allowed.  

## 0.1.0

- Initial version
