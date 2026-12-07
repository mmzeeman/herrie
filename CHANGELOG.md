# Changelog
All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.1.0]
### Changed
  Made '448' the default curve.
### Added
- Four named-curve DH functions as herrie-specific extensions, selected through
  the protocol name: `BP384` and `BP512` (Brainpool, RFC 5639) and `P384` and
  `P521` (NIST P-curves). None of them is a defined Noise DH function. Each is
  only available when its curve is present in `crypto:supports(curves)`.
- `herrie_crypto:ecdh_curve/1`, mapping a Noise DH function onto the curve
  name used by OTP's `crypto` module.
- Public-key validation for the named-curve functions: remote keys must have
  exactly `dhpklen` bytes, start with `0x04` (uncompressed), and lie on the
  curve. An invalid key makes the handshake return
  `{error, {bad_data, {invalid_public_key, Token}}}`.
- Secret-key validation in `herrie_keypair:new/3`: imported secrets must have
  the exact private key length for every DH function. For the named-curve
  functions the secret must also satisfy `1 <= d < q`, otherwise
  `{invalid_secret_key, Type}` is raised. OpenSSL does not reject out-of-range
  scalars.
- Fixed ECDH test vectors for the four curves, cross-checked against the
  OpenSSL CLI.

## [1.0.1]
### Added
- herrie_crypto:dhpklen/1 to prepare for curves which have a different key length compared
  to the output length.
### Changed
- Prevent atom exhaustion by using list_to_existing_atom to derive the protocol from a
  name.

## [1.0.0]
### Added
- herrie_crypto:hash/2 and herrie_crypto:hmac/3 now take iodata() as input and prevent copying of data.
- herrie_crypto:wrap/1 to normalize/wrap raw keys into zero-arity functions.
### Changed
- Redacted sensitive data in connection process to prevent leaking of secrets.
- Clear finilized handshake secrets from record to prevent leaking of secrets.
- herrie_crypto:hmac/3 now uses crypto:mac/4 for all supported hashes, including blake2.
- The secret key in #kp record from herrie_keypair is now retrieved by calling a zero-arity function.
- The ck (chain) key in #noise_ss record from herrie_sym_state is now retrieved by calling a zero-arity function.
- The cipher key in #noise_cs record from herrie_cipher_state is now retrieved by calling a zero-arity function.
- herrie_cipher_state:key/1 and herrie_sym_state:ck/1 are no longer exported in production builds (test-only).

## [1.0.0]
### Added
- herrie_encrypt_with_ad_iolist, which prevents extra copying of ciphertext and tags
### Changed
- Changed all module names from enoise_ to herrie_ to be able to release on hex with fixes.
- Fixed AESGCM rekey

## [Unreleased]
### Added
- Support for 448 DH function and Blake2s hash function.
- Support for one-way patterns: `n`, `k`, and `x`.
- Support for deferred patterns: `nk1`, `nx1`, `x1n`, `x1k`, `xk1`, `x1k1`,
  `x1x`, `xx1`, `x1x1`, `k1n`, `k1k`, `kk1`, `k1k1`, `k1x`, `kx1`, `k1x1`,
  `i1n`, `i1k`, `ik1`, `i1k1`, `i1x`, `ix1`, and `i1x1`
### Changed
- Using `crypto` over `enacl` (and removing a call to `get_stacktrace/1`) makes `enoise`
  up to date for (at least) OTP-27.
- Added test dependency `eqwalizer_support` to enable checking types with Eqwalizer.
### Removed
- The dependency on `enacl` is not needed anymore, OTP's `crypto` library now cover all
  necessary operations.

## [1.2.0] - 2021-10-28
### Added
### Changed
- Use the new AEAD crypto interface introduced in OTP 22. This makes `enoise` OPT 24 compatible
  but it also means it no longer works on OTP 21 and earlier. You can't win them all.
- Fixed ChaChaPoly20 rekey
### Removed

## [1.1.0] - 2020-09-24
### Added
Include [Cacaphony](https://github.com/centromere/cacophony) test vectors.
### Changed
Updated `enacl` to version [1.1.1](https://github.com/jlouis/enacl/releases/tag/v1.1.1).
Fixed some imprecise type specifications.
### Removed

## [1.0.1] - 2018-12-21
### Added
### Changed
Improved argument checks and error handling in handshake (in particular related to empty
hand shake messages).
### Removed

## [1.0] - 2018-10-09
Initial version the following map describe what is supported:
```
#{ hs_pattern => [nn, kn, nk, kk, nx, kx, xn, in, xk, ik, xx, ix]
 , hash       => [blake2b, sha256, sha512]
 , cipher     => ['ChaChaPoly', 'AESGCM']
 , dh         => [dh25519] }
```

[Unreleased]: https://github.com/aeternity/aesophia_cli/compare/v1.2.0...HEAD
[1.2.0]: https://github.com/aeternity/aesophia_cli/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/aeternity/aesophia_cli/compare/v1.0.1...v1.1.0
[1.0.1]: https://github.com/aeternity/aesophia_cli/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/aeternity/enoise/releases/tag/v1.0.0
