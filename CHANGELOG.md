# Changelog

## Unreleased

- Return network errors as `CKR_DEVICE_REMOVED` from `C_GetSlotInfo`
- Include `HostNotFound` into network errors
- Return AES key sizes in bytes not bits

## [3.0.1][] (2026-10-21)

- Explicitely reject compromised emSign intermediary certificates
- Add missing environment variable to error message
- Add `v5.0` tag to test matrix
- Do not report `CKA_DERIVE` as true for EC keys (ECDSA, EdDSA and Brainpool), as NetHSM only supports signing with them
- Set `CKA_DECRYPT` and `CKA_SIGN` for RSA keys according to the key mechanisms reported by the NetHSM
- Set `CKA_DECRYPT` and `CKA_SIGN` for AES keys according to the key mechanisms reported by the NetHSM

[3.0.1]: https://github.com/Nitrokey/nethsm-pkcs11/releases/tag/v3.0.1
[Full Changelog](https://github.com/Nitrokey/nethsm-pkcs11/compare/v3.0.0...v3.0.1)

## [3.0.0][] (2026-09-03)

### Breaking Changes

- Add support for labels on the NetHSM (requires NetHSM v5.0 or later):
  - Add support for `CKA_LABEL` to `C_SetAttributeValue`
  - Map `CKA_LABEL` to the NetHSM label instead of the NetHSM key ID when enumerating, generating, importing or changing keys and certiciates


### Bugfixes

- Return correct signature length for Curve25519 keys when calling `C_Sign` with `pSignature` set to a null pointer.

### Compatibility

- This release is fully compatible with NetHSM v5.0.
- This release is generally compatible with NetHSM v1.0, v2.0, v2.1, v2.2, v3.0 and v4.0 but not all features are available on these versions (as indicated in the changelog entries).

### Migration

- For applications using `CKA_LABEL` attributes, the NetHSM must be updated to v5.0 before updating the PKCS11 module.
  Also, the label must be set to the key ID for all keys used by the application.
- If the application using the PKCS11 module does not use `CKA_LABEL` attributes, no special steps are required.

[3.0.0]: https://github.com/Nitrokey/nethsm-pkcs11/releases/tag/v3.0.0
[Full Changelog](https://github.com/Nitrokey/nethsm-pkcs11/compare/v2.2.0...v3.0.0)

## [2.2.0][] (2026-04-23)

### Features

- Add `disable_threads` and `disable_thread_pool` config options

### Bugfixes

- Fix panic if multiple instances are configured and too many instances become unavailable ([#313](https://github.com/Nitrokey/nethsm-pkcs11/issues/313))
- Fix argument handling in `C_Initialize`:
  - Remove unnecessary version check so that the argument is handled at all.
  - Correctly handle `null` arguments and initialize the thread state consistently.
  - Return an error if some but not all of the `CreateMutex`, `DestroyMutex`, `LockMutex` and `UnlockMutex` fields are set.

[2.2.0]: https://github.com/Nitrokey/nethsm-pkcs11/releases/tag/v2.2.0
[Full Changelog](https://github.com/Nitrokey/nethsm-pkcs11/compare/v2.1.0...v2.2.0)

## [2.1.0][] (2026-02-27)

### Features

- Add signing for Windows binary.
- Encode PKCS11 IDs that are not valid NetHSM IDs ([#294](https://github.com/Nitrokey/nethsm-pkcs11/issues/294), requires NetHSM v3.0 or later).
  These key IDs are representend on the NetHSM using the prefix `0---` and the hex-encoded PKCS11 ID.
  Previously, using such key IDs caused an error.
- Add Windows version information for builds in the GitHub pipeline.

### Other Changes

- Updated CI pipeline to test with Fedora `42`, `43`, and Debian `13`.
- Add default derive for ObjectKind enum.
- Update `bytes`, `time`, `cryptoki-sys`, and `ureq` dependencies.

[2.1.0]: https://github.com/Nitrokey/nethsm-pkcs11/releases/tag/v2.1.0
[Full Changelog](https://github.com/Nitrokey/nethsm-pkcs11/compare/v2.0.0...v2.1.0)

## [2.0.0][] (2025-10-15)

This release adds support for the new features introduced in [NetHSM v3.0](https://github.com/Nitrokey/nethsm/releases/tag/v3.0) and improves the key ID handling.

### Breaking Changes

- Remove support for EC_P224 keys
- Remove `enable_set_attribute_value` config option
- Reject invalid IDs when creating or changing objects

### Features

- Add support for EC_P256K1, BrainpoolP256, BrainpoolP384 and BrainpoolP512 keys (requires NetHSM v3.0 or later)
- Implement `C_SetAttributeValue` for `CKA_ID` to support renaming keys (requires NetHSM v3.0 or later)
- Add `CKF_ENCRYPT` flag for `CKM_RSA_PKCS`

### Bugfixes

- Fix ID validation. The new requirements are:
  - The ID must not be empty and not be longer than 128 characters.
  - The first character must be in the range `a`-`z`, `A-Z` or `0`-`9`.
  - The remaining characters must be in the range `a`-`z`, `A-Z` or `0`-`9` or one of the characters `.`, `-`, `_`.
  - The characters `.`, `-` and `_` can only be used with NetHSM v3.0 or later.

### Bugfixes

- Remove corresponding certificate and public key objects from the cache if a private key is deleted ([#260](https://github.com/Nitrokey/nethsm-pkcs11/issues/260))

### Compatibility

- This release is fully compatible with NetHSM v3.1.
- This release is generally compatible with NetHSM v1.0, v2.0, v2.1, v2.2 and v3.0 but not all features are available on these versions (as indicated in the changelog entries).
- RSA signatures using the PKCS1 mechanisms do not work with NetHSM v3.0.

[2.0.0]: https://github.com/Nitrokey/nethsm-pkcs11/releases/tag/v2.0.0
[Full Changelog](https://github.com/Nitrokey/nethsm-pkcs11/compare/v1.7.2...v2.0.0)

## [1.7.2][] (2025-07-25)

- Build Linux x86_64 binary against glibc v2.28

[1.7.2]: https://github.com/Nitrokey/nethsm-pkcs11/releases/tag/v1.7.2
[Full Changelog](https://github.com/Nitrokey/nethsm-pkcs11/compare/v1.7.1...v1.7.2)

## [1.7.1][] (2025-07-04)

- Fix PKCS#1v1.5 RSA signature prefix ([#246][])

[#246]: https://github.com/Nitrokey/nethsm-pkcs11/pull/246

[1.7.1]: https://github.com/Nitrokey/nethsm-pkcs11/releases/tag/v1.7.1
[Full Changelog](https://github.com/Nitrokey/nethsm-pkcs11/compare/v1.7.0...v1.7.1)


## [1.7.0][] (2025-03-17)

- Support storing the certificates as DER on the Nethsm ([#234][])
- Update dependencies, fixing possible crash when compiled in debug mode ([#235][])

[#234]: https://github.com/Nitrokey/nethsm-pkcs11/pull/234
[#235]: https://github.com/Nitrokey/nethsm-pkcs11/pull/235

[1.7.0]: https://github.com/Nitrokey/nethsm-pkcs11/releases/tag/v1.7.0
[Full Changelog](https://github.com/Nitrokey/nethsm-pkcs11/compare/v1.6.0...v1.7.0)

## [1.6.0][] (2025-02-26)

- Expose all PKCS11 functions as part of the C API, not just `C_GetFunctionList` ([#231][])
- Upgrade to upstream ureq 3.0 ([#229][])

[#231]: https://github.com/Nitrokey/nethsm-pkcs11/pull/231
[#229]: https://github.com/Nitrokey/nethsm-pkcs11/pull/229

[1.6.0]: https://github.com/Nitrokey/nethsm-pkcs11/releases/tag/v1.6.0
[Full Changelog](https://github.com/Nitrokey/nethsm-pkcs11/compare/v1.5.0...v1.6.0)

## [1.5.0][] (2024-09-18)

- Make instance use within a slot really round-robin ([#218][])
- Mark instances as bad on network failure ([#218][])
- Automatically clear all connection pools on network failure ([#218][])
- Retry bad instances in a background thread ([#218][])
- Retry bad instance "inline" with the requests if background threads are not allowd ([#223][])
- Add tests for retry mechanisms and timeouts with dead or stalled connections ([#214][])

[#214]: https://github.com/Nitrokey/nethsm-pkcs11/pull/214
[#218]: https://github.com/Nitrokey/nethsm-pkcs11/pull/218
[#223]: https://github.com/Nitrokey/nethsm-pkcs11/pull/223

[1.5.0]: https://github.com/Nitrokey/nethsm-pkcs11/releases/tag/v1.5.0
[Full Changelog](https://github.com/Nitrokey/nethsm-pkcs11/compare/v1.4.1...v1.5.0)

## [1.4.1][] (2024-09-09)

- Fix compilation on windows ([#219][])

[#219]: https://github.com/Nitrokey/nethsm-pkcs11/pull/219

[1.4.1]: https://github.com/Nitrokey/nethsm-pkcs11/releases/tag/v1.4.1
[Full Changelog](https://github.com/Nitrokey/nethsm-pkcs11/compare/v1.4.0...v1.4.1)

## [1.4.0][] (2024-09-05)

- Change instance on each retry after a network failure ([#206][])
- Enable configuring tcp keepalive ([#207][])
- Enable configuring a time after which an idle connection is considered "stale" and not reused ([#207][])

[#206]: https://github.com/Nitrokey/nethsm-pkcs11/pulls/#206
[#207]: https://github.com/Nitrokey/nethsm-pkcs11/pulls/#207

[Full Changelog](https://github.com/Nitrokey/nethsm-pkcs11/compare/v1.3.1...v1.4.0)

[1.4.0]: https://github.com/Nitrokey/nethsm-pkcs11/releases/tag/v1.4.0

## [1.3.1][] (2024-04-19)

### Fixed

- Update `rustls` dependency to 0.21.11 to fix [RUSTSEC-2024-0336][]

[Full Changelog](https://github.com/Nitrokey/nethsm-pkcs11/compare/1.3.0...v1.3.1)

[1.3.1]: https://github.com/Nitrokey/nethsm-pkcs11/releases/tag/v1.3.1

[RUSTSEC-2024-0336]: https://rustsec.org/advisories/RUSTSEC-2024-0336.html

## [1.3.0][] (2024-01-12)

### Fixed

- Log level selection by [@sosthene-nitrokey][] in [#184][]
- Version in user agent by [@sosthene-nitrokey][] in [#186][]
- Certificate listing with `certutil` by [@sosthene-nitrokey][] in [#185][]
- Parrallel reading of all keys by [@sosthene-nitrokey][] in [#177][]

[Full Changelog](https://github.com/Nitrokey/nethsm-pkcs11/compare/1.2.0...1.3.0)

[1.3.0]: https://github.com/Nitrokey/nethsm-pkcs11/releases/tag/1.3.0

[#184]: https://github.com/Nitrokey/nethsm-pkcs11/pulls/#184
[#186]: https://github.com/Nitrokey/nethsm-pkcs11/pulls/#186
[#185]: https://github.com/Nitrokey/nethsm-pkcs11/pulls/#185
[#177]: https://github.com/Nitrokey/nethsm-pkcs11/pulls/#177

## [1.2.0][] (2024-01-24)

### Added

- Add configuration example with all available configuration by [@sosthene-nitrokey][] in [#172][]
- Support syslog logging by [@sosthene-nitrokey][] in [#176][]

### Changed

- Improve logging: by [@sosthene-nitrokey][] in ,[#180][] and [#181][] 
  - Log the number of retries and the timeouts for each slot
  - Log the number of attempts on each network failure
  - Log the paths of the source configuration files

[Full Changelog](https://github.com/Nitrokey/nethsm-pkcs11/compare/1.1.0...1.2.0)

[#180]: https://github.com/Nitrokey/nethsm-pkcs11/pulls/180
[#181]: https://github.com/Nitrokey/nethsm-pkcs11/pulls/181
[#176]: https://github.com/Nitrokey/nethsm-pkcs11/pulls/176
[#172]: https://github.com/Nitrokey/nethsm-pkcs11/pulls/172

[1.2.0]: https://github.com/Nitrokey/nethsm-pkcs11/releases/tag/1.2.0

## [1.1.0][] (2024-01-12)

## Examples

- Added Webserver PKCS11 Examples by [@q-nk][] in [#149][]
- Releases: add fedora 39 build by [@sosthene-nitrokey][] in [#159][]

## Additions

- Nginx test by [@sosthene-nitrokey][] in [#171][]

## Changes

- Dependency updates by [@sosthene-nitrokey][] in [#162][]
- Better handle network errors by [@sosthene-nitrokey][] in [#164][]
- Improve CF_INFO by [@sosthene-nitrokey][] in [#167][]
- Improve multithreaded performance by [@sosthene-nitrokey][] in [#173][]

## Fixes

- Fix panics on failed initialization by [@sosthene-nitrokey][] in [#165][]

[Full Changelog](https://github.com/Nitrokey/nethsm-pkcs11/compare/1.0.0...1.1.0)

[#149]: https://github.com/Nitrokey/nethsm-pkcs11/pulls/149
[#159]: https://github.com/Nitrokey/nethsm-pkcs11/pulls/159
[#162]: https://github.com/Nitrokey/nethsm-pkcs11/pulls/162
[#164]: https://github.com/Nitrokey/nethsm-pkcs11/pulls/164
[#167]: https://github.com/Nitrokey/nethsm-pkcs11/pulls/167
[#171]: https://github.com/Nitrokey/nethsm-pkcs11/pulls/171
[#165]: https://github.com/Nitrokey/nethsm-pkcs11/pulls/165
[#173]: https://github.com/Nitrokey/nethsm-pkcs11/pulls/173

[1.1.0]: https://github.com/Nitrokey/nethsm-pkcs11/releases/tag/1.1.0

[@q-nk]: https://github.com/q-nk
[@sosthene-nitrokey]: https://github.com/sosthene-nitrokey

## [1.0.0][] (2023-11-27)

Initial release

[1.0.0]: https://github.com/Nitrokey/nethsm-pkcs11/releases/tag/1.0.0
