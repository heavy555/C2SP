# The Community Cryptography Specification Project

The Community Cryptography Specification Project (C2SP) is a project that
facilitates the maintenance of cryptography specifications using software
development methodologies. In other words, C2SP applies the successful processes
of open source software development and maintenance to specification documents.

The goal of C2SP is to produce high-quality, modern, and secure cryptographic
specifications that are easy to implement and use. The project is a reaction to
the traditional standards development process, which can be slow, opaque, and
produce complex specifications that are difficult to implement correctly. C2SP
aims to be different by being fast, open, and focused on simplicity and security.

* C2SP decisions are **not based on consensus**. Instead, each spec is developed
  by its [maintainers], who are responsible for reviewing and accepting changes,
  just like open source projects. This enables rapid, focused, and opinionated
  development. Since C2SP produces **specifications, not standards**, technical
  disagreements can be ultimately be resolved by forking.
* C2SP specs are **updateable**, and follow [semantic versioning]. Most
  specifications are expected to start at v0.x.x while in “draft” stage, then
  stay at v1.x.x for as long as they maintain backwards compatibility, ideally
  forever. Drafts are expected to bump the minor version on breaking changes.
* C2SP documents are developed as Markdown files on GitHub, and can include
  ancillary files such as test vectors and non-production reference
  implementations.

A [small team of stewards] maintains the overall project, enforces the [C2SP
Code of Conduct], assigns [new specifications] to proposed maintainers, and may
intervene in case of maintainer conflict or to replace lapsed maintainers, but
they are otherwise not involved in the development of individual specs (in their
steward capacity).

Versions are tracked as git tags of the form `<spec-name>/vX.Y.Z` like
`age/v1.2.3`.

Specifications should be linked using their c2sp.org short-links.
`https://c2sp.org/<spec-name>` and `https://c2sp.org/<spec-name>@<version>` are
supported. (The former currently redirects to the specification in the main
branch, this may change in the future to the latest tagged version of the spec.)
GitHub URLs should not be considered stable.

All C2SP specifications are licensed under [CC BY
4.0](https://creativecommons.org/licenses/by/4.0/). All code and data in this
repository is licensed under the BSD 1-Clause License ([LICENSE-BSD-1-CLAUSE]).

[maintainers]: .github/MAINTAINERS.md
[semantic versioning]: https://semver.org/
[small team of stewards]: .github/MAINTAINERS.md#stewards
[C2SP Code of Conduct]: .github/CODE_OF_CONDUCT.md
[new specifications]: .github/CONTRIBUTING.md#new-specifications
[LICENSE-BSD-1-CLAUSE]: .github/LICENSE-BSD-1-CLAUSE

## Contributing

Contributions to C2SP are welcome! The project is always looking for new
specifications and improvements to existing ones.

If you are interested in contributing, please read the [contributing guide] for
more information on how to get started. The guide covers everything from how to
propose a new specification to how to submit a pull request.

[contributing guide]: .github/CONTRIBUTING.md

## Specifications

| Name | Description |  |
| --- | --- | --- |
| [`c2sp.org/age`](https://c2sp.org/age) | File encryption format | [Maintainers](.github/MAINTAINERS.md#age) |
| [`c2sp.org/age-plugin`](https://c2sp.org/age-plugin) | The age plugin stdio protocol | [Maintainers](.github/MAINTAINERS.md#age-plugin) |
| [`c2sp.org/BLAKE3`](https://c2sp.org/BLAKE3) | A fast cryptographic hash function (and PRF, MAC, KDF, and XOF) | [Maintainers](.github/MAINTAINERS.md#BLAKE3) |
| [`c2sp.org/chacha8rand`](https://c2sp.org/chacha8rand) | Fast cryptographic random number generator | [Maintainers](.github/MAINTAINERS.md#chacha8rand) |
| [`c2sp.org/chacha20-poly1305-siv`](https://c2sp.org/chacha20-poly1305-siv) | Misuse-resistant, key-committing AEAD scheme | [Maintainers](.github/MAINTAINERS.md#chacha20-poly1305-siv) |
| [`c2sp.org/det-keygen`](https://c2sp.org/det-keygen) | Deterministic key pair generation from seed | [Maintainers](.github/MAINTAINERS.md#det-keygen) |
| [`c2sp.org/https-bastion`](https://c2sp.org/https-bastion) | Bastion (reverse proxy) protocol for exposing HTTPS services | [Maintainers](.github/MAINTAINERS.md#https-bastion) |
| [`c2sp.org/jq255`](https://c2sp.org/jq255) | Prime order groups, key exchange, and signatures | [Maintainers](.github/MAINTAINERS.md#jq255) |
| [`c2sp.org/signed-note`](https://c2sp.org/signed-note) | Cleartext signed messages | [Maintainers](.github/MAINTAINERS.md#signed-note) |
| [`c2sp.org/static-ct-api`](https://c2sp.org/static-ct-api) | Static asset-based Certificate Transparency logs | [Maintainers](.github/MAINTAINERS.md#static-ct-api) |
| [`c2sp.org/tlog-checkpoint`](https://c2sp.org/tlog-checkpoint) | Interoperable transparency log signed tree heads | [Maintainers](.github/MAINTAINERS.md#tlog-checkpoint) |
| [`c2sp.org/tlog-cosignature`](https://c2sp.org/tlog-cosignature) | Witness cosignatures for transparency log checkpoints | [Maintainers](.github/MAINTAINERS.md#tlog-cosignature) |
| [`c2sp.org/tlog-mirror`](https://c2sp.org/tlog-mirror) | HTTP protocol to mirror transparency logs | [Maintainers](.github/MAINTAINERS.md#tlog-mirror) |
| [`c2sp.org/tlog-tiles`](https://c2sp.org/tlog-tiles) | Static asset-based transparency log | [Maintainers](.github/MAINTAINERS.md#tlog-tiles) |
| [`c2sp.org/tlog-witness`](https://c2sp.org/tlog-witness) | HTTP protocol to obtain transparency log witness cosignatures | [Maintainers](.github/MAINTAINERS.md#tlog-witness) |
| [`c2sp.org/vrf-r255`](https://c2sp.org/vrf-r255) | Simplified ristretto255-based ECVRF ciphersuite | [Maintainers](.github/MAINTAINERS.md#vrf-r255) |
| [`c2sp.org/XAES-256-GCM`](https://c2sp.org/XAES-256-GCM) | Extended-nonce AEAD from NIST-approved components | [Maintainers](.github/MAINTAINERS.md#XAES-256-GCM) |

## Reference Implementations

This repository contains reference implementations for some of the specifications. These are not intended for production use, but rather for testing and demonstration purposes.

### `det-keygen`

*   **Purpose:** Deterministically generate ECDSA key pairs from a seed.
*   **Setup:**
    *   Python 3 is required.
    *   Install the `cryptography` library: `pip install cryptography`
*   **Usage:** Run `python det-keygen/ecdsa.py` to generate and print test vectors in JSON format.

### `jq255`

*   **Purpose:** A reference implementation for the jq255e and jq255s elliptic curves, providing key exchange, signatures, and hash-to-curve operations.
*   **Setup:**
    *   Python 3.4+ is required.
    *   No external libraries are needed.
*   **Usage:** The file `jq255/jq255.py` can be used as a library by importing it into other Python scripts.

### `XAES-256-GCM`

This specification has two reference implementations: one in Go and one in C.

#### Go Implementation

*   **Purpose:** A Go implementation of the XAES-256-GCM extended-nonce AEAD scheme.
*   **Setup:**
    *   Go is required.
    *   No external dependencies.
*   **Usage:** The package `xaes256gcm` can be used as a library in other Go programs. It implements the `cipher.AEAD` interface.

#### C Implementation

*   **Purpose:** A C implementation of the XAES-256-GCM extended-nonce AEAD scheme using OpenSSL.
*   **Setup:**
    *   A C compiler (e.g., GCC or Clang) is required.
    *   The OpenSSL library must be installed.
*   **Usage:** Compile and run the example file: `gcc -o openssl XAES-256-GCM/openssl/openssl.c -lssl -lcrypto && ./openssl`. The `main` function demonstrates encryption and decryption.

### `chacha8rand`

*   **Purpose:** A Go implementation of the ChaCha8 stream cipher, which can be used as a fast cryptographic random number generator.
*   **Setup:**
    *   Go is required.
    *   No external dependencies.
*   **Usage:** Run `go run chacha8rand/chacha8rand.go` to see a demonstration of the key stream generation. The `ChaCha8` function can be used as a library function in other Go programs.

## Associated projects

The C2SP organization hosts three other testing-focused projects:

* [**Wycheproof**](https://github.com/C2SP/wycheproof), a large library of tests
  for cryptographic libraries against known attacks.

* [**CCTV**](https://github.com/C2SP/CCTV), the Community Cryptography Test
  Vectors, a repository of reusable test vectors.

* [**x509-limbo**](https://github.com/C2SP/x509-limbo), a suite of tests for
  X.509 certificate path validation.
