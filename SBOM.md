# Software bill of materials (SBOM)

Components Quring builds on, with the versions pinned in this
repository. Machine-readable form: [`sbom.cdx.json`](sbom.cdx.json)
(CycloneDX 1.5). Quring's own code is Apache-2.0 (docs CC BY 4.0);
the whole chain is unproven and there is no mainnet.

## Runtime / protocol components (one-click packages)

| Component | Version | License | Used for |
|---|---|---|---|
| liboqs | 0.16.0 | MIT | ML-DSA-65 / SLH-DSA primitives |
| oqs-provider | 0.12.0 | MIT | OpenSSL provider for post-quantum algorithms |
| OpenSSL | 3.5.10 | Apache-2.0 | TLS 1.3 transport, X25519MLKEM768 |
| Python | 3.12 | PSF-2.0 | Embedded interpreter in packages |
| liboqs-python | 0.16.0.2 | MIT | Python bindings to liboqs |
| PyCryptodome | 4.7.0 | BSD-2-Clause / public domain | Original Keccak (Ethash) |
| argon2-cffi | 25.1.0 | MIT | Wallet key derivation (Argon2id) |
| go-sqlite3 | v1.14.53 | MIT | Go implementation storage (indirect) |

## Build / CI components

| Component | Version | License | Used for |
|---|---|---|---|
| CUDA toolkit | 12.4.0 | NVIDIA CUDA EULA | GPU miner build (Linux/Windows) |
| actions/checkout | v4 | MIT | CI checkout |
| actions/upload-artifact | v4 | MIT | CI package artifacts |
| softprops/action-gh-release | v2 | MIT | Release publishing on tags |
| Jimver/cuda-toolkit | v0.2.21 | MIT | CI CUDA installation |
| ilammy/msvc-dev-cmd | v1 | MIT | CI MSVC environment (Windows) |
| pytest | >=8.0 | MIT | Test runner (development only) |

Versions are pinned in `.github/workflows/onekey-packages.yml`,
`packaging/scripts/build-deps.sh`,
`implementations/python/requirements.txt`, and
`implementations/go/go.mod`. If this file and a pin disagree, the
pin is what was built; please report the drift.
