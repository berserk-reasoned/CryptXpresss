# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 1.x     | Yes       |
| < 1.0   | No        |

## Cryptographic Design

CryptXpress v1.0+ uses authenticated encryption with associated data (AEAD) provided by Java 17's standard JCA/SunJCE provider:

- **AES-256-GCM** (`AES/GCM/NoPadding`, 256-bit key, 96-bit random nonce, 128-bit authentication tag)
- **ChaCha20-Poly1305** (`ChaCha20-Poly1305`, 256-bit key, 96-bit random nonce, 128-bit Poly1305 tag)

Every encrypted `.cryptx` file begins with an 18-byte `CRXP` header (`magic[4] || version[1] || algId[1] || nonce[12]`) bound as Additional Authenticated Data (AAD). Any modification to the header or ciphertext causes decryption to fail and deletes any partial output file.

## Breaking Change in v1.0

Legacy unauthenticated modes (`AES/CBC/PKCS5Padding`, `Blowfish/CBC/PKCS5Padding`, and raw `ChaCha20`) were removed in v1.0. **Files encrypted with pre-1.0 versions cannot be decrypted with v1.0.** Decrypt any legacy files with an earlier commit before upgrading.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately via GitHub's **Security → Advisories → Report a vulnerability** feature on [berserk-reasoned/CryptXpresss](https://github.com/berserk-reasoned/CryptXpresss/security).

Please include:
- A clear description of the vulnerability and potential impact
- Steps to reproduce or a minimal proof of concept
- Affected version and Java runtime version

We aim to acknowledge reports within 72 hours and provide a fix or mitigation plan promptly.
