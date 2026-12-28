# CryptXpress

[![CI](https://github.com/berserk-reasoned/CryptXpresss/actions/workflows/ci.yml/badge.svg)](https://github.com/berserk-reasoned/CryptXpresss/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

A Java 17 desktop file encryption and decryption utility using streaming Authenticated Encryption (AEAD) with a FlatLaf Swing UI and optional MySQL operation history logging.

> **Breaking Change (v1.0):** CryptXpress v1.0 replaces legacy CBC/Blowfish/raw ChaCha20 encryption with the authenticated `CRXP` v1 format. Files encrypted with pre-1.0 versions cannot be decrypted by v1.0.

## Features

- **Authenticated Encryption (AEAD):** Supports **AES-256-GCM** and **ChaCha20-Poly1305** using Java 17's built-in JCA/SunJCE provider.
- **Self-Describing Streaming Format (`CRXP` v1):** Files are streamed in 64 KB chunks with an 18-byte authenticated header (`magic || version || algId || 12-byte nonce`), preventing out-of-memory errors on large files and rejecting any tampering on decryption.
- **Hardened Swing GUI:** FlatLaf desktop interface with masked key input (`JPasswordField`), raw-key copy button, 30-second clipboard auto-clear, and non-blocking background workers for crypto and database I/O.
- **MySQL Audit Logging:** Pooled database connections via HikariCP with environment-variable credential configuration.

## Prerequisites

- Java 17 (LTS)
- Maven 3.8+
- MySQL 8.0+ (optional; the app still encrypts/decrypts files if MySQL is not configured)

## Quick Start

### 1. Clone and Build

```bash
git clone https://github.com/berserk-reasoned/CryptXpresss.git
cd CryptXpresss
mvn clean package
```

### 2. Configure MySQL (Optional)

Run `database/setup.sql` in MySQL after replacing `CHANGE_ME_STRONG_PASSWORD`:

```bash
mysql -u root -p < database/setup.sql
```

Set your database credentials via environment variables (recommended) or copy `src/main/resources/application.properties.example` to `src/main/resources/application.properties` (git-ignored):

```bash
# Local MySQL (uses sslMode=PREFERRED for compatibility with default local setups)
export CRYPTX_DB_URL="jdbc:mysql://localhost:3306/file_encryptor_db?sslMode=PREFERRED&serverTimezone=UTC"
export CRYPTX_DB_USER="cryptxpress"
export CRYPTX_DB_PASSWORD="your-strong-password"
```

For remote or production MySQL servers, use `sslMode=REQUIRED` (or `VERIFY_IDENTITY`).

### 3. Run

```bash
java -jar target/cryptxpress-1.0.0.jar
```

## Encrypted File Format (`CRXP` v1)

| Offset | Length | Field | Notes |
| ------ | ------ | ----- | ----- |
| `0` | 4 bytes | Magic | ASCII `CRXP` |
| `4` | 1 byte | Version | `0x01` |
| `5` | 1 byte | Algorithm ID | `0x01` = AES-256-GCM, `0x02` = ChaCha20-Poly1305 |
| `6` | 12 bytes | Nonce | Fresh `SecureRandom` 96-bit nonce per file |
| `18` | variable | Ciphertext + Tag | Authenticated ciphertext + 128-bit AEAD tag (header bound as AAD) |

## Running Tests

```bash
mvn clean verify
```

## Security & Contributing

- See [SECURITY.md](SECURITY.md) for cryptographic details and vulnerability reporting.
- See [CONTRIBUTING.md](CONTRIBUTING.md) for development guidelines.
- Licensed under the [MIT License](LICENSE).
