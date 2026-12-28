# Contributing to CryptXpress

Thanks for your interest in contributing to CryptXpress!

## Development Setup

- **Java 17 (LTS)**
- **Maven 3.8+**
- **MySQL 8.0+** (optional if running only unit tests, which do not require a live database)

```bash
git clone https://github.com/berserk-reasoned/CryptXpresss.git
cd CryptXpresss
mvn clean verify
```

## Branch & Commit Conventions

- Create a focused branch from `main` (e.g., `fix/copy-key-bug`, `feat/cli-mode`).
- Use [Conventional Commits](https://www.conventionalcommits.org/):
  - `feat(scope): ...`
  - `fix(scope): ...`
  - `docs: ...`
  - `test: ...`
  - `chore: ...`

## Pull Request Checklist

- [ ] `mvn clean verify` passes locally (or in GitHub Actions CI) with no test failures
- [ ] Cryptographic changes include JUnit 5 round-trip and tamper-rejection tests
- [ ] No hardcoded credentials, keys, or secrets in tracked files
- [ ] UI changes keep blocking I/O and database calls off the Swing EDT
