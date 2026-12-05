# @sonnevhq/core

> **Core Deterministic Policy Engine & Cryptographic Hash Chain for SONNEV Gate.**

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

## Modules

- `evaluatePolicy()`: Deterministic, first-match-wins rule evaluation engine.
- `redactSensitiveParams()`: Recursive path-based redaction of secrets, credit card numbers, and tokens.
- `calculateEventHash()`: Deterministic canonical JSON serialization and SHA-256 hash generation.
- `verifyAuditChain()`: Cryptographic integrity verifier for linked audit event ledgers.
- `exportAuditLogToJson()` & `exportAuditLogToCsv()`: Standardized compliance exports.

## Installation

```bash
npm install @sonnevhq/core
# or
pnpm add @sonnevhq/core
```

## License

Apache-2.0 © [SONNEV](https://sonnev.com)
