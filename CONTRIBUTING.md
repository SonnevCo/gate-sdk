# Contributing to SONNEV Gate SDKs

Thank you for helping improve SONNEV Gate!

## Development Setup

```bash
pnpm install
pnpm run build
pnpm run test
pnpm run typecheck
```

## Reporting Bugs & Requesting Features

- Use **GitHub Issues** with the Bug Report or Feature Request template.
- For **security vulnerabilities**, please DO NOT open a public issue. Contact security via https://gate.sonnev.com/.well-known/security.txt.

## Pull Request Checklist

1. Add or update Vitest unit tests covering your changes.
2. Ensure `pnpm run test` and `pnpm run typecheck` pass with zero errors.
3. Never commit secrets, tokens, or credentials.
