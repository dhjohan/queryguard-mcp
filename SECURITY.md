# Security Policy

## Reporting a vulnerability

**Please do not report security vulnerabilities through public GitHub issues.**

Use GitHub's private vulnerability reporting instead:
**[Report a vulnerability](https://github.com/dhjohan/queryguard-mcp/security/advisories/new)**.

If that link is unavailable, open a minimal public issue asking for a private security contact — do not include vulnerability details, proof-of-concept code, or any affected data in it.

Please include:

- Description of the vulnerability and its impact
- Steps to reproduce (exact MCP requests / SQL where applicable)
- Affected versions or commits
- Suggested mitigation, if any

## What to expect

- Acknowledgment within 72 hours
- Assessment and a fix plan within 7 days
- Credit in the resulting advisory unless you prefer to stay anonymous

## Scope

- **In scope:** the `queryguard-mcp` server code, its guard layers (AST firewall, cost budgets, PII redaction, `requestState` handling), CI/supply-chain configuration, and the bundled sample database setup.
- **Out of scope:** vulnerabilities in third-party dependencies (report those upstream, then open an issue linking them), and scanner reports without a working proof of concept.

## Safe harbor

We will not pursue or support legal action against researchers who act in good faith: no data exfiltration beyond proof of concept, no service degradation, no privacy violations.
