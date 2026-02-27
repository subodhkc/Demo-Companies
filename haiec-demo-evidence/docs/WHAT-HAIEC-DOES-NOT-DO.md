# What HAIEC Does NOT Do

This document exists to prevent misunderstanding.

## HAIEC Does NOT:

1. **Read source code** — We check file existence, not contents
2. **Store source code** — No code is transmitted or persisted
3. **Scan for vulnerabilities** — Use Dependabot, Snyk, or similar
4. **Analyze code quality** — Use SonarQube, CodeClimate, or similar
5. **Execute your CI** — We detect CI presence, not run it
6. **Monitor runtime** — We are event-driven, not real-time
7. **Issue certifications** — We generate evidence, not certificates
8. **Replace auditors** — We prepare you for audit, not replace it
9. **Guarantee compliance** — Evidence ≠ compliance

## What HAIEC DOES:

1. Collect deterministic signals from GitHub API
2. Check for presence of security-related files
3. Verify branch protection configuration
4. Generate machine-readable evidence artifacts
5. Post PR comments with attestation readiness

## Evidence Sources

All signals come from:

| API | What We Check |
|-----|---------------|
| GitHub Contents API | File existence (SECURITY.md, CODEOWNERS, etc.) |
| GitHub Branches API | Branch protection rules |
| GitHub Commits API | Recent activity detection |

**No source code is read. No secrets are accessed.**

## Why This Matters

HAIEC generates evidence to support your attestation process. We do not:
- Make compliance decisions for you
- Certify your systems
- Replace qualified auditors
- Provide legal advice

Use HAIEC to prepare for audit, not to skip it.
